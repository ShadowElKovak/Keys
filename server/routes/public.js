import { Router } from 'express';
import { config } from '../config.js';
import { query, one, iso, epochMs, dbDriver } from '../db.js';
import {
  clientIp,
  normalizeKey,
  KEY_REGEX,
  keyPrefix,
  hashKey,
  turnstileActive,
} from '../security.js';
import { getSettings } from '../settings.js';
import { logSecurity } from '../audit.js';
import { verifyKey, isBlacklisted } from '../key-service.js';
import { createSession, getSessionState, completeStage, publicStagesMeta } from '../checkpoints.js';

export function createPublicRouter({ limiters }) {
  const router = Router();

  router.get('/health', (req, res) => {
    res.json({ ok: true, service: 'kovak-key-system', database: dbDriver(), time: new Date().toISOString() });
  });

  router.get('/config', async (req, res, next) => {
    try {
      const settings = await getSettings();
      const stages = publicStagesMeta(settings);
      const tsActive = turnstileActive() && settings.checkpoints?.human_verification !== false;
      let ads = [];
      if (settings.ads?.enabled) {
        const { rows } = await query(
          `SELECT slot_key, name, provider, position, code, config FROM advertisements WHERE enabled = TRUE ORDER BY id ASC`,
        );
        ads = rows.map((r) => ({
          slot_key: r.slot_key,
          name: r.name,
          provider: r.provider,
          position: r.position,
          code: r.code || '',
          config: r.config || {},
        }));
      }
      res.json({
        success: true,
        system: { ...settings.system },
        key: {
          format: 'KOVAK_xxxxxxxxxxxxxxxxxxxxxxxx',
          duration_hours: Number(settings.keys?.default_duration_hours) || 24,
        },
        checkpoints: {
          enabled: settings.checkpoints?.enabled !== false,
          stages,
          total_min_seconds: stages.reduce((acc, s) => acc + Number(s.min_duration_seconds || 0), 0),
        },
        turnstile: {
          enabled: tsActive,
          site_key: tsActive ? config.turnstileSiteKey : null,
        },
        maintenance: {
          mode: Boolean(settings.maintenance?.mode),
          key_generation_enabled: settings.maintenance?.key_generation_enabled !== false,
          message: settings.messages?.maintenance || '',
        },
        ads: { enabled: Boolean(settings.ads?.enabled), list: ads },
        privacy: {
          privacy_policy: settings.privacy?.privacy_policy || '',
          terms: settings.privacy?.terms || '',
        },
        messages: {
          success: settings.messages?.success || 'Key is valid',
          error: settings.messages?.error || 'Invalid or expired key',
          blocked: settings.messages?.blocked || 'Identifier is blocked',
          maintenance: settings.messages?.maintenance || 'Key generation is under maintenance.',
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/keys/status', limiters.status.middleware, async (req, res, next) => {
    try {
      const body = req.body || {};
      const key = normalizeKey(body.key);
      if (!key || !KEY_REGEX.test(key)) {
        return res.status(400).json({
          success: false,
          error: 'invalid_key_format',
          message: 'Key format is invalid. Expected KOVAK_ followed by 24 hex characters.',
        });
      }
      const prefix = keyPrefix(key);
      const hash = hashKey(key);
      const record = await one('SELECT * FROM keys WHERE key_hash = $1', [hash]);
      if (!record) {
        return res.json({ success: true, status: 'not_found', key_prefix: prefix, message: 'No key matches this value.' });
      }
      const block = (await isBlacklisted({ keyHash: hash })) || (await isBlacklisted({ deviceId: record.device_id, userId: record.user_id }));
      let status = record.status === 'revoked' ? 'revoked' : record.expires_at && epochMs(record.expires_at) <= Date.now() ? 'expired' : 'active';
      if (block && status === 'active') status = 'blocked';
      const expiresIn = record.expires_at ? Math.max(0, Math.floor((epochMs(record.expires_at) - Date.now()) / 1000)) : null;
      return res.json({
        success: true,
        status,
        key_prefix: record.key_prefix,
        key_type: record.key_type,
        created_at: iso(record.created_at),
        expires_at: iso(record.expires_at),
        lifetime: record.expires_at === null,
        expires_in_seconds: expiresIn,
        last_verified_at: iso(record.last_verified_at),
        verify_count: record.verify_count,
        device_bound: Boolean(record.device_id),
        user_bound: Boolean(record.user_id),
        revoked_at: iso(record.revoked_at),
        message:
          status === 'active'
            ? 'Key is active.'
            : status === 'expired'
              ? 'Key has expired.'
              : status === 'revoked'
                ? 'Key was revoked by an administrator.'
                : 'Key or its device is blocked.',
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/verify', limiters.verify.middleware, limiters.appVerify.middleware, async (req, res, next) => {
    try {
      const body = req.body || {};
      let appName = typeof body.appName === 'string' ? body.appName.slice(0, 80) : null;
      const apiKeyHeader = req.get('x-api-key');
      if (apiKeyHeader) {
        const cred = await one('SELECT * FROM api_credentials WHERE key_hash = $1', [sha256Hex(apiKeyHeader)]);
        if (!cred || cred.revoked_at) {
          await logSecurity({
            event_type: 'invalid_api_credential',
            severity: 'warning',
            actor: 'api',
            ip: clientIp(req),
            message: 'Invalid or revoked API credential presented',
            details: { prefix: String(apiKeyHeader).slice(0, 16) },
          });
          return res.status(401).json({
            success: false,
            valid: false,
            status: false,
            error: 'invalid_api_credential',
            reason: 'invalid_api_credential',
            message: 'Invalid or revoked API credential',
          });
        }
        appName = cred.name;
        await query('UPDATE api_credentials SET request_count = request_count + 1, last_used_at = NOW() WHERE id = $1', [cred.id]);
      }
      const result = await verifyKey({
        key: body.key,
        deviceId: body.deviceId,
        userId: body.userId,
        ip: clientIp(req),
        appName,
      });
      return res.status(result.httpStatus).json(result.body);
    } catch (err) {
      next(err);
    }
  });

  router.post('/checkpoints/session', limiters.session.middleware, async (req, res, next) => {
    try {
      const body = req.body || {};
      const result = await createSession({
        deviceId: body.deviceId,
        userId: body.userId,
        ip: clientIp(req),
        actor: 'public',
      });
      return res.status(result.status).json(result.body);
    } catch (err) {
      next(err);
    }
  });

  router.get('/checkpoints/session/:id', limiters.session.middleware, async (req, res, next) => {
    try {
      const result = await getSessionState({
        publicId: req.params.id,
        sessionToken: req.get('x-session-token'),
        ip: clientIp(req),
        actor: 'public',
      });
      return res.status(result.status).json(result.body);
    } catch (err) {
      next(err);
    }
  });

  router.post('/checkpoints/session/:id/complete', limiters.session.middleware, async (req, res, next) => {
    try {
      const result = await completeStage({
        publicId: req.params.id,
        sessionToken: req.get('x-session-token'),
        body: req.body || {},
        ip: clientIp(req),
        actor: 'public',
      });
      return res.status(result.status).json(result.body);
    } catch (err) {
      next(err);
    }
  });

  router.post('/ads/impression', limiters.ads.middleware, async (req, res, next) => {
    try {
      const slot = String((req.body || {}).slot_key || '').slice(0, 60);
      const settings = await getSettings();
      if (!settings.ads?.enabled) return res.json({ success: false, error: 'ads_disabled' });
      const row = await one(
        `UPDATE advertisements SET impressions = impressions + 1 WHERE slot_key = $1 AND enabled = TRUE RETURNING impressions`,
        [slot],
      );
      if (!row) return res.status(404).json({ success: false, error: 'ad_not_found' });
      return res.json({ success: true, impressions: Number(row.impressions) });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

import { sha256 } from '../security.js';
function sha256Hex(value) {
  return sha256(value);
}

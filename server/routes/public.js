import { Router } from 'express';
import { config } from '../config.js';
import { dbQuery, isoFromEpoch } from '../db.js';
import {
  clientIp,
  createRateLimiter,
  generateKey,
  hashKey,
  normalizeDeviceId,
  normalizeKey,
} from '../security.js';
import { logAudit } from '../audit.js';

const EPOCH_S = (col) => `EXTRACT(EPOCH FROM ${col})::float8`;

export function publicRouter() {
  const router = Router();

  const verifyLimiter = createRateLimiter({
    ...config.rateLimits.verify,
    message: 'Limite de verificações atingido. Aguarde antes de tentar novamente.',
  });
  const generateLimiter = createRateLimiter({
    ...config.rateLimits.generate,
    message: 'Limite de geração de keys atingido. Aguarde antes de tentar novamente.',
  });
  const statusLimiter = createRateLimiter({
    ...config.rateLimits.status,
    message: 'Limite de consultas atingido. Aguarde antes de tentar novamente.',
  });

  /**
   * POST /api/keys/generate
   * Gera uma key KOVAK_... vinculada a um único dispositivo, válida por 24 horas.
   */
  router.post('/keys/generate', generateLimiter, async (req, res, next) => {
    try {
      const body = req.body || {};
      const deviceId = normalizeDeviceId(body.device_id ?? body.deviceId ?? body.device);
      if (!deviceId) {
        return res.status(400).json({
          status: false,
          reason: 'invalid_device_id',
          message:
            'Identificador de dispositivo inválido. Use de 3 a 128 caracteres (letras, números, ., -, _, :, @).',
        });
      }

      const device = (await dbQuery('SELECT blocked, blocked_reason FROM devices WHERE device_id = $1', [deviceId]))
        .rows[0];
      if (device?.blocked) {
        return res.status(403).json({
          status: false,
          reason: 'device_blocked',
          message: 'Este dispositivo está bloqueado e não pode gerar novas keys.',
        });
      }

      const active = (
        await dbQuery(
          `SELECT id, key_prefix, ${EPOCH_S('expires_at')} AS expires_epoch,
                  GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (expires_at - NOW()))))::int AS expires_in_seconds
           FROM api_keys
           WHERE device_id = $1 AND status = 'active' AND expires_at > NOW()
           ORDER BY created_at DESC LIMIT 1`,
          [deviceId],
        )
      ).rows[0];

      if (active) {
        return res.status(409).json({
          status: false,
          reason: 'active_key_exists',
          message:
            'Este dispositivo já possui uma key ativa. Aguarde a expiração para gerar outra key.',
          key_prefix: active.key_prefix,
          expires_at: isoFromEpoch(active.expires_epoch),
          expires_in_seconds: Number(active.expires_in_seconds),
        });
      }

      const key = generateKey();
      const keyHash = hashKey(key);
      const keyPrefix = key.slice(0, 10);
      const ttlHours = Math.max(1, Math.floor(Number(config.keyTtlHours)));
      const ip = clientIp(req);

      await dbQuery(
        `INSERT INTO devices (device_id, created_at, last_seen_at)
         VALUES ($1, NOW(), NOW())
         ON CONFLICT (device_id) DO UPDATE SET last_seen_at = NOW()`,
        [deviceId],
      );

      const created = (
        await dbQuery(
          `INSERT INTO api_keys (key_hash, key_prefix, device_id, status, created_at, expires_at, created_ip)
           VALUES ($1, $2, $3, 'active', NOW(), NOW() + INTERVAL '${ttlHours} hours', $4)
           RETURNING id, ${EPOCH_S('created_at')} AS created_epoch, ${EPOCH_S('expires_at')} AS expires_epoch`,
          [keyHash, keyPrefix, deviceId, ip],
        )
      ).rows[0];

      await logAudit({
        actor: deviceId,
        action: 'key_generated',
        details: { key_id: Number(created.id), key_prefix: keyPrefix, device_id: deviceId },
        ip,
      });

      return res.status(201).json({
        status: true,
        message: 'Key gerada com sucesso. Guarde-a: ela não será exibida novamente.',
        key,
        key_prefix: keyPrefix,
        device_id: deviceId,
        created_at: isoFromEpoch(created.created_epoch),
        expires_at: isoFromEpoch(created.expires_epoch),
        expires_in_seconds: ttlHours * 3600,
        validity_hours: ttlHours,
      });
    } catch (err) {
      return next(err);
    }
  });

  /**
   * GET /api/keys/status?device_id=...
   * Informa se o dispositivo possui key ativa (sem revelar a key).
   */
  router.get('/keys/status', statusLimiter, async (req, res, next) => {
    try {
      const deviceId = normalizeDeviceId(String(req.query.device_id ?? req.query.deviceId ?? req.query.device ?? ''));
      if (!deviceId) {
        return res.status(400).json({
          status: false,
          reason: 'invalid_device_id',
          message: 'Informe um device_id válido.',
        });
      }

      const device = (await dbQuery('SELECT blocked, blocked_reason FROM devices WHERE device_id = $1', [deviceId]))
        .rows[0];
      const active = (
        await dbQuery(
          `SELECT key_prefix, ${EPOCH_S('expires_at')} AS expires_epoch,
                  GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (expires_at - NOW()))))::int AS expires_in_seconds
           FROM api_keys
           WHERE device_id = $1 AND status = 'active' AND expires_at > NOW()
           ORDER BY created_at DESC LIMIT 1`,
          [deviceId],
        )
      ).rows[0];

      return res.json({
        status: true,
        device_id: deviceId,
        device_blocked: Boolean(device?.blocked),
        has_active_key: Boolean(active),
        active_key: active
          ? {
              key_prefix: active.key_prefix,
              expires_at: isoFromEpoch(active.expires_epoch),
              expires_in_seconds: Number(active.expires_in_seconds),
            }
          : null,
      });
    } catch (err) {
      return next(err);
    }
  });

  // O contrato público de /api/verify é POST. Outros métodos recebem 405 com Allow: POST.
  router.all('/verify', (req, res, next) => {
    if (req.method === 'POST') return next();
    res.set('Allow', 'POST');
    return res.status(405).json({
      status: false,
      valid: false,
      reason: 'method_not_allowed',
      message: 'Use POST /api/verify com {"key": "KOVAK_...", "device_id": "..."} no corpo JSON.',
    });
  });

  /**
   * POST /api/verify
   * Verifica no servidor: existência da key (via hash), vínculo com o dispositivo,
   * bloqueio do dispositivo, revogação e expiração.
   */
  router.post('/verify', verifyLimiter, async (req, res, next) => {
    try {
      const body = req.body || {};
      const rawKey = body.key ?? body.api_key ?? body.apiKey;
      const rawDevice = body.device_id ?? body.deviceId ?? body.device;

      if (typeof rawKey !== 'string' || !rawKey.trim()) {
        return res.status(400).json({
          status: false,
          valid: false,
          reason: 'missing_key',
          message: 'Informe a key no campo "key".',
        });
      }

      const deviceId = normalizeDeviceId(rawDevice);
      if (!deviceId) {
        return res.status(400).json({
          status: false,
          valid: false,
          reason: 'invalid_device_id',
          message: 'Informe um device_id válido (3 a 128 caracteres: letras, números, ., -, _, :, @).',
        });
      }

      const normalizedKey = normalizeKey(rawKey);
      if (!normalizedKey) {
        return res.status(401).json({
          status: false,
          valid: false,
          reason: 'invalid_key',
          message: 'Key inválida: o formato esperado é KOVAK_ seguido de 24 caracteres hexadecimais.',
        });
      }

      const keyHash = hashKey(normalizedKey);
      const row = (
        await dbQuery(
          `SELECT k.id, k.device_id, k.key_prefix, k.status, k.verify_count,
                  ${EPOCH_S('k.created_at')} AS created_epoch,
                  ${EPOCH_S('k.expires_at')} AS expires_epoch,
                  ${EPOCH_S('k.revoked_at')} AS revoked_epoch,
                  (k.expires_at <= NOW()) AS is_expired,
                  GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (k.expires_at - NOW()))))::int AS expires_in_seconds,
                  COALESCE(d.blocked, FALSE) AS device_blocked
           FROM api_keys k
           LEFT JOIN devices d ON d.device_id = k.device_id
           WHERE k.key_hash = $1
           LIMIT 1`,
          [keyHash],
        )
      ).rows[0];

      const nowIso = new Date().toISOString();

      if (!row) {
        return res.status(401).json({
          status: false,
          valid: false,
          reason: 'invalid_key',
          message: 'Key não encontrada.',
          verified_at: nowIso,
        });
      }

      const expiresAt = isoFromEpoch(row.expires_epoch);
      const base = {
        status: false,
        valid: false,
        key_prefix: row.key_prefix,
        expires_at: expiresAt,
        verified_at: nowIso,
      };

      if (row.device_id !== deviceId) {
        await logAudit({
          actor: deviceId,
          action: 'verify_device_mismatch',
          details: { key_prefix: row.key_prefix },
          ip: clientIp(req),
        });
        return res.status(401).json({
          ...base,
          reason: 'device_mismatch',
          message: 'Esta key não pertence ao dispositivo informado.',
        });
      }

      if (row.device_blocked) {
        return res.status(403).json({
          ...base,
          reason: 'device_blocked',
          message: 'Dispositivo bloqueado pelo administrador.',
        });
      }

      if (row.status === 'revoked') {
        return res.status(401).json({
          ...base,
          reason: 'key_revoked',
          message: 'Key revogada pelo administrador.',
          revoked_at: isoFromEpoch(row.revoked_epoch),
        });
      }

      if (row.is_expired) {
        return res.status(401).json({
          ...base,
          reason: 'key_expired',
          message: `Key expirada em ${expiresAt}. Gere uma nova key.`,
        });
      }

      await dbQuery(
        'UPDATE api_keys SET last_verified_at = NOW(), verify_count = verify_count + 1 WHERE id = $1',
        [row.id],
      );
      await dbQuery('UPDATE devices SET last_seen_at = NOW() WHERE device_id = $1', [deviceId]);

      return res.status(200).json({
        status: true,
        valid: true,
        message: 'Key válida.',
        key_prefix: row.key_prefix,
        device_id: deviceId,
        created_at: isoFromEpoch(row.created_epoch),
        expires_at: expiresAt,
        expires_in_seconds: Number(row.expires_in_seconds),
        verified_at: nowIso,
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

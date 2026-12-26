import { Router } from 'express';
import { config } from '../config.js';
import { dbQuery, isoFromEpochMs } from '../db.js';
import {
  clientIp,
  createRateLimiter,
  hashPassword,
  normalizeDeviceId,
  parseCookies,
  randomToken,
  sha256,
  verifyPassword,
} from '../security.js';
import { logAudit } from '../audit.js';

const DUMMY_HASH = hashPassword('kovak-dummy-password-for-timing');

const MS = (col) => `(EXTRACT(EPOCH FROM ${col})::float8 * 1000)`;

const mapKey = (row) => ({
  id: Number(row.id),
  key_prefix: row.key_prefix,
  device_id: row.device_id,
  status: row.effective_status,
  verify_count: Number(row.verify_count),
  revoked_by: row.revoked_by || null,
  created_at: isoFromEpochMs(row.created_ms),
  expires_at: isoFromEpochMs(row.expires_ms),
  revoked_at: isoFromEpochMs(row.revoked_ms),
  last_verified_at: isoFromEpochMs(row.last_verified_ms),
  device_blocked: Boolean(row.device_blocked),
});

const mapDevice = (row) => ({
  id: Number(row.id),
  device_id: row.device_id,
  blocked: Boolean(row.blocked),
  blocked_reason: row.blocked_reason || null,
  blocked_at: isoFromEpochMs(row.blocked_ms),
  created_at: isoFromEpochMs(row.created_ms),
  last_seen_at: isoFromEpochMs(row.last_seen_ms),
  key_count: Number(row.key_count),
  active_key_count: Number(row.active_key_count),
});

function clearCookieHeader() {
  return `${config.cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
}

async function requireAdmin(req, res, next) {
  try {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.cookieName];
    if (!token || !/^[0-9a-f]{64}$/.test(token)) {
      return res.status(401).json({
        status: false,
        reason: 'unauthorized',
        message: 'Autenticação administrativa necessária.',
      });
    }
    const tokenHash = sha256(token);
    const row = (
      await dbQuery(
        `SELECT s.id AS session_id, (s.expires_at <= NOW()) AS expired, a.id AS admin_id, a.username
         FROM admin_sessions s
         JOIN admins a ON a.id = s.admin_id
         WHERE s.token_hash = $1
         LIMIT 1`,
        [tokenHash],
      )
    ).rows[0];

    if (!row || row.expired) {
      res.setHeader('Set-Cookie', clearCookieHeader());
      return res.status(401).json({
        status: false,
        reason: 'unauthorized',
        message: 'Sessão inválida ou expirada. Faça login novamente.',
      });
    }

    req.admin = { id: Number(row.admin_id), username: row.username, sessionId: Number(row.session_id) };
    req.sessionTokenHash = tokenHash;
    return next();
  } catch (err) {
    return next(err);
  }
}

export function adminRouter() {
  const router = Router();

  const apiLimiter = createRateLimiter({ ...config.rateLimits.adminApi });
  const loginLimiter = createRateLimiter({
    ...config.rateLimits.adminLogin,
    message: 'Muitas tentativas de login. Aguarde antes de tentar novamente.',
  });

  router.use(apiLimiter);

  router.post('/login', loginLimiter, async (req, res, next) => {
    try {
      const body = req.body || {};
      const username = typeof body.username === 'string' ? body.username.trim().slice(0, 64) : '';
      const password = typeof body.password === 'string' ? body.password : '';

      if (!username || !password) {
        return res.status(400).json({
          status: false,
          reason: 'invalid_input',
          message: 'Informe usuário e senha.',
        });
      }

      const admin = (
        await dbQuery('SELECT id, username, password_hash FROM admins WHERE username = $1', [username])
      ).rows[0];
      const ok = admin
        ? verifyPassword(password, admin.password_hash)
        : verifyPassword(password, DUMMY_HASH) && false;

      if (!ok) {
        await logAudit({ actor: username, action: 'admin_login_failed', ip: clientIp(req) });
        return res.status(401).json({
          status: false,
          reason: 'invalid_credentials',
          message: 'Usuário ou senha inválidos.',
        });
      }

      const token = randomToken(32);
      const tokenHash = sha256(token);
      const ttlHours = Math.max(1, Math.floor(Number(config.sessionTtlHours)));

      await dbQuery(
        `INSERT INTO admin_sessions (admin_id, token_hash, expires_at, ip_address, user_agent)
         VALUES ($1, $2, NOW() + INTERVAL '${ttlHours} hours', $3, $4)`,
        [admin.id, tokenHash, clientIp(req), String(req.headers['user-agent'] || '').slice(0, 200)],
      );
      await dbQuery('UPDATE admins SET last_login_at = NOW() WHERE id = $1', [admin.id]);
      await dbQuery('DELETE FROM admin_sessions WHERE expires_at <= NOW()');

      const secure = req.secure ? '; Secure' : '';
      res.setHeader(
        'Set-Cookie',
        `${config.cookieName}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${ttlHours * 3600}${secure}`,
      );
      await logAudit({ actor: admin.username, action: 'admin_login', ip: clientIp(req) });

      return res.json({
        status: true,
        message: 'Login realizado com sucesso.',
        admin: { id: Number(admin.id), username: admin.username },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/logout', async (req, res, next) => {
    try {
      const cookies = parseCookies(req.headers.cookie);
      const token = cookies[config.cookieName];
      if (token && /^[0-9a-f]{64}$/.test(token)) {
        await dbQuery('DELETE FROM admin_sessions WHERE token_hash = $1', [sha256(token)]);
      }
      res.setHeader('Set-Cookie', clearCookieHeader());
      return res.json({ status: true, message: 'Sessão encerrada.' });
    } catch (err) {
      return next(err);
    }
  });

  router.use(requireAdmin);

  router.get('/me', (req, res) => {
    res.json({ status: true, admin: { id: req.admin.id, username: req.admin.username } });
  });

  router.get('/stats', async (req, res, next) => {
    try {
      const keys = (
        await dbQuery(
          `SELECT
             COUNT(*) FILTER (WHERE status = 'active' AND expires_at > NOW()) AS active,
             COUNT(*) FILTER (WHERE status = 'active' AND expires_at <= NOW()) AS expired,
             COUNT(*) FILTER (WHERE status = 'revoked') AS revoked,
             COUNT(*) AS total,
             COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '24 hours') AS generated_24h,
             COALESCE(SUM(verify_count), 0) AS verifications
           FROM api_keys`,
        )
      ).rows[0];
      const devices = (
        await dbQuery(
          `SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE blocked) AS blocked FROM devices`,
        )
      ).rows[0];

      return res.json({
        status: true,
        stats: {
          keys: {
            active: Number(keys.active),
            expired: Number(keys.expired),
            revoked: Number(keys.revoked),
            total: Number(keys.total),
            generated_24h: Number(keys.generated_24h),
            verifications: Number(keys.verifications),
          },
          devices: {
            total: Number(devices.total),
            blocked: Number(devices.blocked),
          },
        },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/keys', async (req, res, next) => {
    try {
      const rawStatus = String(req.query.status || 'all');
      const status = ['active', 'expired', 'revoked'].includes(rawStatus) ? rawStatus : 'all';
      const search = String(req.query.search || '').trim().slice(0, 100);
      const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 200);
      const offset = Math.max(Number(req.query.offset) || 0, 0);

      const { rows } = await dbQuery(
        `SELECT k.id, k.key_prefix, k.device_id, k.verify_count, k.revoked_by,
                CASE WHEN k.status = 'revoked' THEN 'revoked'
                     WHEN k.expires_at <= NOW() THEN 'expired'
                     ELSE 'active' END AS effective_status,
                ${MS('k.created_at')} AS created_ms,
                ${MS('k.expires_at')} AS expires_ms,
                ${MS('k.revoked_at')} AS revoked_ms,
                ${MS('k.last_verified_at')} AS last_verified_ms,
                COALESCE(d.blocked, FALSE) AS device_blocked
         FROM api_keys k
         LEFT JOIN devices d ON d.device_id = k.device_id
         WHERE ($1 = 'all' OR (CASE WHEN k.status = 'revoked' THEN 'revoked'
                                    WHEN k.expires_at <= NOW() THEN 'expired'
                                    ELSE 'active' END) = $1)
           AND ($2 = '' OR k.device_id ILIKE '%' || $2 || '%' OR k.key_prefix ILIKE '%' || $2 || '%')
         ORDER BY k.created_at DESC, k.id DESC
         LIMIT $3 OFFSET $4`,
        [status, search, limit, offset],
      );

      return res.json({ status: true, filter: status, count: rows.length, keys: rows.map(mapKey) });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/keys/:id/revoke', async (req, res, next) => {
    try {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ status: false, reason: 'invalid_id', message: 'ID inválido.' });
      }
      const row = (
        await dbQuery(
          `UPDATE api_keys
           SET status = 'revoked', revoked_at = COALESCE(revoked_at, NOW()), revoked_by = $1
           WHERE id = $2
           RETURNING id, key_prefix, device_id`,
          [req.admin.username, id],
        )
      ).rows[0];

      if (!row) {
        return res.status(404).json({ status: false, reason: 'not_found', message: 'Key não encontrada.' });
      }

      await logAudit({
        actor: req.admin.username,
        action: 'key_revoked',
        details: { key_id: Number(row.id), key_prefix: row.key_prefix, device_id: row.device_id },
        ip: clientIp(req),
      });

      return res.json({ status: true, message: 'Key revogada com sucesso.', id: Number(row.id) });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/devices', async (req, res, next) => {
    try {
      const search = String(req.query.search || '').trim().slice(0, 100);
      const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 200);

      const { rows } = await dbQuery(
        `SELECT d.id, d.device_id, d.blocked, d.blocked_reason,
                ${MS('d.blocked_at')} AS blocked_ms,
                ${MS('d.created_at')} AS created_ms,
                ${MS('d.last_seen_at')} AS last_seen_ms,
                (SELECT COUNT(*) FROM api_keys k WHERE k.device_id = d.device_id) AS key_count,
                (SELECT COUNT(*) FROM api_keys k
                  WHERE k.device_id = d.device_id AND k.status = 'active' AND k.expires_at > NOW()) AS active_key_count
         FROM devices d
         WHERE ($1 = '' OR d.device_id ILIKE '%' || $1 || '%')
         ORDER BY d.last_seen_at DESC NULLS LAST, d.created_at DESC
         LIMIT $2`,
        [search, limit],
      );

      return res.json({ status: true, count: rows.length, devices: rows.map(mapDevice) });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/devices/block', async (req, res, next) => {
    try {
      const body = req.body || {};
      const deviceId = normalizeDeviceId(body.device_id ?? body.deviceId ?? body.device);
      if (!deviceId) {
        return res.status(400).json({
          status: false,
          reason: 'invalid_device_id',
          message: 'Informe um device_id válido.',
        });
      }
      const reason =
        typeof body.reason === 'string' && body.reason.trim()
          ? body.reason.trim().slice(0, 200)
          : 'Bloqueado pelo administrador';

      const row = (
        await dbQuery(
          `INSERT INTO devices (device_id, blocked, blocked_reason, blocked_at, created_at, last_seen_at)
           VALUES ($1, TRUE, $2, NOW(), NOW(), NOW())
           ON CONFLICT (device_id) DO UPDATE
             SET blocked = TRUE, blocked_reason = $2, blocked_at = NOW()
           RETURNING id, device_id`,
          [deviceId, reason],
        )
      ).rows[0];

      await logAudit({
        actor: req.admin.username,
        action: 'device_blocked',
        details: { device_id: deviceId, reason },
        ip: clientIp(req),
      });

      return res.json({
        status: true,
        message: `Dispositivo "${deviceId}" bloqueado.`,
        device: { id: Number(row.id), device_id: row.device_id, blocked: true, blocked_reason: reason },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.post('/devices/unblock', async (req, res, next) => {
    try {
      const body = req.body || {};
      const deviceId = normalizeDeviceId(body.device_id ?? body.deviceId ?? body.device);
      if (!deviceId) {
        return res.status(400).json({
          status: false,
          reason: 'invalid_device_id',
          message: 'Informe um device_id válido.',
        });
      }

      const row = (
        await dbQuery(
          `UPDATE devices
           SET blocked = FALSE, blocked_reason = NULL, blocked_at = NULL
           WHERE device_id = $1
           RETURNING id, device_id`,
          [deviceId],
        )
      ).rows[0];

      if (!row) {
        return res.status(404).json({ status: false, reason: 'not_found', message: 'Dispositivo não encontrado.' });
      }

      await logAudit({
        actor: req.admin.username,
        action: 'device_unblocked',
        details: { device_id: deviceId },
        ip: clientIp(req),
      });

      return res.json({
        status: true,
        message: `Dispositivo "${deviceId}" desbloqueado.`,
        device: { id: Number(row.id), device_id: row.device_id, blocked: false },
      });
    } catch (err) {
      return next(err);
    }
  });

  router.get('/audit', async (req, res, next) => {
    try {
      const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 200);
      const { rows } = await dbQuery(
        `SELECT id, actor, action, details, ip_address, ${MS('created_at')} AS created_ms
         FROM audit_log
         ORDER BY id DESC
         LIMIT $1`,
        [limit],
      );
      return res.json({
        status: true,
        events: rows.map((row) => ({
          id: Number(row.id),
          actor: row.actor || null,
          action: row.action,
          details: row.details || null,
          ip_address: row.ip_address || null,
          created_at: isoFromEpochMs(row.created_ms),
        })),
      });
    } catch (err) {
      return next(err);
    }
  });

  return router;
}

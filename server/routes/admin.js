import { Router } from 'express';
import { config } from '../config.js';
import { query, one, iso, epochMs } from '../db.js';
import {
  clientIp,
  hashKey,
  keyPrefix,
  hashPassword,
  verifyPassword,
  randomToken,
  sha256,
  safeEqual,
  parseCookies,
  serializeCookie,
  isSecureRequest,
  isValidIdentifier,
  normalizeDeviceId,
  API_CRED_PREFIX,
  KEY_REGEX,
} from '../security.js';
import { getSettings, setSettingKey } from '../settings.js';
import { logSecurity } from '../audit.js';
import {
  verifyKey,
  createKeyRecord,
  publicKeyRecord,
  revokeKeyRecord,
} from '../key-service.js';
import { PUZZLE_TYPES, generatePuzzle } from '../puzzles.js';

const KEY_TYPES = ['standard', 'admin', 'lifetime', 'test'];
const STAGE_TYPES = ['timer', 'verification', 'puzzle', 'turnstile', 'final'];
const AD_PROVIDERS = ['custom', 'adsense', 'none'];
const AD_POSITIONS = ['all', 'before', 'after'];
const BLACKLIST_TABLES = {
  device: { table: 'blocked_devices', column: 'device_id' },
  user: { table: 'blocked_users', column: 'user_id' },
  ip: { table: 'blocked_ips', column: 'ip_address' },
  key: { table: 'blocked_key_hashes', column: 'key_hash' },
};

function httpError(status, message, error = 'bad_request') {
  const err = new Error(message);
  err.status = status;
  err.error = error;
  return err;
}

function clampInt(value, min, max, fallback) {
  const n = Math.round(Number(value));
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function csvCell(value) {
  if (value === null || value === undefined) return '';
  let s = String(value);
  if (/^[=+\-@]/.test(s)) s = `'${s}`;
  if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

const unauthorizedLogThrottle = new Map();
async function logUnauthorized(req) {
  const ip = clientIp(req) || 'unknown';
  const now = Date.now();
  const last = unauthorizedLogThrottle.get(ip) || 0;
  if (now - last < 30000) return;
  unauthorizedLogThrottle.set(ip, now);
  if (unauthorizedLogThrottle.size > 500) unauthorizedLogThrottle.clear();
  await logSecurity({
    event_type: 'admin_unauthorized',
    severity: 'warning',
    actor: 'anonymous',
    ip,
    message: `Unauthorized admin API access attempt: ${req.method} ${req.path}`,
    details: { method: req.method, path: req.path },
  });
}

export function applyRateLimits(limiters, rl) {
  if (!limiters || !rl) return;
  limiters.global.update({ max: rl.global_per_minute });
  limiters.verify.update({ max: rl.verify_per_minute });
  limiters.status.update({ max: rl.status_per_minute });
  limiters.session.update({ max: rl.session_per_minute });
  limiters.ads.update({ max: rl.ads_per_minute });
  limiters.appVerify.update({ max: rl.app_verify_per_minute });
  limiters.adminApi.update({ max: rl.admin_api_per_minute });
  limiters.adminLogin.update({ max: rl.admin_login_per_15min });
}

function validateSystem(input, current) {
  const s = { ...current.system, ...(input || {}) };
  const color = (v, fb) => (typeof v === 'string' && /^#[0-9a-fA-F]{6}$/.test(v) ? v.toLowerCase() : fb);
  return {
    name: String(s.name || '').trim().slice(0, 60) || current.system.name,
    logo: String(s.logo || '').trim().slice(0, 16) || current.system.logo,
    tagline: String(s.tagline ?? current.system.tagline).trim().slice(0, 140),
    primary_color: color(s.primary_color, current.system.primary_color),
    accent_color: color(s.accent_color, current.system.accent_color),
  };
}

function validateKeysSection(input, current) {
  const s = { ...current.keys, ...(input || {}) };
  const hours = Number(s.default_duration_hours);
  if (!Number.isFinite(hours) || hours < 0.01 || hours > 720) {
    throw httpError(400, 'Default key duration must be between 0.01 and 720 hours');
  }
  return { default_duration_hours: Math.round(hours * 100) / 100 };
}

function validateMessages(input, current) {
  const m = { ...current.messages, ...(input || {}) };
  const out = {};
  for (const k of ['success', 'error', 'blocked', 'maintenance']) {
    const v = String(m[k] ?? current.messages[k]).trim().slice(0, 200);
    out[k] = v || current.messages[k];
  }
  return out;
}

function validateMaintenance(input, current) {
  const m = { ...current.maintenance, ...(input || {}) };
  return { mode: Boolean(m.mode), key_generation_enabled: m.key_generation_enabled !== false };
}

function validatePrivacy(input, current) {
  const p = { ...current.privacy, ...(input || {}) };
  return {
    privacy_policy: String(p.privacy_policy ?? current.privacy.privacy_policy).slice(0, 5000),
    terms: String(p.terms ?? current.privacy.terms).slice(0, 5000),
  };
}

function validateCheckpointSettings(input, current) {
  const cp = { ...current.checkpoints, ...(input || {}) };
  const stepsIn = Array.isArray(cp.steps) ? cp.steps : [];
  if (stepsIn.length < 1) throw httpError(400, 'At least one checkpoint step is required');
  if (stepsIn.length > 12) throw httpError(400, 'Too many checkpoint steps (maximum 12)');
  const steps = stepsIn.map((s, i) => {
    const type = STAGE_TYPES.includes(s?.type) ? s.type : 'timer';
    const duration = Number(s?.duration_seconds);
    if (!Number.isFinite(duration) || duration < 0 || duration > 600) {
      throw httpError(400, `Step ${i + 1}: duration must be between 0 and 600 seconds`);
    }
    return {
      key: String(s?.key || `step${i + 1}`).slice(0, 40),
      title: String(s?.title || `Step ${i + 1}`).trim().slice(0, 80) || `Step ${i + 1}`,
      type,
      duration_seconds: Math.round(duration),
      enabled: s?.enabled !== false,
    };
  });
  return {
    enabled: cp.enabled !== false,
    session_ttl_minutes: clampInt(cp.session_ttl_minutes, 5, 240, 30),
    human_verification: cp.human_verification !== false,
    steps,
  };
}

function validatePuzzleSettings(input, current) {
  const pz = { ...current.puzzles, ...(input || {}) };
  const types = {};
  for (const t of PUZZLE_TYPES) types[t] = !pz.types || pz.types[t] !== false;
  const custom = [];
  if (Array.isArray(pz.custom)) {
    for (const c of pz.custom.slice(0, 50)) {
      if (!c || typeof c.prompt !== 'string' || typeof c.answer !== 'string') continue;
      const prompt = c.prompt.trim().slice(0, 500);
      const answer = c.answer.trim().slice(0, 200);
      if (!prompt || !answer) continue;
      custom.push({ id: String(c.id || randomToken(4)).slice(0, 16), prompt, answer, enabled: c.enabled !== false });
    }
  }
  return {
    enabled: pz.enabled !== false,
    min_seconds: clampInt(pz.min_seconds, 0, 600, 60),
    max_attempts: clampInt(pz.max_attempts, 1, 20, 5),
    difficulty: ['easy', 'medium', 'hard'].includes(pz.difficulty) ? pz.difficulty : 'medium',
    types,
    custom,
  };
}

function validateRateLimits(input, current) {
  const rl = { ...current.api.rate_limits, ...(input || {}) };
  const out = {};
  for (const key of Object.keys(current.api.rate_limits)) {
    const n = Number(rl[key]);
    if (!Number.isFinite(n) || n < 1 || n > 100000) throw httpError(400, `Invalid rate limit value for ${key}`);
    out[key] = Math.round(n);
  }
  return out;
}

function validateAdInput(body, current = null) {
  const src = current || {};
  const name = String(body.name ?? src.name ?? '').trim();
  if (!name) throw httpError(400, 'Ad name is required');
  const provider = AD_PROVIDERS.includes(body.provider) ? body.provider : src.provider || 'custom';
  const position = AD_POSITIONS.includes(body.position) ? body.position : src.position || 'all';
  const code = typeof body.code === 'string' ? body.code.slice(0, 4000) : src.code || '';
  const adConfig = body.config && typeof body.config === 'object' ? body.config : src.config || {};
  if (provider === 'adsense' && (!adConfig.client || !adConfig.slot)) {
    throw httpError(400, 'AdSense provider requires client and slot in config');
  }
  return {
    name: name.slice(0, 80),
    provider,
    position,
    code,
    config: adConfig,
    enabled: body.enabled === undefined ? Boolean(src.enabled) : Boolean(body.enabled),
  };
}

function buildDaily(rows, days = 14) {
  const map = new Map(rows.map((r) => [iso(r.day).slice(0, 10), r]));
  const out = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const day = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    const row = map.get(day);
    out.push({ day, count: row ? Number(row.count || 0) : 0, success: row ? Number(row.success || 0) : 0, failed: row ? Number(row.failed || 0) : 0 });
  }
  return out;
}

function publicCredential(row) {
  return {
    id: row.id,
    name: row.name,
    key_prefix: row.key_prefix,
    scopes: row.scopes,
    created_by: row.created_by,
    created_at: iso(row.created_at),
    last_used_at: iso(row.last_used_at),
    revoked_at: iso(row.revoked_at),
    request_count: Number(row.request_count || 0),
  };
}

export function createAdminRouter({ limiters }) {
  const router = Router();

  router.use(limiters.adminApi.middleware);

  async function getAdminSession(req) {
    const cookies = parseCookies(req);
    const token = cookies[config.sessionCookieName];
    if (!token) return null;
    return one(
      `SELECT s.*, a.username FROM admin_sessions s JOIN admin_accounts a ON a.id = s.admin_id
       WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
      [sha256(token)],
    );
  }

  async function requireAdmin(req, res, next) {
    try {
      const session = await getAdminSession(req);
      if (!session) {
        await logUnauthorized(req);
        return res.status(401).json({ success: false, error: 'unauthorized', message: 'Authentication required' });
      }
      req.admin = { sessionId: session.id, adminId: session.admin_id, username: session.username, csrfHash: session.csrf_token_hash };
      await query('UPDATE admin_sessions SET last_seen_at = NOW() WHERE id = $1', [session.id]);
      if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
        const csrf = req.get('x-csrf-token');
        if (!csrf || !safeEqual(sha256(csrf), session.csrf_token_hash)) {
          await logSecurity({
            event_type: 'csrf_failed',
            severity: 'warning',
            actor: session.username,
            ip: clientIp(req),
            message: 'Admin request rejected: CSRF token mismatch',
            details: { method: req.method, path: req.path },
          });
          return res.status(403).json({ success: false, error: 'csrf_failed', message: 'Invalid CSRF token' });
        }
      }
      return next();
    } catch (err) {
      return next(err);
    }
  }

  // ---------------- Auth ----------------

  router.post('/login', limiters.adminLogin.middleware, async (req, res, next) => {
    try {
      const body = req.body || {};
      const username = String(body.username || config.adminUsername).trim().slice(0, 60);
      const password = typeof body.password === 'string' ? body.password : '';
      const account = await one('SELECT * FROM admin_accounts WHERE username = $1', [username]);
      const ok = account ? await verifyPassword(account.password_hash, password) : false;
      if (!ok) {
        await logSecurity({
          event_type: 'admin_login_failed',
          severity: 'warning',
          actor: 'anonymous',
          ip: clientIp(req),
          message: 'Failed administrative login attempt',
          details: { username },
        });
        return res.status(401).json({ success: false, error: 'invalid_credentials', message: 'Invalid credentials' });
      }
      await query('DELETE FROM admin_sessions WHERE expires_at <= NOW()');
      const token = randomToken(32);
      const csrf = randomToken(24);
      const ttlMs = config.adminSessionTtlMs;
      const inserted = await one(
        `INSERT INTO admin_sessions (token_hash, csrf_token_hash, admin_id, ip_address, user_agent, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, expires_at`,
        [sha256(token), sha256(csrf), account.id, clientIp(req), String(req.get('user-agent') || '').slice(0, 250), new Date(Date.now() + ttlMs)],
      );
      await query('UPDATE admin_accounts SET last_login_at = NOW() WHERE id = $1', [account.id]);
      res.setHeader('Set-Cookie', serializeCookie(config.sessionCookieName, token, { maxAgeMs: ttlMs, secure: isSecureRequest(req) || config.isProd }));
      res.setHeader('Cache-Control', 'no-store');
      await logSecurity({
        event_type: 'admin_login_success',
        severity: 'info',
        actor: account.username,
        ip: clientIp(req),
        message: 'Administrative login succeeded',
        details: { session_id: inserted.id },
      });
      return res.json({
        success: true,
        csrf_token: csrf,
        admin: { username: account.username },
        expires_at: iso(inserted.expires_at),
        bootstrap_generated: Boolean(account.bootstrap_generated),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/logout', requireAdmin, async (req, res, next) => {
    try {
      await query('DELETE FROM admin_sessions WHERE id = $1', [req.admin.sessionId]);
      res.setHeader('Set-Cookie', serializeCookie(config.sessionCookieName, '', { maxAgeMs: 0, secure: isSecureRequest(req) || config.isProd }));
      await logSecurity({ event_type: 'admin_logout', severity: 'info', actor: req.admin.username, ip: clientIp(req), message: 'Administrative logout' });
      return res.json({ success: true });
    } catch (err) {
      next(err);
    }
  });

  router.get('/me', requireAdmin, async (req, res, next) => {
    try {
      const csrf = randomToken(24);
      await query('UPDATE admin_sessions SET csrf_token_hash = $1 WHERE id = $2', [sha256(csrf), req.admin.sessionId]);
      const account = await one('SELECT username, last_login_at, bootstrap_generated FROM admin_accounts WHERE id = $1', [req.admin.adminId]);
      res.setHeader('Cache-Control', 'no-store');
      return res.json({
        success: true,
        admin: { username: req.admin.username, last_login_at: iso(account?.last_login_at), bootstrap_generated: Boolean(account?.bootstrap_generated) },
        csrf_token: csrf,
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/password', requireAdmin, async (req, res, next) => {
    try {
      const body = req.body || {};
      const current = typeof body.current_password === 'string' ? body.current_password : '';
      const nextPw = typeof body.new_password === 'string' ? body.new_password : '';
      if (nextPw.length < 8 || nextPw.length > 200) throw httpError(400, 'New password must be at least 8 characters long');
      const account = await one('SELECT * FROM admin_accounts WHERE id = $1', [req.admin.adminId]);
      const ok = account ? await verifyPassword(account.password_hash, current) : false;
      if (!ok) {
        await logSecurity({ event_type: 'admin_password_change_failed', severity: 'warning', actor: req.admin.username, ip: clientIp(req), message: 'Admin password change rejected: wrong current password' });
        return res.status(401).json({ success: false, error: 'invalid_current_password', message: 'Current password is incorrect' });
      }
      const newHash = await hashPassword(nextPw);
      await query(
        `UPDATE admin_accounts SET password_hash = $1, password_algo = 'argon2id', bootstrap_generated = FALSE, updated_at = NOW() WHERE id = $2`,
        [newHash, account.id],
      );
      await query('DELETE FROM admin_sessions WHERE admin_id = $1 AND id <> $2', [account.id, req.admin.sessionId]);
      await logSecurity({ event_type: 'admin_password_changed', severity: 'info', actor: req.admin.username, ip: clientIp(req), message: 'Administrative password changed; other sessions invalidated' });
      return res.json({ success: true, message: 'Password updated' });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Overview ----------------

  router.get('/overview', requireAdmin, async (req, res, next) => {
    try {
      const [keysRow, sessionsRow, checkpointsRow, suspiciousRow, authRow, blockedRow, devicesRow, puzzleRow] = await Promise.all([
        one(`SELECT COUNT(*)::int AS total,
               COUNT(*) FILTER (WHERE status='active' AND (expires_at IS NULL OR expires_at > NOW()))::int AS active,
               COUNT(*) FILTER (WHERE status='active' AND expires_at IS NOT NULL AND expires_at <= NOW())::int AS expired,
               COUNT(*) FILTER (WHERE status='revoked')::int AS revoked,
               COUNT(*) FILTER (WHERE key_type='lifetime' AND status='active')::int AS lifetime
             FROM keys`),
        one(`SELECT COUNT(*)::int AS total,
               COUNT(*) FILTER (WHERE status='in_progress')::int AS in_progress,
               COUNT(*) FILTER (WHERE status='completed')::int AS completed,
               COUNT(*) FILTER (WHERE status='failed')::int AS failed,
               COUNT(*) FILTER (WHERE status='expired')::int AS expired
             FROM checkpoint_sessions`),
        one(`SELECT COUNT(*) FILTER (WHERE status='completed')::int AS completed,
               COUNT(*) FILTER (WHERE status='in_progress')::int AS in_progress,
               COUNT(*) FILTER (WHERE status='failed')::int AS failed
             FROM checkpoint_progress`),
        one(`SELECT COUNT(*)::int AS count FROM security_logs
             WHERE severity IN ('high','critical') OR event_type IN ('bypass_attempt','too_early','token_reuse','invalid_session','rate_limited','turnstile_failed','puzzle_attempts_exceeded','admin_unauthorized','csrf_failed','invalid_api_credential','admin_login_failed')`),
        one(`SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE success)::int AS success, COUNT(*) FILTER (WHERE NOT success)::int AS failed FROM authentication_logs`),
        one(`SELECT (SELECT COUNT(*)::int FROM blocked_devices WHERE active=TRUE AND (expires_at IS NULL OR expires_at > NOW())) AS devices,
               (SELECT COUNT(*)::int FROM blocked_users WHERE active=TRUE AND (expires_at IS NULL OR expires_at > NOW())) AS users,
               (SELECT COUNT(*)::int FROM blocked_ips WHERE active=TRUE AND (expires_at IS NULL OR expires_at > NOW())) AS ips,
               (SELECT COUNT(*)::int FROM blocked_key_hashes WHERE active=TRUE AND (expires_at IS NULL OR expires_at > NOW())) AS keys`),
        one(`SELECT COUNT(*)::int AS total FROM devices`),
        one(`SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE solved)::int AS solved FROM puzzle_challenges`),
      ]);
      const keyDaily = (await query(`SELECT date_trunc('day', created_at) AS day, COUNT(*)::int AS count FROM keys WHERE created_at >= NOW() - INTERVAL '14 days' GROUP BY 1`)).rows;
      const authDaily = (await query(`SELECT date_trunc('day', created_at) AS day, COUNT(*)::int AS count, COUNT(*) FILTER (WHERE success)::int AS success, COUNT(*) FILTER (WHERE NOT success)::int AS failed FROM authentication_logs WHERE created_at >= NOW() - INTERVAL '14 days' GROUP BY 1`)).rows;
      const recent = (await query(`SELECT id, event_type, severity, actor, ip, device_id, session_id, message, details, created_at FROM security_logs ORDER BY id DESC LIMIT 12`)).rows;
      const recentAuth = (await query(`SELECT id, key_prefix, device_id, user_id, ip, app_name, success, reason, created_at FROM authentication_logs ORDER BY id DESC LIMIT 10`)).rows;

      return res.json({
        success: true,
        keys: keysRow,
        sessions: sessionsRow,
        checkpoints: checkpointsRow,
        suspicious: Number(suspiciousRow?.count || 0),
        api: authRow,
        blocked: blockedRow,
        devices: Number(devicesRow?.total || 0),
        puzzles: { total: Number(puzzleRow?.total || 0), solved: Number(puzzleRow?.solved || 0), failed: Math.max(0, Number(puzzleRow?.total || 0) - Number(puzzleRow?.solved || 0)) },
        charts: {
          keys_generated: buildDaily(keyDaily),
          authentications: buildDaily(authDaily),
        },
        recent_activity: recent.map((r) => ({ ...r, created_at: iso(r.created_at) })),
        recent_authentications: recentAuth.map((r) => ({ ...r, created_at: iso(r.created_at) })),
      });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Keys ----------------

  function keyFilters({ status, search }) {
    const params = [];
    const where = [];
    if (status === 'active') where.push(`k.status = 'active' AND (k.expires_at IS NULL OR k.expires_at > NOW())`);
    else if (status === 'expired') where.push(`k.status = 'active' AND k.expires_at IS NOT NULL AND k.expires_at <= NOW()`);
    else if (status === 'revoked') where.push(`k.status = 'revoked'`);
    const s = typeof search === 'string' ? search.trim().slice(0, 100) : '';
    if (s) {
      params.push(`%${s}%`);
      where.push(`(k.device_id ILIKE $${params.length} OR k.user_id ILIKE $${params.length} OR k.key_prefix ILIKE $${params.length})`);
    }
    return { params, clause: where.length ? `WHERE ${where.join(' AND ')}` : '' };
  }

  router.get('/keys', requireAdmin, async (req, res, next) => {
    try {
      const { params, clause } = keyFilters({ status: req.query.status, search: req.query.search });
      const limit = clampInt(req.query.limit, 1, 200, 50);
      const offset = clampInt(req.query.offset, 0, 1000000, 0);
      const listParams = [...params, limit, offset];
      const rows = (await query(
        `SELECT k.*,
           CASE WHEN k.status='revoked' THEN 'revoked' WHEN k.expires_at IS NOT NULL AND k.expires_at <= NOW() THEN 'expired' ELSE 'active' END AS effective_status
         FROM keys k ${clause} ORDER BY k.created_at DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
        listParams,
      )).rows;
      const totalRow = await one(`SELECT COUNT(*)::int AS count FROM keys k ${clause}`, params);
      const counts = await one(`SELECT COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE status='active' AND (expires_at IS NULL OR expires_at > NOW()))::int AS active,
          COUNT(*) FILTER (WHERE status='active' AND expires_at IS NOT NULL AND expires_at <= NOW())::int AS expired,
          COUNT(*) FILTER (WHERE status='revoked')::int AS revoked FROM keys`);
      return res.json({
        success: true,
        keys: rows.map((r) => ({ ...publicKeyRecord(r), effective_status: r.effective_status })),
        total: Number(totalRow?.count || 0),
        limit,
        offset,
        counts,
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/keys/export', requireAdmin, async (req, res, next) => {
    try {
      const { params, clause } = keyFilters({ status: req.query.status, search: req.query.search });
      const rows = (await query(
        `SELECT k.*,
           CASE WHEN k.status='revoked' THEN 'revoked' WHEN k.expires_at IS NOT NULL AND k.expires_at <= NOW() THEN 'expired' ELSE 'active' END AS effective_status
         FROM keys k ${clause} ORDER BY k.created_at DESC LIMIT 5000`,
        params,
      )).rows;
      const header = ['id', 'key_prefix', 'device_id', 'user_id', 'key_type', 'status', 'source', 'created_at', 'expires_at', 'revoked_at', 'revoked_by', 'revoke_reason', 'last_verified_at', 'verify_count', 'created_ip', 'notes'];
      const lines = [header.join(',')];
      for (const r of rows) {
        lines.push(
          [r.id, r.key_prefix, r.device_id, r.user_id, r.key_type, r.effective_status, r.source, iso(r.created_at), iso(r.expires_at), iso(r.revoked_at), r.revoked_by, r.revoke_reason, iso(r.last_verified_at), r.verify_count, r.created_ip, r.notes]
            .map(csvCell)
            .join(','),
        );
      }
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="kovak-keys.csv"');
      res.setHeader('Cache-Control', 'no-store');
      return res.send(lines.join('\n'));
    } catch (err) {
      next(err);
    }
  });

  router.post('/keys', requireAdmin, async (req, res, next) => {
    try {
      const body = req.body || {};
      const deviceId = normalizeDeviceId(body.deviceId || '');
      const userId = normalizeDeviceId(body.userId || '');
      if (!deviceId && !userId) throw httpError(400, 'deviceId or userId is required');
      if (deviceId && !isValidIdentifier(deviceId)) throw httpError(400, 'Invalid deviceId format (4-128 chars: letters, digits, . _ : @ -)');
      if (userId && !isValidIdentifier(userId)) throw httpError(400, 'Invalid userId format (4-128 chars: letters, digits, . _ : @ -)');
      const keyType = KEY_TYPES.includes(body.keyType) ? body.keyType : 'standard';
      let durationHours;
      if (keyType !== 'lifetime' && body.durationHours !== undefined && body.durationHours !== null && body.durationHours !== '') {
        durationHours = Number(body.durationHours);
        if (!Number.isFinite(durationHours) || durationHours <= 0 || durationHours > 24 * 365) throw httpError(400, 'Invalid duration');
      }
      const { plainKey, record } = await createKeyRecord({
        deviceId: deviceId || null,
        userId: userId || null,
        keyType,
        durationHours,
        ip: clientIp(req),
        source: 'admin',
        notes: typeof body.notes === 'string' ? body.notes.slice(0, 300) : null,
      });
      await logSecurity({
        event_type: 'key_created',
        severity: 'info',
        actor: `admin:${req.admin.username}`,
        ip: clientIp(req),
        device_id: deviceId || null,
        message: `Manual ${keyType} key created (${record.key_prefix})`,
        details: { key_id: record.id, key_prefix: record.key_prefix, key_type: keyType, expires_at: iso(record.expires_at) },
      });
      return res.status(201).json({ success: true, key: plainKey, record: publicKeyRecord(record), message: 'Key created. Copy it now; it will not be shown again.' });
    } catch (err) {
      next(err);
    }
  });

  router.post('/keys/bulk-revoke', requireAdmin, async (req, res, next) => {
    try {
      const ids = Array.isArray(req.body?.ids) ? req.body.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0).slice(0, 200) : [];
      if (!ids.length) throw httpError(400, 'ids array is required');
      const reason = String(req.body?.reason || 'bulk revoke').slice(0, 200);
      let revoked = 0;
      for (const id of ids) {
        const row = await revokeKeyRecord(id, { by: `admin:${req.admin.username}`, reason });
        if (row) revoked += 1;
      }
      await logSecurity({ event_type: 'keys_bulk_revoked', severity: 'warning', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `${revoked} key(s) revoked in bulk`, details: { ids, reason } });
      return res.json({ success: true, revoked });
    } catch (err) {
      next(err);
    }
  });

  router.get('/keys/:id/history', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const record = await one('SELECT * FROM keys WHERE id = $1', [id]);
      if (!record) throw httpError(404, 'Key not found', 'not_found');
      const logs = (await query('SELECT * FROM authentication_logs WHERE key_id = $1 ORDER BY id DESC LIMIT 100', [id])).rows;
      const session = record.checkpoint_session_id ? await one('SELECT public_id, status, created_at, completed_at, device_id, user_id, ip_address, stages FROM checkpoint_sessions WHERE id = $1', [record.checkpoint_session_id]) : null;
      return res.json({
        success: true,
        key: publicKeyRecord(record),
        session: session ? { public_id: session.public_id, status: session.status, created_at: iso(session.created_at), completed_at: iso(session.completed_at), device_id: session.device_id, user_id: session.user_id, ip_address: session.ip_address } : null,
        logs: logs.map((l) => ({ ...l, created_at: iso(l.created_at) })),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/keys/:id/revoke', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const reason = String(req.body?.reason || 'revoked by admin').slice(0, 200);
      const row = await revokeKeyRecord(id, { by: `admin:${req.admin.username}`, reason });
      if (!row) throw httpError(404, 'Key not found', 'not_found');
      await logSecurity({ event_type: 'key_revoked', severity: 'warning', actor: `admin:${req.admin.username}`, ip: clientIp(req), device_id: row.device_id, message: `Key ${row.key_prefix} revoked`, details: { key_id: row.id, reason } });
      return res.json({ success: true, record: publicKeyRecord(row) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/keys/:id/extend', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const hours = Number(req.body?.hours);
      if (!Number.isFinite(hours) || hours < 1 || hours > 8760) throw httpError(400, 'hours must be between 1 and 8760');
      const record = await one('SELECT * FROM keys WHERE id = $1', [id]);
      if (!record) throw httpError(404, 'Key not found', 'not_found');
      if (record.status === 'revoked') throw httpError(400, 'Revoked keys cannot be extended');
      if (record.expires_at === null) throw httpError(400, 'Lifetime keys do not expire');
      const base = Math.max(Date.now(), epochMs(record.expires_at));
      const newExpiry = new Date(base + hours * 3600 * 1000);
      const updated = await one('UPDATE keys SET expires_at = $1 WHERE id = $2 RETURNING *', [newExpiry, id]);
      await logSecurity({ event_type: 'key_extended', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), device_id: record.device_id, message: `Key ${record.key_prefix} extended by ${hours}h`, details: { key_id: id, hours, expires_at: iso(newExpiry) } });
      return res.json({ success: true, record: publicKeyRecord(updated) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/keys/:id/duration', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const hours = Number(req.body?.hours);
      if (!Number.isFinite(hours) || hours < 0.01 || hours > 8760) throw httpError(400, 'hours must be between 0.01 and 8760');
      const record = await one('SELECT * FROM keys WHERE id = $1', [id]);
      if (!record) throw httpError(404, 'Key not found', 'not_found');
      if (record.status === 'revoked') throw httpError(400, 'Revoked keys cannot be modified');
      if (record.expires_at === null) throw httpError(400, 'Lifetime keys have no fixed duration');
      const newExpiry = new Date(epochMs(record.created_at) + hours * 3600 * 1000);
      const updated = await one('UPDATE keys SET expires_at = $1 WHERE id = $2 RETURNING *', [newExpiry, id]);
      await logSecurity({ event_type: 'key_duration_changed', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), device_id: record.device_id, message: `Key ${record.key_prefix} duration set to ${hours}h`, details: { key_id: id, hours, expires_at: iso(newExpiry) } });
      return res.json({ success: true, record: publicKeyRecord(updated) });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Blacklist ----------------

  router.get('/blacklist', requireAdmin, async (req, res, next) => {
    try {
      const typeFilter = BLACKLIST_TABLES[req.query.type] ? req.query.type : null;
      const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase().slice(0, 100) : '';
      const now = Date.now();
      const entries = [];
      const queries = {
        device: `SELECT id, device_id AS value, reason, blocked_by, created_at, expires_at, active FROM blocked_devices ORDER BY created_at DESC LIMIT 500`,
        user: `SELECT id, user_id AS value, reason, blocked_by, created_at, expires_at, active FROM blocked_users ORDER BY created_at DESC LIMIT 500`,
        ip: `SELECT id, ip_address AS value, reason, blocked_by, created_at, expires_at, active FROM blocked_ips ORDER BY created_at DESC LIMIT 500`,
        key: `SELECT id, COALESCE(key_prefix, LEFT(key_hash, 12) || '...') AS value, key_hash, reason, blocked_by, created_at, expires_at, active FROM blocked_key_hashes ORDER BY created_at DESC LIMIT 500`,
      };
      for (const [type, sql] of Object.entries(queries)) {
        if (typeFilter && type !== typeFilter) continue;
        const { rows } = await query(sql);
        for (const r of rows) {
          const exp = r.expires_at ? iso(r.expires_at) : null;
          const expired = exp ? new Date(exp).getTime() <= now : false;
          const entry = { type, id: r.id, value: r.value, reason: r.reason, blocked_by: r.blocked_by, created_at: iso(r.created_at), expires_at: exp, permanent: exp === null, active: Boolean(r.active) && !expired, expired };
          if (search && !`${entry.value || ''} ${entry.reason || ''} ${entry.blocked_by || ''}`.toLowerCase().includes(search)) continue;
          entries.push(entry);
        }
      }
      entries.sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
      return res.json({ success: true, entries });
    } catch (err) {
      next(err);
    }
  });

  router.post('/blacklist', requireAdmin, async (req, res, next) => {
    try {
      const body = req.body || {};
      const type = body.type;
      if (!BLACKLIST_TABLES[type]) throw httpError(400, 'type must be device, user, ip or key');
      const value = String(body.value || '').trim().slice(0, 200);
      if (!value) throw httpError(400, 'value is required');
      const reason = String(body.reason || 'blocked by admin').trim().slice(0, 300) || 'blocked by admin';
      const actor = `admin:${req.admin.username}`;
      let expiresAt = null;
      if (body.permanent !== true) {
        const hours = Number(body.duration_hours);
        if (Number.isFinite(hours) && hours > 0) expiresAt = new Date(Date.now() + Math.min(hours, 24 * 365) * 3600 * 1000);
        else if (typeof body.expires_at === 'string') {
          const d = new Date(body.expires_at);
          if (!Number.isNaN(d.getTime()) && d.getTime() > Date.now()) expiresAt = d;
          else throw httpError(400, 'expires_at must be a future date');
        }
      }
      let entry = null;
      let invalidatedKeys = 0;
      let invalidatedSessions = 0;

      if (type === 'device' || type === 'user') {
        if (!isValidIdentifier(value)) throw httpError(400, 'Invalid identifier format');
        const { table, column } = BLACKLIST_TABLES[type];
        const row = await one(
          `INSERT INTO ${table} (${column}, reason, blocked_by, expires_at, active) VALUES ($1, $2, $3, $4, TRUE)
           ON CONFLICT (${column}) DO UPDATE SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by, expires_at = EXCLUDED.expires_at, active = TRUE, created_at = NOW()
           RETURNING *`,
          [value, reason, actor, expiresAt],
        );
        const revoked = await query(
          `UPDATE keys SET status='revoked', revoked_at=NOW(), revoked_by=$2, revoke_reason=$3 WHERE ${column} = $1 AND status='active' RETURNING id`,
          [value, actor, `blacklist: ${reason}`],
        );
        invalidatedKeys = revoked.rowCount;
        const sess = await query(`UPDATE checkpoint_sessions SET status='expired', fail_reason='blacklisted' WHERE ${column} = $1 AND status='in_progress' RETURNING id`, [value]);
        invalidatedSessions = sess.rowCount;
        await query(
          `UPDATE verification_tokens SET invalidated = TRUE, invalidated_reason = 'blacklisted'
           WHERE session_id IN (SELECT id FROM checkpoint_sessions WHERE ${column} = $1) AND used_at IS NULL AND invalidated = FALSE`,
          [value],
        );
        entry = { type, id: row.id, value, reason, blocked_by: actor, created_at: iso(row.created_at), expires_at: iso(row.expires_at), permanent: row.expires_at === null, active: true, expired: false };
      } else if (type === 'ip') {
        if (!/^[0-9a-fA-F:.]{3,64}$/.test(value)) throw httpError(400, 'Invalid IP address');
        const row = await one(
          `INSERT INTO blocked_ips (ip_address, reason, blocked_by, expires_at, active) VALUES ($1, $2, $3, $4, TRUE)
           ON CONFLICT (ip_address) DO UPDATE SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by, expires_at = EXCLUDED.expires_at, active = TRUE, created_at = NOW()
           RETURNING *`,
          [value, reason, actor, expiresAt],
        );
        const revoked = await query(`UPDATE keys SET status='revoked', revoked_at=NOW(), revoked_by=$2, revoke_reason=$3 WHERE created_ip = $1 AND status='active' RETURNING id`, [value, actor, `blacklist: ${reason}`]);
        invalidatedKeys = revoked.rowCount;
        const sess = await query(`UPDATE checkpoint_sessions SET status='expired', fail_reason='blacklisted' WHERE ip_address = $1 AND status='in_progress' RETURNING id`, [value]);
        invalidatedSessions = sess.rowCount;
        await query(
          `UPDATE verification_tokens SET invalidated = TRUE, invalidated_reason = 'blacklisted'
           WHERE session_id IN (SELECT id FROM checkpoint_sessions WHERE ip_address = $1) AND used_at IS NULL AND invalidated = FALSE`,
          [value],
        );
        entry = { type, id: row.id, value, reason, blocked_by: actor, created_at: iso(row.created_at), expires_at: iso(row.expires_at), permanent: row.expires_at === null, active: true, expired: false };
      } else {
        let keyHash = null;
        let prefix = null;
        if (KEY_REGEX.test(value)) {
          keyHash = hashKey(value);
          prefix = keyPrefix(value);
          const k = await one('SELECT key_prefix FROM keys WHERE key_hash = $1', [keyHash]);
          if (k) prefix = k.key_prefix;
        } else if (/^[a-f0-9]{64}$/i.test(value)) {
          keyHash = value.toLowerCase();
          const k = await one('SELECT key_prefix FROM keys WHERE key_hash = $1', [keyHash]);
          prefix = k?.key_prefix || null;
        } else if (/^\d+$/.test(value)) {
          const k = await one('SELECT key_hash, key_prefix FROM keys WHERE id = $1', [Number(value)]);
          if (!k) throw httpError(404, 'Key not found', 'not_found');
          keyHash = k.key_hash;
          prefix = k.key_prefix;
        } else {
          throw httpError(400, 'Provide a full key (KOVAK_...), a key hash, or a key ID');
        }
        const row = await one(
          `INSERT INTO blocked_key_hashes (key_hash, key_prefix, reason, blocked_by, expires_at, active) VALUES ($1, $2, $3, $4, $5, TRUE)
           ON CONFLICT (key_hash) DO UPDATE SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by, expires_at = EXCLUDED.expires_at, active = TRUE, created_at = NOW()
           RETURNING *`,
          [keyHash, prefix, reason, actor, expiresAt],
        );
        const revoked = await query(`UPDATE keys SET status='revoked', revoked_at=NOW(), revoked_by=$2, revoke_reason=$3 WHERE key_hash = $1 AND status='active' RETURNING id`, [keyHash, actor, `blacklist: ${reason}`]);
        invalidatedKeys = revoked.rowCount;
        const sess = await query(
          `UPDATE checkpoint_sessions SET status='expired', fail_reason='blacklisted' WHERE key_id IN (SELECT id FROM keys WHERE key_hash = $1) AND status='in_progress' RETURNING id`,
          [keyHash],
        );
        invalidatedSessions = sess.rowCount;
        entry = { type, id: row.id, value: row.key_prefix || `${keyHash.slice(0, 12)}...`, reason, blocked_by: actor, created_at: iso(row.created_at), expires_at: iso(row.expires_at), permanent: row.expires_at === null, active: true, expired: false };
      }

      await logSecurity({
        event_type: 'blacklist_added',
        severity: 'warning',
        actor,
        ip: clientIp(req),
        device_id: type === 'device' ? value : null,
        message: `Blacklist entry added (${type})`,
        details: { type, value: type === 'key' ? entry.value : value, reason, expires_at: iso(expiresAt), invalidated_keys: invalidatedKeys, invalidated_sessions: invalidatedSessions },
      });
      return res.status(201).json({ success: true, entry, invalidated_keys: invalidatedKeys, invalidated_sessions: invalidatedSessions });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/blacklist/:type/:id', requireAdmin, async (req, res, next) => {
    try {
      const map = BLACKLIST_TABLES[req.params.type];
      if (!map) throw httpError(400, 'Invalid blacklist type');
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const row = await one(`UPDATE ${map.table} SET active = FALSE WHERE id = $1 RETURNING id`, [id]);
      if (!row) throw httpError(404, 'Blacklist entry not found', 'not_found');
      await logSecurity({ event_type: 'blacklist_removed', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `Blacklist entry removed (${req.params.type} #${id})`, details: { type: req.params.type, id } });
      return res.json({ success: true });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Devices ----------------

  router.get('/devices', requireAdmin, async (req, res, next) => {
    try {
      const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 100) : '';
      const limit = clampInt(req.query.limit, 1, 200, 50);
      const offset = clampInt(req.query.offset, 0, 1000000, 0);
      const params = [];
      let where = '';
      if (search) {
        params.push(`%${search}%`);
        where = `WHERE (d.device_id ILIKE $1 OR d.pseudonym ILIKE $1 OR COALESCE(d.user_id,'') ILIKE $1)`;
      }
      params.push(limit, offset);
      const rows = (await query(
        `SELECT d.device_id, d.pseudonym, d.user_id, d.first_seen_at, d.last_seen_at, d.last_ip,
           (SELECT COUNT(*)::int FROM keys k WHERE k.device_id = d.device_id) AS key_count,
           (SELECT COUNT(*)::int FROM keys k WHERE k.device_id = d.device_id AND k.status='active' AND (k.expires_at IS NULL OR k.expires_at > NOW())) AS active_key_count,
           (SELECT k.key_prefix FROM keys k WHERE k.device_id = d.device_id ORDER BY k.created_at DESC LIMIT 1) AS last_key_prefix,
           (SELECT COUNT(*)::int FROM checkpoint_sessions s WHERE s.device_id = d.device_id) AS session_count,
           EXISTS (SELECT 1 FROM blocked_devices b WHERE b.device_id = d.device_id AND b.active = TRUE AND (b.expires_at IS NULL OR b.expires_at > NOW())) AS blocked
         FROM devices d ${where} ORDER BY d.last_seen_at DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
        params,
      )).rows;
      const totalRow = await one(`SELECT COUNT(*)::int AS count FROM devices d ${where}`, search ? [`%${search}%`] : []);
      return res.json({
        success: true,
        devices: rows.map((r) => ({ ...r, first_seen_at: iso(r.first_seen_at), last_seen_at: iso(r.last_seen_at) })),
        total: Number(totalRow?.count || 0),
        limit,
        offset,
      });
    } catch (err) {
      next(err);
    }
  });

  router.get('/devices/:deviceId', requireAdmin, async (req, res, next) => {
    try {
      const deviceId = String(req.params.deviceId || '').slice(0, 128);
      const device = await one('SELECT * FROM devices WHERE device_id = $1', [deviceId]);
      const keys = (await query('SELECT * FROM keys WHERE device_id = $1 ORDER BY created_at DESC LIMIT 50', [deviceId])).rows;
      const sessions = (await query('SELECT id, public_id, status, current_stage, created_at, completed_at, fail_reason, ip_address, user_id FROM checkpoint_sessions WHERE device_id = $1 ORDER BY created_at DESC LIMIT 20', [deviceId])).rows;
      const authLogs = (await query('SELECT * FROM authentication_logs WHERE device_id = $1 ORDER BY id DESC LIMIT 20', [deviceId])).rows;
      const securityLogs = (await query('SELECT id, event_type, severity, message, details, created_at FROM security_logs WHERE device_id = $1 ORDER BY id DESC LIMIT 20', [deviceId])).rows;
      const blocked = await one(`SELECT id, reason, blocked_by, created_at, expires_at FROM blocked_devices WHERE device_id = $1 AND active = TRUE AND (expires_at IS NULL OR expires_at > NOW())`, [deviceId]);
      if (!device && !keys.length && !sessions.length) throw httpError(404, 'Device not found', 'not_found');
      return res.json({
        success: true,
        device: device ? { ...device, first_seen_at: iso(device.first_seen_at), last_seen_at: iso(device.last_seen_at) } : { device_id: deviceId, pseudonym: null, user_id: null },
        blocked: blocked ? { id: blocked.id, reason: blocked.reason, blocked_by: blocked.blocked_by, created_at: iso(blocked.created_at), expires_at: iso(blocked.expires_at) } : null,
        keys: keys.map(publicKeyRecord),
        sessions: sessions.map((s) => ({ ...s, created_at: iso(s.created_at), completed_at: iso(s.completed_at) })),
        auth_logs: authLogs.map((l) => ({ ...l, created_at: iso(l.created_at) })),
        security_logs: securityLogs.map((l) => ({ ...l, created_at: iso(l.created_at) })),
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/devices/:deviceId/reset-binding', requireAdmin, async (req, res, next) => {
    try {
      const deviceId = String(req.params.deviceId || '').slice(0, 128);
      const actor = `admin:${req.admin.username}`;
      const revoked = await query(`UPDATE keys SET status='revoked', revoked_at=NOW(), revoked_by=$2, revoke_reason='device binding reset' WHERE device_id = $1 AND status='active' RETURNING id`, [deviceId, actor]);
      const sess = await query(`UPDATE checkpoint_sessions SET status='expired', fail_reason='device reset by admin' WHERE device_id = $1 AND status='in_progress' RETURNING id`, [deviceId]);
      await query(
        `UPDATE verification_tokens SET invalidated = TRUE, invalidated_reason = 'device reset'
         WHERE session_id IN (SELECT id FROM checkpoint_sessions WHERE device_id = $1) AND used_at IS NULL AND invalidated = FALSE`,
        [deviceId],
      );
      await logSecurity({ event_type: 'device_binding_reset', severity: 'warning', actor, ip: clientIp(req), device_id: deviceId, message: 'Device binding reset by admin', details: { revoked_keys: revoked.rowCount, expired_sessions: sess.rowCount } });
      return res.json({ success: true, revoked_keys: revoked.rowCount, expired_sessions: sess.rowCount });
    } catch (err) {
      next(err);
    }
  });

  router.post('/devices/:deviceId/revoke-sessions', requireAdmin, async (req, res, next) => {
    try {
      const deviceId = String(req.params.deviceId || '').slice(0, 128);
      const sess = await query(`UPDATE checkpoint_sessions SET status='expired', fail_reason='sessions revoked by admin' WHERE device_id = $1 AND status='in_progress' RETURNING id`, [deviceId]);
      await query(
        `UPDATE verification_tokens SET invalidated = TRUE, invalidated_reason = 'sessions revoked'
         WHERE session_id IN (SELECT id FROM checkpoint_sessions WHERE device_id = $1) AND used_at IS NULL AND invalidated = FALSE`,
        [deviceId],
      );
      await logSecurity({ event_type: 'device_sessions_revoked', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), device_id: deviceId, message: 'Device sessions revoked by admin', details: { expired_sessions: sess.rowCount } });
      return res.json({ success: true, expired_sessions: sess.rowCount });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Checkpoints manager ----------------

  router.get('/checkpoints', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const stats = await one(`SELECT COUNT(*)::int AS total,
          COUNT(*) FILTER (WHERE status='completed')::int AS completed,
          COUNT(*) FILTER (WHERE status='in_progress')::int AS in_progress,
          COUNT(*) FILTER (WHERE status='failed')::int AS failed,
          COUNT(*) FILTER (WHERE status='expired')::int AS expired FROM checkpoint_sessions`);
      const bypass = await one(`SELECT COUNT(*)::int AS count FROM security_logs WHERE event_type IN ('bypass_attempt','too_early','token_reuse','invalid_session','puzzle_attempts_exceeded','turnstile_failed')`);
      const finished = stats.completed + stats.failed + stats.expired;
      return res.json({
        success: true,
        settings: settings.checkpoints,
        puzzles: settings.puzzles,
        stage_types: STAGE_TYPES,
        stats: {
          ...stats,
          completion_rate: finished > 0 ? Math.round((stats.completed / finished) * 100) : 0,
          bypass_attempts: Number(bypass?.count || 0),
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/checkpoints', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const nextCp = validateCheckpointSettings(req.body || {}, settings);
      await setSettingKey('checkpoints', nextCp);
      await logSecurity({ event_type: 'settings_updated', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: 'Checkpoint settings updated', details: { section: 'checkpoints', steps: nextCp.steps.length } });
      return res.json({ success: true, settings: nextCp });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Puzzles manager ----------------

  router.get('/puzzles', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const byType = (await query(`SELECT type, COUNT(*)::int AS total, COUNT(*) FILTER (WHERE solved)::int AS solved, SUM(attempts)::int AS attempts FROM puzzle_challenges GROUP BY type ORDER BY type`)).rows;
      const stats = await one(`SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE solved)::int AS solved FROM puzzle_challenges`);
      return res.json({
        success: true,
        settings: settings.puzzles,
        puzzle_types: PUZZLE_TYPES,
        stats: {
          total: Number(stats?.total || 0),
          solved: Number(stats?.solved || 0),
          failed: Math.max(0, Number(stats?.total || 0) - Number(stats?.solved || 0)),
          by_type: byType,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/puzzles', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const nextPz = validatePuzzleSettings(req.body || {}, settings);
      await setSettingKey('puzzles', nextPz);
      await logSecurity({ event_type: 'settings_updated', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: 'Puzzle settings updated', details: { section: 'puzzles', difficulty: nextPz.difficulty, min_seconds: nextPz.min_seconds, max_attempts: nextPz.max_attempts } });
      return res.json({ success: true, settings: nextPz });
    } catch (err) {
      next(err);
    }
  });

  router.post('/puzzles/test', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const type = PUZZLE_TYPES.includes(req.body?.type) ? req.body.type : null;
      const difficulty = ['easy', 'medium', 'hard'].includes(req.body?.difficulty) ? req.body.difficulty : settings.puzzles.difficulty;
      const puzzle = generatePuzzle({ type, difficulty, settings });
      return res.json({ success: true, puzzle: { type: puzzle.type, difficulty: puzzle.difficulty, prompt: puzzle.prompt, data: puzzle.data, answer: puzzle.answer } });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Advertisements ----------------

  router.get('/ads', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const ads = (await query('SELECT * FROM advertisements ORDER BY id ASC')).rows.map((r) => ({ ...r, created_at: iso(r.created_at), updated_at: iso(r.updated_at) }));
      return res.json({ success: true, global_enabled: Boolean(settings.ads?.enabled), ads, providers: AD_PROVIDERS, positions: AD_POSITIONS });
    } catch (err) {
      next(err);
    }
  });

  router.put('/ads/global', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const nextAds = { enabled: Boolean(req.body?.enabled) };
      await setSettingKey('ads', nextAds);
      await logSecurity({ event_type: 'settings_updated', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `Advertisements ${nextAds.enabled ? 'enabled' : 'disabled'}`, details: { section: 'ads', enabled: nextAds.enabled } });
      return res.json({ success: true, global_enabled: nextAds.enabled });
    } catch (err) {
      next(err);
    }
  });

  router.post('/ads', requireAdmin, async (req, res, next) => {
    try {
      const body = req.body || {};
      const slotKey = String(body.slot_key || '').trim().toLowerCase();
      if (!/^[a-z0-9_-]{2,40}$/.test(slotKey)) throw httpError(400, 'slot_key must be 2-40 chars (a-z, 0-9, _ or -)');
      const existing = await one('SELECT id FROM advertisements WHERE slot_key = $1', [slotKey]);
      if (existing) throw httpError(409, 'slot_key already exists', 'conflict');
      const ad = validateAdInput({ ...body, enabled: body.enabled === undefined ? true : body.enabled }, null);
      const row = await one(
        `INSERT INTO advertisements (slot_key, name, provider, position, code, config, enabled) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *`,
        [slotKey, ad.name, ad.provider, ad.position, ad.code, ad.config, ad.enabled],
      );
      await logSecurity({ event_type: 'ad_created', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `Ad slot ${slotKey} created`, details: { slot_key: slotKey, provider: ad.provider, position: ad.position } });
      return res.status(201).json({ success: true, ad: { ...row, created_at: iso(row.created_at), updated_at: iso(row.updated_at) } });
    } catch (err) {
      next(err);
    }
  });

  router.patch('/ads/:id', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const current = await one('SELECT * FROM advertisements WHERE id = $1', [id]);
      if (!current) throw httpError(404, 'Ad not found', 'not_found');
      const ad = validateAdInput(req.body || {}, current);
      const row = await one(
        `UPDATE advertisements SET name = $1, provider = $2, position = $3, code = $4, config = $5, enabled = $6, updated_at = NOW() WHERE id = $7 RETURNING *`,
        [ad.name, ad.provider, ad.position, ad.code, ad.config, ad.enabled, id],
      );
      await logSecurity({ event_type: 'ad_updated', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `Ad slot ${current.slot_key} updated`, details: { slot_key: current.slot_key, provider: ad.provider, enabled: ad.enabled } });
      return res.json({ success: true, ad: { ...row, created_at: iso(row.created_at), updated_at: iso(row.updated_at) } });
    } catch (err) {
      next(err);
    }
  });

  router.delete('/ads/:id', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const row = await one('DELETE FROM advertisements WHERE id = $1 RETURNING slot_key', [id]);
      if (!row) throw httpError(404, 'Ad not found', 'not_found');
      await logSecurity({ event_type: 'ad_deleted', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `Ad slot ${row.slot_key} deleted`, details: { slot_key: row.slot_key } });
      return res.json({ success: true });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- API settings ----------------

  router.get('/api', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const creds = (await query('SELECT * FROM api_credentials ORDER BY created_at DESC LIMIT 100')).rows.map(publicCredential);
      const stats = await one(`SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE success)::int AS success, COUNT(*) FILTER (WHERE NOT success)::int AS failed, COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours')::int AS last_24h FROM authentication_logs`);
      const errors = (await query('SELECT id, key_prefix, device_id, user_id, ip, app_name, reason, created_at FROM authentication_logs WHERE NOT success ORDER BY id DESC LIMIT 25')).rows.map((r) => ({ ...r, created_at: iso(r.created_at) }));
      return res.json({
        success: true,
        rate_limits: settings.api.rate_limits,
        credentials: creds,
        stats,
        recent_errors: errors,
        docs_path: '/docs',
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/api/rate-limits', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const rateLimits = validateRateLimits(req.body?.rate_limits ?? req.body, settings);
      await setSettingKey('api', { ...settings.api, rate_limits: rateLimits });
      applyRateLimits(limiters, rateLimits);
      await logSecurity({ event_type: 'settings_updated', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: 'API rate limits updated', details: { section: 'api.rate_limits', rate_limits: rateLimits } });
      return res.json({ success: true, rate_limits: rateLimits });
    } catch (err) {
      next(err);
    }
  });

  router.post('/api/credentials', requireAdmin, async (req, res, next) => {
    try {
      const name = String(req.body?.name || '').trim().slice(0, 60);
      if (!name) throw httpError(400, 'Credential name is required');
      const plainKey = API_CRED_PREFIX + randomToken(24);
      const prefix = plainKey.slice(0, API_CRED_PREFIX.length + 8);
      const row = await one(
        `INSERT INTO api_credentials (name, key_hash, key_prefix, scopes, created_by) VALUES ($1, $2, $3, $4, $5) RETURNING *`,
        [name, sha256(plainKey), prefix, ['verify'], `admin:${req.admin.username}`],
      );
      await logSecurity({ event_type: 'api_credential_created', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `API credential "${name}" created`, details: { credential_id: row.id, key_prefix: prefix } });
      return res.status(201).json({ success: true, api_key: plainKey, credential: publicCredential(row), message: 'Copy this API key now; it will not be shown again.' });
    } catch (err) {
      next(err);
    }
  });

  router.post('/api/credentials/:id/revoke', requireAdmin, async (req, res, next) => {
    try {
      const id = clampInt(req.params.id, 1, 10 ** 9, 0);
      const row = await one(`UPDATE api_credentials SET revoked_at = NOW(), revoked_by = $2 WHERE id = $1 AND revoked_at IS NULL RETURNING *`, [id, `admin:${req.admin.username}`]);
      if (!row) throw httpError(404, 'Credential not found or already revoked', 'not_found');
      await logSecurity({ event_type: 'api_credential_revoked', severity: 'warning', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: `API credential "${row.name}" revoked`, details: { credential_id: id } });
      return res.json({ success: true, credential: publicCredential(row) });
    } catch (err) {
      next(err);
    }
  });

  router.post('/api/test', requireAdmin, async (req, res, next) => {
    try {
      const body = req.body || {};
      const result = await verifyKey({ key: body.key, deviceId: body.deviceId, userId: body.userId, ip: clientIp(req), appName: 'admin-test' });
      await logSecurity({ event_type: 'admin_api_test', severity: 'info', actor: `admin:${req.admin.username}`, ip: clientIp(req), message: 'Admin API verification test executed', details: { valid: Boolean(result.body?.valid) } });
      return res.json({ success: true, http_status: result.httpStatus, result: result.body });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Logs ----------------

  router.get('/logs', requireAdmin, async (req, res, next) => {
    try {
      const source = req.query.source === 'auth' ? 'auth' : 'security';
      const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 120) : '';
      const limit = clampInt(req.query.limit, 1, 200, 50);
      const offset = clampInt(req.query.offset, 0, 1000000, 0);
      const params = [];
      const where = [];
      if (source === 'security') {
        const eventType = typeof req.query.event_type === 'string' ? req.query.event_type.trim().slice(0, 60) : '';
        const severity = typeof req.query.severity === 'string' ? req.query.severity.trim().slice(0, 20) : '';
        if (eventType) { params.push(eventType); where.push(`event_type = $${params.length}`); }
        if (severity) { params.push(severity); where.push(`severity = $${params.length}`); }
        if (q) { params.push(`%${q}%`); where.push(`(message ILIKE $${params.length} OR COALESCE(actor,'') ILIKE $${params.length} OR COALESCE(ip,'') ILIKE $${params.length} OR COALESCE(device_id,'') ILIKE $${params.length} OR COALESCE(session_id,'') ILIKE $${params.length})`); }
        const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
        const rows = (await query(`SELECT * FROM security_logs ${clause} ORDER BY id DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`, [...params, limit, offset])).rows;
        const total = await one(`SELECT COUNT(*)::int AS count FROM security_logs ${clause}`, params);
        const eventTypes = (await query('SELECT DISTINCT event_type FROM security_logs ORDER BY event_type')).rows.map((r) => r.event_type);
        return res.json({ success: true, source, logs: rows.map((r) => ({ ...r, created_at: iso(r.created_at) })), total: Number(total?.count || 0), limit, offset, event_types: eventTypes });
      }
      const successFilter = req.query.success;
      if (successFilter === 'true') where.push('success = TRUE');
      else if (successFilter === 'false') where.push('success = FALSE');
      if (q) { params.push(`%${q}%`); where.push(`(COALESCE(key_prefix,'') ILIKE $${params.length} OR COALESCE(device_id,'') ILIKE $${params.length} OR COALESCE(user_id,'') ILIKE $${params.length} OR COALESCE(ip,'') ILIKE $${params.length} OR COALESCE(app_name,'') ILIKE $${params.length} OR COALESCE(reason,'') ILIKE $${params.length})`); }
      const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
      const rows = (await query(`SELECT * FROM authentication_logs ${clause} ORDER BY id DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`, [...params, limit, offset])).rows;
      const total = await one(`SELECT COUNT(*)::int AS count FROM authentication_logs ${clause}`, params);
      const reasons = (await query('SELECT DISTINCT reason FROM authentication_logs ORDER BY reason')).rows.map((r) => r.reason);
      return res.json({ success: true, source, logs: rows.map((r) => ({ ...r, created_at: iso(r.created_at) })), total: Number(total?.count || 0), limit, offset, reasons });
    } catch (err) {
      next(err);
    }
  });

  // ---------------- Settings ----------------

  router.get('/settings', requireAdmin, async (req, res, next) => {
    try {
      const settings = await getSettings();
      const account = await one('SELECT username, bootstrap_generated, last_login_at FROM admin_accounts WHERE id = $1', [req.admin.adminId]);
      return res.json({
        success: true,
        settings: {
          system: settings.system,
          keys: settings.keys,
          checkpoints: settings.checkpoints,
          puzzles: settings.puzzles,
          messages: settings.messages,
          maintenance: settings.maintenance,
          privacy: settings.privacy,
          api: settings.api,
          ads: settings.ads,
        },
        info: {
          admin_username: account?.username || req.admin.username,
          bootstrap_generated: Boolean(account?.bootstrap_generated),
          admin_initial_password_configured: Boolean(config.adminInitialPassword),
          turnstile_configured: Boolean(config.turnstileSecretKey && config.turnstileSiteKey),
        },
      });
    } catch (err) {
      next(err);
    }
  });

  router.put('/settings', requireAdmin, async (req, res, next) => {
    try {
      const body = req.body || {};
      const current = await getSettings();
      const nextSettings = {
        system: body.system !== undefined ? validateSystem(body.system, current) : current.system,
        keys: body.keys !== undefined ? validateKeysSection(body.keys, current) : current.keys,
        messages: body.messages !== undefined ? validateMessages(body.messages, current) : current.messages,
        maintenance: body.maintenance !== undefined ? validateMaintenance(body.maintenance, current) : current.maintenance,
        privacy: body.privacy !== undefined ? validatePrivacy(body.privacy, current) : current.privacy,
        checkpoints: body.checkpoints !== undefined ? validateCheckpointSettings(body.checkpoints, current) : current.checkpoints,
        puzzles: body.puzzles !== undefined ? validatePuzzleSettings(body.puzzles, current) : current.puzzles,
        ads: body.ads !== undefined ? { enabled: Boolean(body.ads.enabled) } : current.ads,
        api: current.api,
      };
      if (body.api !== undefined && body.api.rate_limits !== undefined) {
        nextSettings.api = { ...current.api, rate_limits: validateRateLimits(body.api.rate_limits, current) };
      }
      const changed = [];
      for (const section of ['system', 'keys', 'messages', 'maintenance', 'privacy', 'checkpoints', 'puzzles', 'ads', 'api']) {
        if (body[section] !== undefined) {
          await setSettingKey(section, nextSettings[section]);
          changed.push(section);
        }
      }
      if (changed.includes('api')) applyRateLimits(limiters, nextSettings.api.rate_limits);
      await logSecurity({
        event_type: 'settings_updated',
        severity: 'info',
        actor: `admin:${req.admin.username}`,
        ip: clientIp(req),
        message: `Settings updated: ${changed.join(', ') || 'none'}`,
        details: { sections: changed, maintenance_mode: nextSettings.maintenance.mode, key_generation_enabled: nextSettings.maintenance.key_generation_enabled },
      });
      return res.json({ success: true, settings: nextSettings, changed });
    } catch (err) {
      next(err);
    }
  });

  return router;
}

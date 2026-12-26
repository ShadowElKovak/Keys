import { query, one, iso, epochMs } from './db.js';
import {
  generateKey,
  hashKey,
  keyPrefix,
  KEY_REGEX,
  normalizeKey,
  normalizeDeviceId,
  isValidIdentifier,
  devicePseudonym,
} from './security.js';
import { getSettings } from './settings.js';
import { logAuth, logSecurity } from './audit.js';

const KEY_TYPES = ['standard', 'admin', 'lifetime', 'test'];

export async function isBlacklisted({ deviceId = null, userId = null, ip = null, keyHash = null }) {
  if (deviceId) {
    const r = await one(
      `SELECT id, reason, expires_at FROM blocked_devices
       WHERE device_id = $1 AND active = TRUE AND (expires_at IS NULL OR expires_at > NOW())`,
      [deviceId],
    );
    if (r) return { type: 'device', reason: r.reason };
  }
  if (userId) {
    const r = await one(
      `SELECT id, reason, expires_at FROM blocked_users
       WHERE user_id = $1 AND active = TRUE AND (expires_at IS NULL OR expires_at > NOW())`,
      [userId],
    );
    if (r) return { type: 'user', reason: r.reason };
  }
  if (ip) {
    const r = await one(
      `SELECT id, reason, expires_at FROM blocked_ips
       WHERE ip_address = $1 AND active = TRUE AND (expires_at IS NULL OR expires_at > NOW())`,
      [ip],
    );
    if (r) return { type: 'ip', reason: r.reason };
  }
  if (keyHash) {
    const r = await one(
      `SELECT id, reason, expires_at FROM blocked_key_hashes
       WHERE key_hash = $1 AND active = TRUE AND (expires_at IS NULL OR expires_at > NOW())`,
      [keyHash],
    );
    if (r) return { type: 'key', reason: r.reason };
  }
  return null;
}

async function upsertDeviceRow(deviceId, userId, ip) {
  if (!deviceId) return;
  await query(
    `INSERT INTO devices (device_id, pseudonym, user_id, last_seen_at, last_ip)
     VALUES ($1, $2, $3, NOW(), $4)
     ON CONFLICT (device_id) DO UPDATE SET
       last_seen_at = NOW(),
       last_ip = COALESCE(EXCLUDED.last_ip, devices.last_ip),
       user_id = COALESCE(EXCLUDED.user_id, devices.user_id),
       pseudonym = EXCLUDED.pseudonym`,
    [deviceId, devicePseudonym(deviceId), userId || null, ip || null],
  );
}

export async function createKeyRecord({
  deviceId = null,
  userId = null,
  keyType = 'standard',
  durationHours,
  ip = null,
  source = 'checkpoint',
  notes = null,
  sessionId = null,
}) {
  const settings = await getSettings();
  const type = KEY_TYPES.includes(keyType) ? keyType : 'standard';
  let hours = durationHours;
  if (type !== 'lifetime') {
    if (hours === undefined || hours === null || !Number.isFinite(Number(hours))) {
      hours = Number(settings.keys?.default_duration_hours) || 24;
    }
    hours = Math.max(0.01, Math.min(24 * 365, Number(hours)));
  }
  const expiresAt = type === 'lifetime' ? null : new Date(Date.now() + hours * 3600 * 1000);

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const plainKey = generateKey();
    const hash = hashKey(plainKey);
    const prefix = keyPrefix(plainKey);
    try {
      const res = await query(
        `INSERT INTO keys (key_hash, key_prefix, device_id, user_id, key_type, status, source, expires_at, created_ip, notes, checkpoint_session_id)
         VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, $8, $9, $10)
         RETURNING *`,
        [hash, prefix, deviceId, userId, type, source, expiresAt, ip, notes, sessionId],
      );
      await upsertDeviceRow(deviceId, userId, ip);
      return { plainKey, record: res.rows[0] };
    } catch (err) {
      if (String(err.message || '').includes('duplicate key')) continue;
      throw err;
    }
  }
  throw new Error('Unable to generate a unique key');
}

export function publicKeyRecord(row, extra = {}) {
  return {
    id: row.id,
    key_prefix: row.key_prefix,
    device_id: row.device_id,
    user_id: row.user_id,
    key_type: row.key_type,
    status: row.status,
    source: row.source,
    created_at: iso(row.created_at),
    expires_at: iso(row.expires_at),
    lifetime: row.expires_at === null,
    revoked_at: iso(row.revoked_at),
    revoked_by: row.revoked_by,
    revoke_reason: row.revoke_reason,
    last_verified_at: iso(row.last_verified_at),
    verify_count: row.verify_count,
    notes: row.notes,
    ...extra,
  };
}

export async function verifyKey({ key, deviceId = null, userId = null, ip = null, appName = null }) {
  const settings = await getSettings();
  const messages = settings.messages || {};
  const normKey = normalizeKey(key);
  const dev = deviceId !== null && deviceId !== undefined ? normalizeDeviceId(deviceId) : null;
  const uid = userId !== null && userId !== undefined ? normalizeDeviceId(userId) : null;
  const baseLog = { device_id: dev || null, user_id: uid || null, app_name: appName, ip_address: ip };

  const fail = async (reason, httpStatus, message, extra = {}, keyInfo = {}) => {
    await logAuth({
      ...baseLog,
      key_id: keyInfo.id ?? null,
      key_prefix: keyInfo.key_prefix ?? null,
      success: false,
      reason,
      message,
    });
    return {
      httpStatus,
      body: {
        success: false,
        valid: false,
        status: false,
        message,
        reason,
        ...extra,
      },
    };
  };

  if (!normKey || !KEY_REGEX.test(normKey)) {
    return fail('invalid_key_format', 400, messages.error || 'Invalid or expired key');
  }
  if (!dev && !uid) {
    return fail('missing_identifier', 400, 'deviceId or userId is required');
  }
  if ((dev && !isValidIdentifier(dev)) || (uid && !isValidIdentifier(uid))) {
    return fail('invalid_identifier', 400, 'Invalid identifier format');
  }

  const ipBlock = await isBlacklisted({ ip });
  if (ipBlock) {
    return fail(`blocked_${ipBlock.type}`, 403, messages.blocked || 'Identifier is blocked');
  }

  const hash = hashKey(normKey);
  const record = await one('SELECT * FROM keys WHERE key_hash = $1', [hash]);
  if (!record) {
    return fail('invalid_key', 401, messages.error || 'Invalid or expired key', {}, { key_prefix: keyPrefix(normKey) });
  }
  const keyInfo = { id: record.id, key_prefix: record.key_prefix };

  const block = await isBlacklisted({ deviceId: dev, userId: uid, keyHash: hash });
  if (block) {
    return fail(`blocked_${block.type}`, 403, messages.blocked || 'Identifier is blocked', {}, keyInfo);
  }
  const boundBlock = await isBlacklisted({ deviceId: record.device_id, userId: record.user_id });
  if (boundBlock) {
    return fail(`blocked_${boundBlock.type}`, 403, messages.blocked || 'Identifier is blocked', {}, keyInfo);
  }
  if (record.status === 'revoked') {
    return fail('key_revoked', 401, messages.error || 'Invalid or expired key', {}, keyInfo);
  }
  if (record.expires_at && epochMs(record.expires_at) <= Date.now()) {
    return fail('key_expired', 401, messages.error || 'Invalid or expired key', {}, keyInfo);
  }
  if (record.device_id) {
    if (!dev) {
      return fail('device_required', 401, messages.error || 'Invalid or expired key', {}, keyInfo);
    }
    if (record.device_id !== dev) {
      return fail('device_mismatch', 401, messages.error || 'Invalid or expired key', {}, keyInfo);
    }
  }
  if (record.user_id) {
    if (!uid || record.user_id !== uid) {
      return fail('user_mismatch', 401, messages.error || 'Invalid or expired key', {}, keyInfo);
    }
  }

  const updated = await one(
    'UPDATE keys SET last_verified_at = NOW(), verify_count = verify_count + 1 WHERE id = $1 RETURNING last_verified_at, verify_count',
    [record.id],
  );
  await upsertDeviceRow(dev || record.device_id, uid || record.user_id, ip);
  await logAuth({
    ...baseLog,
    key_id: record.id,
    key_prefix: record.key_prefix,
    success: true,
    reason: 'valid',
    message: messages.success || 'Key is valid',
  });

  const expiresIso = iso(record.expires_at);
  return {
    httpStatus: 200,
    body: {
      success: true,
      valid: true,
      status: true,
      message: messages.success || 'Key is valid',
      expiresAt: expiresIso,
      expires_at: expiresIso,
      expires_in_seconds: record.expires_at ? Math.max(0, Math.floor((epochMs(record.expires_at) - Date.now()) / 1000)) : null,
      lifetime: record.expires_at === null,
      key_type: record.key_type,
      key_prefix: record.key_prefix,
      device_id: record.device_id,
      user_id: record.user_id,
      verified_at: iso(updated?.last_verified_at || new Date()),
      verify_count: updated?.verify_count ?? record.verify_count + 1,
    },
  };
}

export async function findActiveKey(deviceId) {
  return one(
    `SELECT * FROM keys
     WHERE device_id = $1 AND status = 'active' AND (expires_at IS NULL OR expires_at > NOW())
     ORDER BY created_at DESC LIMIT 1`,
    [deviceId],
  );
}

export async function revokeKeyRecord(id, { revokedBy = 'admin', reason = null } = {}) {
  const row = await one(
    `UPDATE keys SET status = 'revoked', revoked_at = NOW(), revoked_by = $2, revoke_reason = $3
     WHERE id = $1 RETURNING *`,
    [id, revokedBy, reason],
  );
  if (row) {
    await logSecurity({
      event_type: 'key_revoked',
      severity: 'info',
      actor: revokedBy,
      message: `Key ${row.key_prefix} revoked`,
      details: { key_id: row.id, key_prefix: row.key_prefix, reason },
    });
  }
  return row;
}

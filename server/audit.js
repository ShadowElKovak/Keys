import { query } from './db.js';

function clip(value, max = 400) {
  if (value === null || value === undefined) return null;
  return String(value).slice(0, max);
}

export async function logSecurity({
  event_type,
  severity = 'info',
  actor = 'system',
  ip = null,
  device_id = null,
  session_id = null,
  message,
  details = {},
}) {
  try {
    await query(
      `INSERT INTO security_logs (event_type, severity, actor, ip_address, device_id, session_id, message, details)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
      [
        clip(event_type, 80),
        severity,
        clip(actor, 80),
        clip(ip, 80),
        clip(device_id, 128),
        clip(session_id, 80),
        clip(message || event_type, 500),
        JSON.stringify(details || {}),
      ],
    );
  } catch (err) {
    console.error('[logSecurity]', err.message);
  }
}

export async function logAuth({
  key_id = null,
  key_prefix = null,
  device_id = null,
  user_id = null,
  app_name = null,
  ip = null,
  success = false,
  reason = 'unknown',
  message = null,
}) {
  try {
    await query(
      `INSERT INTO authentication_logs (key_id, key_prefix, device_id, user_id, app_name, ip_address, success, reason, message)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        key_id,
        clip(key_prefix, 40),
        clip(device_id, 128),
        clip(user_id, 128),
        clip(app_name, 80),
        clip(ip, 80),
        Boolean(success),
        clip(reason, 60),
        clip(message, 300),
      ],
    );
  } catch (err) {
    console.error('[logAuth]', err.message);
  }
}

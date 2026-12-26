import crypto from 'node:crypto';
import { hash as argonHash, verify as argonVerify, Algorithm } from '@node-rs/argon2';
import { config } from './config.js';

export const KEY_PREFIX = 'KOVAK_';
export const KEY_HEX_LENGTH = 24;
export const KEY_REGEX = /^KOVAK_[a-f0-9]{24}$/;
export const API_CRED_PREFIX = 'KVK_APP_';
export const ID_REGEX = /^[A-Za-z0-9_.:@-]{4,128}$/;

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

export function generateKey() {
  return KEY_PREFIX + crypto.randomBytes(KEY_HEX_LENGTH / 2).toString('hex');
}

export function normalizeKey(key) {
  return typeof key === 'string' ? key.trim() : '';
}

export function normalizeDeviceId(value) {
  return typeof value === 'string' ? value.trim() : '';
}

export function hashKey(key) {
  return sha256(normalizeKey(key));
}

export function keyPrefix(key) {
  return normalizeKey(key).slice(0, KEY_PREFIX.length + 8);
}

export function maskSecret(value) {
  const s = String(value || '');
  if (s.length <= 14) return s.slice(0, 4) + '…';
  return s.slice(0, 14) + '…';
}

export function isValidIdentifier(value) {
  return typeof value === 'string' && ID_REGEX.test(value);
}

export function devicePseudonym(deviceId) {
  return sha256(`${config.pseudonymPepper}:${deviceId}`).slice(0, 16);
}

export function safeEqual(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export async function hashPassword(password) {
  return argonHash(String(password), {
    algorithm: Algorithm.Argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
  });
}

export async function verifyPassword(storedHash, password) {
  try {
    return await argonVerify(String(storedHash), String(password));
  } catch {
    return false;
  }
}

export function clientIp(req) {
  let ip = req.ip || req.socket?.remoteAddress || '0.0.0.0';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') ip = '127.0.0.1';
  return ip;
}

export function createRateLimiter({ windowMs, max, message, onExceeded }) {
  let options = { windowMs, max, message };
  const hits = new Map();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [key, rec] of hits) if (rec.resetAt <= now) hits.delete(key);
  }, 60_000);
  timer.unref?.();

  const middleware = (req, res, next) => {
    const ip = clientIp(req);
    const now = Date.now();
    let rec = hits.get(ip);
    if (!rec || rec.resetAt <= now) {
      rec = { count: 0, resetAt: now + options.windowMs };
      hits.set(ip, rec);
    }
    rec.count += 1;
    if (rec.count > options.max) {
      const retryAfter = Math.max(1, Math.ceil((rec.resetAt - now) / 1000));
      res.set('Retry-After', String(retryAfter));
      if (typeof onExceeded === 'function') {
        try {
          onExceeded(req, rec);
        } catch {
          /* logging must never break request handling */
        }
      }
      return res.status(429).json({
        success: false,
        status: false,
        error: 'rate_limited',
        message: 'Too many requests. Please slow down.',
        retry_after: retryAfter,
      });
    }
    return next();
  };

  return {
    middleware,
    update(patch = {}) {
      options = { ...options, ...patch };
      if (patch.clear) hits.clear();
    },
    resetKey(ip) {
      hits.delete(ip);
    },
    reset() {
      hits.clear();
    },
    stop() {
      clearInterval(timer);
    },
  };
}

export async function verifyTurnstile(token, ip) {
  const secret = config.turnstileSecretKey;
  if (!secret) return { ok: true, skipped: true };
  if (typeof token !== 'string' || token.length < 10 || token.length > 4096) {
    return { ok: false, error: 'missing_turnstile_token' };
  }
  try {
    const body = new URLSearchParams({ secret, response: token });
    if (ip) body.append('remoteip', ip);
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal: AbortSignal.timeout(7000),
    });
    if (!res.ok) return { ok: false, error: `turnstile_http_${res.status}` };
    const data = await res.json();
    if (data.success) return { ok: true };
    const codes = Array.isArray(data['error-codes']) ? data['error-codes'] : [];
    return { ok: false, error: codes.join(',') || 'turnstile_failed' };
  } catch {
    return { ok: false, error: 'turnstile_unreachable' };
  }
}

export function turnstileActive() {
  return Boolean(config.turnstileSecretKey && config.turnstileSiteKey);
}

export function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      out[name] = decodeURIComponent(val);
    } catch {
      out[name] = val;
    }
  }
  return out;
}

export function serializeCookie(name, value, { maxAgeMs = 0, secure = false, httpOnly = true } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'SameSite=Strict'];
  if (httpOnly) parts.push('HttpOnly');
  if (maxAgeMs > 0) parts.push(`Max-Age=${Math.floor(maxAgeMs / 1000)}`);
  if (maxAgeMs <= 0) parts.push('Max-Age=0');
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

export function isSecureRequest(req) {
  return Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https');
}

export function normalizeAnswer(value) {
  return String(value ?? '')
    .trim()
    .toLowerCase()
    .replace(/\s+/g, '');
}

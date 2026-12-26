import crypto from 'node:crypto';
import { config } from './config.js';

export const KEY_PREFIX = 'KOVAK_';
// Keys normalizadas são sempre minúsculas ("kovak_" + 24 hex); a entrada do usuário é normalizada.
export const KEY_REGEX = /^kovak_[0-9a-f]{24}$/;
export const KEY_HEX_LENGTH = 24;

/** Gera uma key criptograficamente segura: KOVAK_ + 24 caracteres hex (96 bits). */
export function generateKey() {
  return `${KEY_PREFIX}${crypto.randomBytes(KEY_HEX_LENGTH / 2).toString('hex')}`;
}

export function normalizeKey(input) {
  if (typeof input !== 'string') return null;
  const normalized = input.trim().toLowerCase();
  return KEY_REGEX.test(normalized) ? normalized : null;
}

/** Armazenagem: somente o hash SHA-256 (com pepper opcional) da key normalizada é persistido. */
export function hashKey(key) {
  const normalized = String(key).trim().toLowerCase();
  const hash = crypto.createHash('sha256');
  if (config.keyPepper) hash.update(`${config.keyPepper}:`);
  hash.update(normalized);
  return hash.digest('hex');
}

export function normalizeDeviceId(input) {
  if (typeof input !== 'string') return null;
  const value = input.trim();
  if (value.length < 3 || value.length > 128) return null;
  if (!/^[A-Za-z0-9._:@-]+$/.test(value)) return null;
  return value;
}

export function maskKeyPrefix(key) {
  return `${key.slice(0, KEY_PREFIX.length + 4)}…`;
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$16384$8$1$${salt.toString('hex')}$${hash.toString('hex')}`;
}

export function verifyPassword(password, stored) {
  try {
    if (typeof password !== 'string' || typeof stored !== 'string') return false;
    const parts = stored.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = Buffer.from(parts[4], 'hex');
    const expected = Buffer.from(parts[5], 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length, {
      N,
      r,
      p,
      maxmem: 128 * 1024 * 1024,
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

export function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function clientIp(req) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return String(ip).replace(/^::ffff:/, '');
}

/**
 * Rate limiter em memória (janela fixa por chave). Adequado para uma instância única:
 * protege as rotas públicas contra abuso e força bruta no login administrativo.
 */
export function createRateLimiter({ windowMs, max, keyFn = clientIp, message }) {
  const buckets = new Map();
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now) buckets.delete(key);
    }
  }, Math.max(windowMs, 30_000));
  sweep.unref?.();

  function middleware(req, res, next) {
    const key = keyFn(req);
    const now = Date.now();
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;

    const remaining = Math.max(0, max - bucket.count);
    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader('RateLimit-Remaining', String(remaining));
    res.setHeader('RateLimit-Reset', String(Math.ceil(bucket.resetAt / 1000)));

    if (bucket.count > max) {
      const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({
        status: false,
        valid: false,
        reason: 'rate_limited',
        message: message || 'Muitas requisições. Aguarde antes de tentar novamente.',
        retry_after_seconds: retryAfter,
      });
    }
    return next();
  }

  middleware.reset = () => buckets.clear();
  return middleware;
}

/** Extrai o valor de um cookie do header Cookie. */
export function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name) out[name] = decodeURIComponent(value);
  }
  return out;
}

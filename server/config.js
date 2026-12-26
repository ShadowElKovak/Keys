import path from 'node:path';

const env = process.env;

function int(value, fallback) {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}

export const config = {
  isProd: env.NODE_ENV === 'production',
  testMode: env.KOVAK_TEST_MODE === '1',
  port: int(env.PORT, 3000),
  host: '0.0.0.0',
  databaseUrl: env.DATABASE_URL || '',
  pgDataDir: env.PGDATA || path.resolve(process.cwd(), '.pgdata'),
  adminUsername: env.ADMIN_USERNAME || 'admin',
  adminInitialPassword: env.ADMIN_INITIAL_PASSWORD || env.ADMIN_PASSWORD || '',
  turnstileSecretKey: env.TURNSTILE_SECRET_KEY || '',
  turnstileSiteKey: env.TURNSTILE_SITE_KEY || '',
  pseudonymPepper: env.PSEUDONYM_PEPPER || 'kovak-device-pseudonym-v1',
  sessionCookieName: 'kovak_admin_session',
  adminSessionTtlMs: int(env.ADMIN_SESSION_TTL_HOURS, 12) * 60 * 60 * 1000,
  // Rate limits (defaults; the API Settings tab can change the public/API ones at runtime)
  rateLimits: {
    global: { windowMs: 60_000, max: int(env.RATE_LIMIT_GLOBAL_PER_MINUTE, 600) },
    verify: { windowMs: 60_000, max: int(env.RATE_LIMIT_VERIFY_PER_MINUTE, 60) },
    status: { windowMs: 60_000, max: int(env.RATE_LIMIT_STATUS_PER_MINUTE, 30) },
    session: { windowMs: 60_000, max: int(env.RATE_LIMIT_SESSION_PER_MINUTE, 60) },
    ads: { windowMs: 60_000, max: int(env.RATE_LIMIT_ADS_PER_MINUTE, 120) },
    adminLogin: { windowMs: 15 * 60_000, max: int(env.RATE_LIMIT_ADMIN_LOGIN_PER_15_MIN, 8) },
    adminApi: { windowMs: 60_000, max: int(env.RATE_LIMIT_ADMIN_API_PER_MINUTE, 300) },
    appVerify: { windowMs: 60_000, max: int(env.RATE_LIMIT_APP_VERIFY_PER_MINUTE, 600) },
  },
};

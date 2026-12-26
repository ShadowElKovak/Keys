import path from 'node:path';

export const config = {
  port: Number(process.env.PORT || 3000),
  host: '0.0.0.0',

  // Banco de dados: PostgreSQL externo (DATABASE_URL, ex.: Supabase) ou
  // PostgreSQL embutido em WebAssembly (PGlite) persistido em disco local.
  databaseUrl: (process.env.DATABASE_URL || '').trim(),
  dbCaCert: (process.env.SUPABASE_DB_CA_CERT || '').trim(),
  pgDataDir: process.env.KOVAK_PGDATA || path.join(process.cwd(), '.pgdata'),

  // Administrador
  adminUsername: (process.env.ADMIN_USERNAME || 'admin').trim(),
  adminPassword: process.env.ADMIN_PASSWORD || '',
  defaultAdminPassword: 'kovak-admin',
  sessionTtlHours: 12,
  cookieName: 'kovak_admin_session',

  // Keys
  keyTtlHours: 24,
  keyPepper: process.env.KOVAK_HASH_PEPPER || '',

  trustProxy: process.env.TRUST_PROXY !== undefined ? Number(process.env.TRUST_PROXY) : 1,

  rateLimits: {
    global: { windowMs: 60_000, max: Number(process.env.RATE_LIMIT_GLOBAL || 300) },
    verify: { windowMs: 60_000, max: Number(process.env.RATE_LIMIT_VERIFY || 60) },
    generate: { windowMs: 10 * 60_000, max: Number(process.env.RATE_LIMIT_GENERATE || 10) },
    status: { windowMs: 60_000, max: Number(process.env.RATE_LIMIT_STATUS || 60) },
    adminLogin: { windowMs: 15 * 60_000, max: Number(process.env.RATE_LIMIT_ADMIN_LOGIN || 10) },
    adminApi: { windowMs: 60_000, max: Number(process.env.RATE_LIMIT_ADMIN_API || 240) },
  },
};

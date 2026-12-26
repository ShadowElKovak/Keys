import fs from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
import pg from 'pg';
import { config } from './config.js';
import { hashPassword, verifyPassword } from './security.js';

const { Pool } = pg;

let pool = null;
let pglite = null;
let driver = 'none';

function resolveExternalDb(url, caCert) {
  const normalizedCa = caCert ? caCert.replace(/\\n/g, '\n') : '';
  if (!normalizedCa) return { connectionString: url, ssl: undefined };
  let connectionString = url;
  try {
    const parsed = new URL(url);
    parsed.searchParams.delete('sslmode');
    parsed.searchParams.delete('ssl');
    connectionString = parsed.toString();
  } catch {
    connectionString = url.replace(/([?&])sslmode=[^&]*&?/g, '$1').replace(/[?&]$/, '');
  }
  return {
    connectionString,
    ssl: { ca: normalizedCa, rejectUnauthorized: true },
  };
}

export function dbDriver() {
  return driver;
}

export async function dbQuery(text, params = []) {
  if (pool) {
    const result = await pool.query(text, params);
    return { rows: result.rows, rowCount: result.rowCount ?? result.rows.length };
  }
  if (pglite) {
    const result = await pglite.query(text, params);
    return { rows: result.rows || [], rowCount: result.affectedRows ?? (result.rows ? result.rows.length : 0) };
  }
  throw new Error('Banco de dados não inicializado.');
}

async function bootstrapAdmin() {
  const { rows } = await dbQuery('SELECT id, username FROM admins ORDER BY id');
  const existing = rows.find((row) => row.username === config.adminUsername);

  if (config.adminPassword) {
    if (!existing) {
      await dbQuery('INSERT INTO admins (username, password_hash) VALUES ($1, $2)', [
        config.adminUsername,
        hashPassword(config.adminPassword),
      ]);
      console.log(`[auth] Administrador "${config.adminUsername}" criado a partir de ADMIN_PASSWORD.`);
    } else {
      const current = (await dbQuery('SELECT password_hash FROM admins WHERE id = $1', [existing.id])).rows[0];
      if (!verifyPassword(config.adminPassword, current?.password_hash)) {
        await dbQuery('UPDATE admins SET password_hash = $1 WHERE id = $2', [
          hashPassword(config.adminPassword),
          existing.id,
        ]);
        console.log(`[auth] Senha do administrador "${config.adminUsername}" sincronizada com ADMIN_PASSWORD.`);
      }
    }
    return;
  }

  if (rows.length === 0) {
    await dbQuery('INSERT INTO admins (username, password_hash) VALUES ($1, $2)', [
      config.adminUsername,
      hashPassword(config.defaultAdminPassword),
    ]);
    console.warn(
      `[auth] Administrador padrão criado: usuário "${config.adminUsername}" / senha "${config.defaultAdminPassword}". ` +
        'Defina ADMIN_USERNAME e ADMIN_PASSWORD para alterar.',
    );
  }
}

export async function initDatabase() {
  const schema = fs.readFileSync(new URL('./schema.sql', import.meta.url), 'utf8');

  if (config.databaseUrl) {
    const { connectionString, ssl } = resolveExternalDb(config.databaseUrl, config.dbCaCert);
    pool = new Pool({
      connectionString,
      ssl,
      max: 8,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
      application_name: 'kovak-key-system',
    });
    pool.on('error', (err) => console.error('[db] erro no pool PostgreSQL:', err.message));
    await pool.query('SELECT 1');
    await pool.query(schema);
    driver = 'external';
    console.log('[db] PostgreSQL externo conectado via DATABASE_URL.');
  } else {
    fs.mkdirSync(config.pgDataDir, { recursive: true });
    pglite = new PGlite(config.pgDataDir);
    await pglite.waitReady;
    await pglite.exec(schema);
    driver = 'embedded';
    console.log(`[db] PostgreSQL embutido (PGlite) persistido em ${config.pgDataDir}.`);
  }

  await bootstrapAdmin();
}

export async function closeDatabase() {
  try {
    if (pool) await pool.end();
  } catch (err) {
    console.error('[db] erro ao fechar pool:', err.message);
  }
  try {
    if (pglite) await pglite.close();
  } catch (err) {
    console.error('[db] erro ao fechar PGlite:', err.message);
  }
  pool = null;
  pglite = null;
  driver = 'none';
}

/** Converte um epoch em segundos (float8 vindo do SQL) para ISO 8601. */
export function isoFromEpoch(epochSeconds) {
  if (epochSeconds === null || epochSeconds === undefined) return null;
  const num = Number(epochSeconds);
  if (!Number.isFinite(num)) return null;
  return new Date(num * 1000).toISOString();
}

/** Converte epoch em milissegundos (float8 vindo do SQL) para ISO 8601. */
export function isoFromEpochMs(epochMs) {
  if (epochMs === null || epochMs === undefined) return null;
  const num = Number(epochMs);
  if (!Number.isFinite(num)) return null;
  return new Date(num).toISOString();
}

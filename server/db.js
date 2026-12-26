import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_PATH = path.join(__dirname, 'schema.sql');

let pglite = null;
let pool = null;
let driver = 'unknown';

function normalizeResult(result) {
  const rows = result?.rows || [];
  const rowCount = result?.rowCount ?? result?.affectedRows ?? rows.length;
  return { rows, rowCount };
}

export function dbDriver() {
  return driver;
}

export async function initDb() {
  if (pglite || pool) return;
  if (config.databaseUrl) {
    const { Pool } = await import('pg');
    pool = new Pool({
      connectionString: config.databaseUrl,
      max: 10,
      ssl: process.env.PGSSLMODE === 'disable' ? false : undefined,
    });
    driver = 'postgres';
  } else {
    const { PGlite } = await import('@electric-sql/pglite');
    fs.mkdirSync(config.pgDataDir, { recursive: true });
    pglite = new PGlite(config.pgDataDir);
    await pglite.waitReady;
    driver = 'embedded';
  }
  await execSchema();
}

async function execSchema() {
  const sql = fs.readFileSync(SCHEMA_PATH, 'utf8');
  if (pool) {
    await pool.query(sql);
  } else {
    await pglite.exec(sql);
  }
}

export async function query(text, params = []) {
  if (pool) return normalizeResult(await pool.query(text, params));
  if (pglite) return normalizeResult(await pglite.query(text, params));
  throw new Error('Database not initialized');
}

export async function one(text, params = []) {
  const { rows } = await query(text, params);
  return rows[0] || null;
}

export async function exec(text) {
  if (pool) return pool.query(text);
  return pglite.exec(text);
}

export function iso(value) {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function epochMs(value) {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.getTime();
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.getTime();
}

export const SQL_EPOCH = (col) => `EXTRACT(EPOCH FROM ${col})::float8`;

export async function closeDb() {
  if (pool) {
    await pool.end();
    pool = null;
  }
  if (pglite) {
    await pglite.close();
    pglite = null;
  }
  driver = 'unknown';
}

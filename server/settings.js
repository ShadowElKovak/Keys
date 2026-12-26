import { query } from './db.js';

export const DEFAULT_SETTINGS = {
  system: {
    name: 'Kovak Key System',
    logo: 'KOVAK',
    tagline: 'Verified key issuance for modern applications.',
    primary_color: '#8b5cf6',
    accent_color: '#c084fc',
  },
  keys: {
    default_duration_hours: 24,
  },
  checkpoints: {
    enabled: true,
    session_ttl_minutes: 30,
    human_verification: true,
    steps: [
      { key: 'step1', title: 'Verification', type: 'verification', duration_seconds: 60, enabled: true },
      { key: 'step2', title: 'Puzzle Challenge', type: 'puzzle', duration_seconds: 60, enabled: true },
      { key: 'step3', title: 'Final Check', type: 'final', duration_seconds: 60, enabled: true },
    ],
  },
  puzzles: {
    enabled: true,
    min_seconds: 60,
    max_attempts: 5,
    difficulty: 'medium',
    types: {
      odd_one_out: true,
      sequence: true,
      hidden_code: true,
      symbol_order: true,
      pattern_match: true,
      emblem_match: true,
    },
    custom: [],
  },
  messages: {
    success: 'Key is valid',
    error: 'Invalid or expired key',
    blocked: 'Identifier is blocked',
    maintenance: 'Key generation is under maintenance. Please try again later.',
  },
  maintenance: {
    mode: false,
    key_generation_enabled: true,
  },
  privacy: {
    privacy_policy:
      'Kovak Key System stores only a cryptographic hash of each key and a pseudonymous device identifier. No invasive fingerprinting or third-party tracking is used. Keys are bound to the device that generated them and expire automatically.',
    terms:
      'Keys are issued for authorized use only. Abuse, automated bypass attempts and sharing keys across devices may result in immediate revocation and blacklisting. Service availability is provided as-is.',
  },
  api: {
    rate_limits: {
      global_per_minute: 300,
      verify_per_minute: 60,
      status_per_minute: 30,
      session_per_minute: 30,
      ads_per_minute: 120,
      admin_login_per_15min: 8,
      admin_api_per_minute: 300,
      app_verify_per_minute: 600,
    },
  },
  ads: {
    enabled: false,
  },
};

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function deepMerge(base, override) {
  if (!isPlainObject(base) || !isPlainObject(override)) return override !== undefined ? override : base;
  const out = { ...base };
  for (const [k, v] of Object.entries(override)) {
    out[k] = isPlainObject(base[k]) && isPlainObject(v) ? deepMerge(base[k], v) : v;
  }
  return out;
}

let cache = null;
let cacheAt = 0;
const CACHE_TTL_MS = 3000;

export async function getSettings(force = false) {
  if (!force && cache && Date.now() - cacheAt < CACHE_TTL_MS) return cache;
  const { rows } = await query('SELECT key, value FROM admin_settings');
  const merged = structuredClone(DEFAULT_SETTINGS);
  for (const row of rows) {
    if (row.key in merged) merged[row.key] = deepMerge(merged[row.key], row.value);
    else merged[row.key] = row.value;
  }
  cache = merged;
  cacheAt = Date.now();
  return cache;
}

export function invalidateSettings() {
  cache = null;
  cacheAt = 0;
}

export async function setSettingKey(key, value) {
  await query(
    `INSERT INTO admin_settings (key, value, updated_at) VALUES ($1, $2::jsonb, NOW())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
    [key, JSON.stringify(value)],
  );
  invalidateSettings();
}

export async function seedSettings() {
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    await query(
      `INSERT INTO admin_settings (key, value, updated_at) VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (key) DO NOTHING`,
      [key, JSON.stringify(value)],
    );
  }
  invalidateSettings();
}

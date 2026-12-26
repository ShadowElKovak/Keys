-- Kovak Key System — PostgreSQL schema (works on Supabase PostgreSQL and embedded PGlite)

CREATE TABLE IF NOT EXISTS admin_accounts (
  id SERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_algo TEXT NOT NULL DEFAULT 'argon2id',
  bootstrap_generated BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id BIGSERIAL PRIMARY KEY,
  admin_id INTEGER NOT NULL REFERENCES admin_accounts(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token_hash TEXT NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);

CREATE TABLE IF NOT EXISTS admin_settings (
  key TEXT PRIMARY KEY,
  value JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS keys (
  id BIGSERIAL PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  device_id TEXT,
  user_id TEXT,
  key_type TEXT NOT NULL DEFAULT 'standard' CHECK (key_type IN ('standard','admin','lifetime','test')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  source TEXT NOT NULL DEFAULT 'checkpoint',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  revoked_by TEXT,
  revoke_reason TEXT,
  last_verified_at TIMESTAMPTZ,
  verify_count INTEGER NOT NULL DEFAULT 0,
  created_ip TEXT,
  notes TEXT,
  checkpoint_session_id BIGINT
);
CREATE INDEX IF NOT EXISTS idx_keys_device ON keys(device_id);
CREATE INDEX IF NOT EXISTS idx_keys_user ON keys(user_id);
CREATE INDEX IF NOT EXISTS idx_keys_status ON keys(status);
CREATE INDEX IF NOT EXISTS idx_keys_expires ON keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_keys_created ON keys(created_at);

CREATE TABLE IF NOT EXISTS devices (
  id BIGSERIAL PRIMARY KEY,
  device_id TEXT NOT NULL UNIQUE,
  pseudonym TEXT NOT NULL UNIQUE,
  user_id TEXT,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_ip TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_devices_pseudonym ON devices(pseudonym);

CREATE TABLE IF NOT EXISTS checkpoint_sessions (
  id BIGSERIAL PRIMARY KEY,
  public_id TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL UNIQUE,
  device_id TEXT NOT NULL,
  user_id TEXT,
  ip_address TEXT,
  status TEXT NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress','completed','failed','expired')),
  current_step INTEGER NOT NULL DEFAULT 0,
  steps_snapshot JSONB NOT NULL,
  steps_completed INTEGER NOT NULL DEFAULT 0,
  challenge_uid TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  failed_at TIMESTAMPTZ,
  fail_reason TEXT,
  key_id BIGINT REFERENCES keys(id) ON DELETE SET NULL,
  key_prefix TEXT,
  key_expires_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cp_sessions_device ON checkpoint_sessions(device_id);
CREATE INDEX IF NOT EXISTS idx_cp_sessions_status ON checkpoint_sessions(status);
CREATE INDEX IF NOT EXISTS idx_cp_sessions_expires ON checkpoint_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_cp_sessions_ip ON checkpoint_sessions(ip_address);

CREATE TABLE IF NOT EXISTS checkpoint_progress (
  id BIGSERIAL PRIMARY KEY,
  session_id BIGINT NOT NULL REFERENCES checkpoint_sessions(id) ON DELETE CASCADE,
  step_index INTEGER NOT NULL,
  step_key TEXT NOT NULL,
  step_type TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','in_progress','completed','failed')),
  duration_seconds INTEGER NOT NULL DEFAULT 60,
  min_duration_seconds INTEGER NOT NULL DEFAULT 60,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  attempts INTEGER NOT NULL DEFAULT 0,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (session_id, step_index)
);
CREATE INDEX IF NOT EXISTS idx_cp_progress_session ON checkpoint_progress(session_id);
CREATE INDEX IF NOT EXISTS idx_cp_progress_status ON checkpoint_progress(status);

CREATE TABLE IF NOT EXISTS puzzle_challenges (
  id BIGSERIAL PRIMARY KEY,
  challenge_uid TEXT NOT NULL UNIQUE,
  session_id BIGINT REFERENCES checkpoint_sessions(id) ON DELETE SET NULL,
  step_index INTEGER,
  type TEXT NOT NULL,
  difficulty TEXT NOT NULL DEFAULT 'medium',
  prompt TEXT NOT NULL,
  data JSONB NOT NULL,
  answer_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  attempts INTEGER NOT NULL DEFAULT 0,
  solved BOOLEAN NOT NULL DEFAULT FALSE,
  solved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_puzzles_session ON puzzle_challenges(session_id);
CREATE INDEX IF NOT EXISTS idx_puzzles_type ON puzzle_challenges(type);
CREATE INDEX IF NOT EXISTS idx_puzzles_created ON puzzle_challenges(created_at);

CREATE TABLE IF NOT EXISTS verification_tokens (
  id BIGSERIAL PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  session_id BIGINT NOT NULL REFERENCES checkpoint_sessions(id) ON DELETE CASCADE,
  step_index INTEGER NOT NULL,
  purpose TEXT NOT NULL DEFAULT 'step_completion',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  used_ip TEXT,
  invalidated BOOLEAN NOT NULL DEFAULT FALSE,
  invalidated_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_vtokens_session ON verification_tokens(session_id);
CREATE INDEX IF NOT EXISTS idx_vtokens_step ON verification_tokens(session_id, step_index);

CREATE TABLE IF NOT EXISTS blocked_devices (
  id BIGSERIAL PRIMARY KEY,
  device_id TEXT NOT NULL UNIQUE,
  reason TEXT,
  blocked_by TEXT NOT NULL DEFAULT 'admin',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS blocked_users (
  id BIGSERIAL PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE,
  reason TEXT,
  blocked_by TEXT NOT NULL DEFAULT 'admin',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS blocked_ips (
  id BIGSERIAL PRIMARY KEY,
  ip_address TEXT NOT NULL UNIQUE,
  reason TEXT,
  blocked_by TEXT NOT NULL DEFAULT 'admin',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS blocked_key_hashes (
  id BIGSERIAL PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT,
  reason TEXT,
  blocked_by TEXT NOT NULL DEFAULT 'admin',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS authentication_logs (
  id BIGSERIAL PRIMARY KEY,
  key_id BIGINT,
  key_prefix TEXT,
  device_id TEXT,
  user_id TEXT,
  app_name TEXT,
  ip_address TEXT,
  success BOOLEAN NOT NULL,
  reason TEXT NOT NULL,
  message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_auth_logs_created ON authentication_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_auth_logs_device ON authentication_logs(device_id);
CREATE INDEX IF NOT EXISTS idx_auth_logs_key ON authentication_logs(key_id);
CREATE INDEX IF NOT EXISTS idx_auth_logs_reason ON authentication_logs(reason);
CREATE INDEX IF NOT EXISTS idx_auth_logs_success ON authentication_logs(success);

CREATE TABLE IF NOT EXISTS security_logs (
  id BIGSERIAL PRIMARY KEY,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','warning','high','critical')),
  actor TEXT,
  ip_address TEXT,
  device_id TEXT,
  session_id TEXT,
  message TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sec_logs_created ON security_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_sec_logs_type ON security_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_sec_logs_severity ON security_logs(severity);
CREATE INDEX IF NOT EXISTS idx_sec_logs_device ON security_logs(device_id);

CREATE TABLE IF NOT EXISTS advertisements (
  id BIGSERIAL PRIMARY KEY,
  slot_key TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'custom' CHECK (provider IN ('custom','adsense','none')),
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  position TEXT NOT NULL DEFAULT 'all',
  code TEXT,
  config JSONB NOT NULL DEFAULT '{}'::jsonb,
  impressions BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_credentials (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  scopes JSONB NOT NULL DEFAULT '["verify"]'::jsonb,
  created_by TEXT NOT NULL DEFAULT 'admin',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  revoked_by TEXT,
  request_count BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_api_creds_hash ON api_credentials(key_hash);

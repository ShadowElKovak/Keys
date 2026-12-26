import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Ambiente isolado de teste: banco PostgreSQL embutido (PGlite) em diretório temporário.
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kovak-test-'));
process.env.KOVAK_PGDATA = tmpDir;
process.env.ADMIN_USERNAME = 'admin';
process.env.ADMIN_PASSWORD = 'kovak-test-admin-pass';
process.env.RATE_LIMIT_VERIFY = '8';
process.env.RATE_LIMIT_GENERATE = '1000';
process.env.RATE_LIMIT_STATUS = '1000';
process.env.RATE_LIMIT_GLOBAL = '5000';
process.env.RATE_LIMIT_ADMIN_LOGIN = '1000';
process.env.RATE_LIMIT_ADMIN_API = '1000';
process.env.TRUST_PROXY = '1';
delete process.env.DATABASE_URL;

const { start, stop } = await import('../server/index.js');
const { dbQuery } = await import('../server/db.js');

let server;
let base;
let ipCounter = 0;

function nextIp() {
  ipCounter += 1;
  return `10.0.${Math.floor(ipCounter / 250)}.${(ipCounter % 250) + 1}`;
}

async function call(endpoint, { method = 'GET', body, ip, cookie } = {}) {
  const headers = { Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  headers['X-Forwarded-For'] = ip || nextIp();
  if (cookie) headers.Cookie = cookie;
  const res = await fetch(base + endpoint, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data, setCookie: res.headers.get('set-cookie'), allow: res.headers.get('allow') };
}

before(async () => {
  const started = await start({ port: 0 });
  server = started.server;
  base = `http://127.0.0.1:${started.port}`;
});

after(async () => {
  await stop({ server });
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('GET /api/health responde com banco disponível', async () => {
  const res = await call('/api/health');
  assert.equal(res.status, 200);
  assert.equal(res.data.status, true);
  assert.equal(res.data.database, 'embedded');
});

test('POST /api/keys/generate cria key KOVAK_ com 24 hex, 24h de validade e armazena só o hash', async () => {
  const res = await call('/api/keys/generate', {
    method: 'POST',
    body: { device_id: 'device-alpha-01' },
  });
  assert.equal(res.status, 201);
  assert.equal(res.data.status, true);
  assert.match(res.data.key, /^KOVAK_[0-9a-f]{24}$/);
  assert.equal(res.data.validity_hours, 24);
  assert.equal(res.data.expires_in_seconds, 24 * 3600);
  assert.equal(res.data.device_id, 'device-alpha-01');

  const created = new Date(res.data.created_at).getTime();
  const expires = new Date(res.data.expires_at).getTime();
  assert.ok(Math.abs(expires - created - 24 * 3600 * 1000) < 2000, 'validade deve ser de 24h');

  // No banco: apenas hash SHA-256, nunca a key em texto puro.
  const rows = (await dbQuery('SELECT * FROM api_keys WHERE device_id = $1', ['device-alpha-01'])).rows;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].key_hash.length, 64);
  assert.notEqual(rows[0].key_hash, res.data.key);
  assert.ok(!res.data.key.toLowerCase().includes(rows[0].key_hash));
  const dump = JSON.stringify(rows[0]);
  assert.ok(!dump.includes(res.data.key), 'key em texto puro não deve existir no banco');
  assert.ok(!dump.includes(res.data.key.slice(6)), 'sufixo da key não deve existir no banco');
  assert.equal(rows[0].key_prefix, res.data.key.slice(0, 10));
});

test('POST /api/keys/generate bloqueia segunda key ativa para o mesmo dispositivo', async () => {
  const first = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-dup-01' } });
  assert.equal(first.status, 201);
  const second = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-dup-01' } });
  assert.equal(second.status, 409);
  assert.equal(second.data.status, false);
  assert.equal(second.data.reason, 'active_key_exists');
  assert.equal(second.data.key_prefix, first.data.key.slice(0, 10));
});

test('POST /api/keys/generate rejeita device_id inválido', async () => {
  const res = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'ab' } });
  assert.equal(res.status, 400);
  assert.equal(res.data.reason, 'invalid_device_id');
});

test('POST /api/verify valida key + dispositivo no servidor e retorna expires_at', async () => {
  const gen = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-verify-01' } });
  const res = await call('/api/verify', {
    method: 'POST',
    body: { key: gen.data.key, device_id: 'device-verify-01' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.status, true);
  assert.equal(res.data.valid, true);
  assert.equal(res.data.message, 'Key válida.');
  assert.equal(res.data.expires_at, gen.data.expires_at);
  assert.equal(res.data.device_id, 'device-verify-01');
  assert.ok(res.data.expires_in_seconds > 86000);
});

test('POST /api/verify aceita key com espaços/minúsculas (normalização no servidor)', async () => {
  const gen = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-norm-01' } });
  const res = await call('/api/verify', {
    method: 'POST',
    body: { key: `  ${gen.data.key.toLowerCase()}  `, device_id: 'device-norm-01' },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.status, true);
});

test('GET /api/verify responde 405 com Allow: POST e reason method_not_allowed', async () => {
  const res = await call('/api/verify');
  assert.equal(res.status, 405);
  assert.equal(res.allow, 'POST');
  assert.equal(res.data.status, false);
  assert.equal(res.data.reason, 'method_not_allowed');
});

test('POST /api/verify rejeita dispositivo errado com device_mismatch', async () => {
  const gen = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-owner-01' } });
  const res = await call('/api/verify', {
    method: 'POST',
    body: { key: gen.data.key, device_id: 'device-intruder-01' },
  });
  assert.equal(res.status, 401);
  assert.equal(res.data.status, false);
  assert.equal(res.data.reason, 'device_mismatch');
});

test('POST /api/verify rejeita key inexistente e formato inválido', async () => {
  const unknown = await call('/api/verify', {
    method: 'POST',
    body: { key: 'KOVAK_000000000000000000000000', device_id: 'device-x-01' },
  });
  assert.equal(unknown.status, 401);
  assert.equal(unknown.data.status, false);
  assert.equal(unknown.data.reason, 'invalid_key');

  const malformed = await call('/api/verify', {
    method: 'POST',
    body: { key: 'nao-e-uma-key', device_id: 'device-x-01' },
  });
  assert.equal(malformed.status, 401);
  assert.equal(malformed.data.reason, 'invalid_key');

  const missing = await call('/api/verify', { method: 'POST', body: { device_id: 'device-x-01' } });
  assert.equal(missing.status, 400);
  assert.equal(missing.data.reason, 'missing_key');
});

test('Key expirada é rejeitada com key_expired e o dispositivo pode gerar outra key', async () => {
  const gen = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-exp-01' } });
  assert.equal(gen.status, 201);

  // Força a expiração no banco (simula passagem das 24h).
  await dbQuery(
    "UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 minute' WHERE device_id = $1",
    ['device-exp-01'],
  );

  const expired = await call('/api/verify', {
    method: 'POST',
    body: { key: gen.data.key, device_id: 'device-exp-01' },
  });
  assert.equal(expired.status, 401);
  assert.equal(expired.data.status, false);
  assert.equal(expired.data.reason, 'key_expired');
  assert.ok(expired.data.expires_at);

  // Após a expiração, uma nova key pode ser gerada para o mesmo dispositivo.
  const regen = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-exp-01' } });
  assert.equal(regen.status, 201);
  assert.notEqual(regen.data.key, gen.data.key);

  const valid = await call('/api/verify', {
    method: 'POST',
    body: { key: regen.data.key, device_id: 'device-exp-01' },
  });
  assert.equal(valid.status, 200);
  assert.equal(valid.data.status, true);

  // A key antiga continua inválida.
  const old = await call('/api/verify', {
    method: 'POST',
    body: { key: gen.data.key, device_id: 'device-exp-01' },
  });
  assert.equal(old.data.reason, 'key_expired');
});

test('GET /api/keys/status informa key ativa sem revelar a key', async () => {
  const gen = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'device-status-01' } });
  const res = await call('/api/keys/status?device_id=device-status-01');
  assert.equal(res.status, 200);
  assert.equal(res.data.has_active_key, true);
  assert.equal(res.data.device_blocked, false);
  assert.equal(res.data.active_key.key_prefix, gen.data.key.slice(0, 10));
  assert.ok(!JSON.stringify(res.data).includes(gen.data.key));
  assert.ok(res.data.active_key.expires_in_seconds > 0);
});

test('Rotas administrativas exigem login (401 sem cookie)', async () => {
  for (const [method, endpoint] of [
    ['GET', '/api/admin/me'],
    ['GET', '/api/admin/stats'],
    ['GET', '/api/admin/keys'],
    ['GET', '/api/admin/devices'],
    ['GET', '/api/admin/audit'],
  ]) {
    const res = await call(endpoint, { method });
    assert.equal(res.status, 401, `${method} ${endpoint}`);
    assert.equal(res.data.status, false);
  }
});

test('Login administrativo rejeita senha errada e aceita senha correta com cookie HttpOnly', async () => {
  const bad = await call('/api/admin/login', {
    method: 'POST',
    body: { username: 'admin', password: 'senha-errada' },
  });
  assert.equal(bad.status, 401);
  assert.equal(bad.data.status, false);

  const ok = await call('/api/admin/login', {
    method: 'POST',
    body: { username: 'admin', password: 'kovak-test-admin-pass' },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.status, true);
  assert.equal(ok.data.admin.username, 'admin');
  assert.match(ok.setCookie, /kovak_admin_session=/);
  assert.match(ok.setCookie, /HttpOnly/i);
});

test('Painel admin: stats, filtros de keys, revogação, bloqueio de dispositivo e auditoria', async () => {
  const login = await call('/api/admin/login', {
    method: 'POST',
    body: { username: 'admin', password: 'kovak-test-admin-pass' },
  });
  const cookie = login.setCookie.split(';')[0];

  const me = await call('/api/admin/me', { cookie });
  assert.equal(me.status, 200);
  assert.equal(me.data.admin.username, 'admin');

  // Cria cenário: uma ativa, uma expirada, uma revogada, um dispositivo bloqueado.
  const active = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'adm-active-01' } });
  const toRevoke = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'adm-revoke-01' } });
  const toExpire = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'adm-expire-01' } });
  const blockedDevice = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'adm-blocked-01' } });
  await dbQuery("UPDATE api_keys SET expires_at = NOW() - INTERVAL '2 hours' WHERE device_id = $1", ['adm-expire-01']);

  const stats = await call('/api/admin/stats', { cookie });
  assert.equal(stats.status, 200);
  assert.equal(stats.data.status, true);
  assert.ok(stats.data.stats.keys.active >= 3);
  assert.ok(stats.data.stats.keys.expired >= 1);
  assert.ok(stats.data.stats.keys.total >= 4);
  assert.ok(stats.data.stats.keys.verifications >= 1);

  const activeList = await call('/api/admin/keys?status=active', { cookie });
  assert.equal(activeList.status, 200);
  assert.equal(activeList.data.filter, 'active');
  assert.ok(activeList.data.keys.every((k) => k.status === 'active'));
  assert.ok(activeList.data.keys.some((k) => k.device_id === 'adm-active-01'));
  assert.ok(activeList.data.keys.every((k) => !k.key_hash), 'hash não deve ser exposto');

  const expiredList = await call('/api/admin/keys?status=expired', { cookie });
  assert.equal(expiredList.data.filter, 'expired');
  assert.ok(expiredList.data.keys.some((k) => k.device_id === 'adm-expire-01'));

  // Revogar key ativa.
  const target = activeList.data.keys.find((k) => k.device_id === 'adm-revoke-01' || k.device_id === 'adm-active-01');
  const revokeTarget = (await call('/api/admin/keys?status=active', { cookie })).data.keys.find(
    (k) => k.device_id === 'adm-revoke-01',
  );
  assert.ok(revokeTarget, 'key a revogar deve estar ativa');
  const revoke = await call(`/api/admin/keys/${revokeTarget.id}/revoke`, { method: 'POST', cookie, body: {} });
  assert.equal(revoke.status, 200);
  assert.equal(revoke.data.status, true);

  const revokedVerify = await call('/api/verify', {
    method: 'POST',
    body: { key: toRevoke.data.key, device_id: 'adm-revoke-01' },
  });
  assert.equal(revokedVerify.status, 401);
  assert.equal(revokedVerify.data.status, false);
  assert.equal(revokedVerify.data.reason, 'key_revoked');

  const revokedList = await call('/api/admin/keys?status=revoked', { cookie });
  assert.equal(revokedList.data.filter, 'revoked');
  assert.ok(revokedList.data.keys.some((k) => k.device_id === 'adm-revoke-01'));

  // Bloquear dispositivo.
  const block = await call('/api/admin/devices/block', {
    method: 'POST',
    cookie,
    body: { device_id: 'adm-blocked-01', reason: 'abuso em teste' },
  });
  assert.equal(block.status, 200);
  assert.equal(block.data.status, true);
  assert.equal(block.data.device.blocked, true);

  const blockedVerify = await call('/api/verify', {
    method: 'POST',
    body: { key: blockedDevice.data.key, device_id: 'adm-blocked-01' },
  });
  assert.equal(blockedVerify.status, 403);
  assert.equal(blockedVerify.data.status, false);
  assert.equal(blockedVerify.data.reason, 'device_blocked');

  const blockedGenerate = await call('/api/keys/generate', { method: 'POST', body: { device_id: 'adm-blocked-01' } });
  assert.equal(blockedGenerate.status, 403);
  assert.equal(blockedGenerate.data.reason, 'device_blocked');

  const devices = await call('/api/admin/devices?search=adm-blocked-01', { cookie });
  assert.equal(devices.status, 200);
  const dev = devices.data.devices.find((d) => d.device_id === 'adm-blocked-01');
  assert.ok(dev);
  assert.equal(dev.blocked, true);

  // Desbloquear dispositivo volta a permitir verificação.
  const unblock = await call('/api/admin/devices/unblock', {
    method: 'POST',
    cookie,
    body: { device_id: 'adm-blocked-01' },
  });
  assert.equal(unblock.status, 200);
  const unblockedVerify = await call('/api/verify', {
    method: 'POST',
    body: { key: blockedDevice.data.key, device_id: 'adm-blocked-01' },
  });
  assert.equal(unblockedVerify.status, 200);
  assert.equal(unblockedVerify.data.status, true);

  // Auditoria registra eventos.
  const audit = await call('/api/admin/audit', { cookie });
  assert.equal(audit.status, 200);
  const actions = audit.data.events.map((e) => e.action);
  for (const expected of ['admin_login', 'key_generated', 'key_revoked', 'device_blocked', 'device_unblocked']) {
    assert.ok(actions.includes(expected), `auditoria deve conter ${expected}`);
  }

  // Logout invalida a sessão.
  const logout = await call('/api/admin/logout', { method: 'POST', cookie, body: {} });
  assert.equal(logout.status, 200);
  const afterLogout = await call('/api/admin/me', { cookie });
  assert.equal(afterLogout.status, 401);
});

test('Rate limit de /api/verify responde 429 após exceder o limite por IP', async () => {
  const ip = '203.0.113.77';
  let limited = null;
  for (let i = 0; i < 12; i += 1) {
    const res = await call('/api/verify', {
      method: 'POST',
      ip,
      body: { key: 'KOVAK_111111111111111111111111', device_id: 'rate-limit-device' },
    });
    if (res.status === 429) {
      limited = res;
      break;
    }
  }
  assert.ok(limited, 'deve retornar 429 após 8 requisições do mesmo IP');
  assert.equal(limited.data.status, false);
  assert.equal(limited.data.reason, 'rate_limited');
  assert.ok(limited.data.retry_after_seconds >= 1);

  // Outro IP não é afetado pelo limite.
  const other = await call('/api/verify', {
    method: 'POST',
    ip: '203.0.113.78',
    body: { key: 'KOVAK_222222222222222222222222', device_id: 'rate-limit-device' },
  });
  assert.equal(other.status, 401);
  assert.equal(other.data.reason, 'invalid_key');
});

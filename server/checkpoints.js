import { query, one, iso, epochMs } from './db.js';
import { config } from './config.js';
import {
  randomToken,
  sha256,
  safeEqual,
  isValidIdentifier,
  normalizeDeviceId,
  verifyTurnstile,
  turnstileActive,
  devicePseudonym,
} from './security.js';
import { getSettings } from './settings.js';
import { logSecurity } from './audit.js';
import { generatePuzzle, puzzleAvailable, hashAnswer, verifyAnswer } from './puzzles.js';
import { isBlacklisted, createKeyRecord, findActiveKey } from './key-service.js';

const STAGE_TYPES = ['verification', 'timer', 'puzzle', 'final'];

export function getStages(settings) {
  const cp = settings.checkpoints || {};
  const pz = settings.puzzles || {};
  const out = [];
  if (cp.enabled !== false && Array.isArray(cp.steps)) {
    cp.steps.forEach((s, i) => {
      if (!s || s.enabled === false) return;
      const type = STAGE_TYPES.includes(s.type) ? s.type : 'timer';
      const duration = Math.max(0, Math.min(600, Math.round(Number(s.duration_seconds) || 0)));
      let minDuration = duration;
      if (type === 'puzzle') minDuration = Math.max(duration, Math.max(0, Math.round(Number(pz.min_seconds) || 0)));
      out.push({
        key: String(s.key || `step${i + 1}`).slice(0, 40),
        title: String(s.title || `Step ${i + 1}`).slice(0, 80),
        type,
        duration_seconds: duration,
        min_duration_seconds: minDuration,
        enabled: true,
      });
    });
  }
  if (out.length === 0) {
    out.push({ key: 'final', title: 'Final Check', type: 'final', duration_seconds: 0, min_duration_seconds: 0, enabled: true });
  }
  return out.map((s, idx) => ({ ...s, index: idx }));
}

function stageRequiresTurnstile(stage, settings) {
  if (!stage) return false;
  if (stage.type !== 'verification' && stage.type !== 'final') return false;
  if (settings.checkpoints?.human_verification === false) return false;
  return turnstileActive();
}

export function publicStagesMeta(settings) {
  return getStages(settings).map((s) => ({
    index: s.index,
    key: s.key,
    title: s.title,
    type: s.type,
    duration_seconds: s.duration_seconds,
    min_duration_seconds: s.min_duration_seconds,
    turnstile_required: stageRequiresTurnstile(s, settings),
  }));
}

function publicChallenge(row) {
  const data = { ...(row.data || {}) };
  delete data._test_answer;
  return {
    challenge_id: row.challenge_uid,
    type: row.type,
    difficulty: row.difficulty,
    prompt: row.prompt,
    data,
    attempts: row.attempts,
    max_attempts: row.max_attempts,
    remaining_attempts: Math.max(0, row.max_attempts - row.attempts),
  };
}

async function upsertDevice(deviceId, userId, ip) {
  const pseudonym = devicePseudonym(deviceId);
  await query(
    `INSERT INTO devices (device_id, pseudonym, user_id, last_seen_at, last_ip)
     VALUES ($1, $2, $3, NOW(), $4)
     ON CONFLICT (device_id) DO UPDATE SET
       last_seen_at = NOW(),
       last_ip = COALESCE(EXCLUDED.last_ip, devices.last_ip),
       user_id = COALESCE(EXCLUDED.user_id, devices.user_id),
       pseudonym = EXCLUDED.pseudonym`,
    [deviceId, pseudonym, userId || null, ip || null],
  );
}

async function getSessionByPublicId(publicId) {
  return one('SELECT * FROM checkpoint_sessions WHERE public_id = $1', [publicId]);
}

async function getProgressRows(sessionId) {
  const { rows } = await query('SELECT * FROM checkpoint_progress WHERE session_id = $1 ORDER BY step_index ASC', [sessionId]);
  return rows;
}

async function getChallengeByUid(uid) {
  if (!uid) return null;
  return one('SELECT * FROM puzzle_challenges WHERE challenge_uid = $1', [uid]);
}

async function invalidateTokens(sessionId, reason) {
  await query(
    `UPDATE verification_tokens SET invalidated = TRUE, invalidated_reason = $2
     WHERE session_id = $1 AND used_at IS NULL AND invalidated = FALSE`,
    [sessionId, reason],
  );
}

async function issuePuzzle(session, stage, settings) {
  const pz = settings.puzzles || {};
  const difficulty = ['easy', 'medium', 'hard'].includes(pz.difficulty) ? pz.difficulty : 'medium';
  const generated = generatePuzzle(settings, { difficulty });
  const salt = randomToken(8);
  const challengeUid = randomToken(12);
  const maxAttempts = Math.max(1, Math.min(20, Math.round(Number(pz.max_attempts) || 5)));
  const storedData = config.testMode ? { ...generated.data, _test_answer: generated.answer } : generated.data;
  const { rows } = await query(
    `INSERT INTO puzzle_challenges (challenge_uid, session_id, step_index, type, difficulty, prompt, data, answer_hash, salt, max_attempts)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10)
     RETURNING *`,
    [
      challengeUid,
      session.id,
      stage.index,
      generated.type,
      generated.difficulty,
      generated.prompt,
      JSON.stringify(storedData),
      hashAnswer(generated.answer, salt),
      salt,
      maxAttempts,
    ],
  );
  return rows[0];
}

export async function buildSessionState(session, settings) {
  const progress = await getProgressRows(session.id);
  const stages = Array.isArray(session.steps_snapshot) ? session.steps_snapshot : [];
  const now = Date.now();
  const current = session.status === 'in_progress' ? progress.find((p) => p.step_index === session.current_step) : null;
  const challengeRow = current && current.step_type === 'puzzle' ? await getChallengeByUid(session.challenge_uid) : null;
  if (challengeRow && challengeRow.step_index !== session.current_step) {
    // ignore mismatched challenge
  }
  const activeChallenge = challengeRow && challengeRow.step_index === session.current_step ? challengeRow : null;

  const stagesPublic = stages.map((st) => {
    const p = progress.find((pr) => pr.step_index === st.index) || {};
    const isCurrentPuzzle = activeChallenge && st.index === session.current_step;
    return {
      index: st.index,
      key: st.key,
      title: st.title,
      type: st.type,
      duration_seconds: st.duration_seconds,
      min_duration_seconds: st.min_duration_seconds,
      status: p.status || 'pending',
      started_at: iso(p.started_at),
      completed_at: iso(p.completed_at),
      attempts: p.attempts || 0,
      max_attempts: isCurrentPuzzle ? activeChallenge.max_attempts : st.type === 'puzzle' ? Math.max(1, Math.min(20, Math.round(Number(settings.puzzles?.max_attempts) || 5))) : null,
      turnstile_required: stageRequiresTurnstile(st, settings),
    };
  });

  let stagePublic = null;
  if (current) {
    const startedMs = epochMs(current.started_at) ?? now;
    const elapsed = Math.max(0, Math.floor((now - startedMs) / 1000));
    const minDur = current.min_duration_seconds;
    const stageMeta = stages[current.step_index] || {};
    stagePublic = {
      index: current.step_index,
      key: current.step_key,
      title: stageMeta.title || current.step_key,
      type: current.step_type,
      duration_seconds: current.duration_seconds,
      min_duration_seconds: minDur,
      started_at: iso(current.started_at),
      elapsed_seconds: elapsed,
      remaining_seconds: Math.max(0, minDur - elapsed),
      requires_token: current.step_index > 0,
      turnstile_required: stageRequiresTurnstile(stageMeta, settings),
      attempts: current.attempts || 0,
      max_attempts: activeChallenge ? activeChallenge.max_attempts : null,
      challenge: activeChallenge ? publicChallenge(activeChallenge) : null,
    };
  }

  return {
    session_id: session.public_id,
    status: session.status,
    current_stage: session.current_step,
    steps_completed: session.steps_completed,
    total_stages: stages.length,
    expires_at: iso(session.expires_at),
    session_expires_in_seconds: Math.max(0, Math.floor((epochMs(session.expires_at) - now) / 1000)),
    stages: stagesPublic,
    stage: stagePublic,
    key_prefix: session.key_prefix || null,
    key_expires_at: iso(session.key_expires_at),
    fail_reason: session.fail_reason || null,
  };
}

export async function createSession({ deviceId, userId = null, ip = null, actor = 'public' }) {
  const settings = await getSettings();
  const dev = normalizeDeviceId(deviceId);
  const uid = userId !== null && userId !== undefined && userId !== '' ? normalizeDeviceId(userId) : null;

  if (!dev || !isValidIdentifier(dev)) {
    return { status: 400, body: { success: false, error: 'invalid_device_id', message: 'deviceId must be 4-128 characters (letters, digits, _ . : @ -)' } };
  }
  if (uid && !isValidIdentifier(uid)) {
    return { status: 400, body: { success: false, error: 'invalid_user_id', message: 'Invalid userId format' } };
  }
  if (settings.maintenance?.mode) {
    return { status: 503, body: { success: false, error: 'maintenance', message: settings.messages?.maintenance || 'Service under maintenance' } };
  }
  if (settings.maintenance?.key_generation_enabled === false) {
    return { status: 503, body: { success: false, error: 'generation_disabled', message: settings.messages?.maintenance || 'Key generation is disabled' } };
  }

  const block = await isBlacklisted({ deviceId: dev, userId: uid, ip });
  if (block) {
    await logSecurity({
      event_type: `blocked_${block.type}`,
      severity: 'warning',
      actor,
      ip,
      device_id: dev,
      message: `Blocked ${block.type} attempted to start key generation`,
      details: { block_type: block.type, reason: block.reason || null },
    });
    return { status: 403, body: { success: false, error: `blocked_${block.type}`, message: settings.messages?.blocked || 'Identifier is blocked' } };
  }

  const active = await findActiveKey(dev);
  if (active) {
    return {
      status: 409,
      body: {
        success: false,
        error: 'active_key_exists',
        message: 'This device already has an active key. It becomes available again after expiry or revocation.',
        key: {
          key_prefix: active.key_prefix,
          expires_at: iso(active.expires_at),
          expires_in_seconds: active.expires_at ? Math.max(0, Math.floor((epochMs(active.expires_at) - Date.now()) / 1000)) : null,
          lifetime: active.expires_at === null,
        },
      },
    };
  }

  await query(
    `UPDATE checkpoint_sessions SET status = 'expired', fail_reason = COALESCE(fail_reason, 'session_expired')
     WHERE device_id = $1 AND status = 'in_progress' AND expires_at <= NOW()`,
    [dev],
  );
  await query(
    `UPDATE checkpoint_sessions SET status = 'expired', fail_reason = 'superseded'
     WHERE device_id = $1 AND status = 'in_progress'`,
    [dev],
  );

  const stages = getStages(settings);
  const ttlMin = Math.max(5, Math.min(240, Math.round(Number(settings.checkpoints?.session_ttl_minutes) || 30)));
  const publicId = randomToken(12);
  const sessionToken = randomToken(32);
  const expiresAt = new Date(Date.now() + ttlMin * 60_000);

  const { rows } = await query(
    `INSERT INTO checkpoint_sessions (public_id, token_hash, device_id, user_id, ip_address, steps_snapshot, current_step, steps_completed, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, 0, 0, $7)
     RETURNING *`,
    [publicId, sha256(sessionToken), dev, uid, ip, JSON.stringify(stages), expiresAt],
  );
  let session = rows[0];

  for (const st of stages) {
    const isFirst = st.index === 0;
    await query(
      `INSERT INTO checkpoint_progress (session_id, step_index, step_key, step_type, status, duration_seconds, min_duration_seconds, started_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [session.id, st.index, st.key, st.type, isFirst ? 'in_progress' : 'pending', st.duration_seconds, st.min_duration_seconds, isFirst ? new Date() : null],
    );
  }

  await upsertDevice(dev, uid, ip);

  const firstStage = stages[0];
  if (firstStage.type === 'puzzle' && puzzleAvailable(settings)) {
    const challenge = await issuePuzzle(session, firstStage, settings);
    session = await one('UPDATE checkpoint_sessions SET challenge_uid = $2 WHERE id = $1 RETURNING *', [session.id, challenge.challenge_uid]);
  }

  await logSecurity({
    event_type: 'session_created',
    severity: 'info',
    actor,
    ip,
    device_id: dev,
    session_id: publicId,
    message: 'Checkpoint session started',
    details: { stages: stages.length, ttl_minutes: ttlMin },
  });

  const state = await buildSessionState(session, settings);
  return { status: 201, body: { success: true, session_token: sessionToken, ...state } };
}

export async function authorizeSession({ publicId, sessionToken, ip = null, actor = 'public', endpoint = 'state' }) {
  const session = await getSessionByPublicId(publicId);
  if (!session) {
    await logSecurity({
      event_type: 'invalid_session',
      severity: 'warning',
      actor,
      ip,
      session_id: String(publicId || '').slice(0, 80),
      message: 'Attempt to access an unknown checkpoint session',
      details: { endpoint },
    });
    return { error: { status: 404, body: { success: false, error: 'session_not_found', message: 'Session not found' } } };
  }
  if (typeof sessionToken !== 'string' || !sessionToken || !safeEqual(sha256(sessionToken), session.token_hash)) {
    await logSecurity({
      event_type: 'invalid_session',
      severity: 'warning',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: 'Invalid or missing session token',
      details: { endpoint, has_token: Boolean(sessionToken) },
    });
    return { error: { status: 401, body: { success: false, error: 'invalid_session_token', message: 'Invalid session token' } } };
  }
  if (session.status === 'in_progress' && epochMs(session.expires_at) <= Date.now()) {
    const updated = await one(
      `UPDATE checkpoint_sessions SET status = 'expired', fail_reason = COALESCE(fail_reason, 'session_expired')
       WHERE id = $1 AND status = 'in_progress' RETURNING *`,
      [session.id],
    );
    if (updated) {
      await invalidateTokens(session.id, 'session_expired');
      await logSecurity({
        event_type: 'session_expired',
        severity: 'info',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'Checkpoint session expired',
      });
      return {
        error: {
          status: 410,
          body: { success: false, error: 'session_expired', message: 'Checkpoint session expired. Please start again.', session_id: session.public_id, status: 'expired' },
        },
      };
    }
  }
  return { session };
}

export async function getSessionState({ publicId, sessionToken, ip = null, actor = 'public' }) {
  const auth = await authorizeSession({ publicId, sessionToken, ip, actor, endpoint: 'get_state' });
  if (auth.error) return auth.error;
  const settings = await getSettings();
  const state = await buildSessionState(auth.session, settings);
  return { status: 200, body: { success: true, ...state } };
}

async function failSession(session, reason, { actor = 'public', ip = null, message = null, severity = 'high' } = {}) {
  await query(
    `UPDATE checkpoint_sessions SET status = 'failed', failed_at = NOW(), fail_reason = $2 WHERE id = $1 AND status = 'in_progress'`,
    [session.id, reason],
  );
  await invalidateTokens(session.id, reason);
  await logSecurity({
    event_type: reason === 'token_reuse' ? 'token_reuse' : 'session_failed',
    severity,
    actor,
    ip,
    device_id: session.device_id,
    session_id: session.public_id,
    message: message || `Checkpoint session failed: ${reason}`,
    details: { reason },
  });
}

export async function completeStage({ publicId, sessionToken, body = {}, ip = null, actor = 'public' }) {
  const settings = await getSettings();
  const now = Date.now();
  const auth = await authorizeSession({ publicId, sessionToken, ip, actor, endpoint: 'complete_stage' });
  if (auth.error) return auth.error;
  let session = auth.session;

  if (session.status === 'completed') {
    await logSecurity({
      event_type: 'token_reuse',
      severity: 'warning',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: 'Step completion attempted on an already completed session',
      details: { stage: session.current_step, supplied_token: Boolean(body.token) },
    });
    return { status: 409, body: { success: false, error: 'already_completed', message: 'This session is already completed.' } };
  }
  if (session.status === 'failed') {
    await logSecurity({
      event_type: 'bypass_attempt',
      severity: 'warning',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: 'Step completion attempted on a failed session',
      details: { fail_reason: session.fail_reason, stage: session.current_step },
    });
    return { status: 403, body: { success: false, error: 'session_failed', message: 'This session was invalidated.', fail_reason: session.fail_reason } };
  }
  if (session.status === 'expired') {
    await logSecurity({
      event_type: 'bypass_attempt',
      severity: 'warning',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: 'Step completion attempted on an expired session',
      details: { stage: session.current_step },
    });
    return { status: 410, body: { success: false, error: 'session_expired', message: 'Checkpoint session expired. Please start again.' } };
  }

  const stages = Array.isArray(session.steps_snapshot) ? session.steps_snapshot : [];
  const stageIndex = session.current_step;
  const stage = stages[stageIndex];
  const progressRows = await getProgressRows(session.id);
  const prog = progressRows.find((p) => p.step_index === stageIndex);
  if (!stage || !prog || prog.status !== 'in_progress') {
    await logSecurity({
      event_type: 'bypass_attempt',
      severity: 'high',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: 'Step completion requested in an invalid stage state',
      details: { stage: stageIndex, progress_status: prog?.status || null },
    });
    return { status: 409, body: { success: false, error: 'invalid_stage_state', message: 'No active step to complete.' } };
  }

  // ---- One-time token validation (stages after the first) ----
  let tokenRow = null;
  if (stageIndex > 0) {
    const stageToken = typeof body.token === 'string' ? body.token.trim() : '';
    if (!stageToken) {
      await logSecurity({
        event_type: 'bypass_attempt',
        severity: 'high',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'Step completion attempted without the one-time token',
        details: { stage: stageIndex, stage_key: stage.key },
      });
      return { status: 403, body: { success: false, error: 'missing_stage_token', message: 'A one-time token from the previous step is required.' } };
    }
    tokenRow = await one('SELECT * FROM verification_tokens WHERE token_hash = $1', [sha256(stageToken)]);
    if (!tokenRow) {
      await logSecurity({
        event_type: 'bypass_attempt',
        severity: 'high',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'Invalid one-time token presented',
        details: { stage: stageIndex, stage_key: stage.key },
      });
      return { status: 403, body: { success: false, error: 'invalid_stage_token', message: 'Invalid one-time token.' } };
    }
    if (tokenRow.session_id !== session.id || tokenRow.step_index !== stageIndex) {
      await logSecurity({
        event_type: 'bypass_attempt',
        severity: 'high',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'One-time token does not match this stage',
        details: { stage: stageIndex, token_stage: tokenRow.step_index, token_session_match: tokenRow.session_id === session.id },
      });
      return { status: 403, body: { success: false, error: 'invalid_stage_token', message: 'Invalid one-time token.' } };
    }
    if (tokenRow.used_at) {
      await failSession(session, 'token_reuse', {
        actor,
        ip,
        message: 'One-time token reuse detected. Session invalidated.',
        severity: 'critical',
      });
      return { status: 409, body: { success: false, error: 'token_reuse', message: 'This one-time token was already used. Session invalidated.' } };
    }
    if (tokenRow.invalidated) {
      await logSecurity({
        event_type: 'bypass_attempt',
        severity: 'high',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'Invalidated one-time token presented',
        details: { stage: stageIndex, reason: tokenRow.invalidated_reason },
      });
      return { status: 403, body: { success: false, error: 'token_invalidated', message: 'This one-time token is no longer valid.' } };
    }
    if (epochMs(tokenRow.expires_at) <= now) {
      await logSecurity({
        event_type: 'bypass_attempt',
        severity: 'warning',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'Expired one-time token presented',
        details: { stage: stageIndex },
      });
      return { status: 403, body: { success: false, error: 'token_expired', message: 'This one-time token has expired.' } };
    }
  }

  // ---- Server-side timing (never trusts client timers) ----
  const startedMs = epochMs(prog.started_at) ?? now;
  const elapsed = Math.floor((now - startedMs) / 1000);
  if (elapsed < prog.min_duration_seconds) {
    await logSecurity({
      event_type: 'too_early',
      severity: 'warning',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: 'Step completion attempted before the minimum duration',
      details: { stage: stageIndex, elapsed_seconds: elapsed, required_seconds: prog.min_duration_seconds },
    });
    return {
      status: 425,
      body: {
        success: false,
        error: 'too_early',
        message: 'The minimum step duration has not been reached yet.',
        remaining_seconds: prog.min_duration_seconds - elapsed,
        elapsed_seconds: elapsed,
        required_seconds: prog.min_duration_seconds,
      },
    };
  }

  // ---- Turnstile server-side verification ----
  if (stageRequiresTurnstile(stage, settings)) {
    const tv = await verifyTurnstile(body.turnstile_token, ip);
    if (!tv.ok) {
      await logSecurity({
        event_type: 'turnstile_failed',
        severity: 'warning',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: 'Human verification failed',
        details: { stage: stageIndex, error: tv.error },
      });
      return { status: 400, body: { success: false, error: 'turnstile_failed', message: 'Human verification failed. Please complete the challenge again.', detail: tv.error } };
    }
  }

  // ---- Puzzle validation ----
  let challenge = null;
  if (stage.type === 'puzzle') {
    challenge = await getChallengeByUid(session.challenge_uid);
    if (challenge && challenge.step_index !== stageIndex) challenge = null;
  }
  if (challenge) {
    const rawAnswer = body.answer;
    if (rawAnswer === undefined || rawAnswer === null || String(rawAnswer).trim() === '') {
      return { status: 400, body: { success: false, error: 'answer_required', message: 'An answer is required for this puzzle.' } };
    }
    const attempts = challenge.attempts + 1;
    const correct = verifyAnswer(challenge, rawAnswer);
    if (!correct) {
      await query('UPDATE puzzle_challenges SET attempts = $1 WHERE id = $2', [attempts, challenge.id]);
      await query(
        `UPDATE checkpoint_progress SET attempts = $1, metadata = metadata || $2::jsonb WHERE id = $3`,
        [attempts, JSON.stringify({ last_wrong_at: new Date().toISOString() }), prog.id],
      );
      const remaining = challenge.max_attempts - attempts;
      await logSecurity({
        event_type: remaining <= 0 ? 'puzzle_attempts_exceeded' : 'puzzle_wrong_answer',
        severity: remaining <= 0 ? 'high' : 'info',
        actor,
        ip,
        device_id: session.device_id,
        session_id: session.public_id,
        message: remaining <= 0 ? 'Puzzle attempts exhausted; session invalidated' : 'Wrong puzzle answer submitted',
        details: { stage: stageIndex, puzzle_type: challenge.type, attempts, remaining_attempts: Math.max(0, remaining) },
      });
      if (remaining <= 0) {
        await failSession(session, 'puzzle_attempts_exceeded', { actor, ip, message: 'Puzzle attempts exhausted. Session invalidated.' });
        return {
          status: 403,
          body: { success: false, error: 'attempts_exceeded', message: 'Too many wrong answers. Session invalidated.', attempts, remaining_attempts: 0 },
        };
      }
      return {
        status: 400,
        body: { success: false, error: 'wrong_answer', message: 'Incorrect answer. Try again.', attempts, remaining_attempts: remaining },
      };
    }
  }

  // ---- Pre-issuance re-validation for the final stage ----
  const isFinal = stageIndex === stages.length - 1;
  if (isFinal) {
    const block = await isBlacklisted({ deviceId: session.device_id, userId: session.user_id, ip });
    if (block) {
      await failSession(session, `blocked_${block.type}`, {
        actor,
        ip,
        message: `Key issuance blocked: ${block.type} is blacklisted`,
      });
      return { status: 403, body: { success: false, error: `blocked_${block.type}`, message: settings.messages?.blocked || 'Identifier is blocked' } };
    }
    if (settings.maintenance?.mode || settings.maintenance?.key_generation_enabled === false) {
      return { status: 503, body: { success: false, error: 'maintenance', message: settings.messages?.maintenance || 'Key generation is under maintenance.' } };
    }
    const active = await findActiveKey(session.device_id);
    if (active) {
      await failSession(session, 'active_key_exists', {
        actor,
        ip,
        message: 'Key issuance aborted: device already has an active key',
        severity: 'warning',
      });
      return {
        status: 409,
        body: {
          success: false,
          error: 'active_key_exists',
          message: 'This device already has an active key.',
          key: {
            key_prefix: active.key_prefix,
            expires_at: iso(active.expires_at),
            expires_in_seconds: active.expires_at ? Math.max(0, Math.floor((epochMs(active.expires_at) - Date.now()) / 1000)) : null,
            lifetime: active.expires_at === null,
          },
        },
      };
    }
  }

  // ---- Consume the one-time token atomically ----
  if (tokenRow) {
    const consumed = await query(
      `UPDATE verification_tokens SET used_at = NOW(), used_ip = $1
       WHERE id = $2 AND used_at IS NULL AND invalidated = FALSE RETURNING id`,
      [ip, tokenRow.id],
    );
    if (consumed.rowCount === 0) {
      await failSession(session, 'token_reuse', {
        actor,
        ip,
        message: 'Concurrent reuse of a one-time token detected. Session invalidated.',
        severity: 'critical',
      });
      return { status: 409, body: { success: false, error: 'token_reuse', message: 'This one-time token was already used. Session invalidated.' } };
    }
  }

  // ---- Mark the stage complete ----
  const completed = await query(
    `UPDATE checkpoint_progress SET status = 'completed', completed_at = NOW(), metadata = metadata || $1::jsonb
     WHERE id = $2 AND status = 'in_progress' RETURNING *`,
    [JSON.stringify({ completed_ip: ip }), prog.id],
  );
  if (completed.rowCount === 0) {
    return { status: 409, body: { success: false, error: 'stage_already_completed', message: 'This step was already completed.' } };
  }
  if (challenge) {
    await query('UPDATE puzzle_challenges SET attempts = attempts + 1, solved = TRUE, solved_at = NOW() WHERE id = $1', [challenge.id]);
  }

  if (!isFinal) {
    const nextIndex = stageIndex + 1;
    const nextStage = stages[nextIndex];
    await query(
      `UPDATE checkpoint_progress SET status = 'in_progress', started_at = NOW() WHERE session_id = $1 AND step_index = $2 AND status = 'pending'`,
      [session.id, nextIndex],
    );
    const plainToken = randomToken(32);
    await query(
      `INSERT INTO verification_tokens (token_hash, session_id, step_index, purpose, expires_at)
       VALUES ($1, $2, $3, 'step_completion', $4)`,
      [sha256(plainToken), session.id, nextIndex, session.expires_at],
    );
    let challengeUid = null;
    if (nextStage.type === 'puzzle' && puzzleAvailable(settings)) {
      const ch = await issuePuzzle(session, nextStage, settings);
      challengeUid = ch.challenge_uid;
    }
    const updated = await one(
      `UPDATE checkpoint_sessions SET current_step = $2, steps_completed = steps_completed + 1, last_activity_at = NOW(), challenge_uid = $3
       WHERE id = $1 AND status = 'in_progress' RETURNING *`,
      [session.id, nextIndex, challengeUid],
    );
    await logSecurity({
      event_type: 'step_completed',
      severity: 'info',
      actor,
      ip,
      device_id: session.device_id,
      session_id: session.public_id,
      message: `Step ${stageIndex + 1} completed`,
      details: { stage: stageIndex, stage_key: stage.key, elapsed_seconds: elapsed, puzzle_type: challenge?.type || null },
    });
    if (!updated) {
      return { status: 409, body: { success: false, error: 'session_changed', message: 'Session state changed. Please refresh.' } };
    }
    const state = await buildSessionState(updated, settings);
    return { status: 200, body: { success: true, completed_stage: stageIndex, next_token: plainToken, ...state } };
  }

  // ---- Final stage: issue the key atomically ----
  const finished = await one(
    `UPDATE checkpoint_sessions SET status = 'completed', completed_at = NOW(), steps_completed = steps_completed + 1, last_activity_at = NOW()
     WHERE id = $1 AND status = 'in_progress' AND current_step = $2 RETURNING *`,
    [session.id, stageIndex],
  );
  if (!finished) {
    return { status: 409, body: { success: false, error: 'already_completed', message: 'This session is already completed.' } };
  }
  const durationHours = Number(settings.keys?.default_duration_hours) || 24;
  const { plainKey, record } = await createKeyRecord({
    deviceId: session.device_id,
    userId: session.user_id,
    keyType: 'standard',
    durationHours,
    ip,
    source: 'checkpoint',
    sessionId: session.id,
  });
  const updatedSession = await one(
    `UPDATE checkpoint_sessions SET key_id = $2, key_prefix = $3, key_expires_at = $4 WHERE id = $1 RETURNING *`,
    [session.id, record.id, record.key_prefix, record.expires_at],
  );
  await invalidateTokens(session.id, 'session_completed');
  await logSecurity({
    event_type: 'key_issued',
    severity: 'info',
    actor,
    ip,
    device_id: session.device_id,
    session_id: session.public_id,
    message: 'Key issued after all checkpoints were completed',
    details: { key_id: record.id, key_prefix: record.key_prefix, key_type: record.key_type, expires_at: iso(record.expires_at), session_seconds: Math.max(0, Math.floor((Date.now() - (epochMs(session.created_at) ?? Date.now())) / 1000)) },
  });
  const state = await buildSessionState(updatedSession, settings);
  return {
    status: 201,
    body: {
      success: true,
      completed_stage: stageIndex,
      key: plainKey,
      key_prefix: record.key_prefix,
      expiresAt: iso(record.expires_at),
      key_expires_at: iso(record.expires_at),
      key_type: record.key_type,
      lifetime: record.expires_at === null,
      message: 'Key generated successfully',
      ...state,
    },
  };
}

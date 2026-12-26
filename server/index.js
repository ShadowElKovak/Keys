import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { once } from 'node:events';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { config } from './config.js';
import { closeDb, dbDriver, initDb, one, query } from './db.js';
import { createRateLimiter, hashPassword, randomToken } from './security.js';
import { createPublicRouter } from './routes/public.js';
import { createAdminRouter, applyRateLimits } from './routes/admin.js';
import { getSettings, seedSettings } from './settings.js';
import { logSecurity } from './audit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(rootDir, 'dist');

export function buildLimiters() {
  const rl = config.rateLimits;
  const mk = (opts) => createRateLimiter({ ...opts, message: 'Too many requests. Please slow down.' });
  return {
    global: mk(rl.global),
    verify: mk(rl.verify),
    status: mk(rl.status),
    session: mk(rl.session),
    ads: mk(rl.ads),
    adminLogin: mk(rl.adminLogin),
    adminApi: mk(rl.adminApi),
    appVerify: mk(rl.appVerify),
  };
}

export async function bootstrapAdmin() {
  const existing = await one('SELECT COUNT(*)::int AS count FROM admin_accounts');
  if (existing && Number(existing.count) > 0) return { created: false };

  let password = config.adminInitialPassword;
  let generated = false;
  if (!password || password.length < 8) {
    password = randomToken(18);
    generated = true;
  }
  const hash = await hashPassword(password);
  await query(
    `INSERT INTO admin_accounts (username, password_hash, password_algo, bootstrap_generated)
     VALUES ($1, $2, 'argon2id', $3)
     ON CONFLICT (username) DO NOTHING`,
    [config.adminUsername, hash, generated],
  );
  await logSecurity({
    event_type: 'admin_bootstrapped',
    severity: 'info',
    actor: 'system',
    message: 'Initial administrator account created',
    details: { username: config.adminUsername, generated_password: generated },
  });
  if (generated) {
    // Printed once at first boot so the owner can sign in; never stored in plaintext.
    console.log(`[kovak] ADMIN_INITIAL_PASSWORD not configured. Generated one-time admin password for "${config.adminUsername}": ${password}`);
    console.log('[kovak] Set ADMIN_INITIAL_PASSWORD in Settings → Environment variables and change the password in the admin panel.');
  }
  return { created: true, generated };
}

export function createApp({ limiters = buildLimiters() } = {}) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; base-uri 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; " +
        "script-src 'self' 'unsafe-inline' https://challenges.cloudflare.com https://pagead2.googlesyndication.com https://adservice.google.com; " +
        "connect-src 'self' https://challenges.cloudflare.com; font-src 'self' data:; " +
        "frame-src https://challenges.cloudflare.com https://googleads.g.doubleclick.net https://tpc.googlesyndication.com; " +
        "frame-ancestors 'none'; object-src 'none'",
    );
    if (req.path.startsWith('/api')) res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.use('/api', limiters.global.middleware);
  app.use(express.json({ limit: '32kb' }));

  app.use('/api', createPublicRouter({ limiters }));
  app.use('/api/admin', createAdminRouter({ limiters }));

  app.use('/api', (req, res) => {
    res.status(404).json({ success: false, error: 'not_found', message: 'Endpoint not found.' });
  });

  if (fs.existsSync(distDir)) {
    app.use(
      express.static(distDir, {
        index: false,
        maxAge: '1h',
        setHeaders(res, filePath) {
          if (filePath.endsWith('index.html')) res.setHeader('Cache-Control', 'no-cache');
        },
      }),
    );
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') return next();
      return res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    app.use((req, res) => {
      res
        .status(200)
        .type('text/plain; charset=utf-8')
        .send('Kovak Key System — frontend not built. Run "npm run build". API available at /api.');
    });
  }

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err?.type === 'entity.parse.failed' || err instanceof SyntaxError) {
      return res.status(400).json({ success: false, error: 'invalid_json', message: 'Invalid JSON body.' });
    }
    if (err?.type === 'entity.too.large') {
      return res.status(413).json({ success: false, error: 'payload_too_large', message: 'Request body too large.' });
    }
    if (err?.status && err.status >= 400 && err.status < 500) {
      return res.status(err.status).json({ success: false, error: err.error || 'bad_request', message: err.message });
    }
    console.error('[error]', err);
    return res.status(500).json({ success: false, error: 'internal_error', message: 'Internal server error.' });
  });

  app.locals.limiters = limiters;
  return app;
}

export async function start({ port = config.port } = {}) {
  await initDb();
  await seedSettings();
  await bootstrapAdmin();
  const settings = await getSettings(true);
  const limiters = buildLimiters();
  applyRateLimits(limiters, settings.api?.rate_limits);
  const app = createApp({ limiters });
  const server = app.listen(port, config.host);
  await once(server, 'listening');
  const address = server.address();
  return { server, app, port: typeof address === 'object' && address ? address.port : port };
}

export async function stop({ server } = {}) {
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDb();
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectRun) {
  start()
    .then(({ port }) => {
      console.log(`[kovak] Kovak Key System listening on http://${config.host}:${port} (db: ${dbDriver()})`);
    })
    .catch((err) => {
      console.error('[kovak] failed to start:', err);
      process.exit(1);
    });

  let shuttingDown = false;
  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[kovak] received ${signal}, shutting down...`);
    try {
      await closeDb();
    } catch {
      /* ignore */
    }
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

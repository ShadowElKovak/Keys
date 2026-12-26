import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { once } from 'node:events';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { config } from './config.js';
import { closeDatabase, dbDriver, dbQuery, initDatabase } from './db.js';
import { createRateLimiter } from './security.js';
import { publicRouter } from './routes/public.js';
import { adminRouter } from './routes/admin.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(rootDir, 'dist');

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; base-uri 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
        "script-src 'self'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; object-src 'none'",
    );
    if (req.path.startsWith('/api')) res.setHeader('Cache-Control', 'no-store');
    next();
  });

  const globalLimiter = createRateLimiter({
    ...config.rateLimits.global,
    message: 'Limite de requisições excedido. Aguarde antes de tentar novamente.',
  });
  app.use('/api', globalLimiter);
  app.use(express.json({ limit: '32kb' }));

  app.get('/api/health', async (req, res) => {
    try {
      await dbQuery('SELECT 1');
      return res.json({
        status: true,
        service: 'Kovak Key System',
        database: dbDriver(),
        time: new Date().toISOString(),
      });
    } catch (err) {
      return res.status(503).json({
        status: false,
        service: 'Kovak Key System',
        database: 'unavailable',
        message: 'Banco de dados indisponível.',
      });
    }
  });

  app.use('/api', publicRouter());
  app.use('/api/admin', adminRouter());

  app.use('/api', (req, res) => {
    res.status(404).json({ status: false, reason: 'not_found', message: 'Endpoint não encontrado.' });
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
        .send('Kovak Key System — frontend não compilado. Rode "npm run build". API disponível em /api.');
    });
  }

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err?.type === 'entity.parse.failed' || err instanceof SyntaxError) {
      return res.status(400).json({ status: false, reason: 'invalid_json', message: 'Corpo JSON inválido.' });
    }
    if (err?.type === 'entity.too.large') {
      return res.status(413).json({ status: false, reason: 'payload_too_large', message: 'Corpo da requisição muito grande.' });
    }
    console.error('[error]', err);
    return res.status(500).json({
      status: false,
      reason: 'internal_error',
      message: 'Erro interno do servidor.',
    });
  });

  return app;
}

export async function start({ port = config.port } = {}) {
  await initDatabase();
  const app = createApp();
  const server = app.listen(port, config.host);
  await once(server, 'listening');
  const address = server.address();
  return { server, app, port: typeof address === 'object' && address ? address.port : port };
}

export async function stop({ server } = {}) {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await closeDatabase();
}

const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectRun) {
  start()
    .then(({ port }) => {
      console.log(`[kovak] Kovak Key System ouvindo em http://${config.host}:${port}`);
    })
    .catch((err) => {
      console.error('[kovak] falha ao iniciar:', err);
      process.exit(1);
    });

  let shuttingDown = false;
  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[kovak] recebido ${signal}, encerrando...`);
    try {
      await closeDatabase();
    } catch {
      // ignora
    }
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

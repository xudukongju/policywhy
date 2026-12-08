import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  VERSION,
  auditWorkspace,
  serializeAuditForApi,
  evaluateWhy,
  dryRunHook,
  generateHtmlReport
} from './index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = fs.realpathSync(path.join(__dirname, 'ui'));

const MAX_POST_BODY_BYTES = 256 * 1024; // 256KB strict POST JSON limit

const STATIC_MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8'
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/**
 * Constant-time token comparison using crypto.timingSafeEqual.
 * @param {string} provided
 * @param {string} expected
 * @returns {boolean}
 */
function verifyTokenConstantTime(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string') return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Enforce strict loopback Host, Origin, and Sec-Fetch-Site headers on every request
 * to prevent DNS rebinding and cross-site request attacks.
 * @param {http.IncomingMessage} req
 * @param {number} actualPort
 */
function assertLoopbackHeaders(req, actualPort) {
  const host = String(req.headers.host || '').trim().toLowerCase();
  const allowedHosts = new Set([
    `127.0.0.1:${actualPort}`,
    `localhost:${actualPort}`,
    `[::1]:${actualPort}`
  ]);
  if (!host || !allowedHosts.has(host)) {
    throw new HttpError(403, 'Forbidden: invalid Host header.');
  }

  const origin = req.headers.origin;
  if (origin !== undefined) {
    const normOrigin = String(origin).trim().toLowerCase();
    const allowedOrigins = new Set([
      `http://127.0.0.1:${actualPort}`,
      `http://localhost:${actualPort}`,
      `http://[::1]:${actualPort}`
    ]);
    if (!allowedOrigins.has(normOrigin)) {
      throw new HttpError(403, 'Forbidden: invalid Origin header.');
    }
  }

  const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (secFetchSite === 'cross-site') {
    throw new HttpError(403, 'Forbidden: cross-site requests are blocked.');
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY'
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_POST_BODY_BYTES) {
      throw new HttpError(413, 'Request payload too large (max 256KB).');
    }
    chunks.push(chunk);
  }
  if (chunks.length === 0) return {};
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpError(400, 'JSON request body must be an object.');
    }
    return parsed;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'Malformed JSON request body.');
  }
}

/**
 * Create the local 127.0.0.1 HTTP server for policywhy with defense-in-depth security.
 *
 * @param {{
 *   projectDir?: string,
 *   homeDir?: string,
 *   includeUser?: boolean,
 *   claudeConfigDir?: string,
 *   claudeSettings?: string,
 *   managedDir?: string,
 *   managedSettingsPath?: string,
 *   codexHome?: string,
 *   cursorHome?: string,
 *   demo?: boolean,
 *   sessionToken?: string
 * }} [options]
 */
export function createAppServer(options = {}) {
  const projectDir = path.resolve(options.projectDir || process.cwd());
  const sessionToken = options.sessionToken || crypto.randomBytes(24).toString('hex');

  const auditOptions = {
    homeDir: options.homeDir,
    includeUser: options.includeUser,
    claudeConfigDir: options.claudeConfigDir,
    claudeSettings: options.claudeSettings,
    managedDir: options.managedDir,
    managedSettingsPath: options.managedSettingsPath,
    codexHome: options.codexHome,
    cursorHome: options.cursorHome,
    demo: Boolean(options.demo)
  };

  // Server-side registry mapping hookId -> authentic loaded hook record.
  // Refreshed whenever audit runs; POST /api/hook-test ONLY executes commands from this registry.
  const hookRegistry = new Map();

  function runFreshAudit() {
    const result = auditWorkspace(projectDir, auditOptions);
    hookRegistry.clear();
    for (const h of result.hooks) {
      hookRegistry.set(h.hookId, h);
    }
    return result;
  }

  // Prime hook registry on startup so immediate POST /api/hook-test calls work
  runFreshAudit();

  const server = http.createServer(async (req, res) => {
    try {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : 0;
      if (actualPort > 0) {
        assertLoopbackHeaders(req, actualPort);
      }

      const url = new URL(req.url || '/', `http://127.0.0.1:${actualPort || 4319}`);
      const pathname = url.pathname;
      const method = (req.method || 'GET').toUpperCase();

      // --- API Routes ---
      if (pathname.startsWith('/api/')) {
        const providedToken = req.headers['x-policywhy-token'];
        if (!verifyTokenConstantTime(String(providedToken || ''), sessionToken)) {
          throw new HttpError(403, 'Forbidden: missing or invalid X-PolicyWhy-Token.');
        }

        const isJsonBodyRoute = method === 'POST' && (pathname === '/api/why' || pathname === '/api/hook-test');
        const hasRequestBody = Number(req.headers['content-length'] || 0) > 0 || Boolean(req.headers['transfer-encoding']);
        if ((method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') && (isJsonBodyRoute || hasRequestBody)) {
          const contentType = String(req.headers['content-type'] || '').trim().toLowerCase();
          if (!contentType.startsWith('application/json')) {
            throw new HttpError(403, 'Forbidden: Content-Type must be application/json.');
          }
        }

        if (pathname === '/api/health' && method === 'GET') {
          return sendJson(res, 200, {
            ok: true,
            service: 'policywhy',
            version: VERSION,
            demo: Boolean(options.demo)
          });
        }

        if (pathname === '/api/audit' && method === 'GET') {
          const audit = runFreshAudit();
          return sendJson(res, 200, serializeAuditForApi(audit));
        }

        if (pathname === '/api/why' && method === 'POST') {
          const body = await readJsonBody(req);
          if (typeof body.action !== 'string' || !body.action.trim()) {
            throw new HttpError(400, 'Missing or invalid "action" string.');
          }
          const agent = body.agent === undefined ? 'all' : String(body.agent).trim().toLowerCase();
          if (!['all', 'claude', 'codex', 'cursor'].includes(agent)) {
            throw new HttpError(400, 'Invalid "agent": must be "all", "claude", "codex", or "cursor".');
          }
          const audit = runFreshAudit();
          const result = evaluateWhy(body.action.trim(), audit.policies, { agent });
          return sendJson(res, 200, result);
        }

        if (pathname === '/api/hook-test' && method === 'POST') {
          const body = await readJsonBody(req);
          if ('command' in body) {
            throw new HttpError(403, 'Forbidden: client-supplied "command" is strictly rejected; pass a registered hookId.');
          }
          if (typeof body.hookId !== 'string' || !body.hookId.trim()) {
            throw new HttpError(400, 'Missing or invalid "hookId" string.');
          }
          if (body.payload !== undefined && (typeof body.payload !== 'object' || body.payload === null || Array.isArray(body.payload))) {
            throw new HttpError(400, 'Invalid "payload": must be a JSON object.');
          }
          const timeoutMs = body.timeoutMs !== undefined ? Number(body.timeoutMs) : undefined;
          if (timeoutMs !== undefined && (!Number.isFinite(timeoutMs) || timeoutMs <= 0)) {
            throw new HttpError(400, 'Invalid "timeoutMs": must be a positive number.');
          }

          const hookId = body.hookId.trim();
          // Ensure registry reflects current files before lookup
          if (!hookRegistry.has(hookId)) {
            runFreshAudit();
          }
          const hookRecord = hookRegistry.get(hookId);
          if (!hookRecord) {
            throw new HttpError(404, `Unknown hookId "${hookId}".`);
          }

          const dryRunResult = await dryRunHook(hookRecord, {
            cwd: projectDir,
            payload: body.payload || null,
            timeoutMs
          });
          return sendJson(res, 200, dryRunResult);
        }

        if (pathname === '/api/report' && method === 'GET') {
          const audit = runFreshAudit();
          const report = generateHtmlReport(audit, {
            homeDir: audit.workspace.homeDir,
            projectDir: audit.workspace.projectDir
          });
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Disposition': 'attachment; filename="policywhy-report.html"',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY'
          });
          return res.end(report.html);
        }

        return sendJson(res, 404, { error: 'Not Found' });
      }

      // --- Static UI files (strictly bounded inside src/ui/) ---
      if (method !== 'GET' && method !== 'HEAD') {
        throw new HttpError(405, 'Method Not Allowed');
      }

      const safeRel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      if (safeRel.includes('..') || safeRel.includes('\0')) {
        throw new HttpError(403, 'Forbidden');
      }
      const targetPath = path.resolve(UI_DIR, safeRel);
      if (!targetPath.startsWith(UI_DIR + path.sep)) {
        throw new HttpError(403, 'Forbidden');
      }

      if (fs.existsSync(targetPath) && fs.statSync(targetPath).isFile()) {
        const realTarget = fs.realpathSync(targetPath);
        if (!realTarget.startsWith(UI_DIR + path.sep)) {
          throw new HttpError(403, 'Forbidden');
        }
        const ext = path.extname(realTarget);
        if (safeRel === 'index.html') {
          const rawHtml = await fs.promises.readFile(realTarget, 'utf8');
          const tokenMeta = `  <meta name="policywhy-token" content="${sessionToken}" />\n</head>`;
          const injectedHtml = rawHtml.includes('</head>')
            ? rawHtml.replace('</head>', tokenMeta)
            : `${rawHtml}\n<meta name="policywhy-token" content="${sessionToken}" />`;
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY'
          });
          return res.end(method === 'HEAD' ? undefined : injectedHtml);
        }

        const data = await fs.promises.readFile(realTarget);
        res.writeHead(200, {
          'Content-Type': STATIC_MIME[ext] || 'application/octet-stream',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'X-Frame-Options': 'DENY'
        });
        return res.end(method === 'HEAD' ? undefined : data);
      }

      res.writeHead(404, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY'
      });
      res.end('Not Found');
    } catch (err) {
      if (err instanceof HttpError) {
        return sendJson(res, err.status, { error: err.message });
      }
      sendJson(res, 500, { error: 'Internal server error' });
    }
  });

  server.sessionToken = sessionToken;
  server.projectDir = projectDir;
  return server;
}

/**
 * Start the local 127.0.0.1 HTTP server (default port 4319, EADDRINUSE fallback to port 0).
 * Strictly binds to loopback 127.0.0.1 only.
 *
 * @param {object} [options]
 * @returns {Promise<{ server: http.Server, port: number, url: string, sessionToken: string, close: () => Promise<void> }>}
 */
export async function startServer(options = {}) {
  const requestedPort = options.port !== undefined ? Number(options.port) : 4319;
  const server = createAppServer(options);

  const tryListen = (port) => new Promise((resolve, reject) => {
    const onError = (err) => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.off('error', onError);
      const addr = server.address();
      resolve(typeof addr === 'object' && addr ? addr.port : port);
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, '127.0.0.1');
  });

  let boundPort;
  try {
    boundPort = await tryListen(requestedPort);
  } catch (err) {
    if (err && err.code === 'EADDRINUSE' && requestedPort !== 0) {
      boundPort = await tryListen(0);
    } else {
      throw err;
    }
  }

  return {
    server,
    port: boundPort,
    url: `http://127.0.0.1:${boundPort}`,
    sessionToken: server.sessionToken,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())))
  };
}

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startServer } from '../src/server.mjs';
import { createDemoWorkspace } from '../src/engine/demo.mjs';
import { generateHtmlReport } from '../src/engine/report.mjs';
import { VERSION, auditWorkspace } from '../src/index.mjs';
import { redactText } from '../src/utils/redact.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/policywhy.mjs');

function rawHttpRequest({ port, method = 'GET', path: reqPath = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8')
        });
      });
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

test('HTTP server security defense (Host, Origin, Sec-Fetch-Site, CSRF token, Content-Type scope, 256KB cap, validation order, hookId allowlist) & API endpoints', async () => {
  const demo = createDemoWorkspace();
  const started = await startServer({
    port: 0,
    projectDir: demo.projectDir,
    homeDir: demo.homeDir,
    managedDir: demo.managedDir,
    demo: true
  });

  try {
    const { port, sessionToken } = started;
    const validHost = `127.0.0.1:${port}`;

    // 1. Non-loopback Host header (DNS rebinding) -> 403
    const badHost = await rawHttpRequest({
      port,
      path: '/api/health',
      headers: { host: 'evil.example:4319', 'x-policywhy-token': sessionToken }
    });
    assert.equal(badHost.status, 403);

    // 2. Cross-site Origin -> 403
    const badOrigin = await rawHttpRequest({
      port,
      path: '/api/health',
      headers: { host: validHost, origin: 'https://evil.example', 'x-policywhy-token': sessionToken }
    });
    assert.equal(badOrigin.status, 403);

    // 3. Sec-Fetch-Site: cross-site -> 403
    const crossSite = await rawHttpRequest({
      port,
      path: '/api/health',
      headers: { host: validHost, 'sec-fetch-site': 'cross-site', 'x-policywhy-token': sessionToken }
    });
    assert.equal(crossSite.status, 403);

    // 4. Missing CSRF token -> 403
    const noToken = await rawHttpRequest({
      port,
      path: '/api/audit',
      headers: { host: validHost }
    });
    assert.equal(noToken.status, 403);

    // 5. Wrong CSRF token -> 403
    const wrongToken = await rawHttpRequest({
      port,
      path: '/api/audit',
      headers: { host: validHost, 'x-policywhy-token': 'deadbeef' }
    });
    assert.equal(wrongToken.status, 403);

    // 6. POST /api/why without application/json -> 403
    const badCT = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/why',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'text/plain' },
      body: JSON.stringify({ action: 'Write(.env)' })
    });
    assert.equal(badCT.status, 403);

    // 6b. Bodyless POST/DELETE to non-JSON route (/api/audit) -> 404 (not 403)
    const postAudit = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/audit',
      headers: { host: validHost, 'x-policywhy-token': sessionToken }
    });
    assert.equal(postAudit.status, 404);
    const delAudit = await rawHttpRequest({
      port,
      method: 'DELETE',
      path: '/api/audit',
      headers: { host: validHost, 'x-policywhy-token': sessionToken }
    });
    assert.equal(delAudit.status, 404);

    // 7. POST body > 256KB -> 413
    const oversized = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/why',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'a'.repeat(270 * 1024) })
    });
    assert.equal(oversized.status, 413);

    // 8. POST /api/hook-test with client-supplied command -> 403
    const injectCmd = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/hook-test',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'application/json' },
      body: JSON.stringify({ hookId: 'hk_fake', command: 'echo pwned' })
    });
    assert.equal(injectCmd.status, 403);

    // 8b. POST /api/hook-test validates timeoutMs BEFORE unknown hookId lookup -> 400
    const badTimeout = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/hook-test',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'application/json' },
      body: JSON.stringify({ hookId: 'hk_000000000000', timeoutMs: -5 })
    });
    assert.equal(badTimeout.status, 400);

    // 9. POST /api/hook-test with unknown hookId -> 404
    const unknownHook = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/hook-test',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'application/json' },
      body: JSON.stringify({ hookId: 'hk_000000000000' })
    });
    assert.equal(unknownHook.status, 404);

    // 10. GET / injects <meta name="policywhy-token"> + security headers
    const indexRes = await rawHttpRequest({ port, path: '/', headers: { host: validHost } });
    assert.equal(indexRes.status, 200);
    assert.ok(indexRes.body.includes(`<meta name="policywhy-token" content="${sessionToken}" />`));
    assert.equal(indexRes.headers['cache-control'], 'no-store');
    assert.equal(indexRes.headers['x-content-type-options'], 'nosniff');
    assert.equal(indexRes.headers['x-frame-options'], 'DENY');

    // 11. GET /api/audit
    const auditRes = await rawHttpRequest({
      port,
      path: '/api/audit',
      headers: { host: validHost, 'x-policywhy-token': sessionToken }
    });
    assert.equal(auditRes.status, 200);
    const auditJson = JSON.parse(auditRes.body);
    assert.equal(auditJson.version, VERSION);
    assert.equal(auditJson.matrix.length, 11);
    assert.ok(auditJson.traps.length >= 10);
    assert.ok(auditJson.hooks.length >= 3);

    // 12. POST /api/why — demo only has dead Write(.env), so Claude decision is 'default' & protected=false!
    const whyRes = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/why',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'Write(.env)' })
    });
    assert.equal(whyRes.status, 200);
    const whyJson = JSON.parse(whyRes.body);
    assert.equal(whyJson.agents.claude.decision, 'default');
    assert.equal(whyJson.agents.claude.protected, false);
    assert.ok(whyJson.agents.claude.skippedRules.some((r) => r.raw === 'Write(.env)' && r.reason === 'dead_path_rule'));
    assert.equal(whyJson.agents.codex.decision, 'allow');

    // 13. POST /api/hook-test with real registered hookId (guard-env.mjs -> exit 2 block)
    const guardHook = auditJson.hooks.find((h) => h.agent === 'claude' && h.command.includes('guard-env.mjs'));
    assert.ok(guardHook);
    const hookRes = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/api/hook-test',
      headers: { host: validHost, 'x-policywhy-token': sessionToken, 'content-type': 'application/json' },
      body: JSON.stringify({ hookId: guardHook.hookId })
    });
    assert.equal(hookRes.status, 200);
    const hookJson = JSON.parse(hookRes.body);
    assert.equal(hookJson.exitCode, 2);
    assert.equal(hookJson.outcome, 'block');
    assert.equal(hookJson.configuredTimeoutSec, 10);

    // 14. GET /api/report -> zero-<script> attachment with CSP meta
    const reportRes = await rawHttpRequest({
      port,
      path: '/api/report',
      headers: { host: validHost, 'x-policywhy-token': sessionToken }
    });
    assert.equal(reportRes.status, 200);
    assert.ok(String(reportRes.headers['content-disposition']).includes('policywhy-report.html'));
    assert.equal(/<script\b/i.test(reportRes.body), false, 'HTML report must contain zero <script> tags');
    assert.ok(reportRes.body.includes("default-src 'none'; style-src 'unsafe-inline'; img-src data:;"));
  } finally {
    await started.close();
    demo.cleanup();
  }
});

test('HTML report has zero <script>, strict CSP meta, escapes XSS, and redacts home paths (incl. case-insensitive Windows), project paths, and secrets/tokens', () => {
  // Windows path redaction (case-insensitive, preserving drive letter)
  assert.equal(redactText('c:\\users\\Alice\\repo\\.env'), 'c:\\Users\\<user>\\repo\\.env');
  assert.equal(redactText('D:/Users/Bob/secret.txt'), 'D:/Users/<user>/secret.txt');

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-report-'));
  try {
    const projectDir = path.join(root, 'secret-project');
    const homeDir = path.join(root, 'fake-home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Write(.env)'],
        allow: [
          'Bash(curl -H "Authorization: Bearer sk-ant-api03-secretvalue1234567890" https://x.test)',
          'Read(/Users/secretuser/ghp_123456789012345678901234567890/<script>alert(1)</script>)'
        ]
      }
    }, null, 2));

    const audit = auditWorkspace(projectDir, { homeDir, managedDir });
    const { html } = generateHtmlReport(audit, { homeDir, projectDir });

    assert.equal(/<script\b/i.test(html), false, 'Zero <script> tags allowed');
    assert.ok(html.includes('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:;" />'));
    assert.equal(html.includes('sk-ant-api03-secretvalue1234567890'), false, 'Anthropic key must be redacted');
    assert.equal(html.includes('ghp_123456789012345678901234567890'), false, 'GitHub token must be redacted');
    assert.equal(html.includes(projectDir), false, 'Absolute project path must be redacted');
    assert.equal(html.includes('/Users/secretuser'), false, 'Username home path must be redacted');
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'HTML tags must be escaped');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('CLI end-to-end: --demo (audit, scan alias, --cwd, why, hook-test preview & --run, report, --ci exit 1) with isolated temp fixture', () => {
  // 1. audit --demo --json AND scan --demo --json
  const auditOut = execFileSync(process.execPath, [BIN_PATH, 'audit', '--demo', '--json'], { encoding: 'utf8' });
  const auditJson = JSON.parse(auditOut);
  assert.ok(auditJson.summary.totalTraps >= 10);
  assert.ok(auditJson.traps.some((t) => t.id === 'CC-008'));

  const scanOut = execFileSync(process.execPath, [BIN_PATH, 'scan', '--demo', '--json'], { encoding: 'utf8' });
  const scanJson = JSON.parse(scanOut);
  assert.equal(scanJson.summary.totalTraps, auditJson.summary.totalTraps);

  // 2. audit --demo --ci --fail-on critical -> exit code 1
  let ciExitCode = 0;
  try {
    execFileSync(process.execPath, [BIN_PATH, 'audit', '--demo', '--ci', '--fail-on', 'critical'], { encoding: 'utf8' });
  } catch (err) {
    ciExitCode = err.status;
  }
  assert.equal(ciExitCode, 1);

  // 3. why "Write(.env)" --demo --json (dead rule -> default, protected=false, skippedRules has dead_path_rule)
  const whyOut = execFileSync(process.execPath, [BIN_PATH, 'why', 'Write(.env)', '--demo', '--json'], { encoding: 'utf8' });
  const whyJson = JSON.parse(whyOut);
  assert.equal(whyJson.agents.claude.decision, 'default');
  assert.equal(whyJson.agents.claude.protected, false);
  assert.ok(whyJson.agents.claude.skippedRules.some((r) => r.raw === 'Write(.env)' && r.reason === 'dead_path_rule'));

  // 4. hook-test --demo --json (preview only) & --run --json (executes)
  const previewOut = execFileSync(process.execPath, [BIN_PATH, 'hook-test', '--demo', '--json'], { encoding: 'utf8' });
  const previewJson = JSON.parse(previewOut);
  assert.equal(previewJson.mode, 'preview');
  assert.ok(previewJson.hooks.length >= 3);

  const runOut = execFileSync(process.execPath, [BIN_PATH, 'hook-test', '--demo', '--run', '--json'], { encoding: 'utf8' });
  const runJson = JSON.parse(runOut);
  assert.equal(runJson.mode, 'run');
  assert.ok(runJson.results.some((r) => r.exitCode === 2 && r.outcome === 'block'));
  assert.ok(runJson.results.some((r) => r.truncationWarning === true && r.exceededTruncationFields.includes('systemMessage')));

  // 5. report --demo --out <file>
  const tmpOut = path.join(os.tmpdir(), `policywhy-cli-report-${Date.now()}.html`);
  try {
    execFileSync(process.execPath, [BIN_PATH, 'report', '--demo', '--out', tmpOut], { encoding: 'utf8' });
    const html = fs.readFileSync(tmpOut, 'utf8');
    assert.equal(/<script\b/i.test(html), false);
    assert.ok(html.includes('Multi-Agent Permission &amp; Hook Audit'));
  } finally {
    if (fs.existsSync(tmpOut)) fs.unlinkSync(tmpOut);
  }

  // 6. Isolated temp fixture with --cwd and --no-user (machine-independent, zero hardcoded host paths)
  const tmpFixture = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-cli-cwd-'));
  try {
    fs.mkdirSync(path.join(tmpFixture, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(tmpFixture, '.claude', 'settings.json'), JSON.stringify({
      permissions: { deny: ['Edit(.env)'] }
    }, null, 2));
    const cwdOut = execFileSync(
      process.execPath,
      [BIN_PATH, 'scan', '--cwd', tmpFixture, '--no-user', '--json'],
      { encoding: 'utf8' }
    );
    const cwdJson = JSON.parse(cwdOut);
    assert.equal(cwdJson.version, VERSION);
    assert.equal(cwdJson.matrix.length, 11);
    const writeEnvProbe = cwdJson.matrix.find((r) => r.action === 'Write(.env)');
    assert.equal(writeEnvProbe.agents.claude.decision, 'deny');
    assert.equal(writeEnvProbe.agents.claude.protected, true);
  } finally {
    fs.rmSync(tmpFixture, { recursive: true, force: true });
  }
});

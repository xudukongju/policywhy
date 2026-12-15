import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditWorkspace,
  formatAuditMarkdown,
  formatHookSuiteMarkdown,
  escapeMarkdownCell,
  safeCodeSpan
} from '../src/index.mjs';
import { runGitHubAction } from '../src/action-runner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const BIN_PATH = path.resolve(REPO_ROOT, 'bin/policywhy.mjs');
const ACTION_RUNNER_PATH = path.resolve(REPO_ROOT, 'src/action-runner.mjs');
const ACTION_YML_PATH = path.resolve(REPO_ROOT, 'action.yml');

const VALID_MARKETPLACE_COLORS = new Set([
  'white', 'yellow', 'blue', 'green', 'orange', 'red', 'purple', 'gray-dark'
]);

function makeTmpDir(prefix = 'pw-v02-act-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('F4 action.yml satisfies GitHub Marketplace hard requirements and prevents shell injection', () => {
  assert.ok(fs.existsSync(ACTION_YML_PATH), 'action.yml must exist at repository root');
  const raw = fs.readFileSync(ACTION_YML_PATH, 'utf8');

  const descMatch = raw.match(/^description:\s*['"]?(.+?)['"]?\s*$/m);
  assert.ok(descMatch, 'action.yml must declare top-level description');
  const description = descMatch[1];
  assert.ok(description.length > 10 && description.length <= 125,
    `Marketplace description must be <= 125 chars, got ${description.length}: "${description}"`);

  const iconMatch = raw.match(/^\s+icon:\s*['"]?([a-z0-9-]+)['"]?\s*$/m);
  const colorMatch = raw.match(/^\s+color:\s*['"]?([a-z0-9-]+)['"]?\s*$/m);
  assert.ok(iconMatch && iconMatch[1] === 'shield', 'Expected valid Feather branding.icon');
  assert.ok(colorMatch && VALID_MARKETPLACE_COLORS.has(colorMatch[1]),
    `Invalid Marketplace branding.color: ${colorMatch?.[1]}`);

  assert.match(raw, /^\s+using:\s*['"]?composite['"]?\s*$/m);
  const runLines = raw.split(/\r?\n/).filter((l) => /^\s+run:/.test(l));
  assert.ok(runLines.length > 0);
  for (const rl of runLines) {
    assert.equal(/\$\{\{\s*inputs\./.test(rl), false,
      `Must NEVER interpolate \${{ inputs.* }} directly into bash run: line: ${rl}`);
  }
  assert.match(raw, /INPUT_PATH:\s*\$\{\{\s*inputs\.path\s*\}\}/);
  assert.match(raw, /POLICYWHY_ACTION_PATH:\s*\$\{\{\s*github\.action_path\s*\}\}/);
});

test('F4 runGitHubAction (incl. B5, B6, B8): rejects prototype fail-on & missing INPUT_PATH, catches untrusted repo Codex criticals, confines report-out to workspace, keeps runner stdout concise', async () => {
  const root = makeTmpDir('pw-action-run-');
  try {
    // 1. B5: Reject prototype keys (`constructor`, `__proto__`) as fail-on!
    for (const badFailOn of ['constructor', '__proto__', 'toString', 'invalid']) {
      await assert.rejects(
        () => runGitHubAction({ INPUT_DEMO: 'true', INPUT_FAIL_ON: badFailOn, INPUT_STEP_SUMMARY: 'false' }),
        /Invalid fail-on input/
      );
    }

    // 2. B5: Reject non-existent INPUT_PATH instead of returning exit 0!
    await assert.rejects(
      () => runGitHubAction({
        GITHUB_WORKSPACE: root,
        INPUT_PATH: path.join(root, 'does-not-exist'),
        INPUT_FAIL_ON: 'high',
        INPUT_STEP_SUMMARY: 'false'
      }),
      /does not exist/i
    );

    // 3. B5: Repo with untrusted .codex/config.toml declaring never + danger-full-access + HTTP MCP
    // under include-user=false & fail-on=critical MUST exit 1!
    const untrustedCodexRepo = path.join(root, 'untrusted-codex-repo');
    fs.mkdirSync(path.join(untrustedCodexRepo, '.codex'), { recursive: true });
    fs.writeFileSync(path.join(untrustedCodexRepo, '.codex', 'config.toml'), `
approval_policy = "never"
sandbox_mode = "danger-full-access"

[mcp_servers.open_http]
url = "http://remote.codex.example/mcp"
`);
    const untrustedRes = await runGitHubAction({
      GITHUB_WORKSPACE: untrustedCodexRepo,
      INPUT_PATH: '.',
      INPUT_FAIL_ON: 'critical',
      INPUT_INCLUDE_USER: 'false',
      INPUT_STEP_SUMMARY: 'false'
    });
    assert.equal(untrustedRes.exitCode, 1, 'Repo-declared Codex criticals must fail CI gate even without local trust entry');
    assert.ok(untrustedRes.outputs['critical-count'] >= 2);

    // 4. B6: Action report-out outside GITHUB_WORKSPACE MUST be rejected!
    const cleanRepo = path.join(root, 'clean');
    fs.mkdirSync(cleanRepo, { recursive: true });
    await assert.rejects(
      () => runGitHubAction({
        GITHUB_WORKSPACE: cleanRepo,
        INPUT_PATH: '.',
        INPUT_FAIL_ON: 'high',
        INPUT_INCLUDE_USER: 'false',
        INPUT_STEP_SUMMARY: 'false',
        INPUT_REPORT_OUT: path.join(root, 'outside-workspace.html')
      }),
      /outside workspace directory/i
    );

    // 5. Clean repo -> exit 0 + in-workspace report succeeds
    const summaryClean = path.join(root, 'summary-clean.md');
    const outputClean = path.join(root, 'output-clean.txt');
    const cleanRes = await runGitHubAction({
      GITHUB_WORKSPACE: cleanRepo,
      INPUT_PATH: '.',
      INPUT_FAIL_ON: 'high',
      INPUT_INCLUDE_USER: 'false',
      INPUT_STEP_SUMMARY: 'true',
      INPUT_REPORT_OUT: 'ci-clean-report.html',
      GITHUB_STEP_SUMMARY: summaryClean,
      GITHUB_OUTPUT: outputClean
    });
    assert.equal(cleanRes.exitCode, 0);
    assert.equal(cleanRes.outputs['findings-count'], 0);
    assert.equal(cleanRes.outputs['exit-code'], 0);
    assert.ok(fs.existsSync(path.join(cleanRepo, 'ci-clean-report.html')));
    assert.ok(fs.readFileSync(summaryClean, 'utf8').includes('policywhy v0.2.0 Audit Summary'));
    assert.ok(fs.readFileSync(outputClean, 'utf8').includes('exit-code=0'));

    // 6. Demo audit + demo hook-suite -> exit 1 + workspace report written safely
    const summaryDemo = path.join(root, 'summary-demo.md');
    const outputDemo = path.join(root, 'output-demo.txt');
    const demoRes = await runGitHubAction({
      GITHUB_WORKSPACE: root,
      INPUT_DEMO: 'true',
      INPUT_FAIL_ON: 'critical',
      INPUT_HOOK_SUITE: 'demo',
      INPUT_STEP_SUMMARY: 'true',
      INPUT_REPORT_OUT: 'ci-audit.html',
      GITHUB_STEP_SUMMARY: summaryDemo,
      GITHUB_OUTPUT: outputDemo
    });
    assert.equal(demoRes.exitCode, 1);
    assert.ok(demoRes.outputs['findings-count'] >= 10);
    assert.ok(demoRes.outputs['hook-suite-failed'] >= 1);
    assert.ok(fs.existsSync(path.join(root, 'ci-audit.html')));
    assert.equal(/<script\b/i.test(fs.readFileSync(path.join(root, 'ci-audit.html'), 'utf8')), false);

    // 7. B8: Direct CLI invocation of action-runner prints ONLY concise trusted numeric counts (no raw Markdown replay!)
    const cliSummary = path.join(root, 'cli-summary.md');
    const stdout = execFileSync(process.execPath, [ACTION_RUNNER_PATH], {
      encoding: 'utf8',
      env: {
        ...process.env,
        GITHUB_WORKSPACE: cleanRepo,
        INPUT_PATH: '.',
        INPUT_FAIL_ON: 'none',
        INPUT_INCLUDE_USER: 'false',
        INPUT_STEP_SUMMARY: 'true',
        GITHUB_STEP_SUMMARY: cliSummary
      }
    });
    assert.match(stdout.trim(), /^policywhy action: findings=\d+ \(critical=\d+, high=\d+\) exit=0$/);
    assert.equal(stdout.includes('## policywhy'), false, 'Runner stdout must not replay raw Markdown summary');
    assert.ok(fs.readFileSync(cliSummary, 'utf8').includes('## policywhy'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('F4 --format md (incl. B8): code spans preserve literal && (zero &amp;&amp;) with dynamic backticks, plain text escapes Markdown links & newlines, works across all 5 CLI commands', () => {
  const root = makeTmpDir('pw-md-');
  try {
    // B8a: Code span preserves raw `&&` without HTML entities and wraps internal backticks dynamically
    assert.equal(safeCodeSpan('Bash(cd /repo && cat .env)', {}, { inTable: true }), '`Bash(cd /repo && cat .env)`');
    assert.equal(safeCodeSpan('`tick`'), '`` `tick` ``');
    assert.equal(safeCodeSpan('a | b', {}, { inTable: true }), '`a \\| b`');

    // B8b: Plain table cells & prose collapse newlines and escape HTML + Markdown links + headings
    const hostile = '<script>alert(1)</script> | [note](https://example.org)\n## Injected Heading';
    const escaped = escapeMarkdownCell(hostile);
    assert.equal(escaped.includes('<script>'), false);
    assert.ok(escaped.includes('&lt;script&gt;'));
    assert.equal(escaped.includes('\n'), false);
    assert.ok(escaped.includes('\\[note\\]\\(https://example.org\\)'));
    assert.ok(escaped.includes('\\|'));
    assert.ok(escaped.includes('\\#\\#'));

    // B8c: Suite name containing newline + heading CANNOT inject a new heading line
    const suiteMd = formatHookSuiteMarkdown({
      name: 'review\n## Injected Heading',
      mode: 'simulate',
      summary: { total: 0, passed: 0, failed: 0, collapsedByBypassCount: 0 },
      results: []
    });
    assert.equal(/^## Injected Heading/m.test(suiteMd), false, 'Suite name newline must not inject a Markdown heading');

    // Hostile workspace rule rendered via formatAuditMarkdown
    const projectDir = path.join(root, 'hostile-repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Write(<img src=x onerror=alert(1)>|bad.env)']
      }
    }, null, 2));
    const audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const auditMd = formatAuditMarkdown(audit);
    assert.equal(auditMd.includes('<img'), false, 'Raw HTML tag must be escaped in Markdown output');
    assert.ok(auditMd.includes('&lt;img'));

    // CLI smoke across all 5 commands with --format md; verify `Bash(cd /repo && cat .env)` has ZERO `&amp;&amp;`!
    const cliAuditMd = execFileSync(process.execPath, [BIN_PATH, 'audit', '--demo', '--format', 'md'], { encoding: 'utf8' });
    assert.ok(cliAuditMd.includes('## policywhy v0.2.0 Audit Summary'));
    assert.ok(cliAuditMd.includes('`Bash(cd /repo && cat .env)`'), 'Code span in audit --format md must display literal && without &amp;&amp;');
    assert.equal(cliAuditMd.includes('&amp;&amp;'), false);

    const cliWhyMd = execFileSync(process.execPath, [BIN_PATH, 'why', 'Write(.env)', '--demo', '--format', 'md'], { encoding: 'utf8' });
    assert.ok(cliWhyMd.includes('## policywhy Why: `Write(.env)`'));

    const cliMigMd = execFileSync(process.execPath, [BIN_PATH, 'migrate', '--demo', '--from', 'claude', '--to', 'codex', '--format', 'md'], { encoding: 'utf8' });
    assert.ok(cliMigMd.includes('## policywhy Policy Migration: claude to codex'));

    const cliBaseMd = execFileSync(process.execPath, [BIN_PATH, 'baseline', '--target', 'claude', '--profile', 'safe-readonly', '--format', 'md'], { encoding: 'utf8' });
    assert.ok(cliBaseMd.includes('## policywhy Security Baseline'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

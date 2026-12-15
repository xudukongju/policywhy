import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditWorkspace,
  migratePolicies,
  generateBaseline,
  safeWriteBaselineFile
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/policywhy.mjs');

function makeTmpDir(prefix = 'pw-v02-mig-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('F3 migrate (incl. B7): honest degraded classification, zero broadened auto-allow, consistent deny:Bash(*) sandbox_mode, WebFetch domain degraded, Codex->Cursor alternative expansion', () => {
  const root = makeTmpDir('pw-migrate-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        defaultMode: 'default',
        deny: [
          'Bash(git push --force:*)', // B7: degraded -> Codex (quote tokenization diff); lossless -> Cursor Shell
          'Bash(cat *)',              // B7: deny prefix -> degraded for Codex
          'Read(.env)',               // untranslatable -> Codex; lossless -> Cursor
          'Edit(secrets/**)',         // degraded -> Codex sandbox_mode; lossless -> Cursor Write
          'Write(.env)',              // untranslatable (dead rule CC-001)
          'mcp__github__delete_repo'  // untranslatable -> Codex; lossless -> Cursor Mcp
        ],
        ask: [
          'Bash(git push:*)',         // B7: ask prefix -> degraded for Codex & Cursor
          'Bash(cat *)'               // B7: ask prefix -> degraded for Codex
        ],
        allow: [
          'Bash(git status)',         // B7: exact allow -> degraded for Codex (NOT auto-emitted as active allow!)
          'Bash(cat *)',              // B7: prefix allow -> degraded for Codex (quote tokenization diff)
          'Bash(cat *.env*)',         // B7: mid-glob allow -> untranslatable for Codex
          'WebFetch(domain:example.com)' // B7: HTTPS-only -> degraded for Cursor
        ]
      },
      hooks: {
        PreToolUse: [{
          matcher: 'Bash',
          hooks: [{ type: 'command', command: 'node guard.mjs', onFailure: 'block' }]
        }]
      }
    }, null, 2));

    // Codex rule with token alternatives for B7 Codex -> Cursor expansion check
    fs.writeFileSync(path.join(homeDir, '.codex', 'rules', 'base.rules'), `
prefix_rule(
    pattern = ["git", "push", ["--force", "-f"]],
    decision = "forbidden",
)
`);

    const audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: true });

    // 1. Claude -> Codex
    const toCodex = migratePolicies(audit.policies, { from: 'claude', to: 'codex' });
    assert.equal(toCodex.readOnly, true);
    assert.ok(toCodex.summary.lossless > 0);
    assert.ok(toCodex.summary.degraded > 0);
    assert.ok(toCodex.summary.untranslatable > 0);
    // B7: deny/ask Bash prefix rules (e.g. `Bash(cat *)`, `Bash(git push --force:*)`) are degraded due to quote tokenization diff
    assert.ok(toCodex.mappings.some((m) => m.status === 'degraded' && m.source === 'deny: Bash(git push --force:*)'));
    assert.ok(toCodex.mappings.some((m) => m.status === 'degraded' && m.source === 'deny: Bash(cat *)'));
    assert.ok(toCodex.mappings.some((m) => m.status === 'degraded' && m.source === 'ask: Bash(cat *)'));
    // B7: exact `Bash(git status)` and `Bash(cat *)` allow MUST be degraded and NEVER emitted as active `decision = "allow"`
    const gitStatusMap = toCodex.mappings.find((m) => m.source === 'allow: Bash(git status)');
    assert.equal(gitStatusMap.status, 'degraded');
    const catStarMap = toCodex.mappings.find((m) => m.source === 'allow: Bash(cat *)');
    assert.equal(catStarMap.status, 'degraded');
    const rulesDraft = toCodex.drafts.find((d) => d.filename === '.codex/rules/migrated.rules').content;
    assert.equal(rulesDraft.includes('decision = "allow"'), false, 'Broadened allow rules must NOT be emitted as active Codex allow rules');

    // B7: WebFetch(domain:...) allow alone AND allow+deny together MUST keep network_access = false in BOTH draft & mapping table!
    const wfAllowOnlyRepo = path.join(root, 'wf-allow-only');
    fs.mkdirSync(path.join(wfAllowOnlyRepo, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(wfAllowOnlyRepo, '.claude', 'settings.json'), JSON.stringify({
      permissions: { allow: ['WebFetch(domain:example.com)'] }
    }, null, 2));
    const wfAllowOnlyMig = migratePolicies(
      auditWorkspace(wfAllowOnlyRepo, { homeDir, managedDir, includeUser: false }).policies,
      { from: 'claude', to: 'codex' }
    );
    const wfAllowToml = wfAllowOnlyMig.drafts.find((d) => d.filename === '.codex/config.toml').content;
    assert.ok(wfAllowToml.includes('network_access = false'), 'Domain-scoped WebFetch allow must NOT broaden to network_access = true');
    assert.equal(wfAllowToml.includes('network_access = true'), false);
    assert.ok(wfAllowToml.includes('MANUAL REVIEW'));
    assert.ok(wfAllowOnlyMig.mappings.every((m) => m.target.includes('network_access = false')));

    const wfMixedRepo = path.join(root, 'wf-mixed');
    fs.mkdirSync(path.join(wfMixedRepo, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(wfMixedRepo, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        allow: ['WebFetch(domain:example.com)'],
        deny: ['WebFetch(domain:restricted.example)']
      }
    }, null, 2));
    const wfMixedMig = migratePolicies(
      auditWorkspace(wfMixedRepo, { homeDir, managedDir, includeUser: false }).policies,
      { from: 'claude', to: 'codex' }
    );
    const wfMixedToml = wfMixedMig.drafts.find((d) => d.filename === '.codex/config.toml').content;
    assert.ok(wfMixedToml.includes('network_access = false'));
    assert.equal(wfMixedToml.includes('network_access = true'), false);
    assert.ok(wfMixedMig.mappings.every((m) => m.status === 'degraded' && m.target.includes('network_access = false')));

    // B7: Standalone `deny: Bash(*)` sets sandbox_mode = "read-only" consistently in BOTH mapping table and config.toml draft
    const denyBashRepo = path.join(root, 'deny-bash');
    fs.mkdirSync(path.join(denyBashRepo, '.claude'), { recursive: true });
    fs.writeFileSync(path.join(denyBashRepo, '.claude', 'settings.json'), JSON.stringify({
      permissions: { deny: ['Bash(*)'] }
    }, null, 2));
    const denyBashAudit = auditWorkspace(denyBashRepo, { homeDir, managedDir, includeUser: false });
    const denyBashMig = migratePolicies(denyBashAudit.policies, { from: 'claude', to: 'codex' });
    const tomlDraft = denyBashMig.drafts.find((d) => d.filename === '.codex/config.toml').content;
    assert.ok(tomlDraft.includes('sandbox_mode = "read-only"'), 'deny: Bash(*) must actually emit sandbox_mode = "read-only" in draft');

    // 2. Claude -> Cursor
    const toCursor = migratePolicies(audit.policies, { from: 'claude', to: 'cursor' });
    assert.ok(toCursor.mappings.some((m) => m.status === 'lossless' && m.target.includes('Mcp(github:delete_repo)')));
    assert.ok(toCursor.mappings.some((m) => m.status === 'degraded' && m.source.includes('Bash(git push:*)')));
    const wfMap = toCursor.mappings.find((m) => m.source.includes('WebFetch(domain:example.com)'));
    assert.equal(wfMap.status, 'degraded', 'WebFetch(domain:...) -> https:// only must be marked degraded');

    // 3. B7: Codex -> Cursor expands ALL token alternatives (`--force` AND `-f`)
    const codexToCur = migratePolicies(audit.policies, { from: 'codex', to: 'cursor' });
    const curDraftJson = JSON.parse(codexToCur.drafts.find((d) => d.filename === '.cursor/cli.json').content);
    assert.ok(curDraftJson.permissions.deny.includes('Shell(git push --force *)'));
    assert.ok(curDraftJson.permissions.deny.includes('Shell(git push -f *)'));

    // Strictly read-only
    assert.equal(fs.existsSync(path.join(projectDir, '.codex')), false);
    assert.equal(fs.existsSync(path.join(projectDir, '.cursor')), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('F3 baseline & B6 write safety: zero-trap baselines, strict/standard aliases, deep (>16) symlink & symlink-cwd rejection, UNC/trailing-dot rejection, CLI report --out non-overwrite', () => {
  const root = makeTmpDir('pw-baseline-');
  try {
    // 1. N3: Profile aliases (`strict` -> `ci-strict`, `standard` -> `standard-dev`)
    assert.equal(generateBaseline({ target: 'claude', profile: 'strict' }).profile, 'ci-strict');
    assert.equal(generateBaseline({ target: 'claude', profile: 'standard' }).profile, 'standard-dev');

    // 2. Validate generated Claude + Cursor baselines produce ZERO traps when audited
    const claudeBase = generateBaseline({ target: 'claude', profile: 'standard-dev' });
    const cursorBase = generateBaseline({ target: 'cursor', profile: 'standard-dev' });
    const codexBase = generateBaseline({ target: 'codex', profile: 'safe-readonly' });

    const verifyRepo = path.join(root, 'verify-repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(verifyRepo, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(verifyRepo, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    fs.writeFileSync(path.join(verifyRepo, '.claude', 'settings.json'), claudeBase.files[0].content);
    fs.writeFileSync(path.join(verifyRepo, '.cursor', 'cli.json'), cursorBase.files[0].content);
    fs.writeFileSync(path.join(verifyRepo, '.cursorignore'), cursorBase.files[1].content);

    const auditCC = auditWorkspace(verifyRepo, { homeDir, managedDir, includeUser: false });
    assert.deepEqual(auditCC.traps, [], `Generated Claude+Cursor baseline must produce 0 traps, got: ${JSON.stringify(auditCC.traps)}`);

    const codexRepo = path.join(root, 'codex-verify');
    fs.mkdirSync(codexRepo, { recursive: true });
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), codexBase.files[0].content);
    fs.writeFileSync(path.join(homeDir, '.codex', 'rules', 'baseline.rules'), codexBase.files[1].content);
    const auditCodex = auditWorkspace(codexRepo, { homeDir, managedDir });
    assert.deepEqual(auditCodex.traps, [], `Generated Codex baseline must produce 0 traps, got: ${JSON.stringify(auditCodex.traps)}`);
    assert.equal(auditCodex.agents.codex.selfTests.failureCount, 0);

    // 3. CLI default (no --out) prints valid JSON to stdout without creating files
    const stdoutDir = path.join(root, 'stdout-only');
    fs.mkdirSync(stdoutDir, { recursive: true });
    const out = execFileSync(
      process.execPath,
      [BIN_PATH, 'baseline', '--target', 'claude', '--profile', 'ci-strict'],
      { cwd: stdoutDir, encoding: 'utf8' }
    );
    assert.equal(JSON.parse(out).permissions.denyInsteadOfPrompting, true);
    assert.deepEqual(fs.readdirSync(stdoutDir), []);

    // 4. --out creates brand-new file cleanly, then REFUSES overwrite atomically (wx)
    const targetFile = path.join(root, 'drafts', 'claude-baseline.json');
    const written = safeWriteBaselineFile(targetFile, claudeBase.files[0].content, { cwd: root });
    assert.equal(written.outPath, targetFile);
    const originalContent = fs.readFileSync(targetFile, 'utf8');
    assert.throws(() => safeWriteBaselineFile(targetFile, '{"overwritten":true}', { cwd: root }), /Refusing to overwrite existing file/);
    assert.equal(fs.readFileSync(targetFile, 'utf8'), originalContent);

    // 5. B6: CLI `report --out` ALSO refuses to overwrite existing files!
    const existingReport = path.join(root, 'existing-report.html');
    fs.writeFileSync(existingReport, 'ORIGINAL_REPORT');
    let reportOverwriteCode = 0;
    try {
      execFileSync(process.execPath, [BIN_PATH, 'report', '--demo', '--out', existingReport], { encoding: 'utf8' });
    } catch (err) {
      reportOverwriteCode = err.status;
    }
    assert.notEqual(reportOverwriteCode, 0, 'CLI report --out must refuse overwriting an existing file');
    assert.equal(fs.readFileSync(existingReport, 'utf8'), 'ORIGINAL_REPORT');

    // 6. Refuses `..`, UNC paths, trailing dot/space aliases, agent config dirs, and outside-workspace when withinBaseDir:true
    assert.throws(() => safeWriteBaselineFile('../escape.json', '{}', { cwd: stdoutDir }), /traversal/i);
    assert.throws(() => safeWriteBaselineFile('\\\\server\\share\\out.json', '{}', { cwd: stdoutDir }), /UNC/i);
    assert.throws(() => safeWriteBaselineFile(path.join(root, '.claude.', 'settings.json'), '{}', { cwd: root }), /trailing dot|agent config directory/i);
    assert.throws(
      () => safeWriteBaselineFile(path.join(root, 'outside.html'), '{}', { cwd: stdoutDir, withinBaseDir: true }),
      /outside workspace directory/i
    );
    for (const forbidden of [
      path.join(root, '.claude', 'settings.json'),
      path.join(root, '.codex', 'config.toml'),
      path.join(root, '.cursor', 'cli.json')
    ]) {
      assert.throws(() => safeWriteBaselineFile(forbidden, '{}', { cwd: root }), /agent config directory/i);
    }

    // 7. B6: Deep (>16 nested directories) path under intermediate symlink AND symlink cwd rejected!
    const outsideDir = path.join(root, 'outside');
    const deepSub = path.join(outsideDir, ...Array.from({ length: 18 }, (_, i) => `d${i}`));
    fs.mkdirSync(deepSub, { recursive: true });
    const symlinkDir = path.join(stdoutDir, 'linked-dir');
    const symlinkFile = path.join(stdoutDir, 'linked-file.json');
    let symlinksSupported = true;
    try {
      fs.symlinkSync(outsideDir, symlinkDir, 'dir');
      fs.symlinkSync(path.join(outsideDir, 'real.json'), symlinkFile, 'file');
    } catch {
      symlinksSupported = false;
    }
    if (symlinksSupported) {
      // 18 levels deep under symlinkDir -> still rejected (no 16-level cap!)
      const deepViaLink = path.join(symlinkDir, ...Array.from({ length: 18 }, (_, i) => `d${i}`), 'out.json');
      assert.throws(() => safeWriteBaselineFile(deepViaLink, '{}', { cwd: stdoutDir }), /symbolic link/i);
      // Symlink as cwd -> rejected!
      assert.throws(() => safeWriteBaselineFile('d0/out.json', '{}', { cwd: symlinkDir }), /symbolic link/i);
      // Leaf symlink -> rejected!
      assert.throws(() => safeWriteBaselineFile(symlinkFile, '{}', { cwd: stdoutDir }), /symbolic link/i);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

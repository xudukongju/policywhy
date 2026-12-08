import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadClaudePolicy } from '../src/loaders/claude.mjs';
import { loadCodexPolicy } from '../src/loaders/codex.mjs';
import { loadCursorPolicy } from '../src/loaders/cursor.mjs';
import { evaluateWhy, checkSafeRegex } from '../src/engine/evaluator.mjs';
import { globToRegExp, matchFileSpecifier, matchShellSpecifier } from '../src/utils/matcher.mjs';

function makeTmpDir(prefix = 'policywhy-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('Claude 5-layer loader: precedence, CLAUDE_CONFIG_DIR, exact line numbers, deny>ask>allow, dir /** and mcp__ parens skip', () => {
  const root = makeTmpDir('pw-claude-');
  try {
    const projectDir = path.join(root, 'repo');
    const managedDir = path.join(root, 'managed');
    const customClaudeDir = path.join(root, 'custom-claude-home');
    const cliFile = path.join(root, 'cli-settings.json');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });
    fs.mkdirSync(customClaudeDir, { recursive: true });

    // Layer 1: Managed
    fs.writeFileSync(path.join(managedDir, 'managed-settings.json'), JSON.stringify({
      permissions: {
        deny: ['Bash(rm -rf /:*)'],
        disableBypassPermissionsMode: 'disable'
      }
    }, null, 2));

    // Layer 2: CLI
    fs.writeFileSync(cliFile, JSON.stringify({
      permissions: {
        ask: ['Bash(git push *)']
      }
    }, null, 2));

    // Layer 3: Project local
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.local.json'), JSON.stringify({
      permissions: {
        allow: [
          'Bash(rm -rf /:*)',
          'Bash(git push origin main)',
          'Edit(./src)',
          'Read(./docs/**)'
        ]
      }
    }, null, 2));

    // Layer 4: Project shared
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['mcp__github__delete_repo(all)'],
        allow: ['mcp__github__create_issue', 'Bash(*)']
      }
    }, null, 2));

    // Layer 5: User (via CLAUDE_CONFIG_DIR)
    fs.writeFileSync(path.join(customClaudeDir, 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Read(.env)']
      }
    }, null, 2));

    const claude = loadClaudePolicy(projectDir, {
      managedDir,
      claudeSettings: cliFile,
      env: { CLAUDE_CONFIG_DIR: customClaudeDir }
    });

    assert.equal(claude.layers.filter((l) => l.active).length, 5);
    assert.equal(claude.settings.disableBypassPermissionsMode.value, 'disable');

    // Exact line numbers verified (non-default > 1)
    const userDeny = claude.rules.deny.find((r) => r.raw === 'Read(.env)');
    assert.ok(userDeny);
    assert.equal(userDeny.line, 4);
    assert.equal(userDeny.settingsDir, customClaudeDir);

    const policies = {
      claude,
      codex: loadCodexPolicy(projectDir, { homeDir: root, includeUser: false }),
      cursor: loadCursorPolicy(projectDir, { homeDir: root, includeUser: false })
    };

    // 1. deny > ask > allow regardless of specificity: Managed deny beats project_local allow
    const rmRes = evaluateWhy('Bash(rm -rf /)', policies, { agent: 'claude' }).agents.claude;
    assert.equal(rmRes.decision, 'deny');
    assert.equal(rmRes.winningRule.layer, 'managed');
    assert.ok(rmRes.shadowedRules.some((r) => r.layer === 'project_local' && r.effect === 'allow'));

    // 2. ask beats more-specific allow: CLI `Bash(git push *)` beats project_local `Bash(git push origin main)`
    const pushRes = evaluateWhy('Bash(git push origin main)', policies, { agent: 'claude' }).agents.claude;
    assert.equal(pushRes.decision, 'ask');
    assert.equal(pushRes.winningRule.layer, 'cli');
    assert.ok(pushRes.shadowedRules.some((r) => r.raw === 'Bash(git push origin main)'));

    // 3. Edit(./src) matches only ./src, NOT src/app.js; Read(./docs/**) matches docs/a/b.md
    const editInside = evaluateWhy('Edit(src/app.js)', policies, { agent: 'claude' }).agents.claude;
    assert.equal(editInside.decision, 'default');
    const editSelf = evaluateWhy('Edit(./src)', policies, { agent: 'claude' }).agents.claude;
    assert.equal(editSelf.decision, 'allow');
    const readDocs = evaluateWhy('Read(docs/guide/intro.md)', policies, { agent: 'claude' }).agents.claude;
    assert.equal(readDocs.decision, 'allow');

    // 4. mcp__ with parens is explicitly skipped as skipped_invalid_mcp_parens
    const mcpBad = evaluateWhy('mcp__github__delete_repo', policies, { agent: 'claude' }).agents.claude;
    assert.equal(mcpBad.decision, 'default');
    assert.equal(mcpBad.skippedRules.length, 1);
    assert.equal(mcpBad.skippedRules[0].reason, 'skipped_invalid_mcp_parens');
    assert.deepEqual(mcpBad.silentlySkipped, mcpBad.skippedRules);

    // 5. Valid bare mcp__ rule matches cleanly
    const mcpGood = evaluateWhy('mcp__github__create_issue', policies, { agent: 'claude' }).agents.claude;
    assert.equal(mcpGood.decision, 'allow');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Claude official gitignore path semantics (I-4): //path, ~/path, /path settingsDir, bare filename, dir/** asymmetry, Windows POSIX, ! negation', () => {
  const projectDir = '/workspace/app';
  const homeDir = '/Users/alice';
  const userSettingsDir = '/Users/alice/.claude';

  // 1. `//path` anchored at filesystem root
  assert.equal(matchFileSpecifier('//tmp/scratch.txt', '/tmp/scratch.txt', { projectDir, homeDir }), true);
  assert.equal(matchFileSpecifier('//tmp/scratch.txt', 'tmp/scratch.txt', { projectDir, homeDir }), false);
  assert.equal(matchFileSpecifier('//**/.env', '/other/repo/.env', { projectDir, homeDir }), true);
  // Windows drive normalization: C:\Users\alice\.env -> /c/Users/alice/.env
  assert.equal(matchFileSpecifier('//c/**/.env', 'C:\\Users\\alice\\proj\\.env', { projectDir, homeDir }), true);
  assert.equal(matchFileSpecifier('//**/.env', 'D:\\secrets\\.env', { projectDir, homeDir }), true);

  // 2. `~/path` anchored at homeDir
  assert.equal(matchFileSpecifier('~/.zshrc', '/Users/alice/.zshrc', { projectDir, homeDir }), true);
  assert.equal(matchFileSpecifier('~/.zshrc', '~/.zshrc', { projectDir, homeDir }), true);
  assert.equal(matchFileSpecifier('~/.zshrc', '/Users/bob/.zshrc', { projectDir, homeDir }), false);

  // 3. `/path` anchored at settingsDir (project vs user ~/.claude)
  assert.equal(
    matchFileSpecifier('/secrets/**', '/workspace/app/secrets/key.pem', { projectDir, homeDir, settingsDir: projectDir }),
    true
  );
  assert.equal(
    matchFileSpecifier('/secrets/**', 'secrets/key.pem', { projectDir, homeDir, settingsDir: userSettingsDir }),
    false,
    'User settings /secrets/** anchors at ~/.claude/secrets/**, NOT projectDir/secrets/**'
  );
  assert.equal(
    matchFileSpecifier('/secrets/**', '/Users/alice/.claude/secrets/key.pem', { projectDir, homeDir, settingsDir: userSettingsDir }),
    true
  );
  // Single `/` does NOT match filesystem absolute /Users/bob/...
  assert.equal(
    matchFileSpecifier('/Users/bob/file.txt', '/Users/bob/file.txt', { projectDir, homeDir, settingsDir: projectDir }),
    false
  );

  // 4. Relative `path` / bare filename matches ONLY inside projectDir
  assert.equal(matchFileSpecifier('.env', '.env', { projectDir, homeDir }), true);
  assert.equal(matchFileSpecifier('.env', 'packages/api/.env', { projectDir, homeDir }), true);
  assert.equal(matchFileSpecifier('.env', '../other-project/.env', { projectDir, homeDir }), false);
  assert.equal(matchFileSpecifier('.env', '/tmp/.env', { projectDir, homeDir }), false);

  // 5. Single-directory `dir/**` allow vs deny/ask depth asymmetry
  assert.equal(
    matchFileSpecifier('src/**', 'src/app.ts', { projectDir, homeDir, ruleActionType: 'allow' }),
    true
  );
  assert.equal(
    matchFileSpecifier('src/**', 'vendor/pkg/src/lib.js', { projectDir, homeDir, ruleActionType: 'allow' }),
    false,
    'Allow Edit(src/**) matches only <cwd>/src/**'
  );
  assert.equal(
    matchFileSpecifier('src/**', 'vendor/pkg/src/lib.js', { projectDir, homeDir, ruleActionType: 'deny' }),
    true,
    'Deny Edit(src/**) matches src/** at any depth under cwd'
  );
  assert.equal(
    matchFileSpecifier('src/**', 'vendor/pkg/src/lib.js', { projectDir, homeDir, ruleActionType: 'ask' }),
    true,
    'Ask Edit(src/**) matches src/** at any depth under cwd'
  );
  // Anchored `/src/**` and multi-segment `src/components/**` do NOT match nested copies even in deny
  assert.equal(
    matchFileSpecifier('/src/**', 'vendor/pkg/src/lib.js', { projectDir, homeDir, settingsDir: projectDir, ruleActionType: 'deny' }),
    false
  );
  assert.equal(
    matchFileSpecifier('src/components/**', 'vendor/src/components/btn.tsx', { projectDir, homeDir, ruleActionType: 'deny' }),
    false
  );
  assert.equal(
    matchFileSpecifier('**/src/**', 'vendor/pkg/src/lib.js', { projectDir, homeDir, ruleActionType: 'allow' }),
    true
  );

  // 6. `!` negation rule is documented v0.1 non-goal -> returns false
  assert.equal(matchFileSpecifier('!.env.example', '.env.example', { projectDir, homeDir }), false);
});

test('Linear-time wildcard/glob matchers and safe regex gate are immune to ReDoS and invalid-regex includes fallback (I-1)', () => {
  // 1. Evil globToRegExp pattern completes in linear time (<50ms)
  const t0 = Date.now();
  const evilRx = globToRegExp('a*'.repeat(20) + 'b');
  assert.equal(evilRx.test('a'.repeat(80) + '!'), false);
  assert.equal(evilRx.test('a'.repeat(20) + 'b'), true);
  assert.ok(Date.now() - t0 < 50, `Expected linear-time globToRegExp, took ${Date.now() - t0}ms`);

  // 2. Evil matchShellSpecifier completes in linear time (<50ms)
  const t1 = Date.now();
  assert.equal(matchShellSpecifier('Bash(' + 'a*'.repeat(15) + 'b)', 'Bash(' + 'a'.repeat(80) + '!)'), false);
  assert.ok(Date.now() - t1 < 50, `Expected linear-time matchShellSpecifier, took ${Date.now() - t1}ms`);

  // 3. Nested ** path glob completes in linear time (<50ms)
  const t2 = Date.now();
  assert.equal(matchFileSpecifier('**/a/**/b/**/c/**/d/**/e', 'x/y/z/'.repeat(80) + 'f'), false);
  assert.ok(Date.now() - t2 < 50, `Expected linear-time matchFileSpecifier, took ${Date.now() - t2}ms`);

  // 4. checkSafeRegex rejects catastrophic patterns & invalid syntax
  assert.equal(checkSafeRegex('(a+)+$').safe, false);
  assert.equal(checkSafeRegex('([a-zA-Z]+)*').safe, false);
  assert.equal(checkSafeRegex('(a|aa)+').safe, false);
  assert.equal(checkSafeRegex('.*.*x').safe, false);
  assert.equal(checkSafeRegex('(foo)\\1+').safe, false);
  assert.equal(checkSafeRegex('a'.repeat(300)).safe, false);
  assert.equal(checkSafeRegex('Write|Edit|MultiEdit').safe, true);
  assert.equal(checkSafeRegex('\\brm\\s+-rf\\b').safe, true);

  // 5. Evaluator rejects unsafe & invalid hook matchers without hanging or falling back to includes()
  const root = makeTmpDir('pw-regex-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.cursor'), { recursive: true });
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      hooks: {
        PreToolUse: [
          { matcher: '(a+)+$', hooks: [{ type: 'command', command: 'echo unsafe' }] },
          { matcher: '[unclosed', hooks: [{ type: 'command', command: 'echo invalid' }] }
        ]
      }
    }, null, 2));
    fs.writeFileSync(path.join(projectDir, '.cursor', 'hooks.json'), JSON.stringify({
      version: 1,
      hooks: {
        beforeShellExecution: [
          { matcher: '(a+)+$', command: 'echo unsafe' },
          { matcher: '[unclosed', command: 'echo invalid' }
        ]
      }
    }, null, 2));

    const policies = {
      claude: loadClaudePolicy(projectDir, { homeDir, includeUser: false, managedDir: root }),
      codex: loadCodexPolicy(projectDir, { homeDir, includeUser: false }),
      cursor: loadCursorPolicy(projectDir, { homeDir, includeUser: false })
    };

    const t3 = Date.now();
    // Action intentionally contains literal '[unclosed' AND 40 'a's + 'b' to prove neither ReDoS nor includes() triggers
    const evalRes = evaluateWhy(`Bash(${'a'.repeat(40)}b [unclosed)`, policies);
    assert.ok(Date.now() - t3 < 100, `Evaluator must not hang on unsafe hook regex; took ${Date.now() - t3}ms`);

    // Claude hooks: neither matched; both skipped with regexUnsafe / regexInvalid
    assert.equal(evalRes.agents.claude.matchingHooks.length, 0);
    assert.ok(evalRes.agents.claude.skippedRules.some((s) => s.reason === 'regexUnsafe'));
    assert.ok(evalRes.agents.claude.skippedRules.some((s) => s.reason === 'regexInvalid'));

    // Cursor hooks: neither matched; invalid '[unclosed' did NOT fallback to includes()!
    assert.equal(evalRes.agents.cursor.matchingHooks.length, 0);
    assert.ok(evalRes.agents.cursor.skippedRules.some((s) => s.reason === 'regexUnsafe'));
    assert.ok(evalRes.agents.cursor.skippedRules.some((s) => s.reason === 'regexInvalid'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Codex loader enforces trust_level="trusted" gate (exact & parent ancestor) and preserves parse_error for CDX-004 (I-3)', () => {
  const root = makeTmpDir('pw-codex-');
  try {
    const parentTrusted = path.join(root, 'trusted-org');
    const nestedProject = path.join(parentTrusted, 'sub-service');
    const untrustedProject = path.join(root, 'random-repo');
    const brokenProject = path.join(root, 'broken-repo');
    const homeDir = path.join(root, 'home');

    fs.mkdirSync(path.join(nestedProject, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(untrustedProject, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(brokenProject, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });

    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "never"
sandbox_mode = "danger-full-access"

[projects."${parentTrusted.replace(/\\/g, '\\\\')}"]
trust_level = "trusted"
`);

    const projCfg = `approval_policy = "on-request"\nsandbox_mode = "read-only"\n`;
    const projRules = `prefix_rule(pattern=["curl"], decision="forbidden")\n`;
    fs.writeFileSync(path.join(nestedProject, '.codex', 'config.toml'), projCfg);
    fs.writeFileSync(path.join(nestedProject, '.codex', 'rules', 'p.rules'), projRules);
    fs.writeFileSync(path.join(untrustedProject, '.codex', 'config.toml'), projCfg);
    fs.writeFileSync(path.join(untrustedProject, '.codex', 'rules', 'p.rules'), projRules);

    // Duplicate key in broken project config.toml -> parse_error preserved (NOT masked as ignored_untrusted)
    fs.writeFileSync(
      path.join(brokenProject, '.codex', 'config.toml'),
      'sandbox_mode = "read-only"\nsandbox_mode = "workspace-write"\n'
    );

    // Case A: untrusted project -> project .codex/ marked ignored_untrusted and NOT applied
    const untrusted = loadCodexPolicy(untrustedProject, { homeDir });
    assert.equal(untrusted.projectTrust.trusted, false);
    assert.equal(untrusted.hasIgnoredProjectCodex, true);
    assert.equal(untrusted.layers.find((l) => l.layer === 'project_config').status, 'ignored_untrusted');
    assert.equal(untrusted.settings.sandboxMode.value, 'danger-full-access');
    assert.equal(untrusted.prefixRules.length, 0);
    assert.equal(untrusted.ignoredPrefixRules.length, 1);

    // Case B: nested project under trusted parent -> project .codex/ active & overrides user
    const trusted = loadCodexPolicy(nestedProject, { homeDir });
    assert.equal(trusted.projectTrust.trusted, true);
    assert.equal(trusted.hasIgnoredProjectCodex, false);
    assert.equal(trusted.settings.sandboxMode.value, 'read-only');
    assert.equal(trusted.settings.approvalPolicy.value, 'on-request');
    assert.equal(trusted.prefixRules.length, 1);

    // Case C: broken duplicate-key TOML -> status === 'parse_error' + parseErrors populated
    const broken = loadCodexPolicy(brokenProject, { homeDir });
    assert.equal(broken.layers.find((l) => l.layer === 'project_config').status, 'parse_error');
    assert.equal(broken.parseErrors.length, 1);
    assert.equal(broken.parseErrors[0].line, 2);
    assert.match(broken.parseErrors[0].error, /Duplicate key/i);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Cursor loader enforces deny>allow, detects PascalCase hook events, and distinguishes .cursorignore vs .cursorindexingignore', () => {
  const root = makeTmpDir('pw-cursor-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    fs.mkdirSync(path.join(projectDir, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });

    fs.writeFileSync(path.join(homeDir, '.cursor', 'cli-config.json'), JSON.stringify({
      permissions: { allow: ['Shell(rm -rf /*)', 'Mcp(github:*)'] }
    }, null, 2));

    fs.writeFileSync(path.join(projectDir, '.cursor', 'cli.json'), JSON.stringify({
      permissions: { deny: ['Shell(rm -rf /*)', 'Mcp(github:delete_repo)'] },
      unsupportedKey: true
    }, null, 2));

    fs.writeFileSync(path.join(projectDir, '.cursor', 'hooks.json'), JSON.stringify({
      version: 1,
      hooks: {
        PreToolUse: [{ matcher: 'Write', command: 'echo bad' }],
        beforeShellExecution: [{ matcher: 'rm', command: 'echo check', failClosed: true }]
      }
    }, null, 2));

    fs.writeFileSync(path.join(projectDir, '.cursorignore'), '.env\nsecrets/\n');
    fs.writeFileSync(path.join(projectDir, '.cursorindexingignore'), 'private.key\n');

    const cursor = loadCursorPolicy(projectDir, { homeDir });
    assert.deepEqual(cursor.layers.find((l) => l.layer === 'project_cli').ignoredKeys, ['unsupportedKey']);
    assert.equal(cursor.invalidHookEvents.length, 1);
    assert.equal(cursor.invalidHookEvents[0].event, 'PreToolUse');

    const policies = {
      claude: loadClaudePolicy(projectDir, { homeDir, includeUser: false, managedDir: root }),
      codex: loadCodexPolicy(projectDir, { homeDir, includeUser: false }),
      cursor
    };

    // deny always beats allow
    const rmEval = evaluateWhy('Bash(rm -rf /)', policies, { agent: 'cursor' }).agents.cursor;
    assert.equal(rmEval.decision, 'deny');
    assert.equal(rmEval.winningRule.layer, 'project_cli');

    // MCP cross-mapping
    const mcpDel = evaluateWhy('mcp__github__delete_repo', policies, { agent: 'cursor' }).agents.cursor;
    assert.equal(mcpDel.decision, 'deny');
    const mcpCreate = evaluateWhy('mcp__github__create_issue', policies, { agent: 'cursor' }).agents.cursor;
    assert.equal(mcpCreate.decision, 'allow');

    // .cursorignore blocks Read(.env) with Shell/MCP caveat
    const readEnv = evaluateWhy('Read(.env)', policies, { agent: 'cursor' }).agents.cursor;
    assert.equal(readEnv.decision, 'deny');
    assert.equal(readEnv.winningRule.layer, 'cursorignore');
    assert.ok(readEnv.caveats.some((c) => c.includes('Shell')));

    // .cursorindexingignore does NOT block Read(private.key)
    const readKey = evaluateWhy('Read(private.key)', policies, { agent: 'cursor' }).agents.cursor;
    assert.equal(readKey.decision, 'default');
    assert.ok(readKey.caveats.some((c) => c.includes('.cursorindexingignore')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

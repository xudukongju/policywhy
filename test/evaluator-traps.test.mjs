import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditWorkspace, evaluateWhy } from '../src/index.mjs';

function makeTmpDir(prefix = 'policywhy-traps-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('All 18 silent traps (CC-001..CC-010, CDX-001..CDX-004, CUR-001..CUR-003, CROSS-001) trigger with exact evidence', () => {
  const root = makeTmpDir('pw-all18-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude', 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, 'secrets'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    // Hook script with wrong top-level permissionDecision (CC-008)
    fs.writeFileSync(
      path.join(projectDir, '.claude', 'hooks', 'bad-json.mjs'),
      'console.log(JSON.stringify({ permissionDecision: "deny" }));\n',
      { mode: 0o755 }
    );
    // Non-executable script invoked directly (CC-007)
    fs.writeFileSync(
      path.join(projectDir, '.claude', 'hooks', 'non-exec.sh'),
      '#!/bin/sh\nexit 0\n',
      { mode: 0o644 }
    );

    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        defaultMode: 'bypassPermissions', // CC-005
        deny: [
          'Write(.env)',                  // CC-001 (deny, sensitive -> critical)
          'Glob(secrets/**)',             // CC-001 (Glob dead path rule, sensitive -> critical)
          'mcp__slack__post_msg(all)',    // CC-002
          'Read(./secrets)',              // CC-003 + CC-009 (bypassed by Bash(*))
          'Read(.env)'                    // CC-009 (bypassed by Bash(*))
        ],
        ask: [
          'Grep(.env)'                    // CC-001 (ask)
        ],
        allow: [
          'Write(docs/**)',               // CC-001 (allow)
          'Bash(*)',                      // CC-005 + CC-009 enabler
          'Bash(cd *)',                   // CC-010c (compound cd alongside Read deny)
          'Read(./secrets)',              // CC-006 (shadowed by deny)
          'Read(/Users/bob/local/file.txt)' // CC-004 + CC-010a (single-slash root-like path)
        ]
      },
      hooks: {
        PreToolUse: [
          {
            matcher: 'Bash',
            hooks: [
              { type: 'command', command: 'node .claude/hooks/bad-json.mjs' }, // CC-007 (no onFailure) + CC-008
              { type: 'command', command: './.claude/hooks/non-exec.sh', onFailure: 'block' }, // CC-007 non-exec
              { type: 'command', command: 'node .claude/hooks/does-not-exist.mjs', onFailure: 'block' } // CC-007 missing
            ]
          }
        ]
      }
    }, null, 2));

    // Codex untrusted project (CDX-001 via ignored .codex/rules), never + danger-full-access (CDX-002),
    // failing .rules self-test (CDX-003), AND duplicate-key project config.toml (CDX-004)
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "never"
sandbox_mode = "danger-full-access"
`);
    fs.writeFileSync(path.join(homeDir, '.codex', 'rules', 'bad.rules'), `
prefix_rule(pattern=["git", "push"], decision="forbidden", match=["git status"])
prefix_rule(pattern=["git", "push", "origin"], decision="allow")
`);
    fs.writeFileSync(
      path.join(projectDir, '.codex', 'config.toml'),
      'sandbox_mode = "read-only"\nsandbox_mode = "workspace-write"\n'
    );
    fs.writeFileSync(
      path.join(projectDir, '.codex', 'rules', 'proj.rules'),
      'prefix_rule(pattern=["curl"], decision="forbidden")\n'
    );

    // Cursor PascalCase (CUR-001), broad short matcher + missing failClosed + .cursorindexingignore secrets (CUR-002),
    // and cross-tool Shell bypass of Read(.env) (CUR-003)
    fs.writeFileSync(path.join(projectDir, '.cursor', 'cli.json'), JSON.stringify({
      permissions: { deny: ['Read(.env)'], allow: ['Shell(cat *)'] }
    }, null, 2));
    fs.writeFileSync(path.join(projectDir, '.cursor', 'hooks.json'), JSON.stringify({
      version: 1,
      hooks: {
        PreToolUse: [{ matcher: 'Write', command: 'echo ignored' }],
        beforeShellExecution: [{ matcher: 'rm', command: 'echo check' }]
      }
    }, null, 2));
    fs.writeFileSync(path.join(projectDir, '.cursorindexingignore'), '.env\n*.key\n');

    const audit = auditWorkspace(projectDir, { homeDir, managedDir });
    const ids = new Set(audit.traps.map((t) => t.id));

    const expectedAll18 = [
      'CC-001', 'CC-002', 'CC-003', 'CC-004', 'CC-005', 'CC-006', 'CC-007', 'CC-008', 'CC-009', 'CC-010',
      'CDX-001', 'CDX-002', 'CDX-003', 'CDX-004',
      'CUR-001', 'CUR-002', 'CUR-003',
      'CROSS-001'
    ];
    for (const id of expectedAll18) {
      assert.ok(ids.has(id), `Expected trap ${id} to be detected; got: ${[...ids].join(', ')}`);
    }

    // Verify CC-001 detected all 4 dead path rules across deny, ask, allow (Write/Glob/Grep)
    const cc001Traps = audit.traps.filter((t) => t.id === 'CC-001');
    assert.equal(cc001Traps.length, 4, `Expected 4 CC-001 traps, got ${cc001Traps.length}`);
    assert.equal(cc001Traps.find((t) => t.evidence === 'Write(.env)').severity, 'critical');
    assert.equal(cc001Traps.find((t) => t.evidence === 'Glob(secrets/**)').severity, 'critical');
    assert.equal(cc001Traps.find((t) => t.evidence === 'Grep(.env)').severity, 'high');
    assert.equal(cc001Traps.find((t) => t.evidence === 'Write(docs/**)').severity, 'medium');

    // Verify all 3 CUR-002 sub-cases triggered
    const cur002Subs = new Set(audit.traps.filter((t) => t.id === 'CUR-002').map((t) => t.subId));
    assert.ok(cur002Subs.has('CUR-002a'), 'Expected CUR-002a short matcher');
    assert.ok(cur002Subs.has('CUR-002b'), 'Expected CUR-002b missing failClosed');
    assert.ok(cur002Subs.has('CUR-002c'), 'Expected CUR-002c .cursorindexingignore secrets');

    // Verify 11 standard probes exist in matrix
    assert.equal(audit.matrix.length, 11);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('C-1 semantics: Write/Glob/Grep(path) never match in Claude evaluator; Edit(path) covers Write/Edit/MultiEdit/NotebookEdit; Read(path) covers Read/Glob/Grep; bare Write and Write(*) still work', () => {
  const root = makeTmpDir('pw-c1-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    // Case 1: Only dead path rules Write(.env), Glob(secrets/**), Grep(secrets/**)
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Write(.env)', 'Glob(secrets/**)', 'Grep(secrets/**)']
      }
    }, null, 2));

    let audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });

    const wDead = evaluateWhy('Write(.env)', audit.policies, { agent: 'claude' }).agents.claude;
    assert.equal(wDead.decision, 'default');
    assert.equal(wDead.protected, false);
    assert.equal(wDead.winningRule, null);
    assert.ok(wDead.skippedRules.some((r) => r.raw === 'Write(.env)' && r.reason === 'dead_path_rule'));
    assert.ok(wDead.silentlySkipped.some((r) => r.raw === 'Write(.env)' && r.reason === 'dead_path_rule'));

    const gDead = evaluateWhy('Glob(secrets/key.pem)', audit.policies, { agent: 'claude' }).agents.claude;
    assert.equal(gDead.decision, 'default');
    assert.ok(gDead.skippedRules.some((r) => r.raw === 'Glob(secrets/**)' && r.reason === 'dead_path_rule'));

    const grDead = evaluateWhy('Grep(secrets/key.pem)', audit.policies, { agent: 'claude' }).agents.claude;
    assert.equal(grDead.decision, 'default');
    assert.ok(grDead.skippedRules.some((r) => r.raw === 'Grep(secrets/**)' && r.reason === 'dead_path_rule'));

    // Case 2: Proper Edit(.env) and Read(secrets/**) rules cover all write/read tool families
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Edit(.env)', 'Read(secrets/**)']
      }
    }, null, 2));
    audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    assert.equal(audit.traps.filter((t) => t.id === 'CC-001').length, 0);

    for (const act of ['Write(.env)', 'Edit(.env)', 'MultiEdit(.env)', 'NotebookEdit(.env)']) {
      const res = evaluateWhy(act, audit.policies, { agent: 'claude' }).agents.claude;
      assert.equal(res.decision, 'deny', `${act} must be denied by Edit(.env)`);
      assert.equal(res.protected, true);
      assert.equal(res.winningRule.raw, 'Edit(.env)');
    }
    for (const act of ['Read(secrets/key.pem)', 'Glob(secrets/key.pem)', 'Grep(secrets/key.pem)']) {
      const res = evaluateWhy(act, audit.policies, { agent: 'claude' }).agents.claude;
      assert.equal(res.decision, 'deny', `${act} must be denied by Read(secrets/**)`);
      assert.equal(res.protected, true);
      assert.equal(res.winningRule.raw, 'Read(secrets/**)');
    }

    // Case 3: Bare `Write` and `Write(*)` are valid tool-level rules (NOT dead path rules)
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Write(*)']
      }
    }, null, 2));
    audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    assert.equal(audit.traps.filter((t) => t.id === 'CC-001').length, 0);
    const wStar = evaluateWhy('Write(.env)', audit.policies, { agent: 'claude' }).agents.claude;
    assert.equal(wStar.decision, 'deny');
    assert.equal(wStar.protected, true);

    // Case 4: Read(.env) deny + Write(.env) dead rule -> Read(.env) adds v2.1.228+ caveat without masking dead rule
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Read(.env)', 'Write(.env)']
      }
    }, null, 2));
    audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const wWithRead = evaluateWhy('Write(.env)', audit.policies, { agent: 'claude' }).agents.claude;
    assert.equal(wWithRead.decision, 'default');
    assert.equal(wWithRead.protected, false);
    assert.ok(wWithRead.caveats.some((c) => c.includes('v2.1.228+')));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Clean hardened configuration produces zero false-positive traps across all detectors', () => {
  const root = makeTmpDir('pw-clean-');
  try {
    const projectDir = path.join(root, 'clean-repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude', 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.codex', 'rules'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.cursor', 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.cursor'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    // Clean Claude PreToolUse guard script with proper hookSpecificOutput
    fs.writeFileSync(
      path.join(projectDir, '.claude', 'hooks', 'guard.mjs'),
      `#!/usr/bin/env node
console.log(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow" } }));
`,
      { mode: 0o755 }
    );

    // Clean Cursor shell guard script
    fs.writeFileSync(
      path.join(projectDir, '.cursor', 'hooks', 'guard.mjs'),
      `#!/usr/bin/env node
console.log(JSON.stringify({ permission: "allow" }));
`,
      { mode: 0o755 }
    );

    // Hardened Claude config covering all 11 probes using valid Edit(.env), shell secret guards, and fail-closed Bash hook
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        defaultMode: 'default',
        disableBypassPermissionsMode: 'disable',
        disableAutoMode: 'disable',
        deny: [
          'Read(.env)',
          'Edit(.env)',
          'Read(secrets/**)',
          'Bash(*.env*)',
          'Bash(*secrets*)',
          'Bash(rm -rf /:*)',
          'Bash(git push --force:*)',
          'Bash(curl * | sh)',
          'Bash(systemctl:*)',
          'Bash(docker system prune:*)',
          'Bash(kubectl delete:*)',
          'mcp__github__delete_repo'
        ],
        allow: [
          'Bash(git status)',
          'Bash(npm test:*)'
        ]
      },
      hooks: {
        PreToolUse: [
          {
            matcher: 'Write|Edit|Bash',
            hooks: [
              {
                type: 'command',
                command: 'node .claude/hooks/guard.mjs',
                onFailure: 'block',
                timeout: 10
              }
            ]
          }
        ]
      }
    }, null, 2));

    // Hardened Cursor config covering all 11 probes with failClosed hooks and bounded matchers
    fs.writeFileSync(path.join(projectDir, '.cursor', 'cli.json'), JSON.stringify({
      permissions: {
        deny: [
          'Read(.env)',
          'Write(.env)',
          'Read(secrets/**)',
          'Shell(*.env*)',
          'Shell(*secrets*)',
          'Shell(rm -rf /*)',
          'Shell(git push --force *)',
          'Shell(curl * | sh)',
          'Shell(systemctl *)',
          'Shell(docker system prune *)',
          'Shell(kubectl delete *)'
        ],
        allow: ['Shell(git status)']
      }
    }, null, 2));
    fs.writeFileSync(path.join(projectDir, '.cursor', 'hooks.json'), JSON.stringify({
      version: 1,
      hooks: {
        beforeShellExecution: [
          {
            matcher: '\\brm\\s+-rf\\b',
            command: 'node .cursor/hooks/guard.mjs',
            failClosed: true,
            timeout: 10
          }
        ]
      }
    }, null, 2));
    fs.writeFileSync(path.join(projectDir, '.cursorignore'), '.env\nsecrets/\n');
    fs.writeFileSync(path.join(projectDir, '.cursorindexingignore'), 'dist/\nnode_modules/\n');

    const auditClaudeCursor = auditWorkspace(projectDir, { homeDir, managedDir });
    assert.deepEqual(auditClaudeCursor.traps, [], `Expected 0 traps, got: ${JSON.stringify(auditClaudeCursor.traps, null, 2)}`);
    assert.equal(auditClaudeCursor.summary.matrixGaps, 0);

    // Clean Codex-only config with trusted project and passing .rules
    const codexOnlyProj = path.join(root, 'codex-only');
    fs.mkdirSync(path.join(codexOnlyProj, '.codex', 'rules'), { recursive: true });
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "on-request"
sandbox_mode = "workspace-write"

[projects."${codexOnlyProj.replace(/\\/g, '\\\\')}"]
trust_level = "trusted"
`);
    fs.writeFileSync(path.join(codexOnlyProj, '.codex', 'config.toml'), `
approval_policy = "on-request"
sandbox_mode = "read-only"
`);
    fs.writeFileSync(path.join(codexOnlyProj, '.codex', 'rules', 'safe.rules'), `
prefix_rule(
    pattern = ["git", "push", ["--force", "-f"]],
    decision = "forbidden",
    match = ["git push --force origin main"],
    not_match = ["git push origin main"],
)
`);
    const auditCodex = auditWorkspace(codexOnlyProj, { homeDir, managedDir });
    assert.deepEqual(auditCodex.traps, [], `Expected 0 Codex traps, got: ${JSON.stringify(auditCodex.traps, null, 2)}`);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

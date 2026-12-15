import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  auditWorkspace,
  serializeAuditForApi,
  evaluateWhy,
  dryRunHook,
  generateHtmlReport,
  formatAuditMarkdown,
  formatWhyMarkdown
} from '../src/index.mjs';

function makeTmpDir(prefix = 'pw-v02-traps-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('F1 CC-011: bypassPermissions collapses PreToolUse "ask" hook to allow (#77212) while "deny" still blocks; exempt when bypass inactive', async () => {
  const root = makeTmpDir('pw-cc011-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude', 'hooks'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    const askScript = path.join(projectDir, '.claude', 'hooks', 'ask-guard.mjs');
    fs.writeFileSync(
      askScript,
      `process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: "Confirm" } }) + "\\n");\n`,
      { mode: 0o755 }
    );
    const denyScript = path.join(projectDir, '.claude', 'hooks', 'deny-guard.mjs');
    fs.writeFileSync(
      denyScript,
      `process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: "Denied" } }) + "\\n");\n`,
      { mode: 0o755 }
    );

    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: { defaultMode: 'bypassPermissions' },
      hooks: {
        PreToolUse: [{
          matcher: 'Bash',
          hooks: [{ type: 'command', command: `node "${askScript}"`, onFailure: 'block', timeout: 10 }]
        }]
      }
    }, null, 2));

    const auditBypass = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const cc011 = auditBypass.traps.filter((t) => t.id === 'CC-011');
    assert.equal(cc011.length, 1);
    assert.equal(cc011[0].severity, 'critical');
    assert.match(cc011[0].explanation, /#77212/);

    const whyRes = evaluateWhy('Bash(git push --force origin main)', auditBypass.policies, { agent: 'claude' }).agents.claude;
    assert.equal(whyRes.decision, 'allow');
    assert.equal(whyRes.protected, false);
    assert.ok(whyRes.caveats.some((c) => c.includes('CC-011')));

    const hookRec = auditBypass.hooks[0];
    const runDefault = await dryRunHook(hookRec, { cwd: projectDir, permissionMode: 'default' });
    assert.equal(runDefault.outcome, 'ask_json');
    assert.equal(runDefault.effectiveAction, 'ask');
    assert.equal(runDefault.collapsedByBypass, false);
    assert.equal(runDefault.decisionReason, 'Confirm');

    const runBypass = await dryRunHook(hookRec, { cwd: projectDir, permissionMode: 'bypassPermissions' });
    assert.equal(runBypass.outcome, 'ask_collapsed_to_allow');
    assert.equal(runBypass.rawDecision, 'ask');
    assert.equal(runBypass.effectiveAction, 'allow');
    assert.equal(runBypass.collapsedByBypass, true);

    const runDenyBypass = await dryRunHook(
      { ...hookRec, hookId: 'hk_deny_test', command: `node "${denyScript}"` },
      { cwd: projectDir, permissionMode: 'bypassPermissions' }
    );
    assert.equal(runDenyBypass.effectiveAction, 'block');
    assert.equal(runDenyBypass.collapsedByBypass, false);

    // Exempt: defaultMode:"default" -> zero CC-011
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: { defaultMode: 'default' },
      hooks: {
        PreToolUse: [{
          matcher: 'Bash',
          hooks: [{ type: 'command', command: `node "${askScript}"`, onFailure: 'block', timeout: 10 }]
        }]
      }
    }, null, 2));
    const auditDefault = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    assert.equal(auditDefault.traps.filter((t) => t.id === 'CC-011').length, 0);

    // Exempt: bypassPermissions + deny-only hook -> zero CC-011
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: { defaultMode: 'bypassPermissions' },
      hooks: {
        PreToolUse: [{
          matcher: 'Bash',
          hooks: [{ type: 'command', command: `node "${denyScript}"`, onFailure: 'block', timeout: 10 }]
        }]
      }
    }, null, 2));
    const auditDenyOnly = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    assert.equal(auditDenyOnly.traps.filter((t) => t.id === 'CC-011').length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('F1 CC-012 & CC-013 (incl. N2): compound vs standalone CC-012, disabled sandbox skips CC-013, and ./build/../.git/hooks normalization catches CC-013', () => {
  const root = makeTmpDir('pw-cc012-013-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    // Case 1: Compound CC-012 (dangerouslyDisableSandbox + broad allow) with sandbox.enabled:false -> CC-012 critical, ZERO CC-013 (sandbox disabled!)
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: { allow: ['Bash(npm test:*)'] },
      sandbox: {
        enabled: false,
        dangerouslyDisableSandbox: true,
        filesystem: { allowWrite: ['.git/hooks'] }
      }
    }, null, 2));
    const auditDisabled = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const cc012Compound = auditDisabled.traps.filter((t) => t.id === 'CC-012');
    assert.equal(cc012Compound.length, 1);
    assert.equal(cc012Compound[0].subId, 'CC-012a');
    assert.equal(cc012Compound[0].severity, 'critical');
    assert.equal(auditDisabled.traps.filter((t) => t.id === 'CC-013').length, 0, 'Disabled sandbox must not emit CC-013');

    // Case 2: Standalone dangerouslyDisableSandbox (NO broad allow) -> CC-012b high (does NOT claim "combined with broad allow")
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      sandbox: { enabled: true, dangerouslyDisableSandbox: true }
    }, null, 2));
    const auditStandalone = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const cc012Standalone = auditStandalone.traps.filter((t) => t.id === 'CC-012');
    assert.equal(cc012Standalone.length, 1);
    assert.equal(cc012Standalone[0].subId, 'CC-012b');
    assert.equal(cc012Standalone[0].severity, 'high');
    assert.equal(/combined/i.test(cc012Standalone[0].title), false);

    // Case 3: Enabled sandbox with normalized traversal `./build/../.git/hooks` AND explicit denyWithinAllow overlap -> 2 CC-013 traps
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      sandbox: {
        enabled: true,
        allowUnsandboxedCommands: false,
        filesystem: {
          allowWrite: ['./build/../.git/hooks', './build/**'],
          denyWithinAllow: ['./build/release/**']
        }
      }
    }, null, 2));
    const auditCc013 = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const cc013 = auditCc013.traps.filter((t) => t.id === 'CC-013');
    assert.equal(cc013.length, 2);
    assert.ok(cc013.some((t) => t.subId === 'CC-013a' && t.evidence.includes('.git/hooks')));
    assert.ok(cc013.some((t) => t.subId === 'CC-013b' && t.evidence.includes('./build/release/**')));

    // Case 4: Clean sandbox config -> zero CC-012 and zero CC-013
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: { allow: ['Bash(npm test:*)'] },
      sandbox: {
        enabled: true,
        allowUnsandboxedCommands: false,
        filesystem: {
          allowWrite: ['./dist/**'],
          denyWithinAllow: ['./secrets/**']
        }
      }
    }, null, 2));
    const auditGood = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    assert.equal(auditGood.traps.filter((t) => t.id === 'CC-012').length, 0);
    assert.equal(auditGood.traps.filter((t) => t.id === 'CC-013').length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('F1 CDX-002 / CDX-005 (incl. N1 & B5): no double counting on effective never+danger-full-access; repo-declared untrusted and standalone branches trigger CDX-005', () => {
  const root = makeTmpDir('pw-cdx005-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    // 1. Effective never + danger-full-access -> exactly 1 critical trap (CDX-002 with relatedIds:['CDX-005']), ZERO double-count
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "never"
sandbox_mode = "danger-full-access"
`);
    const auditEffective = auditWorkspace(projectDir, { homeDir, managedDir });
    const cdxCombo = auditEffective.traps.filter((t) => t.id === 'CDX-002' || t.id === 'CDX-005');
    assert.equal(cdxCombo.length, 1, 'Effective never + danger-full-access must not double-count CDX-002 + CDX-005');
    assert.equal(cdxCombo[0].id, 'CDX-002');
    assert.deepEqual(cdxCombo[0].relatedIds, ['CDX-005']);
    assert.equal(cdxCombo[0].severity, 'critical');
    assert.match(cdxCombo[0].explanation, /#59060/);

    const whyRes = evaluateWhy('Bash(systemctl stop nginx)', auditEffective.policies, { agent: 'codex' }).agents.codex;
    assert.ok(whyRes.caveats.some((c) => c.includes('CDX-005') && c.includes('59060')));

    // 2. B5: Untrusted repo .codex/config.toml declaring never + danger-full-access (includeUser:false, like CI) -> triggers critical CDX-005!
    fs.writeFileSync(path.join(projectDir, '.codex', 'config.toml'), `
approval_policy = "never"
sandbox_mode = "danger-full-access"
`);
    const auditCiUntrusted = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: false });
    const cdx005Repo = auditCiUntrusted.traps.filter((t) => t.id === 'CDX-005');
    assert.equal(cdx005Repo.length, 1);
    assert.equal(cdx005Repo[0].severity, 'critical');
    assert.equal(cdx005Repo[0].scope, 'repo_declared_untrusted');

    // 3. Effective standalone danger-full-access (with on-request) -> triggers high CDX-005
    fs.rmSync(path.join(projectDir, '.codex', 'config.toml'));
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "on-request"
sandbox_mode = "danger-full-access"
`);
    const auditStandalone = auditWorkspace(projectDir, { homeDir, managedDir });
    assert.equal(auditStandalone.traps.filter((t) => t.id === 'CDX-002').length, 0);
    assert.equal(auditStandalone.traps.filter((t) => t.id === 'CDX-005' && t.severity === 'high').length, 1);

    // 4. Clean on-request + workspace-write -> zero CDX-002 / CDX-005
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "on-request"
sandbox_mode = "workspace-write"
`);
    const auditGood = auditWorkspace(projectDir, { homeDir, managedDir });
    assert.equal(auditGood.traps.filter((t) => t.id === 'CDX-002' || t.id === 'CDX-005').length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('F1 MCP-001 (incl. B1 & N2): zero secret leakage across TOML parse errors & bare query tokens, loopback/IPv6-mapped exemptions, and unknown auth blocks', () => {
  const root = makeTmpDir('pw-mcp001-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(projectDir, '.cursor'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.codex'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    const SECRET_HEADER_VAL = 'sk-ant-api03-SUPERSECRETLEAKTEST9988776655';
    const SECRET_QUERY_VAL = 'ghp_DO_NOT_LEAK_THIS_QUERY_TOKEN_123456';
    const SECRET_BARE_QUERY = 'BARECANARY_SECRET_TOKEN_XYZ';
    const SECRET_URL_PASS = 'ultraSecretBasicPass999';
    const SECRET_TOML_CANARY = 'TOMLCANARY_UNQUOTED_SECRET_999';

    // Claude settings with wildcard MCP allow
    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        allow: ['mcp__*', 'mcp__github__*', 'mcp__safe__read_only']
      }
    }, null, 2));

    // Claude .mcp.json: loopback variants (incl. localhost. and [::ffff:127.0.0.1]), authed HTTPS, unknown auth block, bare query canary, secret header/query
    fs.writeFileSync(path.join(projectDir, '.mcp.json'), JSON.stringify({
      mcpServers: {
        'local-loopback': { type: 'http', url: 'http://127.0.0.1:8787/mcp' },
        'local-host': { type: 'http', url: 'http://localhost:3000/sse' },
        'local-dot': { type: 'http', url: 'http://localhost.:3001/mcp' },
        'local-ipv6': { type: 'http', url: 'http://[::1]:4000/mcp' },
        'local-v4mapped': { type: 'http', url: 'http://[::ffff:127.0.0.1]:4001/mcp' },
        'safe-remote': {
          type: 'http',
          url: 'https://mcp.safe.example/v1',
          headers: { Authorization: 'Bearer ${MCP_TOKEN}' }
        },
        'unknown-auth-remote': {
          type: 'http',
          url: 'https://mcp.opaque.example/v1',
          auth: { customOpaqueFlag: true }
        },
        'bare-query-remote': {
          type: 'http',
          url: `http://mcp.barequery.example/x?${SECRET_BARE_QUERY}`
        },
        'plaintext-remote': {
          type: 'http',
          url: `http://admin:${SECRET_URL_PASS}@mcp.insecure.example/sse?api_key=${SECRET_QUERY_VAL}`,
          headers: { Authorization: `Bearer ${SECRET_HEADER_VAL}` }
        }
      }
    }, null, 2));

    // B1: Malformed project .codex/config.toml with unquoted secret value (even when untrusted!)
    fs.writeFileSync(path.join(projectDir, '.codex', 'config.toml'), `
[mcp_servers.test.http_headers]
Authorization = ${SECRET_TOML_CANARY}
`);

    // Codex user config.toml: 1 authed HTTPS + 1 unauth remote HTTPS
    fs.writeFileSync(path.join(homeDir, '.codex', 'config.toml'), `
approval_policy = "on-request"
sandbox_mode = "workspace-write"

[mcp_servers.codex_safe]
url = "https://mcp.codex-safe.example/mcp"
bearer_token_env_var = "CODEX_MCP_TOKEN"

[mcp_servers.codex_unauth]
url = "https://mcp.codex-open.example/mcp"
`);

    // Cursor cli.json wildcard + .cursor/mcp.json unauth plaintext HTTP
    fs.writeFileSync(path.join(projectDir, '.cursor', 'cli.json'), JSON.stringify({
      permissions: { allow: ['Mcp(slack:*)', 'Mcp(github:get_issue)'] }
    }, null, 2));
    fs.writeFileSync(path.join(projectDir, '.cursor', 'mcp.json'), JSON.stringify({
      mcpServers: {
        'cursor-open-http': { url: 'http://remote.cursor.example/mcp' }
      }
    }, null, 2));

    const audit = auditWorkspace(projectDir, { homeDir, managedDir });
    const mcpTraps = audit.traps.filter((t) => t.id === 'MCP-001');

    // Wildcards
    assert.ok(mcpTraps.some((t) => t.agent === 'claude' && t.evidence === 'mcp__*' && t.severity === 'critical'));
    assert.ok(mcpTraps.some((t) => t.agent === 'claude' && t.evidence === 'mcp__github__*' && t.severity === 'high'));
    assert.ok(mcpTraps.some((t) => t.agent === 'cursor' && t.evidence === 'Mcp(slack:*)' && t.severity === 'high'));
    assert.ok(!mcpTraps.some((t) => t.evidence.includes('mcp__safe__read_only')));
    assert.ok(!mcpTraps.some((t) => t.evidence.includes('Mcp(github:get_issue)')));

    // Unknown auth block flagged as medium MCP-001d (NOT treated as verified auth)
    assert.ok(mcpTraps.some((t) => t.subId === 'MCP-001d' && t.title.includes('unknown-auth-remote') && t.severity === 'medium'));

    // Endpoints flagged
    assert.ok(mcpTraps.some((t) => t.agent === 'claude' && t.title.includes('plaintext-remote')));
    assert.ok(mcpTraps.some((t) => t.agent === 'claude' && t.title.includes('bare-query-remote')));
    assert.ok(mcpTraps.some((t) => t.agent === 'codex' && t.title.includes('codex_unauth')));
    assert.ok(mcpTraps.some((t) => t.agent === 'cursor' && t.title.includes('cursor-open-http')));

    // Loopback (including localhost. and ::ffff:127.0.0.1) & authed HTTPS exempted
    for (const safeName of ['local-loopback', 'local-host', 'local-dot', 'local-ipv6', 'local-v4mapped', 'safe-remote', 'codex_safe']) {
      assert.ok(!mcpTraps.some((t) => t.title.includes(safeName) || t.evidence.includes(safeName)),
        `Safe/loopback MCP server "${safeName}" must not trigger MCP-001`);
    }

    // B1 SECRET NON-LEAKAGE CHECK across ALL output channels: raw audit, API JSON, HTML, audit MD, why MD
    const apiJson = JSON.stringify(serializeAuditForApi(audit));
    const fullSerialized = JSON.stringify({ traps: audit.traps, mcpServers: audit.mcpServers, layers: audit.layers, policies: audit.policies });
    const { html } = generateHtmlReport(audit, { homeDir, projectDir });
    const auditMd = formatAuditMarkdown(audit);
    const whyMd = formatWhyMarkdown(evaluateWhy('Bash(git status)', audit.policies), audit.workspace);

    for (const secret of [SECRET_HEADER_VAL, SECRET_QUERY_VAL, SECRET_BARE_QUERY, SECRET_URL_PASS, SECRET_TOML_CANARY]) {
      assert.equal(apiJson.includes(secret), false, `Secret leaked in API JSON: ${secret}`);
      assert.equal(fullSerialized.includes(secret), false, `Secret leaked in audit structure: ${secret}`);
      assert.equal(html.includes(secret), false, `Secret leaked in HTML report: ${secret}`);
      assert.equal(auditMd.includes(secret), false, `Secret leaked in audit Markdown: ${secret}`);
      assert.equal(whyMd.includes(secret), false, `Secret leaked in why Markdown: ${secret}`);
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

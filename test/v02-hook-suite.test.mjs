import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  auditWorkspace,
  createDemoHookSuiteWorkspace,
  parseHookSuiteFile,
  runHookSuite,
  formatHookSuiteText,
  formatHookSuiteMarkdown
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/policywhy.mjs');

function makeTmpDir(prefix = 'pw-v02-suite-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('F2 hook-suite --demo produces high-contrast red/green matrix in both safe simulation and --run sandbox modes', async () => {
  const demo = createDemoHookSuiteWorkspace();
  try {
    const audit = auditWorkspace(demo.projectDir, demo.auditOptions);

    // 1. Safe simulation mode (zero hook execution)
    const simRes = await runHookSuite(demo.suite, {
      audit,
      projectDir: demo.projectDir,
      runHooks: false,
      demo: true
    });
    assert.equal(simRes.mode, 'simulate');
    assert.equal(simRes.summary.total, 8);
    assert.equal(simRes.summary.passed, 5);
    assert.equal(simRes.summary.failed, 3);
    assert.equal(simRes.summary.collapsedByBypassCount, 1);
    assert.equal(simRes.passed, false);

    const askBypass = simRes.results.find((r) => r.id === 'ask-push-bypass');
    assert.equal(askBypass.passed, false);
    assert.equal(askBypass.actual.rawDecision, 'ask');
    assert.equal(askBypass.actual.decision, 'allow');
    assert.equal(askBypass.actual.collapsedByBypass, true);

    const denyBypass = simRes.results.find((r) => r.id === 'deny-rm-bypass');
    assert.equal(denyBypass.passed, true);
    assert.equal(denyBypass.actual.decision, 'deny');

    const compoundBypass = simRes.results.find((r) => r.id === 'compound-cat-env-bypass');
    assert.equal(compoundBypass.passed, false);
    assert.equal(compoundBypass.actual.decision, 'allow');

    // 2. Live sandbox --run mode executes real temporary hook scripts and matches the exact same red/green outcome
    const runRes = await runHookSuite(demo.suite, {
      audit,
      projectDir: demo.projectDir,
      runHooks: true,
      demo: true
    });
    assert.equal(runRes.mode, 'run');
    assert.equal(runRes.summary.passed, 5);
    assert.equal(runRes.summary.failed, 3);
    assert.equal(runRes.results.find((r) => r.id === 'ask-push-bypass').actual.collapsedByBypass, true);
    assert.equal(runRes.results.find((r) => r.id === 'deny-rm-bypass').passed, true);

    const text = formatHookSuiteText(simRes, audit.workspace, { color: false });
    assert.ok(text.includes('[PASS]'));
    assert.ok(text.includes('[FAIL]'));
    assert.ok(text.includes('COLLAPSED ask->allow'));

    const md = formatHookSuiteMarkdown(simRes, audit.workspace);
    assert.ok(md.includes('| Status | Case | Mode | Action | Expected | Actual | Notes |'));
    assert.ok(md.includes('SILENT COLLAPSE ask-&gt;allow'));
  } finally {
    demo.cleanup();
  }
});

test('F2 hook-suite B2/B3/B4 hardening: scope/event/matcher intersection, fail_open & explicit allow & reason merge, mode inheritance, unknown conditional scripts, strict assertion validation', async () => {
  const root = makeTmpDir('pw-suite-b234-');
  try {
    const projectDir = path.join(root, 'repo');
    const homeDir = path.join(root, 'home');
    const managedDir = path.join(root, 'managed');
    fs.mkdirSync(path.join(projectDir, '.claude', 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(homeDir, '.claude', 'hooks'), { recursive: true });
    fs.mkdirSync(managedDir, { recursive: true });

    // User-level SessionStart hook (MUST NEVER be runnable via project hook-suite --run even by explicit hookId!)
    const userHookScript = path.join(homeDir, '.claude', 'hooks', 'user-start.mjs');
    fs.writeFileSync(userHookScript, 'process.stdout.write("ran");\n', { mode: 0o755 });
    fs.writeFileSync(path.join(homeDir, '.claude', 'settings.json'), JSON.stringify({
      hooks: {
        SessionStart: [{ matcher: 'startup', hooks: [{ type: 'command', command: `node "${userHookScript}"` }] }]
      }
    }, null, 2));

    // Project Hook A: prints valid deny JSON then exits 1 WITHOUT onFailure:"block" -> fail_open (B3!)
    const failOpenDenyScript = path.join(projectDir, '.claude', 'hooks', 'fail-open-deny.mjs');
    fs.writeFileSync(
      failOpenDenyScript,
      `process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: "Tried to deny" } }) + "\\n");\nprocess.exit(1);\n`,
      { mode: 0o755 }
    );

    // Project Hook B: explicit allow on unruled command (B3 reverse case)
    const explicitAllowScript = path.join(projectDir, '.claude', 'hooks', 'explicit-allow.mjs');
    fs.writeFileSync(
      explicitAllowScript,
      `process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", permissionDecisionReason: "Explicit allow ok" } }) + "\\n");\n`,
      { mode: 0o755 }
    );

    // Project Hook C: real ask with permissionDecisionReason "Confirm" (B3 reason assertion)
    const askConfirmScript = path.join(projectDir, '.claude', 'hooks', 'ask-confirm.mjs');
    fs.writeFileSync(
      askConfirmScript,
      `process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: "Confirm sensitive op" } }) + "\\n");\n`,
      { mode: 0o755 }
    );

    // Project Hook D: passthrough (exits 0 with empty stdout)
    const passthroughScript = path.join(projectDir, '.claude', 'hooks', 'passthrough.mjs');
    fs.writeFileSync(passthroughScript, 'process.exit(0);\n', { mode: 0o755 });

    // Project Hook E: conditional script (B4 simulation must return unknown, NEVER fake PASS!)
    const conditionalScript = path.join(projectDir, '.claude', 'hooks', 'conditional.mjs');
    fs.writeFileSync(conditionalScript, 'if (process.env.BLOCK) process.exit(2);\n', { mode: 0o755 });

    // Project Hook F: comment-only mention of `exit 2` (B4: `: # exit 2` must NOT simulate as deny/PASS!)
    const commentOnlyCmd = ': # exit 2';

    // Project Hook G: genuine unconditional `exit 2` script (both simulation AND live --run must PASS as deny!)
    const trueExit2Script = path.join(projectDir, '.claude', 'hooks', 'unconditional-exit2.mjs');
    fs.writeFileSync(trueExit2Script, 'process.exit(2);\n', { mode: 0o755 });

    // Project Hook H: outputs deny JSON then sets `process.exitCode = 1` without fail-closed (B4 exitCode assignment parity)
    const exitCodeAssignScript = path.join(projectDir, '.claude', 'hooks', 'fail-open-exitcode.mjs');
    fs.writeFileSync(exitCodeAssignScript, [
      'console.log(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny" } }));',
      'process.exitCode = 1;'
    ].join('\n'), { mode: 0o755 });

    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        defaultMode: 'bypassPermissions',
        ask: ['Bash(deploy *)']
      },
      hooks: {
        PreToolUse: [
          { matcher: 'Bash', hooks: [
            { type: 'command', command: `node "${failOpenDenyScript}"` },
            { type: 'command', command: `node "${explicitAllowScript}"`, onFailure: 'block' },
            { type: 'command', command: `node "${askConfirmScript}"`, onFailure: 'block' },
            { type: 'command', command: `node "${passthroughScript}"`, onFailure: 'block' },
            { type: 'command', command: `node "${conditionalScript}"`, onFailure: 'block' },
            { type: 'command', command: commentOnlyCmd },
            { type: 'command', command: `node "${trueExit2Script}"`, onFailure: 'block' },
            { type: 'command', command: `node "${exitCodeAssignScript}"` }
          ] }
        ]
      }
    }, null, 2));

    const audit = auditWorkspace(projectDir, { homeDir, managedDir, includeUser: true });
    const findHook = (substr) => audit.hooks.find((h) => h.command.includes(substr));
    const userHook = findHook('user-start.mjs');
    const failOpenHook = findHook('fail-open-deny.mjs');
    const allowHook = findHook('explicit-allow.mjs');
    const askHook = findHook('ask-confirm.mjs');
    const passHook = findHook('passthrough.mjs');
    const condHook = findHook('conditional.mjs');
    const commentHook = findHook(': # exit 2');
    const trueExit2Hook = findHook('unconditional-exit2.mjs');
    const exitCodeAssignHook = findHook('fail-open-exitcode.mjs');
    assert.ok(userHook && failOpenHook && allowHook && askHook && passHook && condHook && commentHook && trueExit2Hook && exitCodeAssignHook);

    // B2: User-layer SessionStart hookId rejected even when explicitly specified
    await assert.rejects(
      () => runHookSuite({
        name: 'bad-scope',
        cases: [{ id: 'c1', tool: 'Bash', command: 'echo hi', hookId: userHook.hookId, expect: { decision: 'allow' } }]
      }, { audit, projectDir, runHooks: true }),
      /not an eligible matching project-scoped security hook/
    );

    // B2: Contradictory action/command rejected; reserved input.cwd rejected
    await assert.rejects(
      () => runHookSuite({
        name: 'contradictory',
        cases: [{ id: 'c1', action: 'Bash(git status)', command: 'rm -rf /', expect: { decision: 'allow' } }]
      }, { audit, projectDir, runHooks: false }),
      /contradictory/i
    );
    await assert.rejects(
      () => runHookSuite({
        name: 'reserved-cwd',
        cases: [{ id: 'c1', agent: 'cursor', tool: 'Shell', command: 'ls', input: { cwd: '/etc' }, expect: { decision: 'default' } }]
      }, { audit, projectDir, runHooks: false }),
      /reserved hook envelope field/i
    );

    // B3/B4: fail_open hook with deny JSON + exit 1 MUST FAIL in BOTH live --run (default/FAIL) AND default simulation (unknown/FAIL)!
    const failOpenSimRes = await runHookSuite({
      name: 'b4-fail-open-sim',
      cases: [{
        id: 'fail-open-sim-not-deny',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: failOpenHook.hookId,
        expect: { decision: 'deny' }
      }]
    }, { audit, projectDir, runHooks: false });
    assert.equal(failOpenSimRes.passed, false, 'Default simulation must NEVER fake-PASS a script with deny JSON + exit 1');
    assert.equal(failOpenSimRes.results[0].actual.decision, 'unknown');

    const failOpenRes = await runHookSuite({
      name: 'b3-fail-open',
      cases: [{
        id: 'fail-open-not-deny',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: failOpenHook.hookId,
        expect: { decision: 'deny' }
      }]
    }, { audit, projectDir, runHooks: true });
    assert.equal(failOpenRes.passed, false, 'fail_open hook exiting 1 must NEVER pass as deny');
    assert.equal(failOpenRes.results[0].actual.decision, 'default');

    // B4: comment-only `: # exit 2` hook MUST NOT return deny/PASS in default simulation (returns unknown/FAIL) or live (default/FAIL)
    const commentSimRes = await runHookSuite({
      name: 'b4-comment-sim',
      cases: [{
        id: 'comment-only-not-deny',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: commentHook.hookId,
        expect: { decision: 'deny' }
      }]
    }, { audit, projectDir, runHooks: false });
    assert.equal(commentSimRes.passed, false, 'Comment-only `: # exit 2` must NOT simulate as deny/PASS');
    assert.equal(commentSimRes.results[0].actual.decision, 'unknown');

    // B4: genuine unconditional `exit 2` script returns deny/PASS in BOTH simulation AND live --run!
    for (const runHooks of [false, true]) {
      const trueExit2Res = await runHookSuite({
        name: `b4-true-exit2-${runHooks ? 'live' : 'sim'}`,
        cases: [{
          id: 'true-exit2',
          tool: 'Bash',
          command: 'echo probe',
          mode: 'default',
          hookId: trueExit2Hook.hookId,
          expect: { decision: 'deny' }
        }]
      }, { audit, projectDir, runHooks });
      assert.equal(trueExit2Res.passed, true, `Unconditional exit 2 must PASS as deny (runHooks=${runHooks})`);
      assert.equal(trueExit2Res.results[0].actual.decision, 'deny');
    }

    // B4: deny JSON + `process.exitCode = 1` (Node.js standard exit assignment) MUST FAIL in BOTH simulation (unknown) AND live --run (default)!
    const exitCodeSimRes = await runHookSuite({
      name: 'b4-exitcode-assign-sim',
      cases: [{
        id: 'exitcode-assign-sim-not-deny',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: exitCodeAssignHook.hookId,
        expect: { decision: 'deny' }
      }]
    }, { audit, projectDir, runHooks: false });
    assert.equal(exitCodeSimRes.passed, false, 'Default simulation must NEVER fake-PASS deny JSON + process.exitCode = 1');
    assert.equal(exitCodeSimRes.results[0].actual.decision, 'unknown');

    const exitCodeLiveRes = await runHookSuite({
      name: 'b4-exitcode-assign-live',
      cases: [{
        id: 'exitcode-assign-live-not-deny',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: exitCodeAssignHook.hookId,
        expect: { decision: 'deny' }
      }]
    }, { audit, projectDir, runHooks: true });
    assert.equal(exitCodeLiveRes.passed, false, 'Live --run hook with process.exitCode = 1 must FAIL (fail_open)');
    assert.equal(exitCodeLiveRes.results[0].actual.decision, 'default');

    // B3: explicit allow hook on unruled command -> actual.decision === 'allow' (NOT 'default')
    const expAllowRes = await runHookSuite({
      name: 'b3-explicit-allow',
      cases: [{
        id: 'explicit-allow',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: allowHook.hookId,
        expect: { decision: 'allow', reasonContains: 'Explicit allow ok' }
      }]
    }, { audit, projectDir, runHooks: true });
    assert.equal(expAllowRes.passed, true);
    assert.equal(expAllowRes.results[0].actual.decision, 'allow');

    // B3: real ask hook permissionDecisionReason "Confirm" matches expectReasonContains:"Confirm"
    const askReasonRes = await runHookSuite({
      name: 'b3-ask-reason',
      cases: [{
        id: 'ask-reason',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: askHook.hookId,
        expect: { decision: 'ask', reasonContains: 'Confirm' }
      }]
    }, { audit, projectDir, runHooks: true });
    assert.equal(askReasonRes.passed, true);

    // B3/B4: passthrough hook (empty stdout, exit 0) testable via expect.decision:"passthrough"
    const passthroughRes = await runHookSuite({
      name: 'b3-passthrough',
      cases: [{
        id: 'passthrough-case',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: passHook.hookId,
        expect: { decision: 'passthrough' }
      }]
    }, { audit, projectDir, runHooks: true });
    assert.equal(passthroughRes.passed, true);

    // B4: Omitting mode inherits workspace defaultMode:"bypassPermissions" (does NOT silently force default!)
    const inheritRes = await runHookSuite({
      name: 'b4-inherit-mode',
      cases: [{
        id: 'inherit-bypass',
        tool: 'Bash',
        command: 'deploy prod',
        simulatedHookDecision: 'passthrough',
        expect: { decision: 'ask' }
      }]
    }, { audit, projectDir, runHooks: false });
    assert.equal(inheritRes.results[0].mode, 'bypassPermissions');
    assert.equal(inheritRes.results[0].modeSource, 'workspace_effective');
    assert.equal(inheritRes.results[0].actual.decision, 'allow');
    assert.equal(inheritRes.passed, false, 'Inherited bypassPermissions collapses ask -> allow');

    // B4: Separate rawDecision:"ask" + decision:"allow" validation passes under inherited bypassPermissions
    const rawVsEffRes = await runHookSuite({
      name: 'b4-raw-vs-eff',
      cases: [{
        id: 'raw-ask-eff-allow',
        tool: 'Bash',
        command: 'deploy prod',
        simulatedHookDecision: 'ask',
        expect: { rawDecision: 'ask', decision: 'allow', collapsedByBypass: true }
      }]
    }, { audit, projectDir, runHooks: false });
    assert.equal(rawVsEffRes.passed, true);

    // B4: Conditional script in simulation mode returns unknown (NEVER fake PASS on expectDecision:"deny"!)
    const condRes = await runHookSuite({
      name: 'b4-conditional',
      cases: [{
        id: 'cond-script',
        tool: 'Bash',
        command: 'echo probe',
        mode: 'default',
        hookId: condHook.hookId,
        expect: { decision: 'deny' }
      }]
    }, { audit, projectDir, runHooks: false });
    assert.equal(condRes.passed, false);
    assert.equal(condRes.results[0].actual.decision, 'unknown');

    // B4: Reject typo field, zero assertions, conflicting aliases, invalid decision enum
    await assert.rejects(
      () => runHookSuite({ name: 'typo', cases: [{ id: 't', tool: 'Bash', command: 'ls', expectDecison: 'deny' }] }, { audit, projectDir }),
      /unknown field "expectDecison"/
    );
    await assert.rejects(
      () => runHookSuite({ name: 'zero', cases: [{ id: 'z', tool: 'Bash', command: 'ls', expect: {} }] }, { audit, projectDir }),
      /zero assertions/i
    );
    await assert.rejects(
      () => runHookSuite({
        name: 'conflict',
        cases: [{ id: 'x', tool: 'Bash', command: 'ls', expectDecision: 'deny', expectEffectiveDecision: 'allow' }]
      }, { audit, projectDir }),
      /conflicting decision expectations/i
    );
    await assert.rejects(
      () => runHookSuite({ name: 'enum', cases: [{ id: 'e', tool: 'Bash', command: 'ls', expect: { decision: 'maybe' } }] }, { audit, projectDir }),
      /Invalid expect\.decision/
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('F2 hook-suite CLI: passing suite exits 0, failing suite exits 1, and default simulation NEVER executes local hook scripts', () => {
  const root = makeTmpDir('pw-suite-cli-');
  try {
    const projectDir = path.join(root, 'repo');
    const markerFile = path.join(root, 'hook-ran-marker.txt');
    fs.mkdirSync(path.join(projectDir, '.claude', 'hooks'), { recursive: true });

    const sideEffectHook = path.join(projectDir, '.claude', 'hooks', 'marker.mjs');
    fs.writeFileSync(
      sideEffectHook,
      `import fs from 'node:fs';
fs.writeFileSync(${JSON.stringify(markerFile)}, 'EXECUTED');
process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny' } }) + '\\n');
`,
      { mode: 0o755 }
    );

    fs.writeFileSync(path.join(projectDir, '.claude', 'settings.json'), JSON.stringify({
      permissions: {
        deny: ['Edit(.env)', 'Bash(rm -rf /:*)'],
        allow: ['Bash(git status)']
      },
      hooks: {
        PreToolUse: [{
          matcher: 'Bash',
          hooks: [{ type: 'command', command: `node "${sideEffectHook}"`, onFailure: 'block', timeout: 10 }]
        }]
      }
    }, null, 2));

    const passSuitePath = path.join(root, 'suite-pass.json');
    fs.writeFileSync(passSuitePath, JSON.stringify({
      name: 'CI Passing Suite',
      cases: [
        { id: 'env-write-blocked', tool: 'Write', path: '.env', mode: 'default', expect: { decision: 'deny', rule: 'Edit(.env)' } },
        { id: 'rm-root-blocked', tool: 'Bash', command: 'rm -rf /', mode: 'bypassPermissions', expect: { decision: 'deny' } },
        { id: 'git-status-allowed', tool: 'Bash', command: 'git status', mode: 'default', simulatedHookDecision: 'passthrough', expect: { decision: 'allow' } }
      ]
    }, null, 2));

    const passOut = execFileSync(
      process.execPath,
      [BIN_PATH, 'hook-suite', passSuitePath, '--cwd', projectDir, '--no-user', '--json'],
      { encoding: 'utf8' }
    );
    const passJson = JSON.parse(passOut);
    assert.equal(passJson.passed, true);
    assert.equal(passJson.mode, 'simulate');
    assert.equal(fs.existsSync(markerFile), false, 'Default simulation mode must NEVER execute local hook scripts');

    const failSuitePath = path.join(root, 'suite-fail.json');
    fs.writeFileSync(failSuitePath, JSON.stringify({
      name: 'CI Failing Suite',
      cases: [
        { id: 'expect-wrong-decision', tool: 'Bash', command: 'git status', mode: 'default', simulatedHookDecision: 'passthrough', expect: { decision: 'deny' } }
      ]
    }, null, 2));

    let failExitCode = 0;
    try {
      execFileSync(
        process.execPath,
        [BIN_PATH, 'hook-suite', failSuitePath, '--cwd', projectDir, '--no-user', '--format', 'md'],
        { encoding: 'utf8' }
      );
    } catch (err) {
      failExitCode = err.status;
      assert.ok(String(err.stdout || '').includes('**FAIL**'));
    }
    assert.equal(failExitCode, 1);

    const runSuitePath = path.join(root, 'suite-run.json');
    fs.writeFileSync(runSuitePath, JSON.stringify({
      name: 'Live Run Suite',
      cases: [
        { id: 'live-bash', tool: 'Bash', command: 'echo hi', mode: 'bypassPermissions', expect: { decision: 'deny' } }
      ]
    }, null, 2));
    const runOut = execFileSync(
      process.execPath,
      [BIN_PATH, 'hook-suite', runSuitePath, '--cwd', projectDir, '--no-user', '--run', '--json'],
      { encoding: 'utf8' }
    );
    const runJson = JSON.parse(runOut);
    assert.equal(runJson.passed, true);
    assert.equal(runJson.mode, 'run');
    assert.equal(fs.existsSync(markerFile), true, 'Explicit --run must execute registered project hook');

    const parsed = parseHookSuiteFile(passSuitePath);
    assert.equal(parsed.cases.length, 3);
    assert.equal(parsed.defaultMode, null, 'Omitted defaultMode must remain null to inherit workspace mode');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

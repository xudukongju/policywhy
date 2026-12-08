import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  dryRunHook,
  buildOfficialHookPayload,
  CLAUDE_STDOUT_TRUNCATION_LIMIT,
  DEFAULT_CLAUDE_HOOK_TIMEOUT_SEC,
  DEFAULT_DRY_RUN_TIMEOUT_CAP_MS
} from '../src/engine/hook-runner.mjs';
import { computeHookId } from '../src/utils/hook-id.mjs';

function makeTmpDir(prefix = 'pw-hooks-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// Write a hook script to disk and invoke it via `node "<path>"` so the command
// behaves identically under POSIX sh and Windows cmd.exe (cmd.exe does not strip
// single quotes, so `node -e '...'` fixtures are POSIX-only).
function writeHookScript(dir, name, body) {
  const scriptPath = path.join(dir, name);
  fs.writeFileSync(scriptPath, body);
  return `node "${scriptPath}"`;
}

test('computeHookId is deterministic and buildOfficialHookPayload constructs 2026 Claude & Cursor payloads', () => {
  const rec = {
    agent: 'claude',
    layer: 'project_shared',
    event: 'PreToolUse',
    matcher: 'Write|Edit',
    file: '/tmp/a/.claude/settings.json',
    line: 12,
    command: 'node guard.mjs'
  };
  assert.equal(computeHookId(rec), computeHookId({ ...rec }));
  assert.match(computeHookId(rec), /^hk_[0-9a-f]{12}$/);

  const claudePayload = buildOfficialHookPayload(rec, { cwd: '/tmp/a' });
  assert.equal(claudePayload.hook_event_name, 'PreToolUse');
  assert.equal(claudePayload.tool_name, 'Write');
  assert.ok(claudePayload.tool_input.file_path.endsWith('.env'));

  const cursorPayload = buildOfficialHookPayload({
    agent: 'cursor',
    event: 'beforeShellExecution',
    matcher: 'rm'
  }, { cwd: '/tmp/a' });
  assert.equal(cursorPayload.hook_event_name, 'beforeShellExecution');
  assert.ok(cursorPayload.command.includes('rm'));
});

test('dryRunHook sanitizes child env (strips secrets, sets POLICYWHY_DRY_RUN=1) and handles exit 0, exit 2, fail-open, fail-closed, JSON misuse, timeout seconds unit (C-2), and streaming UTF-8 / per-field truncation (I-2)', async () => {
  const dir = makeTmpDir();
  try {
    // 1. Env sanitization script
    const envScript = path.join(dir, 'check-env.mjs');
    fs.writeFileSync(envScript, `
      process.stdout.write(JSON.stringify({
        dryRun: process.env.POLICYWHY_DRY_RUN,
        hasAnthropic: 'ANTHROPIC_API_KEY' in process.env,
        hasOpenAi: 'OPENAI_API_KEY' in process.env,
        hasGithub: 'GITHUB_TOKEN' in process.env,
        hasAws: 'AWS_SECRET_ACCESS_KEY' in process.env
      }));
    `);

    const envRes = await dryRunHook(
      { hookId: 'hk_env', agent: 'claude', event: 'PreToolUse', type: 'command', command: `node "${envScript}"`, file: envScript, line: 1 },
      {
        cwd: dir,
        sourceEnv: {
          ...process.env,
          ANTHROPIC_API_KEY: 'sk-ant-secret-value-123456',
          OPENAI_API_KEY: 'sk-proj-secret-value-123456',
          GITHUB_TOKEN: 'ghp_123456789012345678901234567890',
          AWS_SECRET_ACCESS_KEY: 'super-secret-aws'
        }
      }
    );
    assert.equal(envRes.exitCode, 0);
    assert.equal(envRes.parsedJson.dryRun, '1');
    assert.equal(envRes.parsedJson.hasAnthropic, false);
    assert.equal(envRes.parsedJson.hasOpenAi, false);
    assert.equal(envRes.parsedJson.hasGithub, false);
    assert.equal(envRes.parsedJson.hasAws, false);
    assert.ok(!envRes.envKeysPassed.includes('ANTHROPIC_API_KEY'));
    // Default Claude timeout is 600s, capped at 15,000ms for dry-run
    assert.equal(envRes.configuredTimeoutSec, DEFAULT_CLAUDE_HOOK_TIMEOUT_SEC);
    assert.equal(envRes.effectiveTimeoutMs, DEFAULT_DRY_RUN_TIMEOUT_CAP_MS);
    assert.equal(envRes.timeoutMs, DEFAULT_DRY_RUN_TIMEOUT_CAP_MS);
    assert.equal(envRes.timeoutCapped, true);

    // 2. Exit 2 explicit block
    const exit2Res = await dryRunHook(
      { hookId: 'hk_e2', agent: 'claude', event: 'PreToolUse', type: 'command', command: 'node -e "process.stderr.write(\'denied\'); process.exit(2)"', file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(exit2Res.exitCode, 2);
    assert.equal(exit2Res.outcome, 'block');
    assert.equal(exit2Res.effectiveAction, 'block');

    // 3. Exit 1 without onFailure:"block" -> fail_open
    const failOpenRes = await dryRunHook(
      { hookId: 'hk_fo', agent: 'claude', event: 'PreToolUse', type: 'command', command: 'node -e "process.exit(1)"', onFailure: null, failClosed: false, file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(failOpenRes.outcome, 'fail_open');
    assert.equal(failOpenRes.effectiveAction, 'allow');

    // 4. Exit 1 with onFailure:"block" -> block_on_error (fail-closed)
    const failClosedRes = await dryRunHook(
      { hookId: 'hk_fc', agent: 'claude', event: 'PreToolUse', type: 'command', command: 'node -e "process.exit(1)"', onFailure: 'block', failClosed: true, file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(failClosedRes.outcome, 'block_on_error');
    assert.equal(failClosedRes.effectiveAction, 'block');

    // 5. Wrong JSON layer (top-level permissionDecision without hookSpecificOutput)
    const badJsonRes = await dryRunHook(
      { hookId: 'hk_bj', agent: 'claude', event: 'PreToolUse', type: 'command', command: writeHookScript(dir, 'bad-json.mjs', 'console.log(JSON.stringify({permissionDecision:"deny"}));\n'), file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(badJsonRes.exitCode, 0);
    assert.equal(badJsonRes.outcome, 'allow');
    assert.ok(badJsonRes.jsonSchemaIssues.length > 0);

    // 6. Plain-text >10,000 char stdout truncation alert
    const bigRes = await dryRunHook(
      { hookId: 'hk_big', agent: 'claude', event: 'PreToolUse', type: 'command', command: writeHookScript(dir, 'big-stdout.mjs', 'process.stdout.write("x".repeat(12050));\n'), file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(bigRes.truncationWarning, true);
    assert.ok(bigRes.stdoutChars > CLAUDE_STDOUT_TRUNCATION_LIMIT);
    assert.equal(bigRes.stdoutChars, 12050);
    assert.deepEqual(bigRes.exceededTruncationFields, ['plainStdout']);
    assert.ok(bigRes.warnings.some((w) => w.includes('10000') || w.includes('plainStdout')));

    // 7. C-2: Official `timeout: 30` means 30 SECONDS (NOT 30ms); 300ms script must complete cleanly
    const secTimeoutRes = await dryRunHook(
      {
        hookId: 'hk_sec',
        agent: 'claude',
        event: 'PreToolUse',
        type: 'command',
        command: 'node -e "setTimeout(() => process.stdout.write(\'ok\'), 300)"',
        timeout: 30,
        file: dir,
        line: 1
      },
      { cwd: dir }
    );
    assert.equal(secTimeoutRes.timedOut, false);
    assert.equal(secTimeoutRes.outcome, 'allow');
    assert.equal(secTimeoutRes.configuredTimeoutSec, 30);
    assert.equal(secTimeoutRes.effectiveTimeoutMs, DEFAULT_DRY_RUN_TIMEOUT_CAP_MS);
    assert.equal(secTimeoutRes.timeoutCapped, true);

    // Short seconds timeout (timeout: 2 -> 2000ms) is NOT capped
    const shortSecRes = await dryRunHook(
      {
        hookId: 'hk_sec2',
        agent: 'claude',
        event: 'PreToolUse',
        type: 'command',
        command: 'node -e "process.stdout.write(\'fast\')"',
        timeout: 2,
        file: dir,
        line: 1
      },
      { cwd: dir }
    );
    assert.equal(shortSecRes.configuredTimeoutSec, 2);
    assert.equal(shortSecRes.effectiveTimeoutMs, 2000);
    assert.equal(shortSecRes.timeoutCapped, false);

    // 8. Hard timeout override kills runaway hook cleanly
    const timeoutRes = await dryRunHook(
      { hookId: 'hk_to', agent: 'claude', event: 'PreToolUse', type: 'command', command: 'node -e "setTimeout(() => {}, 10000)"', onFailure: 'block', failClosed: true, file: dir, line: 1 },
      { cwd: dir, timeoutMs: 250 }
    );
    assert.equal(timeoutRes.timedOut, true);
    assert.equal(timeoutRes.outcome, 'timeout');
    assert.equal(timeoutRes.effectiveAction, 'block');
    // Windows taskkill/teardown can add several seconds on CI runners; the hard
    // semantic assertions above (timedOut/timeout/block) are platform-independent.
    assert.ok(timeoutRes.durationMs < (process.platform === 'win32' ? 12000 : 3000));

    // 9. I-2: Multi-byte UTF-8 across 64KB chunks (30,000 CJK chars = 90,000 bytes) -> exact code point count
    const cjkRes = await dryRunHook(
      { hookId: 'hk_cjk', agent: 'claude', event: 'PreToolUse', type: 'command', command: writeHookScript(dir, 'cjk-stdout.mjs', 'process.stdout.write("中".repeat(30000));\n'), file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(cjkRes.stdoutBytes, 90000);
    assert.equal(cjkRes.stdoutChars, 30000);
    assert.equal(cjkRes.truncationWarning, true);

    // 10. I-2: Surrogate-pair emoji ('😀'.repeat(9999)) must NOT double-count as 19,998
    const emojiUnderRes = await dryRunHook(
      { hookId: 'hk_em1', agent: 'claude', event: 'PreToolUse', type: 'command', command: writeHookScript(dir, 'emoji-stdout.mjs', 'process.stdout.write("😀".repeat(9999));\n'), file: dir, line: 1 },
      { cwd: dir }
    );
    assert.equal(emojiUnderRes.stdoutChars, 9999);
    assert.equal(emojiUnderRes.truncationWarning, false);

    // 11. I-2: JSON per-field truncation — two 8,000-char fields (>16KB total) do NOT trigger truncation
    const jsonOkRes = await dryRunHook(
      {
        hookId: 'hk_jok',
        agent: 'claude',
        event: 'PreToolUse',
        type: 'command',
        command: writeHookScript(dir, 'json-ok.mjs', 'process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", additionalContext: "a".repeat(8000) }, systemMessage: "b".repeat(8000) }));\n'),
        file: dir,
        line: 1
      },
      { cwd: dir }
    );
    assert.ok(jsonOkRes.stdoutChars > 16000);
    assert.equal(jsonOkRes.truncationWarning, false);
    assert.deepEqual(jsonOkRes.exceededTruncationFields, []);
    assert.equal(jsonOkRes.truncationFields['hookSpecificOutput.additionalContext'], 8000);
    assert.equal(jsonOkRes.truncationFields.systemMessage, 8000);

    // 12. I-2: JSON per-field truncation — single 10,001-char systemMessage DOES trigger truncation
    const jsonOverRes = await dryRunHook(
      {
        hookId: 'hk_jover',
        agent: 'claude',
        event: 'PreToolUse',
        type: 'command',
        command: writeHookScript(dir, 'json-over.mjs', 'process.stdout.write(JSON.stringify({ systemMessage: "b".repeat(10001) }));\n'),
        file: dir,
        line: 1
      },
      { cwd: dir }
    );
    assert.equal(jsonOverRes.truncationWarning, true);
    assert.deepEqual(jsonOverRes.exceededTruncationFields, ['systemMessage']);
    assert.equal(jsonOverRes.truncationFields.systemMessage, 10001);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

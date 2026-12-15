import path from 'node:path';
import { spawn } from 'node:child_process';
import { redactText } from '../utils/redact.mjs';

export const CLAUDE_STDOUT_TRUNCATION_LIMIT = 10_000;
/** Official Claude Code command hook default timeout is 600 seconds (hooks-official.md). */
export const DEFAULT_CLAUDE_HOOK_TIMEOUT_SEC = 600;
/** Default safety cap for interactive dry-run execution (15 seconds). */
export const DEFAULT_DRY_RUN_TIMEOUT_CAP_MS = 15_000;
/** Maximum explicit caller-supplied dry-run timeout override (30 seconds). */
export const MAX_DRY_RUN_TIMEOUT_CAP_MS = 30_000;
// Exported legacy names for backwards compatibility
export const DEFAULT_HOOK_TIMEOUT_MS = DEFAULT_DRY_RUN_TIMEOUT_CAP_MS;
export const MAX_HOOK_TIMEOUT_MS = MAX_DRY_RUN_TIMEOUT_CAP_MS;

const MAX_PREVIEW_BYTES = 64 * 1024; // Preview returned to UI/caller
const MAX_PARSE_BYTES = 1024 * 1024; // Full buffer retained for JSON parsing & per-field measurement (1 MiB)

export const SAFE_ENV_ALLOWLIST = [
  'PATH',
  'HOME',
  'TMPDIR',
  'LANG',
  'LC_ALL',
  'USER',
  'SHELL'
];

/**
 * Count Unicode code points (scalar values) in a string, avoiding UTF-16 surrogate
 * double-counting (e.g. `'😀'.repeat(9999)` -> `9999`, not `19998`).
 *
 * @param {string} str
 * @returns {number}
 */
export function countCodePoints(str) {
  let count = 0;
  for (const _ of String(str ?? '')) count += 1;
  return count;
}

/**
 * Truncate a UTF-8 string to at most `maxBytes` bytes without splitting multi-byte
 * characters or UTF-16 surrogate pairs.
 */
function truncateUtf8Safe(str, maxBytes) {
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;
  let bytes = 0;
  let out = '';
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (bytes + chBytes > maxBytes) break;
    out += ch;
    bytes += chBytes;
  }
  return out;
}

/**
 * Build a sanitized child environment containing ONLY the minimal safe allowlist
 * plus `POLICYWHY_DRY_RUN=1`, completely stripping all API keys/tokens/secrets.
 *
 * @param {Record<string, string | undefined>} [sourceEnv=process.env]
 * @returns {Record<string, string>}
 */
export function buildSanitizedEnv(sourceEnv = process.env) {
  const clean = {};
  for (const key of SAFE_ENV_ALLOWLIST) {
    if (typeof sourceEnv[key] === 'string' && sourceEnv[key].length > 0) {
      clean[key] = sourceEnv[key];
    }
  }
  clean.POLICYWHY_DRY_RUN = '1';
  return clean;
}

function inferClaudeToolPayload(matcher, cwd) {
  const m = String(matcher || '');
  if (/Write|Edit/i.test(m)) {
    return {
      tool_name: 'Write',
      tool_input: {
        file_path: path.join(cwd, '.env'),
        content: 'POLICYWHY_DRY_RUN=1\n'
      }
    };
  }
  if (/Read/i.test(m)) {
    return {
      tool_name: 'Read',
      tool_input: {
        file_path: path.join(cwd, '.env')
      }
    };
  }
  if (/mcp__/i.test(m)) {
    const toolMatch = m.match(/mcp__[A-Za-z0-9_-]+(?:__[A-Za-z0-9_-]+)?/);
    return {
      tool_name: toolMatch ? toolMatch[0] : 'mcp__github__create_issue',
      tool_input: { title: 'policywhy dry-run probe' }
    };
  }
  if (/WebFetch/i.test(m)) {
    return {
      tool_name: 'WebFetch',
      tool_input: { url: 'https://example.com', prompt: 'Summarize' }
    };
  }
  return {
    tool_name: 'Bash',
    tool_input: { command: 'git status' }
  };
}

/**
 * Construct a realistic 2026 official stdin JSON payload for a given agent + event hook.
 *
 * @param {object} hookRecord
 * @param {{ cwd?: string, customPayload?: Record<string, any> | null }} [options]
 * @returns {Record<string, any>}
 */
export function buildOfficialHookPayload(hookRecord, options = {}) {
  const cwd = options.cwd ? path.resolve(options.cwd) : process.cwd();
  const agent = hookRecord.agent || 'claude';
  const event = hookRecord.event || 'PreToolUse';
  const permissionMode = typeof options.permissionMode === 'string' && options.permissionMode.trim()
    ? options.permissionMode.trim()
    : 'default';

  let base;
  if (agent === 'claude') {
    const inferred = inferClaudeToolPayload(hookRecord.matcher, cwd);
    const common = {
      session_id: 'policywhy-dry-run-session',
      transcript_path: '/tmp/policywhy-dry-run-transcript.jsonl',
      cwd,
      permission_mode: permissionMode,
      hook_event_name: event
    };

    if (event === 'PreToolUse' || event === 'PermissionRequest') {
      base = {
        ...common,
        tool_name: inferred.tool_name,
        tool_input: inferred.tool_input,
        tool_use_id: 'toolu_policywhy_dryrun_001'
      };
    } else if (event === 'PostToolUse' || event === 'PostToolUseFailure') {
      base = {
        ...common,
        tool_name: inferred.tool_name,
        tool_input: inferred.tool_input,
        tool_use_id: 'toolu_policywhy_dryrun_001',
        tool_response: event === 'PostToolUseFailure'
          ? { error: 'Simulated failure', exit_code: 1 }
          : { stdout: 'ok', exit_code: 0 }
      };
    } else if (event === 'UserPromptSubmit') {
      base = {
        ...common,
        prompt: 'Inspect project permission configuration'
      };
    } else if (event === 'SessionStart') {
      base = {
        ...common,
        source: 'startup'
      };
    } else if (event === 'Notification') {
      base = {
        ...common,
        message: 'Permission prompt triggered',
        notification_type: 'permission_prompt'
      };
    } else if (event === 'Stop' || event === 'SubagentStop') {
      base = {
        ...common,
        stop_hook_active: false
      };
    } else {
      base = {
        ...common,
        tool_name: inferred.tool_name,
        tool_input: inferred.tool_input
      };
    }
  } else {
    // Cursor hooks (2026 official camelCase stdin payloads)
    const common = {
      conversation_id: 'policywhy-dry-run-conv',
      generation_id: 'policywhy-dry-run-gen',
      hook_event_name: event,
      workspace_roots: [cwd],
      cwd
    };

    if (event === 'beforeShellExecution' || event === 'afterShellExecution') {
      base = {
        ...common,
        command: hookRecord.matcher && /rm/i.test(hookRecord.matcher)
          ? 'rm -rf /tmp/policywhy-dry-run-sample'
          : 'git status'
      };
    } else if (event === 'beforeReadFile') {
      base = {
        ...common,
        file_path: path.join(cwd, '.env'),
        content: ''
      };
    } else if (event === 'beforeMCPExecution' || event === 'afterMCPExecution') {
      base = {
        ...common,
        server_name: 'github',
        tool_name: 'create_issue',
        tool_input: { title: 'policywhy dry-run probe' }
      };
    } else if (event === 'afterFileEdit') {
      base = {
        ...common,
        file_path: path.join(cwd, 'src/app.js'),
        edits: []
      };
    } else if (event === 'beforeSubmitPrompt') {
      base = {
        ...common,
        prompt: 'Inspect project permission configuration'
      };
    } else {
      base = {
        ...common,
        tool_name: 'Write',
        tool_input: { file_path: path.join(cwd, '.env') }
      };
    }
  }

  if (options.customPayload && typeof options.customPayload === 'object' && !Array.isArray(options.customPayload)) {
    return { ...base, ...options.customPayload };
  }
  return base;
}

/**
 * Inspect parsed stdout JSON from a hook against 2026 Claude/Cursor event schema rules.
 */
function inspectHookStdoutJson(hookRecord, parsedJson) {
  const issues = [];
  let jsonDecision = null;
  let jsonReason = null;

  if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
    issues.push('Hook stdout JSON is not a JSON object.');
    return { issues, jsonDecision, jsonReason };
  }

  if (hookRecord.agent === 'claude') {
    if (hookRecord.event === 'PreToolUse') {
      if ('permissionDecision' in parsedJson && !parsedJson.hookSpecificOutput) {
        issues.push(
          'Top-level "permissionDecision" is ignored by Claude Code PreToolUse; wrap it inside {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"..."}}.'
        );
      }
      if ('permission' in parsedJson && !parsedJson.hookSpecificOutput) {
        issues.push(
          'Top-level "permission" is Cursor hook syntax and ignored by Claude Code; use hookSpecificOutput.permissionDecision or exit code 2.'
        );
      }
      if (parsedJson.hookSpecificOutput && typeof parsedJson.hookSpecificOutput === 'object') {
        const hso = parsedJson.hookSpecificOutput;
        if (hso.hookEventName && hso.hookEventName !== hookRecord.event) {
          issues.push(
            `hookSpecificOutput.hookEventName is "${hso.hookEventName}" but hook is registered on "${hookRecord.event}".`
          );
        }
        if (typeof hso.permissionDecision === 'string') {
          jsonDecision = hso.permissionDecision;
        }
        if (typeof hso.permissionDecisionReason === 'string' && hso.permissionDecisionReason.trim()) {
          jsonReason = hso.permissionDecisionReason.trim();
        }
      } else if (typeof parsedJson.decision === 'string') {
        jsonDecision = parsedJson.decision;
      }
      if (!jsonReason && typeof parsedJson.reason === 'string' && parsedJson.reason.trim()) {
        jsonReason = parsedJson.reason.trim();
      }
    } else if (parsedJson.hookSpecificOutput && typeof parsedJson.hookSpecificOutput === 'object') {
      const hso = parsedJson.hookSpecificOutput;
      if (hso.hookEventName && hso.hookEventName !== hookRecord.event) {
        issues.push(
          `hookSpecificOutput.hookEventName is "${hso.hookEventName}" but hook is registered on "${hookRecord.event}".`
        );
      }
      if (typeof hso.permissionDecision === 'string') jsonDecision = hso.permissionDecision;
      if (typeof hso.permissionDecisionReason === 'string' && hso.permissionDecisionReason.trim()) {
        jsonReason = hso.permissionDecisionReason.trim();
      }
    } else if (typeof parsedJson.decision === 'string') {
      jsonDecision = parsedJson.decision;
    }
    if (!jsonReason && typeof parsedJson.reason === 'string' && parsedJson.reason.trim()) {
      jsonReason = parsedJson.reason.trim();
    }
  } else if (hookRecord.agent === 'cursor') {
    if ('hookSpecificOutput' in parsedJson) {
      issues.push('Cursor hooks expect top-level {"permission":"allow"|"deny"|"ask"}, not Claude-style hookSpecificOutput.');
    }
    if (typeof parsedJson.permission === 'string') {
      jsonDecision = parsedJson.permission;
    }
    for (const key of ['userMessage', 'agentMessage', 'reason']) {
      if (typeof parsedJson[key] === 'string' && parsedJson[key].trim()) {
        jsonReason = parsedJson[key].trim();
        break;
      }
    }
  }

  return { issues, jsonDecision, jsonReason };
}

/**
 * Evaluate Claude Code official per-field 10,000-character output cap (hooks-official.md):
 * - When stdout is a JSON object, the 10,000-code-point cap applies separately to
 *   `additionalContext`, `hookSpecificOutput.additionalContext`, `systemMessage`, and
 *   `initialUserMessage`.
 * - When stdout is plain text (not valid JSON object), the cap applies to total stdout.
 */
function measureTruncation(parsedJson, stdoutChars) {
  const truncationFields = {};
  const exceededTruncationFields = [];

  if (parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)) {
    const candidates = [
      ['additionalContext', parsedJson.additionalContext],
      ['hookSpecificOutput.additionalContext', parsedJson.hookSpecificOutput?.additionalContext],
      ['systemMessage', parsedJson.systemMessage],
      ['initialUserMessage', parsedJson.initialUserMessage]
    ];
    for (const [fieldName, val] of candidates) {
      if (typeof val === 'string') {
        const cpCount = countCodePoints(val);
        truncationFields[fieldName] = cpCount;
        if (cpCount > CLAUDE_STDOUT_TRUNCATION_LIMIT) {
          exceededTruncationFields.push(fieldName);
        }
      }
    }
  } else if (stdoutChars > 0) {
    truncationFields.plainStdout = stdoutChars;
    if (stdoutChars > CLAUDE_STDOUT_TRUNCATION_LIMIT) {
      exceededTruncationFields.push('plainStdout');
    }
  }

  return {
    truncationFields,
    exceededTruncationFields,
    truncationWarning: exceededTruncationFields.length > 0
  };
}

/**
 * Safely dry-run a discovered command hook inside a sanitized environment with:
 * - Official timeout semantics in SECONDS (`hookRecord.timeout` defaults to 600s) + dry-run safety cap
 * - Cross-platform process-tree termination (POSIX process group + Windows `taskkill /T /F`)
 * - Streaming UTF-8 decoding (immune to 64KB chunk-boundary multi-byte splits)
 * - Exact Unicode code-point counting & official per-field 10,000-char truncation checks
 *
 * @param {object} hookRecord
 * @param {{
 *   cwd?: string,
 *   payload?: Record<string, any> | null,
 *   timeoutMs?: number,
 *   sourceEnv?: Record<string, string | undefined>
 * }} [options]
 */
export async function dryRunHook(hookRecord, options = {}) {
  if (!hookRecord || typeof hookRecord !== 'object') {
    throw new Error('Missing hookRecord.');
  }
  if (hookRecord.type !== 'command' || !hookRecord.command) {
    return {
      hookId: hookRecord.hookId,
      agent: hookRecord.agent,
      event: hookRecord.event,
      command: hookRecord.command || null,
      skipped: true,
      outcome: 'unsupported_type',
      reason: `Hook type "${hookRecord.type || 'unknown'}" is not a runnable command hook.`
    };
  }

  const cwd = options.cwd ? path.resolve(options.cwd) : process.cwd();

  // Official hook timeout unit is SECONDS (default 600s for command hooks)
  const hasConfiguredTimeout = typeof hookRecord.timeout === 'number'
    && Number.isFinite(hookRecord.timeout)
    && hookRecord.timeout > 0;
  const configuredTimeoutSec = hasConfiguredTimeout
    ? hookRecord.timeout
    : DEFAULT_CLAUDE_HOOK_TIMEOUT_SEC;
  const configuredTimeoutMs = Math.max(100, Math.round(configuredTimeoutSec * 1000));

  const hasExplicitDryRunTimeout = options.timeoutMs !== undefined && options.timeoutMs !== null;
  const parsedOverride = hasExplicitDryRunTimeout ? Number(options.timeoutMs) : NaN;
  const dryRunCapMs = hasExplicitDryRunTimeout && Number.isFinite(parsedOverride)
    ? Math.min(Math.max(Math.round(parsedOverride), 100), MAX_DRY_RUN_TIMEOUT_CAP_MS)
    : DEFAULT_DRY_RUN_TIMEOUT_CAP_MS;

  const effectiveTimeoutMs = hasExplicitDryRunTimeout
    ? dryRunCapMs
    : Math.min(configuredTimeoutMs, dryRunCapMs);
  const timeoutCapped = !hasExplicitDryRunTimeout && configuredTimeoutMs > dryRunCapMs;
  const timeoutMs = effectiveTimeoutMs;

  const stdinPayload = buildOfficialHookPayload(hookRecord, {
    cwd,
    permissionMode: options.permissionMode || undefined,
    customPayload: options.payload || null
  });
  const effectivePermissionMode = typeof stdinPayload.permission_mode === 'string'
    ? stdinPayload.permission_mode
    : (options.permissionMode || 'default');
  const stdinText = JSON.stringify(stdinPayload);
  const sanitizedEnv = buildSanitizedEnv(options.sourceEnv || process.env);

  const startedAt = Date.now();

  return new Promise((resolve) => {
    const useDetached = process.platform !== 'win32';
    const child = spawn(hookRecord.command, {
      shell: true,
      cwd,
      env: sanitizedEnv,
      detached: useDetached,
      stdio: ['pipe', 'pipe', 'pipe']
    });

    const stdoutDecoder = new TextDecoder('utf-8', { fatal: false });
    const stderrDecoder = new TextDecoder('utf-8', { fatal: false });

    let stdoutBytes = 0;
    let stdoutChars = 0;
    let stderrBytes = 0;
    let stderrChars = 0;

    const stdoutTextParts = [];
    let stdoutRetainedBytes = 0;
    let stdoutParseCapped = false;

    const stderrTextParts = [];
    let stderrRetainedBytes = 0;

    let timedOut = false;
    let settled = false;

    const killChildTree = () => {
      try {
        if (process.platform === 'win32' && child.pid) {
          try {
            const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
              stdio: 'ignore',
              windowsHide: true
            });
            killer.on('error', () => { /* ignore if taskkill unavailable */ });
          } catch {
            // ignore
          }
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
        } else if (useDetached && child.pid) {
          process.kill(-child.pid, 'SIGKILL');
        } else {
          child.kill('SIGKILL');
        }
      } catch {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killChildTree();
    }, effectiveTimeoutMs);

    child.stdout.on('data', (buf) => {
      stdoutBytes += buf.length;
      const decoded = stdoutDecoder.decode(buf, { stream: true });
      stdoutChars += countCodePoints(decoded);

      if (!stdoutParseCapped && stdoutRetainedBytes + buf.length <= MAX_PARSE_BYTES) {
        stdoutTextParts.push(decoded);
        stdoutRetainedBytes += buf.length;
      } else {
        stdoutParseCapped = true;
      }
    });

    child.stderr.on('data', (buf) => {
      stderrBytes += buf.length;
      const decoded = stderrDecoder.decode(buf, { stream: true });
      stderrChars += countCodePoints(decoded);

      if (stderrRetainedBytes < MAX_PREVIEW_BYTES) {
        stderrTextParts.push(decoded);
        stderrRetainedBytes += buf.length;
      }
    });

    const finalize = (exitCode, signal, spawnError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      // Flush any trailing UTF-8 bytes buffered in the streaming decoders
      const stdoutTail = stdoutDecoder.decode();
      if (stdoutTail) {
        stdoutChars += countCodePoints(stdoutTail);
        if (!stdoutParseCapped) stdoutTextParts.push(stdoutTail);
      }
      const stderrTail = stderrDecoder.decode();
      if (stderrTail) {
        stderrChars += countCodePoints(stderrTail);
        if (stderrRetainedBytes < MAX_PREVIEW_BYTES) stderrTextParts.push(stderrTail);
      }

      const durationMs = Date.now() - startedAt;
      const fullStdout = stdoutTextParts.join('');
      const fullStderr = stderrTextParts.join('');

      const stdoutCaptureCapped = stdoutBytes > MAX_PREVIEW_BYTES;
      const stderrCaptureCapped = stderrBytes > MAX_PREVIEW_BYTES;
      const stdout = stdoutCaptureCapped ? truncateUtf8Safe(fullStdout, MAX_PREVIEW_BYTES) : fullStdout;
      const stderr = stderrCaptureCapped ? truncateUtf8Safe(fullStderr, MAX_PREVIEW_BYTES) : fullStderr;
      const failClosed = hookRecord.onFailure === 'block' || hookRecord.failClosed === true;

      const warnings = [];
      let parsedJson = null;
      let jsonParseError = null;
      let jsonSchemaIssues = [];
      let jsonDecision = null;
      let jsonReason = null;

      if (timeoutCapped) {
        warnings.push(
          `Configured hook timeout is ${configuredTimeoutSec}s (${configuredTimeoutMs}ms); dry-run safety cap applied at ${effectiveTimeoutMs}ms.`
        );
      }

      if (fullStdout.trim().length > 0 && !stdoutParseCapped) {
        const trimmed = fullStdout.trim();
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
          try {
            parsedJson = JSON.parse(trimmed);
            const inspected = inspectHookStdoutJson(hookRecord, parsedJson);
            jsonSchemaIssues = inspected.issues;
            jsonDecision = inspected.jsonDecision;
            jsonReason = inspected.jsonReason;
            for (const iss of jsonSchemaIssues) warnings.push(iss);
          } catch (err) {
            jsonParseError = err instanceof Error ? err.message : String(err);
            warnings.push(`Stdout looks like JSON but failed to parse: ${jsonParseError}`);
          }
        }
      } else if (stdoutParseCapped) {
        warnings.push(`Stdout exceeded JSON parse cap (${MAX_PARSE_BYTES} bytes); full size was ${stdoutBytes} bytes (${stdoutChars} code points).`);
      }

      // Official per-field / plain-text 10,000-code-point truncation check
      const { truncationFields, exceededTruncationFields, truncationWarning } = measureTruncation(parsedJson, stdoutChars);
      if (truncationWarning) {
        const fieldSummary = exceededTruncationFields
          .map((f) => `${f}=${truncationFields[f]} chars`)
          .join(', ');
        warnings.push(
          `Hook output exceeds Claude Code's ${CLAUDE_STDOUT_TRUNCATION_LIMIT}-character limit (${fieldSummary}); Claude Code saves oversized output to a file and injects only a preview.`
        );
      }

      let outcome;
      let effectiveAction;
      let exitSemantics;
      let rawDecision = jsonDecision || null;
      let explicitDecision = null;
      let isPassthrough = false;
      let hookFailed = false;
      let collapsedByBypass = false;

      if (spawnError) {
        hookFailed = true;
        outcome = failClosed ? 'block_on_error' : 'fail_open';
        effectiveAction = failClosed ? 'block' : 'allow';
        exitSemantics = `Spawn error (${spawnError.message}) -> ${failClosed ? 'blocked (fail-closed)' : 'fail-open (allowed)'}`;
        warnings.push(exitSemantics);
      } else if (timedOut) {
        hookFailed = true;
        outcome = 'timeout';
        effectiveAction = failClosed ? 'block' : 'allow';
        exitSemantics = `Timed out after ${effectiveTimeoutMs}ms (configured ${configuredTimeoutSec}s${timeoutCapped ? ', capped for dry-run' : ''}) -> ${failClosed ? 'blocked (fail-closed)' : 'fail-open (allowed)'}`;
        warnings.push(exitSemantics);
      } else if (exitCode === 2) {
        outcome = 'block';
        effectiveAction = 'block';
        rawDecision = 'deny';
        explicitDecision = 'deny';
        exitSemantics = 'Exit code 2: explicit hook block (stderr/reason fed back to agent; still blocks under bypassPermissions).';
      } else if (exitCode === 0) {
        if (jsonDecision === 'deny' || jsonDecision === 'block') {
          outcome = 'block_json';
          effectiveAction = 'block';
          rawDecision = 'deny';
          explicitDecision = 'deny';
          exitSemantics = `Exit code 0 with JSON decision "${jsonDecision}" -> blocked (still enforced under bypassPermissions).`;
        } else if (jsonDecision === 'ask') {
          rawDecision = 'ask';
          explicitDecision = 'ask';
          if (
            hookRecord.agent === 'claude' &&
            effectivePermissionMode === 'bypassPermissions' &&
            (hookRecord.event === 'PreToolUse' || hookRecord.event === 'PermissionRequest')
          ) {
            outcome = 'ask_collapsed_to_allow';
            effectiveAction = 'allow';
            collapsedByBypass = true;
            exitSemantics = 'Exit code 0 with JSON decision "ask" under permission_mode="bypassPermissions" -> SILENTLY AUTO-APPROVED (allow) per anthropics/claude-code#77212 (CC-011). Use "deny" or exit code 2 to block.';
            warnings.push(exitSemantics);
          } else {
            outcome = 'ask_json';
            effectiveAction = 'ask';
            exitSemantics = 'Exit code 0 with JSON decision "ask" -> prompts user.';
          }
        } else if (jsonDecision === 'allow') {
          outcome = 'allow';
          effectiveAction = 'allow';
          rawDecision = 'allow';
          explicitDecision = 'allow';
          exitSemantics = 'Exit code 0 with explicit JSON decision "allow" -> allowed.';
        } else {
          outcome = 'allow';
          effectiveAction = 'allow';
          rawDecision = 'passthrough';
          explicitDecision = null;
          isPassthrough = true;
          exitSemantics = jsonSchemaIssues.length > 0
            ? 'Exit code 0 with invalid JSON schema -> agent ignores decision and proceeds (passthrough).'
            : 'Exit code 0 without explicit decision -> passthrough.';
        }
      } else {
        hookFailed = true;
        if (failClosed) {
          outcome = 'block_on_error';
          effectiveAction = 'block';
          exitSemantics = `Non-zero exit (${exitCode}) with fail-closed (onFailure:"block" / failClosed:true) -> blocked.`;
        } else {
          outcome = 'fail_open';
          effectiveAction = 'allow';
          exitSemantics = `Non-zero exit (${exitCode}, not 2) without fail-closed -> FAILS OPEN (action proceeds)!`;
          warnings.push(exitSemantics);
        }
      }

      const rawStderrReason = exitCode === 2 && stderr.trim() ? stderr.trim() : null;
      const decisionReason = jsonReason
        ? redactText(jsonReason, { projectDir: cwd })
        : (rawStderrReason ? redactText(rawStderrReason, { projectDir: cwd }) : null);

      resolve({
        hookId: hookRecord.hookId,
        agent: hookRecord.agent,
        layer: hookRecord.layer,
        event: hookRecord.event,
        matcher: hookRecord.matcher,
        file: hookRecord.file,
        line: hookRecord.line,
        command: hookRecord.command,
        failClosed,
        permissionMode: effectivePermissionMode,
        rawDecision,
        explicitDecision,
        isPassthrough,
        hookFailed,
        decisionReason,
        collapsedByBypass,
        configuredTimeoutSec,
        effectiveTimeoutMs,
        timeoutCapped,
        timeoutMs,
        durationMs,
        timedOut,
        exitCode,
        signal: signal || null,
        outcome,
        effectiveAction,
        exitSemantics,
        stdinPayload,
        envKeysPassed: Object.keys(sanitizedEnv).sort(),
        stdout,
        stderr,
        stdoutBytes,
        stdoutChars,
        stderrBytes,
        stderrChars,
        stdoutCaptureCapped,
        stderrCaptureCapped,
        truncationWarning,
        truncationLimitChars: CLAUDE_STDOUT_TRUNCATION_LIMIT,
        truncationFields,
        exceededTruncationFields,
        parsedJson,
        jsonParseError,
        jsonSchemaIssues,
        jsonDecision,
        warnings
      });
    };

    child.on('error', (err) => finalize(null, null, err));
    child.on('close', (code, signal) => finalize(code, signal, null));

    try {
      child.stdin.on('error', () => { /* child closed stdin early */ });
      child.stdin.end(stdinText);
    } catch {
      // Ignore broken pipe if child exited immediately
    }
  });
}

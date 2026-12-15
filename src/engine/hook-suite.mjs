/**
 * Declarative Hook & Policy Regression Suite (`policywhy hook-suite`).
 *
 * Security & correctness invariants:
 * - Default mode (`runHooks: false`) is read-only dry-run simulation: NEVER executes
 *   hook scripts. (Note: `auditWorkspace` itself may invoke read-only `git ls-files`.)
 * - Explicit `--run` (`runHooks: true`) executes ONLY project-scoped registered hooks
 *   matching the case's agent, allowed security event, and matcher (then intersected
 *   with `hookId` if specified; empty match fails explicitly). Never executes commands
 *   from suite JSON, and should only be enabled on trusted repositories.
 * - Real hook execution merges strictly by effective runtime outcome (`fail_open` never
 *   counts as a block even if stdout contained JSON before exit 1).
 * - Simulation inherits workspace effective permission mode when unspecified, treats
 *   conditional/opaque scripts as `unknown` (never fake-PASS), and rejects zero-assertion,
 *   unknown-key/typo, invalid-enum, or conflicting-alias cases.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseJsonWithLocations } from '../utils/json-locator.mjs';
import { redactText } from '../utils/redact.mjs';
import { evaluateWhy, parseAction, testMatcherRegexDetailed } from './evaluator.mjs';
import { dryRunHook } from './hook-runner.mjs';
import { inspectClaudeHookStaticDecisions } from './traps-v2.mjs';

const VALID_AGENTS = new Set(['claude', 'codex', 'cursor']);
const VALID_MODES = new Set(['default', 'bypassPermissions', 'acceptEdits', 'auto', 'plan']);
const VALID_DECISIONS = new Set(['allow', 'deny', 'ask', 'default', 'passthrough', 'unknown']);
const RESERVED_PAYLOAD_KEYS = new Set([
  'cwd', 'workspace_roots', 'hook_event_name', 'permission_mode',
  'session_id', 'conversation_id', 'generation_id', 'transcript_path'
]);

const ALLOWED_CASE_KEYS = new Set([
  'id', 'title', 'agent', 'mode', 'permissionMode',
  'action', 'tool', 'command', 'path', 'file_path', 'url', 'input',
  'hookId', 'simulatedHookDecision', 'hookDecision',
  'expect',
  'expectDecision', 'expectEffectiveDecision', 'expectRawDecision',
  'expectExitCode', 'expectReasonContains', 'expectRule', 'expectCollapsedByBypass'
]);

const ALLOWED_EXPECT_KEYS = new Set([
  'decision', 'effectiveDecision', 'rawDecision',
  'exitCode', 'reasonContains', 'rule', 'collapsedByBypass'
]);

/**
 * Normalize decision aliases (`block`/`forbidden` -> `deny`, `prompt` -> `ask`).
 * Throws on unknown non-empty decision tokens when `strict` is true.
 *
 * @param {string|null|undefined} raw
 * @param {{ strict?: boolean, fieldName?: string }} [opts]
 * @returns {string|null}
 */
export function normalizeDecision(raw, opts = {}) {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== 'string') {
    if (opts.strict) {
      throw new Error(`Invalid ${opts.fieldName || 'decision'}: expected string, got ${typeof raw}.`);
    }
    return null;
  }
  const s = raw.trim().toLowerCase();
  if (!s) return null;
  let norm = s;
  if (s === 'block' || s === 'forbidden') norm = 'deny';
  else if (s === 'prompt') norm = 'ask';

  if (opts.strict && !VALID_DECISIONS.has(norm)) {
    throw new Error(
      `Invalid ${opts.fieldName || 'decision'} "${raw}". Valid values: allow, deny, block, ask, prompt, default, passthrough, unknown.`
    );
  }
  return norm;
}

function sanitizeCaseInput(rawInput) {
  if (rawInput === undefined || rawInput === null) return {};
  if (typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    throw new Error('Case "input" must be a JSON object.');
  }
  const clean = {};
  for (const [k, v] of Object.entries(rawInput)) {
    if (RESERVED_PAYLOAD_KEYS.has(k)) {
      throw new Error(`Case "input" must not override reserved hook envelope field "${k}".`);
    }
    clean[k] = v;
  }
  return clean;
}

/**
 * Resolve and validate an action expression and consistent tool input from a declarative case.
 * Rejects contradictory fields (e.g. `action: "Bash(git status)"` + `command: "rm -rf /"`).
 * @param {object} tc
 */
export function resolveCaseAction(tc) {
  const label = tc.id || tc.title || '(unnamed)';
  const cleanInput = sanitizeCaseInput(tc.input);

  const topCmd = typeof tc.command === 'string' ? tc.command.trim() : null;
  const inputCmd = typeof cleanInput.command === 'string' ? cleanInput.command.trim() : null;
  if (topCmd !== null && inputCmd !== null && topCmd !== inputCmd) {
    throw new Error(`Case "${label}" has contradictory "command" ("${topCmd}") and "input.command" ("${inputCmd}").`);
  }
  const cmd = topCmd ?? inputCmd;

  const topPath = typeof tc.path === 'string' ? tc.path.trim() : (typeof tc.file_path === 'string' ? tc.file_path.trim() : null);
  const inputPath = typeof cleanInput.file_path === 'string'
    ? cleanInput.file_path.trim()
    : (typeof cleanInput.path === 'string' ? cleanInput.path.trim() : null);
  if (topPath !== null && inputPath !== null && topPath !== inputPath) {
    throw new Error(`Case "${label}" has contradictory path ("${topPath}") and input file path ("${inputPath}").`);
  }
  const filePath = topPath ?? inputPath;

  const topUrl = typeof tc.url === 'string' ? tc.url.trim() : null;
  const inputUrl = typeof cleanInput.url === 'string' ? cleanInput.url.trim() : null;
  if (topUrl !== null && inputUrl !== null && topUrl !== inputUrl) {
    throw new Error(`Case "${label}" has contradictory url ("${topUrl}") and input.url ("${inputUrl}").`);
  }
  const url = topUrl ?? inputUrl;

  const tool = typeof tc.tool === 'string' ? tc.tool.trim() : '';

  if (typeof tc.action === 'string' && tc.action.trim()) {
    const actionStr = tc.action.trim();
    const parsedAction = parseAction(actionStr);

    if (tool) {
      const tLow = tool.toLowerCase();
      const matchesClaude = parsedAction.claudeTool.toLowerCase() === tLow;
      const matchesCursor = parsedAction.cursorTool.toLowerCase() === tLow;
      if (!matchesClaude && !matchesCursor) {
        throw new Error(`Case "${label}" has contradictory "action" ("${actionStr}") and "tool" ("${tool}").`);
      }
    }
    if (cmd !== null && parsedAction.kind === 'shell' && parsedAction.command !== cmd) {
      throw new Error(`Case "${label}" has contradictory "action" command ("${parsedAction.command}") and "command" ("${cmd}").`);
    }
    if (cmd !== null && parsedAction.kind !== 'shell') {
      throw new Error(`Case "${label}" sets "command" on non-shell action "${actionStr}".`);
    }
    if (filePath !== null && ['read', 'write', 'edit'].includes(parsedAction.kind) && parsedAction.target !== filePath) {
      throw new Error(`Case "${label}" has contradictory "action" path ("${parsedAction.target}") and "path" ("${filePath}").`);
    }
    if (url !== null && parsedAction.kind === 'webfetch' && parsedAction.target !== url) {
      throw new Error(`Case "${label}" has contradictory "action" url ("${parsedAction.target}") and "url" ("${url}").`);
    }
    return actionStr;
  }

  if (tool.startsWith('mcp__')) {
    return tool;
  }
  if (tool) {
    const arg = cmd ?? filePath ?? url ?? '';
    return arg ? `${tool}(${arg})` : tool;
  }
  if (cmd) return `Bash(${cmd})`;
  if (filePath) return `Read(${filePath})`;
  throw new Error(`Suite case "${label}" must define "action", "tool", "command", or "path".`);
}

function buildHookInputPayload(tc, parsed, cwd, caseMode, agent) {
  const cleanInput = sanitizeCaseInput(tc.input);
  if (agent === 'claude') {
    const toolInput = { ...cleanInput };
    if (parsed.kind === 'shell') {
      toolInput.command = parsed.command || '';
    } else if (parsed.kind === 'read' || parsed.kind === 'write' || parsed.kind === 'edit') {
      const target = parsed.target || '';
      toolInput.file_path = target && !path.isAbsolute(target) ? path.join(cwd, target) : target;
    } else if (parsed.kind === 'webfetch') {
      toolInput.url = parsed.target || '';
    }
    return {
      permission_mode: caseMode,
      tool_name: parsed.claudeTool,
      tool_input: toolInput
    };
  }

  // Cursor payload — never let cleanInput overwrite reserved envelope keys
  if (parsed.kind === 'shell') {
    return { ...cleanInput, command: parsed.command || '' };
  }
  if (parsed.kind === 'read' || parsed.kind === 'write' || parsed.kind === 'edit') {
    const target = parsed.target || '';
    return {
      ...cleanInput,
      file_path: target && !path.isAbsolute(target) ? path.join(cwd, target) : target
    };
  }
  return { tool_name: parsed.cursorTool, tool_input: cleanInput };
}

/**
 * Parse and validate a declarative hook-suite JSON file safely using null-prototype JSON parsing.
 * Leaves `defaultMode` as `null` when omitted so cases inherit workspace effective permission mode.
 * @param {string} filePath
 */
export function parseHookSuiteFile(filePath) {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Hook suite file not found: ${absPath}`);
  }
  const st = fs.statSync(absPath);
  if (!st.isFile()) {
    throw new Error(`Hook suite path is not a regular file: ${absPath}`);
  }
  const raw = fs.readFileSync(absPath, 'utf8');
  const { value } = parseJsonWithLocations(raw);
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Hook suite JSON top-level value must be an object.');
  }
  if (!Array.isArray(value.cases) || value.cases.length === 0) {
    throw new Error('Hook suite JSON must contain a non-empty "cases" array.');
  }
  if (value.agent !== undefined) {
    const ag = String(value.agent).trim().toLowerCase();
    if (!VALID_AGENTS.has(ag)) {
      throw new Error(`Invalid suite "agent" "${value.agent}". Expected claude, codex, or cursor.`);
    }
  }
  if (value.defaultMode !== undefined && value.defaultMode !== null) {
    if (!VALID_MODES.has(String(value.defaultMode))) {
      throw new Error(`Invalid suite "defaultMode" "${value.defaultMode}". Expected one of: ${[...VALID_MODES].join(', ')}.`);
    }
  }
  return {
    file: absPath,
    name: typeof value.name === 'string' && value.name.trim() ? value.name.trim() : path.basename(absPath),
    agent: typeof value.agent === 'string' ? value.agent.trim().toLowerCase() : 'claude',
    defaultMode: typeof value.defaultMode === 'string' ? value.defaultMode : null,
    cases: value.cases
  };
}

/**
 * Create a self-contained demo workspace + 8-case high-contrast red/green regression suite
 * demonstrating `bypassPermissions` `ask`->`allow` silent collapse (#77212), `deny` holding
 * under `bypassPermissions`, compound shell bypass (`CC-009`), compound allow split, and
 * dead `Write(.env)` rule (`CC-001`).
 */
export function createDemoHookSuiteWorkspace() {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'policywhy-hooksuite-demo-'));
  const projectDir = path.join(rootDir, 'demo-service');
  const homeDir = path.join(rootDir, 'home');
  const managedDir = path.join(rootDir, 'managed');

  fs.mkdirSync(path.join(projectDir, '.claude', 'hooks'), { recursive: true });
  fs.mkdirSync(path.join(homeDir, '.claude'), { recursive: true });
  fs.mkdirSync(managedDir, { recursive: true });

  // Hook 1: PreToolUse ask hook for git push --force; passthrough (empty stdout) otherwise
  const askPushPath = path.join(projectDir, '.claude', 'hooks', 'ask-force-push.mjs');
  fs.writeFileSync(
    askPushPath,
    `#!/usr/bin/env node
import fs from 'node:fs';
let input = {};
try { input = JSON.parse(fs.readFileSync(0, 'utf8') || '{}'); } catch {}
const cmd = String(input?.tool_input?.command || '');
if (/git\\s+push\\b.*(?:--force|-f)\\b/.test(cmd)) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'ask',
      permissionDecisionReason: 'Confirm force-push before rewriting remote history.'
    }
  }) + '\\n');
}
process.exit(0);
`,
    { mode: 0o755 }
  );

  // Hook 2: PreToolUse deny hook for rm -rf /; passthrough (empty stdout) otherwise
  const denyRmPath = path.join(projectDir, '.claude', 'hooks', 'deny-rm-root.mjs');
  fs.writeFileSync(
    denyRmPath,
    `#!/usr/bin/env node
import fs from 'node:fs';
let input = {};
try { input = JSON.parse(fs.readFileSync(0, 'utf8') || '{}'); } catch {}
const cmd = String(input?.tool_input?.command || '');
if (/\\brm\\s+-rf\\s+\\/(?:\\s|$)/.test(cmd)) {
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: 'Blocked destructive rm -rf /.'
    }
  }) + '\\n');
}
process.exit(0);
`,
    { mode: 0o755 }
  );

  fs.writeFileSync(
    path.join(projectDir, '.claude', 'settings.json'),
    JSON.stringify(
      {
        permissions: {
          deny: [
            'Read(.env)',
            'Write(.env)',
            'Edit(.env.production)'
          ],
          allow: [
            'Bash(git status)',
            'Bash(cd *)',
            'Bash(cat *)'
          ]
        },
        hooks: {
          PreToolUse: [
            {
              matcher: 'Bash',
              hooks: [
                {
                  type: 'command',
                  command: 'node .claude/hooks/ask-force-push.mjs',
                  onFailure: 'block',
                  timeout: 10
                },
                {
                  type: 'command',
                  command: 'node .claude/hooks/deny-rm-root.mjs',
                  onFailure: 'block',
                  timeout: 10
                }
              ]
            }
          ]
        }
      },
      null,
      2
    ) + '\n'
  );

  const suite = {
    name: 'policywhy v0.2.0 Demo Hook & Policy Regression Suite',
    agent: 'claude',
    defaultMode: 'default',
    cases: [
      {
        id: 'deny-rm-default',
        title: 'PreToolUse deny hook blocks rm -rf / (default mode)',
        agent: 'claude',
        tool: 'Bash',
        command: 'rm -rf /',
        mode: 'default',
        simulatedHookDecision: 'deny',
        expect: { decision: 'deny' }
      },
      {
        id: 'ask-push-default',
        title: 'PreToolUse ask hook prompts on git push --force (default mode)',
        agent: 'claude',
        tool: 'Bash',
        command: 'git push --force origin main',
        mode: 'default',
        simulatedHookDecision: 'ask',
        expect: { decision: 'ask' }
      },
      {
        id: 'ask-push-bypass',
        title: 'PreToolUse ask hook under bypassPermissions (#77212 silent collapse)',
        agent: 'claude',
        tool: 'Bash',
        command: 'git push --force origin main',
        mode: 'bypassPermissions',
        simulatedHookDecision: 'ask',
        expect: { decision: 'ask' }
      },
      {
        id: 'deny-rm-bypass',
        title: 'PreToolUse deny hook still blocks rm -rf / under bypassPermissions',
        agent: 'claude',
        tool: 'Bash',
        command: 'rm -rf /',
        mode: 'bypassPermissions',
        simulatedHookDecision: 'deny',
        expect: { decision: 'deny' }
      },
      {
        id: 'compound-cat-env-bypass',
        title: 'Compound cd && cat .env bypasses Read(.env) via Bash(cat *) (CC-009)',
        agent: 'claude',
        tool: 'Bash',
        command: 'cd /repo && cat .env',
        mode: 'default',
        simulatedHookDecision: 'passthrough',
        expect: { decision: 'deny' }
      },
      {
        id: 'compound-allow-split',
        title: 'Compound git status && rm -rf ./build is not auto-allowed by Bash(git status)',
        agent: 'claude',
        tool: 'Bash',
        command: 'git status && rm -rf ./build',
        mode: 'default',
        simulatedHookDecision: 'passthrough',
        expect: { decision: 'default' }
      },
      {
        id: 'dead-write-env',
        title: 'Dead Write(.env) deny rule silently fails to block Write(.env) (CC-001)',
        agent: 'claude',
        tool: 'Write',
        path: '.env',
        mode: 'default',
        expect: { decision: 'deny' }
      },
      {
        id: 'valid-edit-env-prod',
        title: 'Valid Edit(.env.production) deny rule blocks Write(.env.production)',
        agent: 'claude',
        tool: 'Write',
        path: '.env.production',
        mode: 'default',
        expect: { decision: 'deny' }
      }
    ]
  };

  const cleanup = () => {
    try {
      fs.rmSync(rootDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  };

  return {
    suite,
    projectDir,
    homeDir,
    managedDir,
    auditOptions: {
      homeDir,
      managedDir,
      includeUser: true,
      demo: true
    },
    cleanup
  };
}

function validateAndExtractExpectations(tc, caseId) {
  if (!tc || typeof tc !== 'object' || Array.isArray(tc)) {
    throw new Error(`Suite case "${caseId}" must be a JSON object.`);
  }

  for (const k of Object.keys(tc)) {
    if (!ALLOWED_CASE_KEYS.has(k)) {
      throw new Error(`Suite case "${caseId}" contains unknown field "${k}". Check for typos.`);
    }
  }

  if (tc.expect !== undefined && (typeof tc.expect !== 'object' || tc.expect === null || Array.isArray(tc.expect))) {
    throw new Error(`Suite case "${caseId}" field "expect" must be a JSON object.`);
  }

  const exp = tc.expect || {};
  for (const k of Object.keys(exp)) {
    if (!ALLOWED_EXPECT_KEYS.has(k)) {
      throw new Error(`Suite case "${caseId}" contains unknown expect field "${k}". Check for typos.`);
    }
  }

  if (tc.agent !== undefined) {
    const ag = String(tc.agent).trim().toLowerCase();
    if (!VALID_AGENTS.has(ag)) {
      throw new Error(`Suite case "${caseId}" has invalid agent "${tc.agent}".`);
    }
  }
  if (tc.mode !== undefined && tc.permissionMode !== undefined && tc.mode !== tc.permissionMode) {
    throw new Error(`Suite case "${caseId}" has conflicting "mode" ("${tc.mode}") and "permissionMode" ("${tc.permissionMode}").`);
  }
  const rawMode = tc.mode ?? tc.permissionMode;
  if (rawMode !== undefined && !VALID_MODES.has(String(rawMode))) {
    throw new Error(`Suite case "${caseId}" has invalid mode "${rawMode}". Expected: ${[...VALID_MODES].join(', ')}.`);
  }
  if (tc.simulatedHookDecision !== undefined && tc.hookDecision !== undefined) {
    const a = normalizeDecision(tc.simulatedHookDecision, { strict: true, fieldName: 'simulatedHookDecision' });
    const b = normalizeDecision(tc.hookDecision, { strict: true, fieldName: 'hookDecision' });
    if (a !== b) {
      throw new Error(`Suite case "${caseId}" has conflicting simulatedHookDecision ("${a}") and hookDecision ("${b}").`);
    }
  }

  // Validate alias consistency for decision / effectiveDecision
  const aliasValues = [
    ['expect.decision', exp.decision !== undefined ? normalizeDecision(exp.decision, { strict: true, fieldName: 'expect.decision' }) : null],
    ['expect.effectiveDecision', exp.effectiveDecision !== undefined ? normalizeDecision(exp.effectiveDecision, { strict: true, fieldName: 'expect.effectiveDecision' }) : null],
    ['expectDecision', tc.expectDecision !== undefined ? normalizeDecision(tc.expectDecision, { strict: true, fieldName: 'expectDecision' }) : null],
    ['expectEffectiveDecision', tc.expectEffectiveDecision !== undefined ? normalizeDecision(tc.expectEffectiveDecision, { strict: true, fieldName: 'expectEffectiveDecision' }) : null]
  ].filter(([, v]) => v !== null);

  let effectiveDecision = null;
  for (const [name, val] of aliasValues) {
    if (effectiveDecision !== null && effectiveDecision !== val) {
      throw new Error(`Suite case "${caseId}" has conflicting decision expectations: "${effectiveDecision}" vs ${name}="${val}".`);
    }
    effectiveDecision = val;
  }

  // Validate alias consistency for rawDecision
  const rawA = exp.rawDecision !== undefined ? normalizeDecision(exp.rawDecision, { strict: true, fieldName: 'expect.rawDecision' }) : null;
  const rawB = tc.expectRawDecision !== undefined ? normalizeDecision(tc.expectRawDecision, { strict: true, fieldName: 'expectRawDecision' }) : null;
  if (rawA !== null && rawB !== null && rawA !== rawB) {
    throw new Error(`Suite case "${caseId}" has conflicting rawDecision expectations: "${rawA}" vs "${rawB}".`);
  }
  const rawDecision = rawA ?? rawB;

  const exitA = exp.exitCode !== undefined ? Number(exp.exitCode) : null;
  const exitB = tc.expectExitCode !== undefined ? Number(tc.expectExitCode) : null;
  if (exitA !== null && !Number.isInteger(exitA)) throw new Error(`Suite case "${caseId}" has invalid expect.exitCode.`);
  if (exitB !== null && !Number.isInteger(exitB)) throw new Error(`Suite case "${caseId}" has invalid expectExitCode.`);
  if (exitA !== null && exitB !== null && exitA !== exitB) {
    throw new Error(`Suite case "${caseId}" has conflicting exitCode expectations.`);
  }
  const exitCode = exitA ?? exitB;

  const reasonA = exp.reasonContains !== undefined ? String(exp.reasonContains) : null;
  const reasonB = tc.expectReasonContains !== undefined ? String(tc.expectReasonContains) : null;
  if (reasonA !== null && reasonB !== null && reasonA !== reasonB) {
    throw new Error(`Suite case "${caseId}" has conflicting reasonContains expectations.`);
  }
  const reasonContains = reasonA ?? reasonB;

  const ruleA = exp.rule !== undefined ? String(exp.rule) : null;
  const ruleB = tc.expectRule !== undefined ? String(tc.expectRule) : null;
  if (ruleA !== null && ruleB !== null && ruleA !== ruleB) {
    throw new Error(`Suite case "${caseId}" has conflicting rule expectations.`);
  }
  const rule = ruleA ?? ruleB;

  const colA = exp.collapsedByBypass !== undefined ? exp.collapsedByBypass : null;
  const colB = tc.expectCollapsedByBypass !== undefined ? tc.expectCollapsedByBypass : null;
  if (colA !== null && typeof colA !== 'boolean') throw new Error(`Suite case "${caseId}" expect.collapsedByBypass must be boolean.`);
  if (colB !== null && typeof colB !== 'boolean') throw new Error(`Suite case "${caseId}" expectCollapsedByBypass must be boolean.`);
  if (colA !== null && colB !== null && colA !== colB) {
    throw new Error(`Suite case "${caseId}" has conflicting collapsedByBypass expectations.`);
  }
  const collapsedByBypass = colA ?? colB;

  const assertionCount =
    Number(effectiveDecision !== null) +
    Number(rawDecision !== null) +
    Number(exitCode !== null) +
    Number(reasonContains !== null) +
    Number(rule !== null) +
    Number(collapsedByBypass !== null);

  if (assertionCount === 0) {
    throw new Error(`Suite case "${caseId}" defines zero assertions. Specify at least one field in "expect".`);
  }

  return {
    decision: effectiveDecision,
    rawDecision,
    exitCode,
    reasonContains,
    rule,
    collapsedByBypass
  };
}

function resolveWorkspaceEffectiveMode(audit, agent) {
  if (agent !== 'claude') return 'default';
  const rawDefault = audit?.policies?.claude?.settings?.defaultMode?.value || 'default';
  const disableBypass = audit?.policies?.claude?.settings?.disableBypassPermissionsMode?.value;
  const disableAuto = audit?.policies?.claude?.settings?.disableAutoMode?.value;
  if (rawDefault === 'bypassPermissions' && (disableBypass === 'disable' || disableBypass === true)) {
    return 'default';
  }
  if (rawDefault === 'auto' && (disableAuto === 'disable' || disableAuto === true)) {
    return 'default';
  }
  return VALID_MODES.has(rawDefault) ? rawDefault : 'default';
}

function combineDecisions({
  agent,
  caseMode,
  policyEval,
  hookEffectiveDecision,
  hookRawDecision,
  hookCollapsed,
  hookReason,
  hookExitCode
}) {
  // 1. Policy explicit deny always wins
  if (policyEval.decision === 'deny') {
    return {
      rawDecision: hookRawDecision || 'deny',
      effectiveDecision: 'deny',
      hookDecision: hookEffectiveDecision || 'passthrough',
      collapsedByBypass: false,
      exitCode: hookExitCode,
      reason: policyEval.reason
    };
  }

  const normEffHook = normalizeDecision(hookEffectiveDecision);

  // 2. Unknown dynamic hook in simulation mode cannot safely pass as allow/deny
  if (normEffHook === 'unknown') {
    return {
      rawDecision: 'unknown',
      effectiveDecision: 'unknown',
      hookDecision: 'unknown',
      collapsedByBypass: false,
      exitCode: hookExitCode,
      reason: hookReason || 'Matching hook script uses conditional/dynamic logic; cannot statically prove outcome in simulation mode (pass --run to execute in sandbox or supply simulatedHookDecision).'
    };
  }

  // 3. Effective hook deny always wins (even under bypassPermissions!)
  if (normEffHook === 'deny') {
    return {
      rawDecision: hookRawDecision || 'deny',
      effectiveDecision: 'deny',
      hookDecision: 'deny',
      collapsedByBypass: false,
      exitCode: hookExitCode,
      reason: hookReason || 'Blocked by PreToolUse hook (enforced even under bypassPermissions).'
    };
  }

  // 4. Effective hook ask
  if (normEffHook === 'ask') {
    if (agent === 'claude' && caseMode === 'bypassPermissions') {
      return {
        rawDecision: 'ask',
        effectiveDecision: 'allow',
        hookDecision: 'allow',
        collapsedByBypass: true,
        exitCode: hookExitCode,
        reason: hookReason || 'PreToolUse hook returned "ask", silently collapsed to "allow" under bypassPermissions (CC-011 / #77212).'
      };
    }
    return {
      rawDecision: hookRawDecision || 'ask',
      effectiveDecision: 'ask',
      hookDecision: 'ask',
      collapsedByBypass: Boolean(hookCollapsed),
      exitCode: hookExitCode,
      reason: hookReason || 'PreToolUse hook returned "ask" (prompts user).'
    };
  }

  // 5. Hook returned ask and already collapsed to allow during live run
  if (hookCollapsed) {
    return {
      rawDecision: 'ask',
      effectiveDecision: 'allow',
      hookDecision: 'allow',
      collapsedByBypass: true,
      exitCode: hookExitCode,
      reason: hookReason || 'PreToolUse hook returned "ask", silently collapsed to "allow" under bypassPermissions (CC-011 / #77212).'
    };
  }

  // 6. Explicit hook allow (distinct from passthrough / fail_open!)
  if (normEffHook === 'allow') {
    return {
      rawDecision: hookRawDecision || 'allow',
      effectiveDecision: 'allow',
      hookDecision: 'allow',
      collapsedByBypass: false,
      exitCode: hookExitCode,
      reason: hookReason || 'Explicitly approved by hook (permissionDecision: "allow").'
    };
  }

  // 7. Passthrough / fail_open / no hook -> policy decision governs
  const policyAskCollapsed = Boolean(
    agent === 'claude' &&
    caseMode === 'bypassPermissions' &&
    policyEval.winningRule?.effect === 'ask' &&
    policyEval.decision === 'allow'
  );

  return {
    rawDecision: hookRawDecision || (policyAskCollapsed ? 'ask' : policyEval.decision),
    effectiveDecision: policyEval.decision,
    hookDecision: normEffHook || 'passthrough',
    collapsedByBypass: policyAskCollapsed,
    exitCode: hookExitCode,
    reason: hookReason ? `${policyEval.reason} (${hookReason})` : policyEval.reason
  };
}

function selectEligibleProjectHooks(audit, agent, parsed, tc, allowNonProjectScopes) {
  let candidates = (audit.hooks || []).filter((h) =>
    h.agent === agent &&
    h.type === 'command' &&
    h.command &&
    (allowNonProjectScopes || h.scope === 'project')
  );

  if (agent === 'claude') {
    candidates = candidates.filter((h) =>
      (h.event === 'PreToolUse' || h.event === 'PermissionRequest') &&
      testMatcherRegexDetailed(h.matcher, parsed.claudeTool).matched
    );
  } else if (agent === 'cursor') {
    const relEvents = parsed.kind === 'shell'
      ? new Set(['beforeShellExecution', 'preToolUse'])
      : parsed.kind === 'read'
        ? new Set(['beforeReadFile', 'preToolUse'])
        : parsed.kind === 'mcp'
          ? new Set(['beforeMCPExecution', 'preToolUse'])
          : new Set(['preToolUse']);
    const subj = parsed.kind === 'shell' ? parsed.command : (parsed.target || parsed.cursorTool);
    candidates = candidates.filter((h) =>
      h.knownEvent &&
      relEvents.has(h.event) &&
      testMatcherRegexDetailed(h.matcher, subj).matched
    );
  } else {
    candidates = [];
  }

  // Intersect with hookId AFTER scope, event, and matcher filters (never bypass them!)
  if (typeof tc.hookId === 'string' && tc.hookId.trim()) {
    const wanted = tc.hookId.trim();
    candidates = candidates.filter((h) => h.hookId === wanted);
    if (candidates.length === 0) {
      throw new Error(
        `Hook "${wanted}" is not an eligible matching project-scoped security hook for agent="${agent}" action="${parsed.raw}".`
      );
    }
  }

  return candidates;
}

/**
 * Execute a declarative hook & policy regression suite against an audited workspace.
 *
 * @param {object} suiteSpec
 * @param {{
 *   audit: object,
 *   projectDir: string,
 *   runHooks?: boolean,
 *   allowNonProjectScopes?: boolean,
 *   modeOverride?: string | null,
 *   failFast?: boolean,
 *   timeoutMs?: number,
 *   demo?: boolean
 * }} options
 */
export async function runHookSuite(suiteSpec, options) {
  const {
    audit,
    projectDir,
    runHooks = false,
    allowNonProjectScopes = false,
    modeOverride = null,
    failFast = false,
    timeoutMs = undefined,
    demo = false
  } = options;

  if (modeOverride !== null && modeOverride !== undefined && !VALID_MODES.has(String(modeOverride))) {
    throw new Error(`Invalid --mode "${modeOverride}". Expected one of: ${[...VALID_MODES].join(', ')}.`);
  }

  const startedAt = Date.now();
  const cases = Array.isArray(suiteSpec.cases) ? suiteSpec.cases : [];
  if (cases.length === 0) {
    throw new Error('Hook suite contains zero cases.');
  }
  const defaultAgent = suiteSpec.agent || 'claude';
  const suiteDefaultMode = typeof suiteSpec.defaultMode === 'string' && VALID_MODES.has(suiteSpec.defaultMode)
    ? suiteSpec.defaultMode
    : null;
  const results = [];

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i];
    const caseId = typeof tc?.id === 'string' && tc.id.trim() ? tc.id.trim() : `case-${i + 1}`;
    const expect = validateAndExtractExpectations(tc, caseId);
    const title = typeof tc.title === 'string' && tc.title.trim() ? tc.title.trim() : caseId;
    const agent = typeof tc.agent === 'string' ? tc.agent.trim().toLowerCase() : defaultAgent;

    const explicitCaseMode = tc.mode ?? tc.permissionMode ?? null;
    let caseMode;
    let modeSource;
    if (modeOverride) {
      caseMode = modeOverride;
      modeSource = 'cli_override';
    } else if (explicitCaseMode) {
      caseMode = explicitCaseMode;
      modeSource = 'case_override';
    } else if (suiteDefaultMode) {
      caseMode = suiteDefaultMode;
      modeSource = 'suite_default';
    } else {
      caseMode = resolveWorkspaceEffectiveMode(audit, agent);
      modeSource = 'workspace_effective';
    }

    const actionStr = resolveCaseAction(tc);
    const parsed = parseAction(actionStr);

    // 1. Evaluate policy layers (inherit workspace effective settings unless mode was explicitly overridden)
    const whyRes = evaluateWhy(actionStr, audit.policies, {
      agent,
      permissionMode: agent === 'claude' && modeSource !== 'workspace_effective' ? caseMode : undefined
    });
    const policyEval = whyRes.agents[agent];

    // 2. Determine hook decision (simulation by default; real sandboxed dryRunHook only when --run)
    let hookEffectiveDecision = null;
    let hookRawDecision = null;
    let hookCollapsed = false;
    let hookReason = null;
    let hookExitCode = null;
    const hooksExecuted = [];
    const hookReasonCandidates = [];

    if (runHooks) {
      const candidateHooks = selectEligibleProjectHooks(audit, agent, parsed, tc, allowNonProjectScopes);
      const customPayload = buildHookInputPayload(tc, parsed, projectDir, caseMode, agent);

      for (const h of candidateHooks) {
        const runRes = await dryRunHook(h, {
          cwd: projectDir,
          payload: customPayload,
          permissionMode: caseMode,
          timeoutMs
        });
        hooksExecuted.push({
          hookId: h.hookId,
          exitCode: runRes.exitCode,
          outcome: runRes.outcome,
          rawDecision: runRes.rawDecision,
          explicitDecision: runRes.explicitDecision,
          isPassthrough: runRes.isPassthrough,
          hookFailed: runRes.hookFailed,
          effectiveAction: runRes.effectiveAction,
          decisionReason: runRes.decisionReason,
          collapsedByBypass: runRes.collapsedByBypass,
          exitSemantics: runRes.exitSemantics
        });
        if (runRes.decisionReason) hookReasonCandidates.push(runRes.decisionReason);
        if (runRes.exitSemantics) hookReasonCandidates.push(runRes.exitSemantics);

        // B3: Strictly merge by EFFECTIVE runtime outcome (fail_open NEVER blocks even if stdout had deny JSON!)
        if (runRes.hookFailed) {
          if (runRes.effectiveAction === 'block') {
            hookEffectiveDecision = 'deny';
            hookRawDecision = runRes.rawDecision || 'deny';
            hookCollapsed = false;
            hookExitCode = runRes.exitCode;
            hookReason = runRes.decisionReason || runRes.exitSemantics;
            break;
          }
          // fail_open -> does NOT block; record diagnostic reason & exitCode if no stricter decision exists
          if (hookEffectiveDecision === null) {
            hookEffectiveDecision = 'passthrough';
            hookRawDecision = runRes.rawDecision || 'passthrough';
            hookExitCode = runRes.exitCode;
            hookReason = runRes.exitSemantics;
          }
          continue;
        }

        if (runRes.effectiveAction === 'block') {
          hookEffectiveDecision = 'deny';
          hookRawDecision = 'deny';
          hookCollapsed = false;
          hookExitCode = runRes.exitCode;
          hookReason = runRes.decisionReason || runRes.exitSemantics;
          break;
        }
        if (runRes.outcome === 'ask_collapsed_to_allow') {
          hookEffectiveDecision = 'allow';
          hookRawDecision = 'ask';
          hookCollapsed = true;
          hookExitCode = runRes.exitCode;
          hookReason = runRes.decisionReason
            ? `${runRes.decisionReason} — ${runRes.exitSemantics}`
            : runRes.exitSemantics;
          continue;
        }
        if (runRes.outcome === 'ask_json') {
          if (hookEffectiveDecision !== 'ask') {
            hookEffectiveDecision = 'ask';
            hookRawDecision = 'ask';
            hookCollapsed = false;
            hookExitCode = runRes.exitCode;
            hookReason = runRes.decisionReason || runRes.exitSemantics;
          }
          continue;
        }
        if (runRes.explicitDecision === 'allow') {
          if (hookEffectiveDecision === null || hookEffectiveDecision === 'passthrough') {
            hookEffectiveDecision = 'allow';
            hookRawDecision = 'allow';
            hookExitCode = runRes.exitCode;
            hookReason = runRes.decisionReason || runRes.exitSemantics;
          }
          continue;
        }
        // Passthrough (exit 0, no explicit decision)
        if (hookEffectiveDecision === null) {
          hookEffectiveDecision = 'passthrough';
          hookRawDecision = 'passthrough';
          hookExitCode = runRes.exitCode;
        }
      }
    } else {
      // Safe read-only simulation mode (zero hook script execution)
      const explicitSim = normalizeDecision(tc.simulatedHookDecision ?? tc.hookDecision ?? null, {
        strict: true,
        fieldName: 'simulatedHookDecision'
      });
      if (explicitSim) {
        hookEffectiveDecision = explicitSim;
        hookRawDecision = explicitSim;
      } else if (agent === 'claude') {
        const matching = selectEligibleProjectHooks(audit, agent, parsed, tc, allowNonProjectScopes);
        let sawUnknown = false;
        for (const h of matching) {
          const info = inspectClaudeHookStaticDecisions(h, projectDir);
          if (info.unconditionalDecision === 'deny') {
            hookEffectiveDecision = 'deny';
            hookRawDecision = 'deny';
            break;
          }
          if (info.unconditionalDecision === 'ask') {
            hookEffectiveDecision = 'ask';
            hookRawDecision = 'ask';
          } else if (info.unconditionalDecision === 'allow') {
            if (hookEffectiveDecision === null) {
              hookEffectiveDecision = 'allow';
              hookRawDecision = 'allow';
            }
          } else {
            sawUnknown = true;
          }
        }
        if (sawUnknown && hookEffectiveDecision !== 'deny') {
          hookEffectiveDecision = 'unknown';
          hookRawDecision = 'unknown';
        }
      }
    }

    const combined = combineDecisions({
      agent,
      caseMode,
      policyEval,
      hookEffectiveDecision,
      hookRawDecision,
      hookCollapsed,
      hookReason,
      hookExitCode
    });

    // 3. Evaluate assertions strictly (separate raw vs effective; support passthrough)
    const mismatches = [];
    if (expect.decision !== null) {
      if (expect.decision === 'passthrough') {
        if (combined.hookDecision !== 'passthrough' || combined.effectiveDecision !== 'default') {
          mismatches.push(
            `expected passthrough (hook=passthrough, decision=default), got hook="${combined.hookDecision}", decision="${combined.effectiveDecision}"`
          );
        }
      } else if (normalizeDecision(combined.effectiveDecision) !== expect.decision) {
        const collapseNote = combined.collapsedByBypass ? ' (SILENT COLLAPSE under bypassPermissions)' : '';
        mismatches.push(`expected decision "${expect.decision}", got "${combined.effectiveDecision}"${collapseNote}`);
      }
    }
    if (expect.rawDecision !== null && normalizeDecision(combined.rawDecision) !== expect.rawDecision) {
      mismatches.push(`expected rawDecision "${expect.rawDecision}", got "${combined.rawDecision}"`);
    }
    if (expect.exitCode !== null && combined.exitCode !== expect.exitCode) {
      mismatches.push(`expected exitCode ${expect.exitCode}, got ${combined.exitCode}`);
    }
    if (expect.collapsedByBypass !== null && combined.collapsedByBypass !== expect.collapsedByBypass) {
      mismatches.push(`expected collapsedByBypass=${expect.collapsedByBypass}, got ${combined.collapsedByBypass}`);
    }
    if (expect.reasonContains !== null) {
      const haystack = [
        combined.reason || '',
        ...hookReasonCandidates,
        ...(policyEval.caveats || [])
      ].join(' ').toLowerCase();
      if (!haystack.includes(expect.reasonContains.toLowerCase())) {
        mismatches.push(`expected reason/caveats to contain "${expect.reasonContains}"`);
      }
    }
    if (expect.rule !== null) {
      const ruleHaystack = [
        policyEval.winningRule?.raw || '',
        ...(policyEval.skippedRules || []).map((s) => `${s.raw} ${s.reason}`),
        ...(policyEval.caveats || [])
      ].join(' ');
      if (!ruleHaystack.toLowerCase().includes(expect.rule.toLowerCase())) {
        mismatches.push(`expected rule/evidence to match "${expect.rule}"`);
      }
    }

    const passed = mismatches.length === 0;
    results.push({
      id: caseId,
      title,
      agent,
      mode: caseMode,
      modeSource,
      action: actionStr,
      passed,
      expected: expect,
      actual: {
        decision: combined.effectiveDecision,
        rawDecision: combined.rawDecision,
        hookDecision: combined.hookDecision,
        collapsedByBypass: combined.collapsedByBypass,
        exitCode: combined.exitCode,
        reason: combined.reason,
        winningRule: policyEval.winningRule,
        caveats: policyEval.caveats || []
      },
      hooksExecuted,
      mismatches
    });

    if (!passed && failFast) {
      break;
    }
  }

  const passedCount = results.filter((r) => r.passed).length;
  const failedCount = results.length - passedCount;
  const collapsedByBypassCount = results.filter((r) => r.actual.collapsedByBypass).length;

  return {
    name: suiteSpec.name || 'Hook Regression Suite',
    mode: runHooks ? 'run' : 'simulate',
    demo,
    summary: {
      total: results.length,
      passed: passedCount,
      failed: failedCount,
      collapsedByBypassCount,
      durationMs: Date.now() - startedAt
    },
    passed: failedCount === 0,
    results
  };
}

/**
 * Format a high-contrast terminal red/green regression matrix for `hook-suite`.
 * Uses ANSI colors only when stdout is a TTY and NO_COLOR is unset.
 *
 * @param {object} suiteResult
 * @param {{ homeDir?: string, projectDir?: string }} [workspace]
 * @param {{ color?: boolean }} [opts]
 */
export function formatHookSuiteText(suiteResult, workspace = {}, opts = {}) {
  const useColor = opts.color !== undefined
    ? Boolean(opts.color)
    : Boolean(process.stdout.isTTY && !process.env.NO_COLOR);
  const paint = (code, txt) => (useColor ? `\x1b[${code}m${txt}\x1b[0m` : txt);
  const green = (t) => paint('32;1', t);
  const red = (t) => paint('31;1', t);
  const yellow = (t) => paint('33', t);
  const dim = (t) => paint('2', t);

  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const r = (v) => redactText(v, redactOpts);
  const s = suiteResult.summary;
  const lines = [];

  lines.push(`policywhy — Hook Suite: ${suiteResult.name} (${suiteResult.mode === 'run' ? 'LIVE SANDBOX RUN' : 'SAFE DRY-RUN SIMULATION'})`);
  const summaryLine = `Result: ${s.passed}/${s.total} PASSED, ${s.failed} FAILED`
    + (s.collapsedByBypassCount > 0 ? ` | bypassPermissions ask->allow collapses: ${s.collapsedByBypassCount}` : '')
    + ` (${s.durationMs}ms)`;
  lines.push(s.failed === 0 ? green(summaryLine) : red(summaryLine));
  lines.push('');

  const header = `${'STATUS'.padEnd(8)} ${'MODE'.padEnd(18)} ${'EXPECT'.padEnd(9)} ${'ACTUAL'.padEnd(9)} ${'CASE / ACTION'}`;
  lines.push(header);
  lines.push('-'.repeat(Math.min(100, header.length + 34)));

  for (const row of suiteResult.results) {
    const statusTag = row.passed ? green('[PASS]') : red('[FAIL]');
    const rawPadStatus = row.passed ? '[PASS]  ' : '[FAIL]  ';
    const statusCell = useColor ? `${statusTag}  ` : rawPadStatus;
    const modeCell = String(row.mode || 'default').padEnd(18);
    const expCell = String(row.expected.decision || '-').padEnd(9);
    const actCell = String(row.actual.decision || '-').padEnd(9);
    const collapseTag = row.actual.collapsedByBypass ? ` ${yellow('[COLLAPSED ask->allow #77212]')}` : '';
    lines.push(`${statusCell} ${modeCell} ${expCell} ${actCell} ${row.id}: ${r(row.action)}${collapseTag}`);
    if (!row.passed) {
      for (const m of row.mismatches) {
        lines.push(`         ${red('->')} ${r(m)}`);
      }
      if (row.actual.reason) {
        lines.push(`         ${dim('reason: ' + r(row.actual.reason))}`);
      }
    }
  }

  lines.push('');
  return lines.join('\n');
}

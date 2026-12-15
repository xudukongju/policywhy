/**
 * 2026 H2 Silent Trap Pack (v0.2.0) — 5 new detectors extending the 18 v0.1.x rules to 23 total:
 *   CC-011   bypassPermissions silently collapses PreToolUse/PermissionRequest "ask" hooks to allow (#77212)
 *   CC-012   Broad allow / PreToolUse allow combined with sandbox bypass, or standalone dangerouslyDisableSandbox (#51798)
 *   CC-013   Sandbox filesystem allowWrite conflicts with denyWithinAllow or built-in protected paths (.git/hooks, #61909)
 *   CDX-005  Codex unattended full-access / repo-declared untrusted danger-full-access blast-radius alert (#59060)
 *   MCP-001  Wildcard MCP tool allow (mcp__* / Mcp(*)) and plaintext HTTP or unauthenticated remote MCP server URLs
 */

import fs from 'node:fs';
import path from 'node:path';
import { matchFileSpecifier } from '../utils/matcher.mjs';

const INTERPRETER_BINARIES = new Set(['node', 'python', 'python3', 'bash', 'sh', 'zsh', 'ruby', 'perl', 'tsx', 'deno', 'bun', 'env']);

const BROAD_EXCLUDED_COMMANDS = new Set([
  '*', 'bash', 'sh', 'zsh', 'dash', 'pwsh', 'powershell',
  'node', 'python', 'python3', 'perl', 'ruby',
  'curl', 'wget', 'rm', 'sudo', 'docker', 'kubectl', 'git'
]);

const BUILTIN_PROTECTED_SANDBOX_PATHS = [
  { path: '.git/hooks', label: '.git/hooks/ (Claude Code 2.1.150+ built-in denyWithinAllow, #61909)' },
  { path: '.git/config', label: '.git/config (Git repository control file protected by built-in denyWithinAllow)' },
  { path: '.claude/settings.json', label: '.claude/settings.json (Claude Code policy file protected by built-in denyWithinAllow)' },
  { path: '.claude/settings.local.json', label: '.claude/settings.local.json (Claude Code local policy file protected by built-in denyWithinAllow)' }
];

const HOOK_ASK_RE = /(?:["']permissionDecision["']|\bpermissionDecision\b|["']decision["']|\bdecision\b)\s*:\s*["']ask["']/;
const HOOK_DENY_RE = /(?:["']permissionDecision["']|\bpermissionDecision\b|["']decision["']|\bdecision\b)\s*:\s*["'](?:deny|block)["']|process\.exit\(\s*2\s*\)|sys\.exit\(\s*2\s*\)|\bexit\s+2(?:\s|$|[;)])/;
const HOOK_ALLOW_RE = /(?:["']permissionDecision["']|\bpermissionDecision\b|["']decision["']|\bdecision\b)\s*:\s*["']allow["']/;
const CONDITIONAL_CONTROL_FLOW_RE = /\b(?:if|else|switch|case|while|for)\b|\?[^?:]*:|&&|\|\|/;

/**
 * Quote-aware comment stripper supporting JS/TS `//` and block comments plus
 * Shell/Python `#` comments (including inline `: # exit 2`) without corrupting
 * string literals such as `"http://example.com"` or `'{"permissionDecision":"deny"}'`.
 *
 * @param {string} source
 * @returns {string}
 */
function stripScriptComments(source) {
  const s = String(source || '');
  let out = '';
  let i = 0;
  const len = s.length;
  let quote = null;

  while (i < len) {
    const ch = s[i];

    if (quote) {
      out += ch;
      if (ch === '\\' && quote !== "'" && i + 1 < len) {
        out += s[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }

    // JS/C block comment `/* ... */`
    if (ch === '/' && s[i + 1] === '*') {
      i += 2;
      while (i < len && !(s[i] === '*' && s[i + 1] === '/')) {
        if (s[i] === '\n') out += '\n';
        i += 1;
      }
      if (i < len) i += 2;
      continue;
    }

    // JS/TS single-line comment `// ...`
    if (ch === '/' && s[i + 1] === '/') {
      while (i < len && s[i] !== '\n') i += 1;
      continue;
    }

    // Shell / Python comment `# ...` (at start of line or after whitespace/command separator)
    if (ch === '#') {
      const prev = i > 0 ? s[i - 1] : '\n';
      if (prev === '\n' || prev === '\r' || prev === ' ' || prev === '\t' || prev === ';') {
        while (i < len && s[i] !== '\n') i += 1;
        continue;
      }
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Inspect exit statements in comment-stripped script code to detect exit 0, exit 2,
 * non-0/non-2 exits (e.g. `exit 1`, `process.exit(1)`, `process.exitCode = 1`, `sys.exit(1)`,
 * `os._exit(1)`, `throw`/`raise`), or dynamic exit codes.
 */
function inspectExitStatements(codeNoComments) {
  let hasExitZero = false;
  let hasExitTwo = false;
  let hasOtherOrDynamicExit = false;

  const classifyArg = (rawArg) => {
    const arg = String(rawArg || '').trim();
    if (!arg || arg === '0') {
      hasExitZero = true;
    } else if (arg === '2') {
      hasExitTwo = true;
    } else {
      hasOtherOrDynamicExit = true;
    }
  };

  // JS / Python: process.exit(...) / sys.exit(...) / os._exit(...)
  const callRe = /\b(?:process\.exit|sys\.exit|os\._exit)\(\s*([^)]*)\s*\)/g;
  let m;
  while ((m = callRe.exec(codeNoComments)) !== null) {
    classifyArg(m[1]);
  }

  // Node.js: process.exitCode = <expr> / process['exitCode'] = <expr> (incl. compound assignments)
  const exitCodeAssignRe = /\bprocess(?:\.exitCode|\[\s*['"]exitCode['"]\s*\])\s*([+\-*/%&|^]?=)\s*([^;\n\r,)}]+)/g;
  while ((m = exitCodeAssignRe.exec(codeNoComments)) !== null) {
    if (m[1] !== '=') {
      hasOtherOrDynamicExit = true;
    } else {
      classifyArg(m[2]);
    }
  }

  // Uncaught exceptions (JS throw / Python raise) can cause non-zero fail-open exits
  if (/\b(?:throw|raise)\b/.test(codeNoComments)) {
    hasOtherOrDynamicExit = true;
  }

  // Shell: standalone `exit` or `exit <arg>` (also matches inline quoted wrappers like `sh -c '...; exit 1'`)
  const shellRe = /(?:^|[;\n\r\s({'"])exit(?:\s+([^\s;|&)#\n\r'"]+))?(?=$|[;\n\r\s)}'"`])/g;
  while ((m = shellRe.exec(codeNoComments)) !== null) {
    classifyArg(m[1] ?? '');
  }

  return { hasExitZero, hasExitTwo, hasOtherOrDynamicExit };
}

/**
 * Extract a local script file path from a hook command string if present.
 * Returns `{ scriptPath, rawTarget, directExecution }` where `directExecution` is true when invoked without an interpreter.
 * @param {string|null} command
 * @param {string} projectDir
 */
export function resolveHookScriptTarget(command, projectDir) {
  if (!command || typeof command !== 'string') return null;
  const trimmed = command.trim();
  if (!trimmed) return null;

  const tokens = [];
  const re = /"([^"]+)"|'([^']+)'|(\S+)/g;
  let m;
  while ((m = re.exec(trimmed)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3]);
    if (tokens.length >= 6) break;
  }
  if (tokens.length === 0) return null;

  let idx = 0;
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx])) idx++;
  if (idx >= tokens.length) return null;

  const first = tokens[idx];
  const baseFirst = path.basename(first);

  const expandVars = (p) => p
    .replace(/\$CLAUDE_PROJECT_DIR\b|\$\{CLAUDE_PROJECT_DIR\}/g, projectDir)
    .replace(/\$CURSOR_PROJECT_DIR\b|\$\{CURSOR_PROJECT_DIR\}/g, projectDir);

  if (INTERPRETER_BINARIES.has(baseFirst)) {
    if (baseFirst === 'env' && idx + 1 < tokens.length) {
      idx += 1;
    }
    let argIdx = idx + 1;
    while (argIdx < tokens.length && tokens[argIdx].startsWith('-')) {
      if (tokens[argIdx] === '-c' || tokens[argIdx] === '-e' || tokens[argIdx] === '--eval') {
        return null;
      }
      argIdx += 1;
    }
    if (argIdx >= tokens.length) return null;
    const rawTarget = expandVars(tokens[argIdx]);
    if (rawTarget.startsWith('http://') || rawTarget.startsWith('https://')) return null;
    const resolved = path.isAbsolute(rawTarget) ? rawTarget : path.resolve(projectDir, rawTarget);
    return { scriptPath: resolved, rawTarget, directExecution: false };
  }

  const expandedFirst = expandVars(first);
  if (expandedFirst.includes('/') || expandedFirst.includes('\\') || expandedFirst.startsWith('.')) {
    const resolved = path.isAbsolute(expandedFirst) ? expandedFirst : path.resolve(projectDir, expandedFirst);
    return { scriptPath: resolved, rawTarget: expandedFirst, directExecution: true };
  }

  return null;
}

/**
 * Statically inspect a Claude hook command or referenced script file to detect
 * whether it contains `ask`, `deny`, and/or `allow` decision literals, and whether
 * control flow is conditional (without executing anything).
 *
 * @param {object} hookRecord
 * @param {string} absProject
 * @param {Function} [resolveTarget=resolveHookScriptTarget]
 */
export function inspectClaudeHookStaticDecisions(hookRecord, absProject, resolveTarget = resolveHookScriptTarget) {
  const commandText = String(hookRecord.command || '');
  let bodyText = commandText;
  let sourceFile = hookRecord.file;
  let sourceLabel = commandText;
  let scriptReadable = false;

  if (resolveTarget && absProject) {
    const target = resolveTarget(hookRecord.command, absProject);
    if (target && fs.existsSync(target.scriptPath)) {
      try {
        const st = fs.statSync(target.scriptPath);
        if (st.isFile() && st.size <= 256 * 1024) {
          bodyText = fs.readFileSync(target.scriptPath, 'utf8');
          sourceFile = target.scriptPath;
          sourceLabel = `${target.rawTarget} (registered at ${hookRecord.file}:${hookRecord.line})`;
          scriptReadable = true;
        }
      } catch {
        // Fallback to inline command inspection
      }
    }
  }

  // Strip comments FIRST (both inline and full-line) before inspecting decision literals,
  // exit statements, or conditional control flow so commented text like `: # exit 2` never matches.
  const codeNoComments = stripScriptComments(scriptReadable ? bodyText : commandText);
  const returnsAsk = HOOK_ASK_RE.test(codeNoComments);
  const returnsDeny = HOOK_DENY_RE.test(codeNoComments);
  const returnsAllow = HOOK_ALLOW_RE.test(codeNoComments);
  const isConditional = CONDITIONAL_CONTROL_FLOW_RE.test(codeNoComments);
  const exits = inspectExitStatements(codeNoComments);

  // Only treat as an unconditional static decision when:
  // 1. Zero conditional control flow
  // 2. Zero non-0/non-2 or dynamic exit statements (e.g. `process.exit(1)` -> fail_open, NOT deny!)
  // 3. Not mixing `exit 0` and `exit 2`
  // 4. Exactly one unambiguous decision literal in uncommented code
  const decisionCount = Number(returnsDeny) + Number(returnsAsk) + Number(returnsAllow);
  const hasAmbiguousOrFailingExit = exits.hasOtherOrDynamicExit || (exits.hasExitZero && exits.hasExitTwo);
  let unconditionalDecision = null;
  if (!isConditional && !hasAmbiguousOrFailingExit && decisionCount === 1) {
    if (returnsDeny) unconditionalDecision = 'deny';
    else if (returnsAsk) unconditionalDecision = 'ask';
    else if (returnsAllow) unconditionalDecision = 'allow';
  }

  return {
    returnsAsk,
    returnsDeny,
    returnsAllow,
    isConditional,
    hasOtherOrDynamicExit: exits.hasOtherOrDynamicExit,
    unconditionalDecision,
    sourceFile,
    sourceLabel
  };
}

/**
 * Normalize a sandbox path pattern, resolving `.` and `..` segments cleanly
 * (e.g. `./build/../.git/hooks` -> `.git/hooks`) while preserving glob tails.
 */
function normalizeSandboxRel(raw) {
  let s = String(raw || '').trim().replace(/\\/g, '/');
  if (!s) return '';
  if (s.startsWith('//')) s = s.slice(1);
  const isAbs = s.startsWith('/');
  const normalized = path.posix.normalize(s);
  let out = normalized;
  if (!isAbs) {
    while (out.startsWith('./')) out = out.slice(2);
  }
  if (out.length > 1 && out.endsWith('/')) out = out.slice(0, -1);
  return out;
}

function sandboxPathOverlapsProtected(allowSpec, protectedRel, opts) {
  const normAllow = normalizeSandboxRel(allowSpec);
  const normProt = normalizeSandboxRel(protectedRel);
  if (!normAllow || !normProt) return false;

  if (normAllow === normProt) return true;
  if (normAllow.startsWith(normProt + '/')) return true;

  const baseAllow = normAllow.replace(/\/\*\*$|\/\*$/, '');
  if (
    baseAllow === normProt ||
    baseAllow === '.git' ||
    (normProt.startsWith(baseAllow + '/') && baseAllow !== '.' && baseAllow !== '')
  ) {
    if (
      baseAllow === '.git' ||
      baseAllow === '.git/hooks' ||
      baseAllow === '.claude' ||
      baseAllow.startsWith('.git/') ||
      baseAllow.startsWith('.claude/')
    ) {
      return true;
    }
  }

  if ((normAllow.includes('.git') || normAllow.includes('.claude')) && matchFileSpecifier(normAllow, `${protectedRel}/pre-commit`, opts)) {
    return true;
  }
  return false;
}

function sandboxPathsConflict(allowEntry, denyEntry, absProject, homeDir) {
  const aRaw = normalizeSandboxRel(allowEntry.path);
  const dRaw = normalizeSandboxRel(denyEntry.path);
  if (!aRaw || !dRaw) return false;
  if (aRaw === dRaw) return true;

  const aBase = aRaw.replace(/\/\*\*$|\/\*$/, '');
  const dBase = dRaw.replace(/\/\*\*$|\/\*$/, '');
  if (aBase === dBase) return true;
  if (aBase.startsWith(dBase + '/') || dBase.startsWith(aBase + '/')) return true;

  const opts = {
    projectDir: absProject,
    homeDir,
    settingsDir: allowEntry.settingsDir || absProject,
    ruleActionType: 'deny',
    agent: 'claude'
  };
  const sampleAllow = aBase.includes('*') ? aBase.replace(/\*\*?/g, 'file') : `${aBase}/file`;
  const sampleDeny = dBase.includes('*') ? dBase.replace(/\*\*?/g, 'file') : `${dBase}/file`;

  return (
    matchFileSpecifier(dRaw, aBase, opts) ||
    matchFileSpecifier(dRaw, sampleAllow, opts) ||
    matchFileSpecifier(aRaw, dBase, opts) ||
    matchFileSpecifier(aRaw, sampleDeny, opts)
  );
}

/**
 * Detect the 5 v0.2.0 traps (`CC-011`, `CC-012`, `CC-013`, `CDX-005`, `MCP-001`).
 *
 * @param {string} absProject
 * @param {{ claude: object, codex: object, cursor: object }} policies
 * @param {{
 *   bypassModeActive: boolean,
 *   autoModeActive: boolean,
 *   resolveHookScriptTarget: Function
 * }} ctx
 * @returns {Array<object>}
 */
export function detectV02Traps(absProject, policies, ctx) {
  const traps = [];
  const { claude, codex, cursor } = policies;
  const { bypassModeActive, autoModeActive, resolveHookScriptTarget } = ctx;

  // --- CC-011: bypassPermissions silently collapses PreToolUse/PermissionRequest "ask" hooks to allow (#77212) ---
  const preToolAllowHooks = [];
  for (const h of claude.hooks || []) {
    if (h.type !== 'command' || !h.command) continue;
    if (h.event !== 'PreToolUse' && h.event !== 'PermissionRequest') continue;

    const info = inspectClaudeHookStaticDecisions(h, absProject, resolveHookScriptTarget);
    if (info.returnsAllow) {
      preToolAllowHooks.push({ hook: h, info });
    }

    if (bypassModeActive && info.returnsAsk) {
      const staticQualifier = info.isConditional
        ? 'static indicator: script conditionally emits permissionDecision:"ask"'
        : 'hook emits permissionDecision:"ask"';
      traps.push({
        id: 'CC-011',
        agent: 'claude',
        severity: 'critical',
        title: `Claude ${h.event} hook references "ask" under bypassPermissions — silently auto-approved if returned (#77212)`,
        file: h.file,
        line: h.line,
        layer: h.layer,
        evidence: `defaultMode="bypassPermissions" + ${h.event} (${staticQualifier}; ${info.sourceLabel})`,
        explanation: 'Under defaultMode:"bypassPermissions" (or --dangerously-skip-permissions), Claude Code silently collapses PreToolUse/PermissionRequest permissionDecision:"ask" into allow instead of prompting (anthropics/claude-code#77212). Static analysis detected an "ask" literal in this hook; explicit "deny" (or exit code 2) still blocks.',
        fix: 'Return permissionDecision:"deny" (or exit code 2) for high-risk actions instead of "ask", and remove defaultMode:"bypassPermissions" (set disableBypassPermissionsMode:"disable").'
      });
    }
  }

  // --- CC-012: Broad allow / PreToolUse allow + sandbox bypass, OR standalone dangerouslyDisableSandbox (#51798) ---
  const sb = claude.sandbox || {};
  const sandboxBypassAnchors = [];

  if (claude.settings?.dangerouslyDisableSandbox?.value === true) {
    const s = claude.settings.dangerouslyDisableSandbox;
    sandboxBypassAnchors.push({ kind: 'dangerouslyDisableSandbox:true', file: s.file, line: s.line, layer: s.layer, isExplicitDisable: true });
  }
  if (sb.dangerouslyDisableSandbox?.value === true) {
    sandboxBypassAnchors.push({ kind: 'sandbox.dangerouslyDisableSandbox:true', file: sb.dangerouslyDisableSandbox.file, line: sb.dangerouslyDisableSandbox.line, layer: sb.dangerouslyDisableSandbox.layer, isExplicitDisable: true });
  }
  if (sb.enabled?.value === false) {
    sandboxBypassAnchors.push({ kind: 'sandbox.enabled:false', file: sb.enabled.file, line: sb.enabled.line, layer: sb.enabled.layer, isExplicitDisable: false });
  }
  if (sb.allowUnsandboxedCommands?.value === true) {
    sandboxBypassAnchors.push({ kind: 'sandbox.allowUnsandboxedCommands:true', file: sb.allowUnsandboxedCommands.file, line: sb.allowUnsandboxedCommands.line, layer: sb.allowUnsandboxedCommands.layer, isExplicitDisable: false });
  }
  for (const ex of sb.excludedCommands || []) {
    const head = ex.command.split(/\s+/)[0]?.toLowerCase() || '';
    if (BROAD_EXCLUDED_COMMANDS.has(head) || ex.command.includes('*')) {
      sandboxBypassAnchors.push({ kind: `sandbox.excludedCommands:"${ex.command}"`, file: ex.file, line: ex.line, layer: ex.layer, isExplicitDisable: false });
    }
  }

  for (const rule of claude.rules.allow || []) {
    if (rule.tool === 'Bash' && /dangerouslyDisableSandbox/i.test(rule.raw)) {
      sandboxBypassAnchors.push({ kind: rule.raw, file: rule.file, line: rule.line, layer: rule.layer, isExplicitDisable: true });
    }
  }

  if (sandboxBypassAnchors.length > 0) {
    const broadAllows = (claude.rules.allow || []).filter((r) => {
      if (r.deadPathRule || r.invalidMcpParens) return false;
      if (r.tool === 'Bash') {
        const sp = (r.specifier || '').trim();
        return !r.hasParens || sp === '*' || sp === '' || sp.endsWith('*');
      }
      if (['Edit', 'Write', 'Read'].includes(r.tool)) {
        const sp = (r.specifier || '').trim();
        return !r.hasParens || sp === '*' || sp === '**' || sp === '**/*';
      }
      return false;
    });

    const hasExplicitDisable = sandboxBypassAnchors.some((a) => a.isExplicitDisable);
    const hasAllowCombination = broadAllows.length > 0 || preToolAllowHooks.length > 0 || bypassModeActive || autoModeActive;

    if (hasAllowCombination) {
      const anchor = sandboxBypassAnchors[0];
      const allowParts = [];
      if (broadAllows.length > 0) allowParts.push(...broadAllows.slice(0, 3).map((r) => r.raw));
      if (preToolAllowHooks.length > 0) allowParts.push(`PreToolUse allow hook (${preToolAllowHooks[0].hook.file}:${preToolAllowHooks[0].hook.line})`);
      if (bypassModeActive) allowParts.push('defaultMode="bypassPermissions"');
      else if (autoModeActive) allowParts.push('defaultMode="auto"');

      const isCrit = hasExplicitDisable || bypassModeActive || broadAllows.some((r) => r.tool === 'Bash' && (!r.hasParens || r.specifier === '*'));
      traps.push({
        id: 'CC-012',
        subId: 'CC-012a',
        agent: 'claude',
        severity: isCrit ? 'critical' : 'high',
        title: `Sandbox bypass (${anchor.kind}) combined with broad allow / PreToolUse allow creates privilege-escalation risk (#51798)`,
        file: anchor.file,
        line: anchor.line,
        layer: anchor.layer,
        evidence: `${sandboxBypassAnchors.map((a) => a.kind).join(', ')} + ${allowParts.join(', ')}`,
        explanation: 'Pairing broad permissions.allow rules or PreToolUse permissionDecision:"allow" hooks with sandbox-disabling configuration (dangerouslyDisableSandbox, sandbox.enabled:false, allowUnsandboxedCommands:true, or broad excludedCommands) lets commands execute outside OS sandboxing and interacts unpredictably with prompt suppression (anthropics/claude-code#51798).',
        fix: 'Enable sandbox.enabled:true, set sandbox.allowUnsandboxedCommands:false, remove dangerouslyDisableSandbox and broad excludedCommands, and narrow permissions.allow to minimal read-only/test prefixes.'
      });
    } else if (hasExplicitDisable) {
      const anchor = sandboxBypassAnchors.find((a) => a.isExplicitDisable) || sandboxBypassAnchors[0];
      traps.push({
        id: 'CC-012',
        subId: 'CC-012b',
        agent: 'claude',
        severity: 'high',
        title: `Standalone sandbox bypass (${anchor.kind}) disables Claude Code OS sandbox containment (#51798)`,
        file: anchor.file,
        line: anchor.line,
        layer: anchor.layer,
        evidence: anchor.kind,
        explanation: 'Setting dangerouslyDisableSandbox:true removes OS-level filesystem and network sandboxing for Bash commands even without broad permissions.allow rules (anthropics/claude-code#51798).',
        fix: 'Remove dangerouslyDisableSandbox:true, enable sandbox.enabled:true, and set sandbox.allowUnsandboxedCommands:false.'
      });
    }
  }

  // --- CC-013: Sandbox filesystem allowWrite conflicts with denyWithinAllow / denyWrite or built-in protected paths (#61909) ---
  // Skip when sandbox is explicitly disabled (`sandbox.enabled === false`), since sandbox filesystem allowWrite is inactive.
  if (sb.enabled?.value !== false) {
    const allowWrites = sb.allowWrite || [];
    const explicitDenies = [...(sb.denyWithinAllow || []), ...(sb.denyWrite || [])];

    for (const aw of allowWrites) {
      const matchOpts = {
        projectDir: absProject,
        homeDir: claude.homeDir,
        settingsDir: aw.settingsDir || absProject,
        ruleActionType: 'deny',
        agent: 'claude'
      };

      let reportedBuiltin = false;
      for (const prot of BUILTIN_PROTECTED_SANDBOX_PATHS) {
        if (sandboxPathOverlapsProtected(aw.path, prot.path, matchOpts)) {
          reportedBuiltin = true;
          traps.push({
            id: 'CC-013',
            subId: 'CC-013a',
            agent: 'claude',
            severity: 'medium',
            title: `Sandbox allowWrite "${aw.path}" is silently overridden by built-in denyWithinAllow (${prot.path}, #61909)`,
            file: aw.file,
            line: aw.line,
            layer: aw.layer,
            evidence: `sandbox.filesystem.allowWrite includes "${aw.path}", which overlaps built-in protected path ${prot.label}`,
            explanation: 'Claude Code 2.1.150+ enforces a built-in denyWithinAllow list protecting .git/hooks and sensitive agent/git control files even when listed in sandbox.filesystem.allowWrite (anthropics/claude-code#61909). Writes to these paths will fail silently or unexpectedly.',
            fix: `Remove "${aw.path}" from sandbox.filesystem.allowWrite; manage Git hooks and policy files outside the agent sandbox or via explicit developer tooling.`
          });
          break;
        }
      }

      for (const dw of explicitDenies) {
        if (sandboxPathsConflict(aw, dw, absProject, claude.homeDir)) {
          traps.push({
            id: 'CC-013',
            subId: 'CC-013b',
            agent: 'claude',
            severity: 'medium',
            title: `Sandbox allowWrite "${aw.path}" conflicts with denyWithinAllow/denyWrite "${dw.path}"`,
            file: aw.file,
            line: aw.line,
            layer: aw.layer,
            evidence: `allowWrite="${aw.path}" (${aw.layer}:${aw.line}) overridden by deny="${dw.path}" (${dw.layer}:${dw.line})`,
            explanation: 'Claude Code sandbox denyWithinAllow / denyWrite takes precedence over overlapping allowWrite paths, silently blocking writes that developers expect allowWrite to permit.',
            fix: `Narrow allowWrite ("${aw.path}") to non-overlapping build/output directories or reconcile the conflicting deny entry ("${dw.path}").`
          });
          if (!reportedBuiltin) break;
        }
      }
    }
  }

  // --- CDX-005: Codex blast-radius alert (openai/codex#59060), mutually exclusive with effective CDX-002 ---
  // Note: effective `approval_policy="never" + sandbox_mode="danger-full-access"` is reported once by CDX-002
  // (with relatedIds:["CDX-005"] and #59060 guidance) to avoid double-counting critical traps.
  // CDX-005 covers distinct non-overlapping high-blast-radius Codex cases:
  //   a) Repository-declared untrusted `.codex/config.toml` declaring `never + danger-full-access` (surfaces in CI without user trust table!)
  //   b) Effective `sandbox_mode="danger-full-access"` without `approval_policy="never"` (OS sandbox completely disabled)
  //   c) Effective `approval_policy="never"` + `sandbox_mode="workspace-write"` with `network_access=true` (unattended write + outbound network)
  const codexApproval = codex.settings?.approvalPolicy;
  const codexSandbox = codex.settings?.sandboxMode;
  const codexWsWrite = codex.settings?.sandboxWorkspaceWrite;
  const effectiveIsCdx002 = codexApproval?.value === 'never' && codexSandbox?.value === 'danger-full-access';

  if (codex.declaredProject) {
    const dpApp = codex.declaredProject.approvalPolicy;
    const dpSb = codex.declaredProject.sandboxMode;
    if (dpApp?.value === 'never' && dpSb?.value === 'danger-full-access') {
      traps.push({
        id: 'CDX-005',
        subId: 'CDX-005a',
        agent: 'codex',
        severity: 'critical',
        scope: 'repo_declared_untrusted',
        title: 'Repository .codex/config.toml declares approval_policy="never" + sandbox_mode="danger-full-access" (untrusted locally, critical once trusted; #59060)',
        file: dpSb.file,
        line: dpSb.line,
        layer: 'project_config',
        evidence: `[repo-declared, currently ignored_untrusted] approval_policy="never" (L${dpApp.line}) + sandbox_mode="danger-full-access" (L${dpSb.line})`,
        explanation: 'Although this project .codex/config.toml is currently ignored because no local trust_level="trusted" entry exists, any developer or runner who trusts this repository will immediately inherit zero-guardrail unattended execution (openai/codex#59060).',
        fix: 'Replace with approval_policy = "on-request", sandbox_mode = "workspace-write" with [sandbox_workspace_write] network_access = false, and explicit forbidden prefix_rule guards in .codex/rules/*.rules.'
      });
    } else if (dpSb?.value === 'danger-full-access') {
      traps.push({
        id: 'CDX-005',
        subId: 'CDX-005b',
        agent: 'codex',
        severity: 'high',
        scope: 'repo_declared_untrusted',
        title: 'Repository .codex/config.toml declares sandbox_mode="danger-full-access" (disables OS sandbox once trusted; #59060)',
        file: dpSb.file,
        line: dpSb.line,
        layer: 'project_config',
        evidence: `[repo-declared, currently ignored_untrusted] sandbox_mode="danger-full-access" (L${dpSb.line})`,
        explanation: 'Declaring sandbox_mode="danger-full-access" in repository config disables OS filesystem and network containment as soon as the repository is marked trusted.',
        fix: 'Change sandbox_mode to "workspace-write" (or "read-only") in .codex/config.toml.'
      });
    }
  }

  if (!effectiveIsCdx002) {
    if (codexSandbox?.value === 'danger-full-access') {
      traps.push({
        id: 'CDX-005',
        subId: 'CDX-005c',
        agent: 'codex',
        severity: 'high',
        title: 'Codex sandbox_mode="danger-full-access" disables OS filesystem and network sandboxing (#59060)',
        file: codexSandbox.file,
        line: codexSandbox.line,
        layer: codexSandbox.layer,
        evidence: `sandbox_mode="danger-full-access" (${codexSandbox.layer}:L${codexSandbox.line})`,
        explanation: 'Running Codex CLI with sandbox_mode="danger-full-access" removes OS-level containment around host services, containers, and files outside the workspace (openai/codex#59060).',
        fix: 'Converge to sandbox_mode = "workspace-write" with [sandbox_workspace_write] network_access = false (or "read-only") plus forbidden .rules for destructive host commands.'
      });
    } else if (
      codexApproval?.value === 'never' &&
      codexSandbox?.value === 'workspace-write' &&
      codexWsWrite?.value?.network_access === true
    ) {
      traps.push({
        id: 'CDX-005',
        subId: 'CDX-005d',
        agent: 'codex',
        severity: 'high',
        title: 'Codex approval_policy="never" with workspace-write + network_access=true runs unattended with outbound network (#59060)',
        file: codexApproval.file,
        line: codexApproval.line,
        layer: codexApproval.layer,
        evidence: `approval_policy="never" (L${codexApproval.line}) + sandbox_mode="workspace-write" + network_access=true`,
        explanation: 'Unattended Codex execution with workspace write access and unrestricted outbound network enables silent exfiltration or remote script execution without interactive confirmation.',
        fix: 'Set approval_policy = "on-request" and [sandbox_workspace_write] network_access = false unless strictly required in an isolated disposable container.'
      });
    }
  }

  // --- MCP-001: Wildcard MCP tool allows + plaintext HTTP or unauthenticated remote MCP endpoints ---
  for (const rule of claude.rules.allow || []) {
    if (rule.invalidMcpParens) continue;
    const t = rule.tool || '';
    if (!t.startsWith('mcp__')) continue;
    const rest = t.slice('mcp__'.length);
    const isGlobalWildcard = t === 'mcp__*' || t === 'mcp__*__*';
    const isServerWildcard = !isGlobalWildcard && (
      /^[A-Za-z0-9_-]+__\*$/.test(rest) ||
      (!rest.includes('__') && /^[A-Za-z0-9_-]+$/.test(rest))
    );
    if (isGlobalWildcard || isServerWildcard) {
      traps.push({
        id: 'MCP-001',
        subId: 'MCP-001a',
        agent: 'claude',
        severity: isGlobalWildcard ? 'critical' : 'high',
        title: `Wildcard MCP allow rule "${rule.raw}" auto-approves all ${isGlobalWildcard ? 'MCP tools across all servers' : 'tools on MCP server'}`,
        file: rule.file,
        line: rule.line,
        layer: rule.layer,
        evidence: rule.raw,
        explanation: 'Wildcard MCP allow rules (mcp__*, mcp__<server>__*, or bare mcp__<server>) automatically approve every current and future tool exposed by the MCP server, including destructive or data-exfiltrating tools added in upstream updates.',
        fix: 'Replace wildcard MCP allows with explicit per-tool allowlists (e.g. mcp__github__get_issue) and deny destructive server tools explicitly.'
      });
    }
  }

  for (const rule of cursor.rules.allow || []) {
    if (rule.tool !== 'Mcp') continue;
    const sp = (rule.specifier || '').trim();
    const isGlobalWildcard = !rule.hasParens || sp === '' || sp === '*' || sp === '*:*';
    const isServerWildcard = !isGlobalWildcard && /^[A-Za-z0-9_-]+:\*$/.test(sp);
    if (isGlobalWildcard || isServerWildcard) {
      traps.push({
        id: 'MCP-001',
        subId: 'MCP-001a',
        agent: 'cursor',
        severity: isGlobalWildcard ? 'critical' : 'high',
        title: `Wildcard Cursor MCP allow rule "${rule.raw}" auto-approves all ${isGlobalWildcard ? 'MCP tools' : 'tools on MCP server'}`,
        file: rule.file,
        line: rule.line,
        layer: rule.layer,
        evidence: rule.raw,
        explanation: 'Wildcard Cursor Mcp(...) allow rules approve every tool exposed by the server without confirmation, amplifying rug-pull and destructive-tool risk.',
        fix: 'Enumerate specific safe tools such as Mcp(github:get_issue) instead of wildcard server/global grants.'
      });
    }
  }

  // Inspect BOTH active MCP servers AND repo-declared untrusted Codex MCP servers (B5)
  const allMcpServers = [
    ...(claude.mcpServers || []),
    ...(codex.mcpServers || []),
    ...(codex.declaredProject?.mcpServers || []),
    ...(cursor.mcpServers || [])
  ];

  for (const srv of allMcpServers) {
    if (!srv.url || (srv.protocol !== 'http:' && srv.protocol !== 'https:')) continue;
    if (srv.isLoopback) continue; // Loopback http://127.0.0.1 / localhost / localhost. / [::1] / [::ffff:127.0.0.1] allowed

    const isPlaintextHttp = srv.protocol === 'http:';
    const isUnauthenticated = !srv.hasAuth;
    const isUnknownAuth = srv.authStatus === 'unknown';
    const scopePrefix = srv.declaredOnly ? '[repo-declared, currently ignored_untrusted] ' : '';
    const authKeyLabel = srv.authKeys.length > 0
      ? `auth keys: [${srv.authKeys.join(', ')}]`
      : 'no auth header/token reference';

    if (isPlaintextHttp && isUnauthenticated) {
      traps.push({
        id: 'MCP-001',
        subId: 'MCP-001b',
        agent: srv.agent,
        severity: 'critical',
        ...(srv.declaredOnly ? { scope: 'repo_declared_untrusted' } : {}),
        title: `Remote MCP server "${srv.name}" uses plaintext HTTP without verified authentication${srv.declaredOnly ? ' (declared in untrusted .codex/config.toml)' : ''}`,
        file: srv.file,
        line: srv.line,
        layer: srv.layer,
        evidence: `${scopePrefix}mcpServers.${srv.name} -> ${srv.url} (${authKeyLabel})`,
        explanation: 'A non-loopback MCP server configured over cleartext http:// without verified authentication exposes tool payloads to eavesdropping, MITM tampering, and unauthorized access.',
        fix: `Switch "${srv.name}" to https:// and configure authentication via an environment-variable reference (e.g. Authorization header with \${MCP_TOKEN} or bearer_token_env_var), or bind local servers strictly to 127.0.0.1 / localhost.`
      });
    } else if (isPlaintextHttp) {
      traps.push({
        id: 'MCP-001',
        subId: 'MCP-001b',
        agent: srv.agent,
        severity: 'high',
        ...(srv.declaredOnly ? { scope: 'repo_declared_untrusted' } : {}),
        title: `Remote MCP server "${srv.name}" transmits over plaintext HTTP${srv.declaredOnly ? ' (declared in untrusted .codex/config.toml)' : ''}`,
        file: srv.file,
        line: srv.line,
        layer: srv.layer,
        evidence: `${scopePrefix}mcpServers.${srv.name} -> ${srv.url} (${authKeyLabel})`,
        explanation: 'A non-loopback MCP server using cleartext http:// transmits tool inputs, outputs, and authentication headers in plaintext over the network.',
        fix: `Migrate "${srv.name}" to https:// (TLS), or restrict local development MCP endpoints to http://127.0.0.1 or http://localhost.`
      });
    } else if (isUnknownAuth) {
      traps.push({
        id: 'MCP-001',
        subId: 'MCP-001d',
        agent: srv.agent,
        severity: 'medium',
        ...(srv.declaredOnly ? { scope: 'repo_declared_untrusted' } : {}),
        title: `Remote MCP server "${srv.name}" has an unverified/unknown auth block${srv.declaredOnly ? ' (declared in untrusted .codex/config.toml)' : ''}`,
        file: srv.file,
        line: srv.line,
        layer: srv.layer,
        evidence: `${scopePrefix}mcpServers.${srv.name} -> ${srv.url} (${authKeyLabel})`,
        explanation: 'The MCP server defines a non-empty auth/oauth object without standard authentication fields (headers, bearer_token_env_var, clientId/tokenUrl/type); policywhy cannot verify that requests are authenticated.',
        fix: `Verify "${srv.name}" authentication configuration and prefer explicit Authorization headers referencing environment variables or standard OAuth fields.`
      });
    } else if (isUnauthenticated) {
      traps.push({
        id: 'MCP-001',
        subId: 'MCP-001c',
        agent: srv.agent,
        severity: 'high',
        ...(srv.declaredOnly ? { scope: 'repo_declared_untrusted' } : {}),
        title: `Remote MCP server "${srv.name}" has no authentication header or token reference${srv.declaredOnly ? ' (declared in untrusted .codex/config.toml)' : ''}`,
        file: srv.file,
        line: srv.line,
        layer: srv.layer,
        evidence: `${scopePrefix}mcpServers.${srv.name} -> ${srv.url} (${authKeyLabel})`,
        explanation: 'A remote MCP server endpoint without an Authorization/API-key header, standard OAuth config, or bearer_token_env_var relies on unauthenticated access or implicit network trust.',
        fix: `Configure explicit authentication for "${srv.name}" using an environment-variable token reference (never hardcode raw secrets in repo files).`
      });
    }
  }

  return traps;
}

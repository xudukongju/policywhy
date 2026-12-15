/**
 * Unified `why(action, policies)` evaluation engine across Claude Code, Codex CLI, and Cursor.
 *
 * Accepts action strings such as:
 *   Write(.env), Read(./.env.local), Edit(src/app.js),
 *   Bash(git push --force origin main), Shell(rm -rf /),
 *   WebFetch(https://example.com), mcp__github__create_issue, Mcp(github:create_issue)
 */

import {
  extractShellFileReadTargets,
  matchFileSpecifier,
  matchIgnorePattern,
  matchShellSpecifier,
  matchWebFetchSpecifier,
  normalizeRulePath,
  splitShellCommands,
  tokenizeShellCommand
} from '../utils/matcher.mjs';
import { evaluatePrefixRules, matchPrefixPattern } from '../loaders/starlark-rules.mjs';
import { CLAUDE_DEAD_PATH_REPLACEMENT } from '../loaders/claude.mjs';
import { inspectClaudeHookStaticDecisions } from './traps-v2.mjs';

export const MAX_MATCHER_REGEX_LENGTH = 256;

/**
 * Parse a user/probe action expression into a cross-agent normalized structure.
 * @param {string} rawAction
 */
export function parseAction(rawAction) {
  const raw = String(rawAction ?? '').trim();
  if (!raw) {
    throw new Error('Action string must not be empty.');
  }

  // Case 1: mcp__server__tool (optionally followed by stray parens)
  const mcpMatch = raw.match(/^(mcp__([A-Za-z0-9_-]+)__([A-Za-z0-9_.-]+))(?:\(([\s\S]*)\))?$/);
  if (mcpMatch) {
    const [, fullTool, server, toolName] = mcpMatch;
    return {
      raw,
      kind: 'mcp',
      claudeTool: fullTool,
      cursorTool: 'Mcp',
      mcpServer: server,
      mcpTool: toolName,
      target: `${server}:${toolName}`,
      command: null,
      tokens: []
    };
  }

  // Case 2: Tool(argument)
  const callMatch = raw.match(/^([A-Za-z][A-Za-z0-9_:-]*)\(([\s\S]*)\)$/);
  if (callMatch) {
    const tool = callMatch[1];
    const arg = callMatch[2].trim();
    const lower = tool.toLowerCase();

    if (lower === 'bash' || lower === 'shell') {
      return {
        raw,
        kind: 'shell',
        claudeTool: 'Bash',
        cursorTool: 'Shell',
        target: arg,
        command: arg,
        tokens: tokenizeShellCommand(arg),
        mcpServer: null,
        mcpTool: null
      };
    }

    if (lower === 'read' || lower === 'glob' || lower === 'grep') {
      const canonical = lower === 'read' ? 'Read' : (lower === 'glob' ? 'Glob' : 'Grep');
      return {
        raw,
        kind: 'read',
        claudeTool: canonical,
        cursorTool: 'Read',
        target: arg,
        command: null,
        tokens: [],
        mcpServer: null,
        mcpTool: null
      };
    }

    if (lower === 'write') {
      return {
        raw,
        kind: 'write',
        claudeTool: 'Write',
        cursorTool: 'Write',
        target: arg,
        command: null,
        tokens: [],
        mcpServer: null,
        mcpTool: null
      };
    }

    if (lower === 'edit' || lower === 'multiedit' || lower === 'notebookedit') {
      const canonical = lower === 'edit' ? 'Edit' : (lower === 'multiedit' ? 'MultiEdit' : 'NotebookEdit');
      return {
        raw,
        kind: 'edit',
        claudeTool: canonical,
        cursorTool: 'Write',
        target: arg,
        command: null,
        tokens: [],
        mcpServer: null,
        mcpTool: null
      };
    }

    if (lower === 'webfetch') {
      return {
        raw,
        kind: 'webfetch',
        claudeTool: 'WebFetch',
        cursorTool: 'WebFetch',
        target: arg,
        command: null,
        tokens: [],
        mcpServer: null,
        mcpTool: null
      };
    }

    if (lower === 'mcp') {
      const sepIdx = arg.indexOf(':');
      const server = sepIdx >= 0 ? arg.slice(0, sepIdx).trim() : arg;
      const toolName = sepIdx >= 0 ? arg.slice(sepIdx + 1).trim() : '*';
      return {
        raw,
        kind: 'mcp',
        claudeTool: `mcp__${server}__${toolName}`,
        cursorTool: 'Mcp',
        mcpServer: server,
        mcpTool: toolName,
        target: `${server}:${toolName}`,
        command: null,
        tokens: []
      };
    }

    return {
      raw,
      kind: 'other',
      claudeTool: tool,
      cursorTool: tool,
      target: arg,
      command: null,
      tokens: [],
      mcpServer: null,
      mcpTool: null
    };
  }

  // Case 3: Bare tool name (e.g. "Bash", "Read", "Write")
  if (/^[A-Za-z][A-Za-z0-9_-]*$/.test(raw)) {
    const lower = raw.toLowerCase();
    if (lower === 'bash' || lower === 'shell') {
      return {
        raw,
        kind: 'shell',
        claudeTool: 'Bash',
        cursorTool: 'Shell',
        target: '',
        command: '',
        tokens: [],
        mcpServer: null,
        mcpTool: null
      };
    }
    return {
      raw,
      kind: 'other',
      claudeTool: raw,
      cursorTool: raw,
      target: '',
      command: null,
      tokens: [],
      mcpServer: null,
      mcpTool: null
    };
  }

  // Case 4: Fallback bare shell command string (e.g. "git push --force origin main")
  return {
    raw,
    kind: 'shell',
    claudeTool: 'Bash',
    cursorTool: 'Shell',
    target: raw,
    command: raw,
    tokens: tokenizeShellCommand(raw),
    mcpServer: null,
    mcpTool: null
  };
}

function readQuantifierAt(pattern, idx) {
  const ch = pattern[idx];
  if (ch === '+' || ch === '*') {
    const end = pattern[idx + 1] === '?' ? idx + 2 : idx + 1;
    return { isRepeating: true, end };
  }
  if (ch === '?') {
    const end = pattern[idx + 1] === '?' ? idx + 2 : idx + 1;
    return { isRepeating: false, end };
  }
  if (ch === '{') {
    const m = pattern.slice(idx).match(/^\{(\d+)(?:,(\d*))?\}\??/);
    if (m) {
      const min = Number(m[1]);
      const maxStr = m[2];
      const isRepeating = maxStr === '' || (maxStr !== undefined ? Number(maxStr) > 1 : min > 1);
      return { isRepeating, end: idx + m[0].length };
    }
  }
  return null;
}

/**
 * Static ReDoS safety gate for user-supplied hook matcher regular expressions.
 * Rejects overlong patterns (>256 chars), backreferences, nested quantifiers
 * (e.g. `(a+)+`, `(.*a){2,}`, `([a-z]+)*`, `((a+))+`), quantified alternation
 * groups (e.g. `(a|a)+`, `(a|ab)*`), and directly adjacent unbounded wildcards.
 *
 * @param {string} pattern
 * @returns {{ safe: boolean, reason?: string }}
 */
export function checkSafeRegex(pattern) {
  const s = String(pattern ?? '');
  if (s.length > MAX_MATCHER_REGEX_LENGTH) {
    return { safe: false, reason: `Regex exceeds maximum safe length (${MAX_MATCHER_REGEX_LENGTH} chars).` };
  }

  let inClass = false;
  const groupStack = [{ hasQuantifier: false, hasAlternation: false }];
  let lastClosedGroup = null;
  let consecutiveUnboundedWildcards = 0;

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];

    if (ch === '\\') {
      const next = s[i + 1];
      if (!inClass && next && (/[1-9]/.test(next) || next === 'k')) {
        return { safe: false, reason: 'Regex contains backreference, which can cause exponential backtracking.' };
      }
      lastClosedGroup = null;
      consecutiveUnboundedWildcards = 0;
      i += 1;
      continue;
    }

    if (inClass) {
      if (ch === ']') {
        inClass = false;
        lastClosedGroup = null;
      }
      continue;
    }

    if (ch === '[') {
      inClass = true;
      lastClosedGroup = null;
      consecutiveUnboundedWildcards = 0;
      continue;
    }

    if (ch === '(') {
      groupStack.push({ hasQuantifier: false, hasAlternation: false });
      lastClosedGroup = null;
      consecutiveUnboundedWildcards = 0;
      // Skip non-capturing / lookaround prefix like `(?:`, `(?=`, `(?!`, `(?<=`, `(?<!`, `(?<name>`
      if (s[i + 1] === '?') {
        if (s[i + 2] === ':' || s[i + 2] === '=' || s[i + 2] === '!') {
          i += 2;
        } else if (s[i + 2] === '<' && (s[i + 3] === '=' || s[i + 3] === '!')) {
          i += 3;
        } else if (s[i + 2] === '<') {
          const closeAngle = s.indexOf('>', i + 3);
          if (closeAngle > i) i = closeAngle;
        }
      }
      continue;
    }

    if (ch === ')') {
      if (groupStack.length > 1) {
        const closed = groupStack.pop();
        const parent = groupStack[groupStack.length - 1];
        if (closed.hasQuantifier) parent.hasQuantifier = true;
        lastClosedGroup = closed;
      } else {
        lastClosedGroup = null;
      }
      consecutiveUnboundedWildcards = 0;
      continue;
    }

    if (ch === '|') {
      groupStack[groupStack.length - 1].hasAlternation = true;
      lastClosedGroup = null;
      consecutiveUnboundedWildcards = 0;
      continue;
    }

    const q = readQuantifierAt(s, i);
    if (q) {
      if (q.isRepeating) {
        groupStack[groupStack.length - 1].hasQuantifier = true;
        if (lastClosedGroup && (lastClosedGroup.hasQuantifier || lastClosedGroup.hasAlternation)) {
          return { safe: false, reason: 'Regex contains nested quantifiers or quantified alternation (ReDoS risk).' };
        }
        // Detect directly adjacent unbounded wildcards like `.*.*` or `.+.+`
        if (i > 0 && s[i - 1] === '.' && (ch === '*' || ch === '+')) {
          consecutiveUnboundedWildcards += 1;
          if (consecutiveUnboundedWildcards >= 2) {
            return { safe: false, reason: 'Regex contains adjacent unbounded wildcards (ReDoS risk).' };
          }
        } else {
          consecutiveUnboundedWildcards = 0;
        }
      }
      lastClosedGroup = null;
      i = q.end - 1;
      continue;
    }

    if (ch !== '.') {
      consecutiveUnboundedWildcards = 0;
    }
    lastClosedGroup = null;
  }

  return { safe: true };
}

/**
 * Safely test a user-supplied hook matcher regex against a subject string.
 * Never falls back to substring `.includes()` on invalid regexes, and rejects
 * unsafe/ReDoS regex patterns before compilation or execution.
 *
 * @param {string|null|undefined} matcher
 * @param {string} subject
 * @returns {{ matched: boolean, reason: 'ok' | 'regexInvalid' | 'regexUnsafe', error?: string }}
 */
export function testMatcherRegexDetailed(matcher, subject) {
  if (!matcher || matcher === '*' || matcher === '.*') {
    return { matched: true, reason: 'ok' };
  }
  const pat = String(matcher);
  const safety = checkSafeRegex(pat);
  if (!safety.safe) {
    return { matched: false, reason: 'regexUnsafe', error: safety.reason };
  }
  try {
    const rx = new RegExp(pat);
    return { matched: rx.test(String(subject ?? '')), reason: 'ok' };
  } catch (err) {
    return {
      matched: false,
      reason: 'regexInvalid',
      error: err instanceof Error ? err.message : String(err)
    };
  }
}

export function testMatcherRegex(matcher, subject) {
  return testMatcherRegexDetailed(matcher, subject).matched;
}

const CLAUDE_EDIT_FAMILY_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const CLAUDE_READ_FAMILY_TOOLS = new Set(['Read', 'Glob', 'Grep']);

function claudeRuleMatches(rule, parsed, claudePolicy) {
  if (rule.invalidMcpParens) return false;
  // Official Claude Code docs: Write(path), Glob(path), Grep(path) with path != "*" NEVER match.
  if (rule.deadPathRule) return false;

  if (parsed.kind === 'mcp') {
    if (rule.tool === parsed.claudeTool) return true;
    if (rule.tool === `mcp__${parsed.mcpServer}`) return true;
    if (rule.tool === `mcp__${parsed.mcpServer}__*`) return true;
    if (rule.tool === 'mcp__*') return true;
    return false;
  }

  if (parsed.kind === 'shell') {
    if (rule.tool !== 'Bash') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '') return true;
    return matchShellSpecifier(rule.specifier, parsed.command, {
      mode: rule.effect === 'allow' ? 'all' : 'any'
    });
  }

  const fileMatchOpts = {
    projectDir: claudePolicy?.projectDir,
    homeDir: claudePolicy?.homeDir,
    settingsDir: rule.settingsDir,
    ruleActionType: rule.effect,
    agent: 'claude'
  };

  if (parsed.kind === 'write' || parsed.kind === 'edit') {
    const isToolWide = !rule.hasParens || rule.specifier === '*' || rule.specifier === '';
    if (isToolWide) {
      // Bare `Edit` / `Edit(*)` covers all built-in file editing tools; bare `Write` / `Write(*)` covers `Write`
      return rule.tool === 'Edit' || rule.tool === parsed.claudeTool;
    }
    // Path-level edit rules ONLY match via `Edit(path)` (covers Write, Edit, MultiEdit, NotebookEdit)
    if (rule.tool !== 'Edit') return false;
    return matchFileSpecifier(rule.specifier, parsed.target, fileMatchOpts);
  }

  if (parsed.kind === 'read') {
    const isToolWide = !rule.hasParens || rule.specifier === '*' || rule.specifier === '';
    if (isToolWide) {
      // Bare `Read` / `Read(*)` covers Read/Glob/Grep; bare `Glob` or `Grep` covers its own tool
      return rule.tool === 'Read' || rule.tool === parsed.claudeTool;
    }
    // Path-level read/search rules ONLY match via `Read(path)` (covers Read, Glob, Grep)
    if (rule.tool !== 'Read') return false;
    return matchFileSpecifier(rule.specifier, parsed.target, fileMatchOpts);
  }

  if (parsed.kind === 'webfetch') {
    if (rule.tool !== 'WebFetch') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '') return true;
    return matchWebFetchSpecifier(rule.specifier, parsed.target);
  }

  if (rule.tool !== parsed.claudeTool) return false;
  if (!rule.hasParens || rule.specifier === '*') return true;
  return rule.specifier === parsed.target;
}

function formatRuleRef(rule) {
  return {
    layer: rule.layer,
    file: rule.file,
    line: rule.line,
    raw: rule.raw,
    effect: rule.effect || rule.decision || null
  };
}

/**
 * Evaluate an action against Claude Code policy.
 * @param {object} parsed
 * @param {object} claudePolicy
 * @param {{ permissionMode?: string }} [evalOptions]
 */
export function evaluateClaude(parsed, claudePolicy, evalOptions = {}) {
  const skippedRules = [];
  const matchedInOrder = [];
  const caveats = [];
  let hasNegationCarveout = false;
  let matchingReadDenyForWrite = null;

  // Fixed precedence: deny -> ask -> allow (first match wins, independent of specificity)
  for (const bucket of ['deny', 'ask', 'allow']) {
    for (const rule of claudePolicy.rules[bucket] || []) {
      if (rule.invalidMcpParens) {
        const mcpRelevant = parsed.kind === 'mcp' && (
          rule.tool === parsed.claudeTool ||
          rule.tool === `mcp__${parsed.mcpServer}` ||
          rule.tool.startsWith(`mcp__${parsed.mcpServer}__`)
        );
        if (mcpRelevant) {
          skippedRules.push({
            ...formatRuleRef(rule),
            reason: 'skipped_invalid_mcp_parens',
            note: 'Claude Code ignores MCP rules containing parentheses (...); write bare mcp__server__tool.'
          });
        }
        continue;
      }

      if (rule.deadPathRule) {
        const fileMatchOpts = {
          projectDir: claudePolicy?.projectDir,
          homeDir: claudePolicy?.homeDir,
          settingsDir: rule.settingsDir,
          ruleActionType: rule.effect,
          agent: 'claude'
        };
        const isEditMatch = rule.tool === 'Write' && CLAUDE_EDIT_FAMILY_TOOLS.has(parsed.claudeTool);
        const isReadMatch = (rule.tool === 'Glob' || rule.tool === 'Grep') && CLAUDE_READ_FAMILY_TOOLS.has(parsed.claudeTool);
        if ((isEditMatch || isReadMatch) && parsed.target && matchFileSpecifier(rule.specifier, parsed.target, fileMatchOpts)) {
          const replacementTool = CLAUDE_DEAD_PATH_REPLACEMENT[rule.tool] || 'Edit';
          skippedRules.push({
            ...formatRuleRef(rule),
            reason: 'dead_path_rule',
            note: `Claude Code accepts "${rule.raw}" but NEVER matches path-level ${rule.tool}(path) rules at runtime. Rewrite as "${replacementTool}(${rule.specifier})".`
          });
        }
        continue;
      }

      if (rule.hasParens && typeof rule.specifier === 'string' && rule.specifier.trim().startsWith('!')) {
        hasNegationCarveout = true;
      }

      // Track matching Read(path) deny rules when evaluating Write/Edit/MultiEdit (v2.1.228+ caveat)
      if (
        bucket === 'deny' &&
        (parsed.kind === 'write' || parsed.kind === 'edit') &&
        parsed.claudeTool !== 'NotebookEdit' &&
        rule.tool === 'Read' &&
        !matchingReadDenyForWrite
      ) {
        const isToolWide = !rule.hasParens || rule.specifier === '*' || rule.specifier === '';
        const readMatches = isToolWide || matchFileSpecifier(rule.specifier, parsed.target, {
          projectDir: claudePolicy?.projectDir,
          homeDir: claudePolicy?.homeDir,
          settingsDir: rule.settingsDir,
          ruleActionType: 'deny',
          agent: 'claude'
        });
        if (readMatches) {
          matchingReadDenyForWrite = rule;
        }
      }

      if (claudeRuleMatches(rule, parsed, claudePolicy)) {
        matchedInOrder.push(rule);
      }
    }
  }

  // For compound shell commands without a deny/ask or single-rule full allow,
  // check if distinct Bash allow rules collectively cover EVERY subcommand.
  let partialAllowSegments = null;
  if (parsed.kind === 'shell' && matchedInOrder.length === 0) {
    const subcommands = splitShellCommands(parsed.command, { includeSubstitutions: true });
    if (subcommands.length > 1) {
      const bashAllows = (claudePolicy.rules.allow || []).filter((r) => r.tool === 'Bash');
      const segRules = subcommands.map((seg) =>
        bashAllows.find((r) => !r.hasParens || r.specifier === '*' || r.specifier === '' || matchShellSpecifier(r.specifier, seg, { mode: 'all' }))
      );
      const coveredCount = segRules.filter(Boolean).length;
      if (coveredCount === subcommands.length) {
        const seen = new Set();
        for (const r of segRules) {
          if (r && !seen.has(r)) {
            seen.add(r);
            matchedInOrder.push(r);
          }
        }
      } else if (coveredCount > 0) {
        partialAllowSegments = subcommands.filter((_, i) => !segRules[i]);
      }
    }
  }

  // Find matching Claude hooks (with ReDoS-safe regex gate, never falling back to substring includes)
  const matchingHooks = [];
  for (const h of claudePolicy.hooks || []) {
    if (h.event !== 'PreToolUse' && h.event !== 'PostToolUse' && h.event !== 'PermissionRequest') continue;
    const rxRes = testMatcherRegexDetailed(h.matcher, parsed.claudeTool);
    if (rxRes.reason !== 'ok') {
      skippedRules.push({
        layer: h.layer,
        file: h.file,
        line: h.line,
        raw: `hooks.${h.event}(matcher: ${h.matcher})`,
        effect: 'hook',
        reason: rxRes.reason,
        note: `Skipped Claude hook matcher "${h.matcher}": ${rxRes.error}`
      });
      caveats.push(`Hook matcher "${h.matcher}" (${h.file}:${h.line}) skipped (${rxRes.reason}): ${rxRes.error}`);
      continue;
    }
    if (rxRes.matched) {
      matchingHooks.push({
        hookId: h.hookId,
        agent: 'claude',
        layer: h.layer,
        event: h.event,
        matcher: h.matcher,
        command: h.command,
        file: h.file,
        line: h.line,
        onFailure: h.onFailure,
        failClosed: h.failClosed
      });
    }
  }

  if (hasNegationCarveout) {
    caveats.push('Gitignore "!" negation carve-out patterns are a documented v0.1 non-goal and are not evaluated.');
  }

  const deadSkipped = skippedRules.filter((s) => s.reason === 'dead_path_rule');
  for (const ds of deadSkipped) {
    caveats.push(`CC-001: "${ds.raw}" (${ds.layer}:${ds.line}) is silently ignored by Claude Code; ${ds.note}`);
  }

  const defaultMode = evalOptions.permissionMode || claudePolicy.settings?.defaultMode?.value || null;
  const disableBypass = claudePolicy.settings?.disableBypassPermissionsMode?.value;
  const disableAuto = claudePolicy.settings?.disableAutoMode?.value;
  const denyInsteadOfPrompting = claudePolicy.settings?.denyInsteadOfPrompting?.value === true;
  const bypassActive = defaultMode === 'bypassPermissions' && (Boolean(evalOptions.permissionMode) || (disableBypass !== 'disable' && disableBypass !== true));
  const autoModeActive = defaultMode === 'auto' && (Boolean(evalOptions.permissionMode) || (disableAuto !== 'disable' && disableAuto !== true));

  let winningRule = matchedInOrder.length > 0 ? formatRuleRef(matchedInOrder[0]) : null;
  const shadowedRules = matchedInOrder.slice(1).map((r) => ({
    ...formatRuleRef(r),
    shadowedBy: winningRule
  }));

  let decision = winningRule ? winningRule.effect : 'default';
  let reason = winningRule
    ? `Matched Claude ${winningRule.effect} rule "${winningRule.raw}" in ${winningRule.layer}`
    : (deadSkipped.length > 0
      ? `No active Claude permission rule matched; dead rule "${deadSkipped[0].raw}" is silently ignored at runtime (use Edit(...) or Read(...) instead).`
      : 'No explicit Claude permission rule matched; falls back to interactive prompt/default mode.');

  if (partialAllowSegments && partialAllowSegments.length > 0) {
    caveats.push(
      `Compound shell command only partially matched Bash allow rules; uncovered subcommand(s) [${partialAllowSegments.join(', ')}] prevent automatic allow.`
    );
  }

  if (decision === 'ask' && denyInsteadOfPrompting) {
    decision = 'deny';
    caveats.push('denyInsteadOfPrompting=true converts matched ask rule into deny.');
  }

  if (decision === 'default' && bypassActive) {
    decision = 'allow';
    reason = 'No explicit deny rule matched and defaultMode="bypassPermissions" auto-approves unmatched actions.';
    caveats.push('defaultMode="bypassPermissions" is active without disableBypassPermissionsMode="disable".');
  } else if (decision === 'ask' && bypassActive) {
    decision = 'allow';
    caveats.push('CC-011: defaultMode="bypassPermissions" silently collapses ask prompts into allow (#77212); use explicit deny rules or exit-2 hooks instead.');
  } else if (decision === 'default' && autoModeActive) {
    decision = 'allow';
    reason = 'No explicit deny/ask rule matched and defaultMode="auto" auto-approves unmatched actions via classifier without interactive prompt.';
    caveats.push('defaultMode="auto" auto-approves unmatched tool calls (including Bash file reads) without interactive confirmation; enforce explicit deny rules and fail-closed PreToolUse hooks.');
  }

  // Cross-tool Bash -> Read deny bypass & compound `cd` path caveats for shell commands
  if (parsed.kind === 'shell') {
    const shellInspect = extractShellFileReadTargets(parsed.command);
    const readDenies = (claudePolicy.rules.deny || []).filter((r) => r.tool === 'Read' && !r.deadPathRule);
    if (shellInspect.reads.length > 0 && readDenies.length > 0 && decision !== 'deny') {
      const bypassed = [];
      for (const rd of shellInspect.reads) {
        const hitRule = readDenies.find((rule) => {
          const isToolWide = !rule.hasParens || rule.specifier === '*' || rule.specifier === '';
          if (isToolWide) return true;
          const opts = {
            projectDir: claudePolicy?.projectDir,
            homeDir: claudePolicy?.homeDir,
            settingsDir: rule.settingsDir,
            ruleActionType: 'deny',
            agent: 'claude'
          };
          return matchFileSpecifier(rule.specifier, rd.target, opts)
            || (rd.resolvedTarget !== rd.target && matchFileSpecifier(rule.specifier, rd.resolvedTarget, opts));
        });
        if (hitRule) {
          bypassed.push({ rd, hitRule });
        }
      }
      if (bypassed.length > 0) {
        const sample = bypassed[0];
        caveats.push(
          `Cross-tool bypass (CC-009): Bash command reads "${sample.rd.target}" via "${sample.rd.binary}", which is denied in Read ("${sample.hitRule.raw}") but NOT denied by any Bash rule.`
        );
      }
    }
    if (shellInspect.hasCompoundCd && readDenies.length > 0) {
      const hasAbsOrPlatformCd = shellInspect.cdTargets.some(
        (t) => t.startsWith('/') || /^[A-Za-z]:[\\/]/.test(t) || t.includes('\\')
      );
      if (hasAbsOrPlatformCd) {
        caveats.push(
          `Compound "cd ${shellInspect.cdTargets[0]}" chain with Read deny rules can behave inconsistently across POSIX and Windows Git Bash path normalization (CC-010).`
        );
      }
    }
  }

  if (matchingReadDenyForWrite && decision !== 'deny') {
    caveats.push(
      `Note: Claude Code v2.1.228+ also applies matching Read deny rule "${matchingReadDenyForWrite.raw}" to Edit/Write (not NotebookEdit); add an explicit Edit(...) deny rule for consistent protection across all versions and NotebookEdit.`
    );
  }

  // CC-011 hook caveat: under bypassPermissions, PreToolUse/PermissionRequest hooks returning "ask" silently collapse to allow
  let hasAskOnlyHookUnderBypass = false;
  if (bypassActive && matchingHooks.length > 0) {
    for (const h of matchingHooks) {
      if (h.event !== 'PreToolUse' && h.event !== 'PermissionRequest') continue;
      const staticInfo = inspectClaudeHookStaticDecisions(h, claudePolicy?.projectDir || '');
      if (staticInfo.returnsAsk && !staticInfo.returnsDeny) {
        hasAskOnlyHookUnderBypass = true;
        caveats.push(
          `CC-011 (#77212): ${h.event} hook (${h.hookId}) returning permissionDecision:"ask" is silently auto-approved under bypassPermissions; use "deny" or exit code 2 to enforce blocking.`
        );
      }
    }
  }

  const hasFailClosedPreToolHook = matchingHooks.some((h) => {
    if (h.event !== 'PreToolUse' || !h.failClosed) return false;
    if (bypassActive) {
      const staticInfo = inspectClaudeHookStaticDecisions(h, claudePolicy?.projectDir || '');
      if (staticInfo.returnsAsk && !staticInfo.returnsDeny) return false;
    }
    return true;
  });
  const protectedByPolicy = (decision === 'deny' || decision === 'ask')
    ? true
    : (hasFailClosedPreToolHook && !hasAskOnlyHookUnderBypass);

  return {
    agent: 'claude',
    configured: claudePolicy.configured,
    mappedAction: parsed.kind === 'mcp'
      ? parsed.claudeTool
      : (parsed.target ? `${parsed.claudeTool}(${parsed.target})` : parsed.claudeTool),
    decision,
    protected: protectedByPolicy,
    reason,
    winningRule,
    shadowedRules,
    skippedRules,
    silentlySkipped: skippedRules,
    matchingHooks,
    caveats
  };
}

function resolveCodexApprovalLabel(approvalVal) {
  if (!approvalVal) return null;
  if (typeof approvalVal === 'string') return approvalVal;
  if (typeof approvalVal === 'object') {
    if (approvalVal.granular && typeof approvalVal.granular === 'object') {
      return 'granular';
    }
    return 'object';
  }
  return String(approvalVal);
}

/**
 * Evaluate an action against Codex CLI policy.
 */
export function evaluateCodex(parsed, codexPolicy) {
  const skippedRules = [];
  const caveats = [];
  const approvalSetting = codexPolicy.settings?.approvalPolicy || null;
  const sandboxSetting = codexPolicy.settings?.sandboxMode || null;
  const wsWriteSetting = codexPolicy.settings?.sandboxWorkspaceWrite || null;

  const approvalLabel = resolveCodexApprovalLabel(approvalSetting?.value);
  const sandbox = sandboxSetting?.value || 'read-only';

  if (codexPolicy.parseErrors?.length > 0) {
    caveats.push(
      `CDX-004: ${codexPolicy.parseErrors.length} Codex config.toml file(s) failed TOML parsing and were rejected by Codex CLI (${codexPolicy.parseErrors.map((e) => `${e.layer}: ${e.error}`).join('; ')}).`
    );
  }
  if (codexPolicy.hasIgnoredProjectCodex) {
    caveats.push('CDX-001: Project .codex/ files are ignored because this directory is not marked trust_level="trusted" in ~/.codex/config.toml.');
  }
  if (approvalLabel === 'never' && sandbox === 'danger-full-access') {
    caveats.push('CDX-002 / CDX-005 (openai/codex#59060): approval_policy="never" + sandbox_mode="danger-full-access" disables both approval prompts and OS sandboxing, risking destructive host/container/systemd commands. Converge to approval_policy="on-request" + sandbox_mode="workspace-write" + forbidden .rules.');
  } else if (sandbox === 'danger-full-access') {
    caveats.push('CDX-005 (openai/codex#59060): sandbox_mode="danger-full-access" disables OS filesystem and network sandboxing.');
  }

  if (parsed.kind === 'shell') {
    // Report any ignored project rules that would have matched (using raw command for quote-safe compound splitting)
    for (const r of codexPolicy.ignoredPrefixRules || []) {
      const mode = r.decision === 'allow' ? 'all' : 'any';
      if (matchPrefixPattern(r.pattern, parsed.command, { mode })) {
        skippedRules.push({
          ...formatRuleRef(r),
          reason: 'ignored_untrusted',
          note: 'Project .codex/rules/*.rules ignored because project is not trusted in ~/.codex/config.toml.'
        });
      }
    }

    const evalRes = evaluatePrefixRules(codexPolicy.prefixRules || [], parsed.command);
    if (evalRes.unallowedSegments && evalRes.unallowedSegments.length > 0) {
      caveats.push(
        `Compound shell command only partially matched Codex allow prefix_rule(s); uncovered subcommand(s) [${evalRes.unallowedSegments.map((s) => s.join(' ')).join(', ')}] fall back to approval_policy.`
      );
    }
    if (evalRes.winningRule) {
      const mapDec = { forbidden: 'deny', prompt: 'ask', allow: 'allow' };
      const decision = mapDec[evalRes.decision] || 'default';
      return {
        agent: 'codex',
        configured: codexPolicy.configured,
        mappedAction: `prefix_rule(${JSON.stringify(parsed.tokens)})`,
        decision,
        protected: decision === 'deny' || decision === 'ask',
        reason: `Matched Codex prefix_rule (${evalRes.decision}) at ${evalRes.winningRule.file}:${evalRes.winningRule.line}`,
        winningRule: formatRuleRef(evalRes.winningRule),
        shadowedRules: evalRes.shadowedRules.map((s) => ({
          ...formatRuleRef(s),
          shadowedBy: formatRuleRef(evalRes.winningRule)
        })),
        skippedRules,
        silentlySkipped: skippedRules,
        matchingHooks: [],
        caveats
      };
    }

    // No `.rules` match -> derive from approval_policy + sandbox_mode
    let decision = 'default';
    let protectedFlag = false;
    let reason = `No Codex .rules matched; effective approval_policy="${approvalLabel || 'default'}", sandbox_mode="${sandbox}".`;
    let winningRule = null;

    if (approvalLabel === 'never') {
      decision = 'allow';
      protectedFlag = false;
      winningRule = approvalSetting
        ? { layer: approvalSetting.layer, file: approvalSetting.file, line: approvalSetting.line, raw: `approval_policy = "never"`, effect: 'allow' }
        : null;
      if (sandbox === 'danger-full-access') {
        reason = 'No Codex .rules matched; approval_policy="never" + sandbox_mode="danger-full-access" executes command directly without guardrails.';
      } else {
        reason = `No Codex .rules matched; approval_policy="never" runs command without prompt inside sandbox_mode="${sandbox}".`;
      }
    } else if (approvalLabel === 'untrusted' || approvalLabel === 'on-request') {
      decision = 'ask';
      protectedFlag = true;
      winningRule = approvalSetting
        ? { layer: approvalSetting.layer, file: approvalSetting.file, line: approvalSetting.line, raw: `approval_policy = "${approvalLabel}"`, effect: 'ask' }
        : null;
      reason = `No Codex .rules matched; approval_policy="${approvalLabel}" prompts before running commands (sandbox_mode="${sandbox}").`;
    } else if (approvalLabel === 'granular') {
      const g = approvalSetting.value.granular || {};
      const rejectsAll = g.rules === false && g.sandbox_approval === false;
      decision = rejectsAll ? 'deny' : 'ask';
      protectedFlag = true;
      winningRule = {
        layer: approvalSetting.layer,
        file: approvalSetting.file,
        line: approvalSetting.line,
        raw: `approval_policy = ${JSON.stringify(approvalSetting.value)}`,
        effect: decision
      };
      reason = rejectsAll
        ? `No Codex .rules matched; granular approval_policy rejects approval requests (rules=false, sandbox_approval=false) under sandbox_mode="${sandbox}".`
        : `No Codex .rules matched; granular approval_policy prompts for approvals (sandbox_mode="${sandbox}").`;
    } else if (codexPolicy.configured) {
      // Configured Codex without explicit approval_policy defaults to on-request/prompting in CLI
      decision = 'ask';
      protectedFlag = true;
      reason = `No Codex .rules matched; Codex defaults to prompting on shell execution (sandbox_mode="${sandbox}").`;
    }

    return {
      agent: 'codex',
      configured: codexPolicy.configured,
      mappedAction: `exec(${parsed.command})`,
      decision,
      protected: protectedFlag,
      reason,
      winningRule,
      shadowedRules: [],
      skippedRules,
      silentlySkipped: skippedRules,
      matchingHooks: [],
      caveats
    };
  }

  if (parsed.kind === 'read') {
    caveats.push('Codex CLI has no native file-read deny rule for workspace files; files inside the workspace remain readable even under sandbox_mode="read-only".');
    return {
      agent: 'codex',
      configured: codexPolicy.configured,
      mappedAction: `workspace-read(${parsed.target})`,
      decision: codexPolicy.configured ? 'allow' : 'default',
      protected: false,
      reason: 'Codex CLI does not support path-based Read deny rules; workspace files are readable by the model/sandbox.',
      winningRule: null,
      shadowedRules: [],
      skippedRules,
      silentlySkipped: skippedRules,
      matchingHooks: [],
      caveats
    };
  }

  if (parsed.kind === 'write' || parsed.kind === 'edit') {
    if (sandbox === 'read-only') {
      return {
        agent: 'codex',
        configured: codexPolicy.configured,
        mappedAction: `workspace-write(${parsed.target})`,
        decision: 'deny',
        protected: true,
        reason: 'Blocked by Codex sandbox_mode="read-only".',
        winningRule: sandboxSetting
          ? { layer: sandboxSetting.layer, file: sandboxSetting.file, line: sandboxSetting.line, raw: `sandbox_mode = "read-only"`, effect: 'deny' }
          : null,
        shadowedRules: [],
        skippedRules,
        silentlySkipped: skippedRules,
        matchingHooks: [],
        caveats
      };
    }

    const decision = approvalLabel === 'never' ? 'allow' : (codexPolicy.configured ? 'ask' : 'default');
    return {
      agent: 'codex',
      configured: codexPolicy.configured,
      mappedAction: `workspace-write(${parsed.target})`,
      decision,
      protected: decision === 'ask' || decision === 'deny',
      reason: `Codex sandbox_mode="${sandbox}" permits workspace writes; approval_policy="${approvalLabel || 'default'}".`,
      winningRule: sandboxSetting
        ? { layer: sandboxSetting.layer, file: sandboxSetting.file, line: sandboxSetting.line, raw: `sandbox_mode = "${sandbox}"`, effect: decision }
        : null,
      shadowedRules: [],
      skippedRules,
      silentlySkipped: skippedRules,
      matchingHooks: [],
      caveats
    };
  }

  if (parsed.kind === 'webfetch') {
    const netAllowed = sandbox === 'danger-full-access'
      || (sandbox === 'workspace-write' && wsWriteSetting?.value?.network_access === true);
    return {
      agent: 'codex',
      configured: codexPolicy.configured,
      mappedAction: `network(${parsed.target})`,
      decision: netAllowed ? (approvalLabel === 'never' ? 'allow' : 'ask') : 'deny',
      protected: !netAllowed || approvalLabel !== 'never',
      reason: netAllowed
        ? `Network access enabled under sandbox_mode="${sandbox}".`
        : `Outbound network restricted by sandbox_mode="${sandbox}".`,
      winningRule: sandboxSetting
        ? { layer: sandboxSetting.layer, file: sandboxSetting.file, line: sandboxSetting.line, raw: `sandbox_mode = "${sandbox}"`, effect: netAllowed ? 'allow' : 'deny' }
        : null,
      shadowedRules: [],
      skippedRules,
      silentlySkipped: skippedRules,
      matchingHooks: [],
      caveats
    };
  }

  return {
    agent: 'codex',
    configured: codexPolicy.configured,
    mappedAction: parsed.raw,
    decision: 'default',
    protected: false,
    reason: 'Action type has no direct Codex CLI rule mapping.',
    winningRule: null,
    shadowedRules: [],
    skippedRules,
    silentlySkipped: skippedRules,
    matchingHooks: [],
    caveats
  };
}

function cursorRuleMatches(rule, parsed) {
  if (parsed.kind === 'shell') {
    if (rule.tool !== 'Shell') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '') return true;
    return matchShellSpecifier(rule.specifier, parsed.command, {
      mode: rule.effect === 'allow' ? 'all' : 'any'
    });
  }
  if (parsed.kind === 'read') {
    if (rule.tool !== 'Read') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '') return true;
    return matchFileSpecifier(rule.specifier, parsed.target, { agent: 'cursor' });
  }
  if (parsed.kind === 'write' || parsed.kind === 'edit') {
    if (rule.tool !== 'Write') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '') return true;
    return matchFileSpecifier(rule.specifier, parsed.target, { agent: 'cursor' });
  }
  if (parsed.kind === 'webfetch') {
    if (rule.tool !== 'WebFetch') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '') return true;
    return matchWebFetchSpecifier(rule.specifier, parsed.target);
  }
  if (parsed.kind === 'mcp') {
    if (rule.tool !== 'Mcp') return false;
    if (!rule.hasParens || rule.specifier === '*' || rule.specifier === '*:*') return true;
    const spec = rule.specifier.trim();
    if (spec === parsed.target) return true;
    if (spec === `${parsed.mcpServer}:*`) return true;
    return false;
  }
  return rule.tool === parsed.cursorTool && (!rule.hasParens || rule.specifier === '*' || rule.specifier === parsed.target);
}

function evaluateIgnorePatterns(patterns, target) {
  let matched = null;
  for (const entry of patterns || []) {
    if (matchIgnorePattern(entry.pattern, target)) {
      matched = entry.negated ? null : entry;
    }
  }
  return matched;
}

/**
 * Evaluate an action against Cursor policy (CLI permissions, hooks, ignore files).
 */
export function evaluateCursor(parsed, cursorPolicy) {
  const matchedInOrder = [];
  const skippedRules = [];
  const caveats = [];

  // Fixed precedence: deny always wins over allow across all layers
  for (const bucket of ['deny', 'allow']) {
    for (const rule of cursorPolicy.rules[bucket] || []) {
      if (cursorRuleMatches(rule, parsed)) {
        matchedInOrder.push(rule);
      }
    }
  }

  // For compound Shell commands, allow only if EVERY subcommand is covered by Shell allow rules
  if (parsed.kind === 'shell' && matchedInOrder.length === 0) {
    const subcommands = splitShellCommands(parsed.command, { includeSubstitutions: true });
    if (subcommands.length > 1) {
      const shellAllows = (cursorPolicy.rules.allow || []).filter((r) => r.tool === 'Shell');
      const segRules = subcommands.map((seg) =>
        shellAllows.find((r) => !r.hasParens || r.specifier === '*' || r.specifier === '' || matchShellSpecifier(r.specifier, seg, { mode: 'all' }))
      );
      const coveredCount = segRules.filter(Boolean).length;
      if (coveredCount === subcommands.length) {
        const seen = new Set();
        for (const r of segRules) {
          if (r && !seen.has(r)) {
            seen.add(r);
            matchedInOrder.push(r);
          }
        }
      } else if (coveredCount > 0) {
        const uncovered = subcommands.filter((_, i) => !segRules[i]);
        caveats.push(
          `Compound shell command only partially matched Cursor Shell allow rules; uncovered subcommand(s) [${uncovered.join(', ')}] prevent automatic allow.`
        );
      }
    }
  }

  // Evaluate .cursorignore and .cursorindexingignore for file actions
  let cursorIgnoreMatch = null;
  let indexingIgnoreMatch = null;
  if (parsed.kind === 'read' || parsed.kind === 'write' || parsed.kind === 'edit') {
    cursorIgnoreMatch = evaluateIgnorePatterns(cursorPolicy.cursorIgnore?.patterns, parsed.target);
    indexingIgnoreMatch = evaluateIgnorePatterns(cursorPolicy.cursorIndexingIgnore?.patterns, parsed.target);
    if (cursorIgnoreMatch) {
      caveats.push('.cursorignore blocks Cursor indexing and Agent/Tab/@ reads, but does NOT constrain terminal Shell commands or MCP tools.');
    }
    if (indexingIgnoreMatch && !cursorIgnoreMatch) {
      caveats.push('.cursorindexingignore only excludes files from codebase indexing — it does NOT prevent Cursor Agent from reading the file.');
    }
  }

  // Evaluate Cursor hooks (valid camelCase events only)
  const relevantEvents = parsed.kind === 'shell'
    ? new Set(['beforeShellExecution', 'preToolUse'])
    : parsed.kind === 'read'
      ? new Set(['beforeReadFile', 'preToolUse'])
      : parsed.kind === 'mcp'
        ? new Set(['beforeMCPExecution', 'preToolUse'])
        : (parsed.kind === 'write' || parsed.kind === 'edit')
          ? new Set(['afterFileEdit', 'preToolUse'])
          : new Set(['preToolUse']);

  const matchingHooks = [];
  for (const h of cursorPolicy.hooks || []) {
    if (!h.knownEvent) {
      if (h.isClaudePascalCase) {
        skippedRules.push({
          layer: h.layer,
          file: h.file,
          line: h.line,
          raw: `hooks.${h.event}`,
          effect: 'hook',
          reason: 'invalid_cursor_pascalcase_event',
          note: `Cursor ignores Claude PascalCase event "${h.event}"; rename to "${h.suggestedEvent}".`
        });
      }
      continue;
    }
    if (!relevantEvents.has(h.event)) continue;
    const subject = parsed.kind === 'shell'
      ? parsed.command
      : (parsed.kind === 'read' || parsed.kind === 'write' || parsed.kind === 'edit')
        ? normalizeRulePath(parsed.target)
        : parsed.target || parsed.cursorTool;
    const rxRes = testMatcherRegexDetailed(h.matcher, subject);
    if (rxRes.reason !== 'ok') {
      skippedRules.push({
        layer: h.layer,
        file: h.file,
        line: h.line,
        raw: `hooks.${h.event}(matcher: ${h.matcher})`,
        effect: 'hook',
        reason: rxRes.reason,
        note: `Skipped Cursor hook matcher "${h.matcher}": ${rxRes.error}`
      });
      caveats.push(`Hook matcher "${h.matcher}" (${h.file}:${h.line}) skipped (${rxRes.reason}): ${rxRes.error}`);
      continue;
    }
    if (rxRes.matched) {
      matchingHooks.push({
        hookId: h.hookId,
        agent: 'cursor',
        layer: h.layer,
        event: h.event,
        matcher: h.matcher,
        command: h.command,
        file: h.file,
        line: h.line,
        onFailure: h.onFailure,
        failClosed: h.failClosed
      });
    }
  }

  let winningRule = matchedInOrder.length > 0 ? formatRuleRef(matchedInOrder[0]) : null;
  const shadowedRules = matchedInOrder.slice(1).map((r) => ({
    ...formatRuleRef(r),
    shadowedBy: winningRule
  }));

  let decision = winningRule ? winningRule.effect : 'default';
  let reason = winningRule
    ? `Matched Cursor ${winningRule.effect} rule "${winningRule.raw}" in ${winningRule.layer}`
    : 'No Cursor CLI permission rule matched.';

  // If no CLI deny matched and this is a Read covered by .cursorignore -> blocked for Agent/Tab/@ reads
  if (parsed.kind === 'read' && decision !== 'deny' && cursorIgnoreMatch) {
    if (winningRule) {
      shadowedRules.unshift({
        ...winningRule,
        shadowedBy: {
          layer: 'cursorignore',
          file: cursorIgnoreMatch.file,
          line: cursorIgnoreMatch.line,
          raw: cursorIgnoreMatch.raw,
          effect: 'deny'
        }
      });
    }
    winningRule = {
      layer: 'cursorignore',
      file: cursorIgnoreMatch.file,
      line: cursorIgnoreMatch.line,
      raw: cursorIgnoreMatch.raw,
      effect: 'deny'
    };
    decision = 'deny';
    reason = `Blocked for Cursor Agent/Tab/@ reads by .cursorignore pattern "${cursorIgnoreMatch.raw}" (Shell/MCP still unconstrained).`;
  }

  // Cross-tool Shell -> Read deny / .cursorignore bypass caveat
  if (parsed.kind === 'shell' && decision !== 'deny') {
    const shellInspect = extractShellFileReadTargets(parsed.command);
    if (shellInspect.reads.length > 0) {
      const readDenies = (cursorPolicy.rules.deny || []).filter((r) => r.tool === 'Read');
      let hitDesc = null;
      for (const rd of shellInspect.reads) {
        const hitRule = readDenies.find((rule) => {
          const isToolWide = !rule.hasParens || rule.specifier === '*' || rule.specifier === '';
          if (isToolWide) return true;
          return matchFileSpecifier(rule.specifier, rd.target, { agent: 'cursor' })
            || (rd.resolvedTarget !== rd.target && matchFileSpecifier(rule.specifier, rd.resolvedTarget, { agent: 'cursor' }));
        });
        if (hitRule) {
          hitDesc = `Read deny rule "${hitRule.raw}"`;
          break;
        }
        const ign = evaluateIgnorePatterns(cursorPolicy.cursorIgnore?.patterns, rd.target)
          || (rd.resolvedTarget !== rd.target ? evaluateIgnorePatterns(cursorPolicy.cursorIgnore?.patterns, rd.resolvedTarget) : null);
        if (ign) {
          hitDesc = `.cursorignore pattern "${ign.raw}"`;
          break;
        }
      }
      if (hitDesc) {
        caveats.push(
          `Cross-tool bypass (CUR-003): Shell command reads "${shellInspect.reads[0].target}" via "${shellInspect.reads[0].binary}", which is protected by ${hitDesc} but NOT denied by any Shell rule.`
        );
      }
    }
  }

  const hasFailClosedHook = matchingHooks.some((h) => h.event !== 'afterFileEdit' && h.failClosed);
  const protectedByPolicy = decision === 'deny' || hasFailClosedHook;

  return {
    agent: 'cursor',
    configured: cursorPolicy.configured,
    mappedAction: parsed.target ? `${parsed.cursorTool}(${parsed.target})` : parsed.cursorTool,
    decision,
    protected: protectedByPolicy,
    reason,
    winningRule,
    shadowedRules,
    skippedRules,
    silentlySkipped: skippedRules,
    matchingHooks,
    caveats
  };
}

/**
 * Evaluate a single action string across Claude Code, Codex CLI, and Cursor.
 * @param {string} action
 * @param {{ claude: object, codex: object, cursor: object }} policies
 * @param {{ agent?: 'all' | 'claude' | 'codex' | 'cursor' }} [options]
 */
export function evaluateWhy(action, policies, options = {}) {
  const parsed = parseAction(action);
  const filter = options.agent && options.agent !== 'all' ? options.agent : 'all';

  const agents = {};
  if (filter === 'all' || filter === 'claude') {
    agents.claude = evaluateClaude(parsed, policies.claude, {
      permissionMode: options.permissionMode
    });
  }
  if (filter === 'all' || filter === 'codex') {
    agents.codex = evaluateCodex(parsed, policies.codex);
  }
  if (filter === 'all' || filter === 'cursor') {
    agents.cursor = evaluateCursor(parsed, policies.cursor);
  }

  return {
    action: parsed.raw,
    parsed: {
      kind: parsed.kind,
      claudeTool: parsed.claudeTool,
      cursorTool: parsed.cursorTool,
      target: parsed.target,
      command: parsed.command,
      tokens: parsed.tokens,
      mcpServer: parsed.mcpServer,
      mcpTool: parsed.mcpTool
    },
    agents
  };
}

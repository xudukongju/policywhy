/**
 * Cross-Agent Policy Migration & Loss/Gap Analyzer (`policywhy migrate`).
 *
 * Strictly read-only: reads effective source policies and prints a structured
 * per-rule classification (`lossless` | `degraded` | `untranslatable`) plus
 * reviewable target configuration drafts to stdout. Never mutates disk.
 *
 * Security & honesty invariants (B7):
 * - Never labels a mapping `lossless` unless source and target matchers are
 *   semantically equivalent.
 * - Never auto-emits broadened `allow` rules into target drafts; broadened allow
 *   candidates are emitted only as commented manual-review notes.
 * - Exhaustively expands Codex token alternatives (`[["--force", "-f"]]`) when
 *   migrating to Claude/Cursor so deny rules never silently drop variants.
 * - Mapping table recommendations and generated draft configs share one single
 *   computed decision (e.g. `deny: Bash(*)` -> `sandbox_mode = "read-only"`).
 */

import { tokenizeShellCommand, normalizeRulePath } from '../utils/matcher.mjs';
import { redactText } from '../utils/redact.mjs';
import { CLAUDE_DEAD_PATH_REPLACEMENT } from '../loaders/claude.mjs';
import { CLAUDE_PASCAL_TO_CURSOR_EVENT } from '../loaders/cursor.mjs';

const VALID_AGENTS = new Set(['claude', 'codex', 'cursor']);
const MAX_ALT_EXPANSIONS = 32;

function escapeStarlarkStr(s) {
  return JSON.stringify(String(s));
}

/**
 * Expand Codex `prefix_rule` pattern token alternatives into concrete token arrays.
 * Caps expansion at `MAX_ALT_EXPANSIONS` to avoid combinatorial blowup.
 */
function expandCodexPatternAlternatives(pattern) {
  let combos = [[]];
  let truncated = false;
  for (const tok of pattern || []) {
    const alts = Array.isArray(tok) ? tok.filter((t) => typeof t === 'string' && t.length > 0) : [String(tok)];
    if (alts.length === 0) return { combos: [], truncated: false };
    const next = [];
    for (const prefix of combos) {
      for (const a of alts) {
        next.push([...prefix, a]);
        if (next.length >= MAX_ALT_EXPANSIONS) {
          truncated = true;
          break;
        }
      }
      if (truncated) break;
    }
    combos = next;
    if (truncated) break;
  }
  return { combos, truncated };
}

function claudeShellSpecToCodexTokens(spec) {
  const raw = String(spec || '').trim();
  if (!raw || raw === '*') return { kind: 'wildcard', tokens: [], hasTrailingWildcard: true };

  let prefix = raw;
  let hasTrailingWildcard = false;
  if (prefix.endsWith(':*')) {
    prefix = prefix.slice(0, -2).trim();
    hasTrailingWildcard = true;
  } else if (prefix.endsWith(' *') && !prefix.slice(0, -2).includes('*')) {
    prefix = prefix.slice(0, -2).trim();
    hasTrailingWildcard = true;
  }

  if (prefix.includes('*') || prefix.includes('?') || /[|&;<>]/.test(prefix)) {
    const cleanHead = prefix.split(/[\s*|&;<>]/).filter(Boolean)[0] || '';
    return { kind: 'mid_glob', tokens: cleanHead ? [cleanHead] : [], hasTrailingWildcard };
  }

  const tokens = tokenizeShellCommand(prefix);
  if (tokens.length === 0) return { kind: 'empty', tokens: [], hasTrailingWildcard };
  return {
    kind: hasTrailingWildcard ? 'prefix' : 'exact',
    tokens,
    hasTrailingWildcard
  };
}

function claudeShellSpecToCursor(spec) {
  const raw = String(spec || '').trim();
  if (!raw || raw === '*') return '*';
  if (raw.endsWith(':*')) {
    return `${raw.slice(0, -2).trim()} *`;
  }
  return raw;
}

function claudeToCodex(claudePolicy) {
  const mappings = [];
  const codexPrefixRules = [];
  const codexCommentNotes = [];
  let recommendedApproval = 'on-request';
  let recommendedSandbox = 'workspace-write';
  const networkAccess = false; // B7: Never auto-broaden domain-scoped WebFetch into global network_access=true
  const deferredSandboxMappings = [];
  const deferredNetworkMappings = [];
  const configTomlComments = [];

  // 1. Settings
  const defaultMode = claudePolicy.settings?.defaultMode;
  if (defaultMode) {
    const val = defaultMode.value;
    if (val === 'default') {
      recommendedApproval = 'on-request';
      mappings.push({
        source: 'permissions.defaultMode = "default"',
        sourceFile: defaultMode.file,
        sourceLine: defaultMode.line,
        status: 'lossless',
        target: 'approval_policy = "on-request"',
        notes: 'Interactive confirmation for unmatched commands maps directly to Codex on-request approval.'
      });
    } else if (val === 'acceptEdits') {
      recommendedApproval = 'on-request';
      mappings.push({
        source: 'permissions.defaultMode = "acceptEdits"',
        sourceFile: defaultMode.file,
        sourceLine: defaultMode.line,
        status: 'degraded',
        target: null,
        notes: 'Codex does not separate edit-only auto-approval from shell approval in a single mode flag.'
      });
      deferredSandboxMappings.push(mappings[mappings.length - 1]);
    } else if (val === 'bypassPermissions' || val === 'auto') {
      recommendedApproval = 'on-request';
      mappings.push({
        source: `permissions.defaultMode = "${val}"`,
        sourceFile: defaultMode.file,
        sourceLine: defaultMode.line,
        status: 'degraded',
        target: null,
        notes: `Deliberately NOT mapped to approval_policy="never" + sandbox_mode="danger-full-access" (CDX-002 / CDX-005 / #59060). Narrow with explicit .codex/rules/*.rules instead.`
      });
      deferredSandboxMappings.push(mappings[mappings.length - 1]);
    } else {
      mappings.push({
        source: `permissions.defaultMode = "${val}"`,
        sourceFile: defaultMode.file,
        sourceLine: defaultMode.line,
        status: 'untranslatable',
        target: '(manual review)',
        notes: `Claude defaultMode "${val}" has no direct Codex CLI equivalent.`
      });
    }
  }

  // 2. Permission rules (deny -> ask -> allow)
  const decisionMap = { deny: 'forbidden', ask: 'prompt', allow: 'allow' };
  for (const bucket of ['deny', 'ask', 'allow']) {
    for (const rule of claudePolicy.rules[bucket] || []) {
      const codexDecision = decisionMap[bucket];

      if (rule.deadPathRule) {
        const rep = CLAUDE_DEAD_PATH_REPLACEMENT[rule.tool] || 'Edit';
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(skipped dead Claude rule)',
          notes: `CC-001: "${rule.raw}" never matches in Claude Code; fix to "${rep}(${rule.specifier})" before migrating.`
        });
        continue;
      }

      if (rule.invalidMcpParens) {
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(skipped invalid MCP syntax)',
          notes: `CC-002: "${rule.raw}" is silently ignored in Claude Code due to parentheses.`
        });
        continue;
      }

      if (rule.tool === 'Bash') {
        const parsedShell = claudeShellSpecToCodexTokens(rule.specifier);

        if (parsedShell.kind === 'wildcard') {
          if (bucket === 'deny') {
            recommendedSandbox = 'read-only';
          }
          mappings.push({
            source: `${bucket}: ${rule.raw}`,
            sourceFile: rule.file,
            sourceLine: rule.line,
            status: 'degraded',
            target: bucket === 'deny'
              ? 'sandbox_mode = "read-only" (Codex has no wildcard forbidden prefix_rule)'
              : 'approval_policy = "on-request" (omitted wildcard allow to avoid privilege escalation)',
            notes: bucket === 'deny'
              ? 'Codex prefix_rule requires concrete leading tokens; downgraded workspace to sandbox_mode="read-only" and add explicit forbidden prefix_rules.'
              : 'Codex prefix_rule cannot express wildcard Bash(*) safely; omitted from auto-allow draft to prevent privilege escalation.'
          });
          continue;
        }

        if (parsedShell.kind === 'exact') {
          const patLiteral = `[${parsedShell.tokens.map(escapeStarlarkStr).join(', ')}]`;
          if (bucket === 'allow') {
            // B7: exact Bash(git status) does NOT match `git status --short`, whereas Codex prefix_rule(["git","status"]) DOES!
            // Never auto-emit a broadened allow rule!
            codexCommentNotes.push(
              `# MANUAL REVIEW (omitted to avoid privilege broadening): Claude exact allow "${rule.raw}" -> Codex prefix_rule(${patLiteral}) would also allow arbitrary trailing arguments.`
            );
            mappings.push({
              source: `${bucket}: ${rule.raw}`,
              sourceFile: rule.file,
              sourceLine: rule.line,
              status: 'degraded',
              target: `(omitted from auto-allow; Codex prefix_rule(${patLiteral}) would broaden to extra args)`,
              notes: `Claude "${rule.raw}" matches only the exact command without extra arguments, while Codex prefix_rule matches any command starting with ${patLiteral}. Omitted from draft allow rules to prevent privilege escalation.`
            });
          } else {
            // For deny / ask, matching extra args is stricter (conservative), still degraded vs exact
            codexPrefixRules.push(
              `prefix_rule(\n    pattern = ${patLiteral},\n    decision = "${codexDecision}",\n    justification = "Migrated (stricter prefix) from Claude ${bucket}: ${rule.raw.replace(/"/g, '\\"')}",\n)`
            );
            mappings.push({
              source: `${bucket}: ${rule.raw}`,
              sourceFile: rule.file,
              sourceLine: rule.line,
              status: 'degraded',
              target: `prefix_rule(pattern=${patLiteral}, decision="${codexDecision}")`,
              notes: `Codex prefix_rule matches ${patLiteral} with any trailing arguments (stricter than exact Claude rule "${rule.raw}").`
            });
          }
          continue;
        }

        if (parsedShell.kind === 'prefix') {
          const patLiteral = `[${parsedShell.tokens.map(escapeStarlarkStr).join(', ')}]`;
          if (bucket === 'allow') {
            // B7: Claude string-prefix matching rejects quoted binary like `"cat" README`, whereas Codex tokenizes quotes -> mark degraded and comment instead of broadening blindly for dangerous readers
            codexCommentNotes.push(
              `# MANUAL REVIEW (degraded allow): Claude "${rule.raw}" -> Codex prefix_rule(pattern=${patLiteral}, decision="allow") tokenizes shell quotes differently (e.g. quoted argv matches Codex prefix).`
            );
            mappings.push({
              source: `${bucket}: ${rule.raw}`,
              sourceFile: rule.file,
              sourceLine: rule.line,
              status: 'degraded',
              target: `(review before enabling) prefix_rule(pattern=${patLiteral}, decision="allow")`,
              notes: `Codex prefix_rule tokenizes shell quoting (e.g. quoted commands match token prefixes differently from Claude string globs); kept commented in draft to prevent unintended allow broadening.`
            });
          } else {
            codexPrefixRules.push(
              `prefix_rule(\n    pattern = ${patLiteral},\n    decision = "${codexDecision}",\n    justification = "Migrated (degraded quote tokenization) from Claude ${bucket}: ${rule.raw.replace(/"/g, '\\"')}",\n)`
            );
            mappings.push({
              source: `${bucket}: ${rule.raw}`,
              sourceFile: rule.file,
              sourceLine: rule.line,
              status: 'degraded',
              target: `prefix_rule(pattern=${patLiteral}, decision="${codexDecision}")`,
              notes: 'Codex prefix_rule tokenizes shell quotes (e.g. quoted binary names match Codex prefix while Claude string globs treat them differently); stricter/conservative for deny/prompt.'
            });
          }
          continue;
        }

        if (parsedShell.kind === 'mid_glob' && parsedShell.tokens.length > 0) {
          const patLiteral = `[${parsedShell.tokens.map(escapeStarlarkStr).join(', ')}]`;
          if (bucket === 'allow') {
            codexCommentNotes.push(
              `# MANUAL REVIEW (omitted broadened allow): Claude "${rule.raw}" contains mid-pattern glob/operator; Codex prefix_rule(${patLiteral}) would allow ALL arguments.`
            );
            mappings.push({
              source: `${bucket}: ${rule.raw}`,
              sourceFile: rule.file,
              sourceLine: rule.line,
              status: 'untranslatable',
              target: '(omitted: Codex prefix_rule cannot scope mid-command globs safely for allow)',
              notes: `Translating "${rule.specifier}" to prefix_rule(${patLiteral}, allow) would dangerously allow all invocations of "${parsedShell.tokens[0]}".`
            });
          } else {
            codexPrefixRules.push(
              `prefix_rule(\n    pattern = ${patLiteral},\n    decision = "${codexDecision}",\n    justification = "Degraded (stricter command prefix) from Claude ${bucket}: ${rule.raw.replace(/"/g, '\\"')}",\n)`
            );
            mappings.push({
              source: `${bucket}: ${rule.raw}`,
              sourceFile: rule.file,
              sourceLine: rule.line,
              status: 'degraded',
              target: `prefix_rule(pattern=${patLiteral}, decision="${codexDecision}")`,
              notes: `Codex prefix_rule matches leading token ${patLiteral} only (cannot express middle globs/pipes in "${rule.specifier}"); stricter than source rule.`
            });
          }
          continue;
        }

        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(no Codex prefix_rule equivalent)',
          notes: `Glob/argument pattern "${rule.specifier}" has no leading command token for Codex prefix_rule.`
        });
        continue;
      }

      if (rule.tool === 'Read' || rule.tool === 'Glob' || rule.tool === 'Grep') {
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(SECURITY GAP: Codex has no workspace file-read deny)',
          notes: 'Codex CLI cannot deny reading specific files inside the workspace (even under sandbox_mode="read-only"). Keep secrets out of the repo or isolate via OS/container boundaries.'
        });
        continue;
      }

      if (rule.tool === 'Edit' || rule.tool === 'Write' || rule.tool === 'MultiEdit' || rule.tool === 'NotebookEdit') {
        if (bucket === 'deny') {
          recommendedSandbox = 'read-only';
        }
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'degraded',
          target: null,
          notes: 'Codex CLI controls writes via workspace-wide sandbox_mode rather than per-path Edit(...) globs.'
        });
        deferredSandboxMappings.push(mappings[mappings.length - 1]);
        continue;
      }

      if (rule.tool === 'WebFetch') {
        configTomlComments.push(
          `# MANUAL REVIEW (network_access kept false): Claude "${bucket}: ${rule.raw}" cannot be scoped per-domain in Codex CLI.`
        );
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'degraded',
          target: null,
          notes: 'Codex CLI only exposes a global workspace network_access boolean (no per-domain allow/deny). Kept network_access = false in draft to prevent broadening domain allowlists into unrestricted network access.'
        });
        deferredNetworkMappings.push(mappings[mappings.length - 1]);
        continue;
      }

      if (rule.tool.startsWith('mcp__')) {
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(configure [mcp_servers.<name>] in config.toml)',
          notes: 'Codex CLI does not support per-tool mcp__server__tool permission rules.'
        });
        continue;
      }

      mappings.push({
        source: `${bucket}: ${rule.raw}`,
        sourceFile: rule.file,
        sourceLine: rule.line,
        status: 'untranslatable',
        target: '(no Codex equivalent)',
        notes: `Claude tool "${rule.tool}" has no direct Codex CLI policy rule.`
      });
    }
  }

  // Finalize deferred sandbox & network mappings so mapping table and generated config.toml share the EXACT same final decisions!
  for (const dm of deferredSandboxMappings) {
    dm.target = `approval_policy = "${recommendedApproval}" + sandbox_mode = "${recommendedSandbox}"`;
  }
  for (const nm of deferredNetworkMappings) {
    nm.target = `[sandbox_workspace_write] network_access = ${networkAccess ? 'true' : 'false'} (manual review; per-domain unsupported)`;
  }

  // 3. Hooks
  for (const h of claudePolicy.hooks || []) {
    mappings.push({
      source: `hooks.${h.event} (matcher=${h.matcher || '*'})`,
      sourceFile: h.file,
      sourceLine: h.line,
      status: 'untranslatable',
      target: '(SECURITY GAP: Codex CLI has no PreToolUse/PostToolUse hooks)',
      notes: 'Codex CLI does not run Claude-style lifecycle hook scripts. Translate command guards into forbidden prefix_rule entries where possible.'
    });
  }

  const configTomlLines = [
    '# Draft .codex/config.toml generated by policywhy migrate (review before use)',
    '# Note: remember to mark this repo trusted in ~/.codex/config.toml or project .codex/ will be ignored (CDX-001).',
    `approval_policy = "${recommendedApproval}"`,
    `sandbox_mode = "${recommendedSandbox}"`
  ];
  if (recommendedSandbox === 'workspace-write') {
    configTomlLines.push('', '[sandbox_workspace_write]', `network_access = ${networkAccess ? 'true' : 'false'}`);
  }
  if (configTomlComments.length > 0) {
    configTomlLines.push('', ...configTomlComments);
  }

  const ruleBodyParts = [];
  if (codexPrefixRules.length > 0) ruleBodyParts.push(codexPrefixRules.join('\n\n'));
  if (codexCommentNotes.length > 0) ruleBodyParts.push(codexCommentNotes.join('\n'));
  const rulesText = ruleBodyParts.length > 0
    ? `# Draft .codex/rules/migrated.rules generated by policywhy migrate\n\n${ruleBodyParts.join('\n\n')}\n`
    : `# Draft .codex/rules/migrated.rules\n# No translatable Bash prefix rules found; add explicit forbidden rules for destructive commands.\n`;

  return {
    mappings,
    drafts: [
      { filename: '.codex/config.toml', format: 'toml', content: configTomlLines.join('\n') + '\n' },
      { filename: '.codex/rules/migrated.rules', format: 'python', content: rulesText }
    ]
  };
}

function claudeToCursor(claudePolicy) {
  const mappings = [];
  const cursorDeny = [];
  const cursorAllow = [];
  const cursorIgnore = [];
  const cursorHooks = {};

  for (const key of ['defaultMode', 'disableBypassPermissionsMode', 'disableAutoMode', 'denyInsteadOfPrompting']) {
    const s = claudePolicy.settings?.[key];
    if (!s) continue;
    mappings.push({
      source: `permissions.${key} = ${JSON.stringify(s.value)}`,
      sourceFile: s.file,
      sourceLine: s.line,
      status: 'untranslatable',
      target: '(Cursor CLI has no equivalent global mode flag)',
      notes: `Claude permission governance setting "${key}" does not exist in .cursor/cli.json.`
    });
  }

  for (const bucket of ['deny', 'ask', 'allow']) {
    for (const rule of claudePolicy.rules[bucket] || []) {
      if (rule.deadPathRule) {
        const rep = CLAUDE_DEAD_PATH_REPLACEMENT[rule.tool] || 'Edit';
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(skipped dead Claude rule)',
          notes: `CC-001: "${rule.raw}" never matches in Claude Code; fix to "${rep}(${rule.specifier})" before migrating.`
        });
        continue;
      }
      if (rule.invalidMcpParens) {
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: 'untranslatable',
          target: '(skipped invalid MCP syntax)',
          notes: `CC-002: "${rule.raw}" contains parentheses and is ignored in Claude Code.`
        });
        continue;
      }

      const targetBucket = bucket === 'deny' ? cursorDeny : (bucket === 'allow' ? cursorAllow : null);
      const isAskDegraded = bucket === 'ask';

      if (rule.tool === 'Bash') {
        const mappedSpec = claudeShellSpecToCursor(rule.specifier);
        const targetRule = mappedSpec === '*' ? 'Shell(*)' : `Shell(${mappedSpec})`;
        if (targetBucket) targetBucket.push(targetRule);
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: isAskDegraded ? 'degraded' : 'lossless',
          target: isAskDegraded ? `(omit from allow; or tighten to deny "${targetRule}")` : `${bucket}: ${targetRule}`,
          notes: isAskDegraded
            ? 'Cursor cli.json only supports deny and allow (no ask bucket); leaving it out of allow falls back to interactive prompt.'
            : 'Maps directly to Cursor Shell(...) permission rule.'
        });
        continue;
      }

      if (rule.tool === 'Read' || rule.tool === 'Edit' || rule.tool === 'Write' || rule.tool === 'MultiEdit') {
        const cursorTool = rule.tool === 'Read' ? 'Read' : 'Write';
        const rawSpec = (rule.specifier || '*').trim();
        const hasClaudeAnchor = rawSpec.startsWith('//') || rawSpec.startsWith('~/') || (rawSpec.startsWith('/') && !rawSpec.startsWith('//'));
        const normSpec = normalizeRulePath(rawSpec.replace(/^\/\//, '/'));
        const targetRule = (!rule.hasParens || rawSpec === '*') ? `${cursorTool}(*)` : `${cursorTool}(${normSpec})`;
        if (targetBucket) targetBucket.push(targetRule);
        if (bucket === 'deny' && cursorTool === 'Read' && normSpec && normSpec !== '*') {
          cursorIgnore.push(normSpec.replace(/\/\*\*$/, '/'));
        }
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: (isAskDegraded || hasClaudeAnchor) ? 'degraded' : 'lossless',
          target: isAskDegraded
            ? `(omit from allow; or deny "${targetRule}")`
            : `${bucket}: ${targetRule}${bucket === 'deny' && cursorTool === 'Read' ? ' + .cursorignore' : ''}`,
          notes: isAskDegraded
            ? 'Cursor cli.json has no ask bucket.'
            : hasClaudeAnchor
              ? 'Claude //, ~/, and settingsDir-relative / anchors degrade to workspace-relative Cursor globs; verify path scope.'
              : 'Maps cleanly to Cursor file permission rule (note: Read deny does not block Shell commands; pair with Shell deny).'
        });
        continue;
      }

      if (rule.tool === 'WebFetch') {
        const spec = (rule.specifier || '*').trim();
        const domainMatch = spec.match(/^domain:(.+)$/i);
        const mapped = domainMatch ? `WebFetch(https://${domainMatch[1].trim()}/*)` : `WebFetch(${spec})`;
        if (targetBucket) targetBucket.push(mapped);
        // B7: Converting `domain:example.com` to `https://example.com/*` drops `http://` -> degraded!
        const isDegraded = isAskDegraded || Boolean(domainMatch);
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: isDegraded ? 'degraded' : 'lossless',
          target: isAskDegraded ? `(omit from allow; or deny "${mapped}")` : `${bucket}: ${mapped}`,
          notes: domainMatch
            ? 'Converted Claude domain: specifier to HTTPS-only Cursor URL wildcard (does not cover http://; add http:// rule explicitly if needed for deny).'
            : 'Direct WebFetch rule mapping.'
        });
        continue;
      }

      if (rule.tool.startsWith('mcp__')) {
        const parts = rule.tool.slice('mcp__'.length).split('__');
        const server = parts[0] || '*';
        const toolName = parts[1] || '*';
        const targetRule = `Mcp(${server}:${toolName})`;
        if (targetBucket) targetBucket.push(targetRule);
        mappings.push({
          source: `${bucket}: ${rule.raw}`,
          sourceFile: rule.file,
          sourceLine: rule.line,
          status: isAskDegraded ? 'degraded' : 'lossless',
          target: isAskDegraded ? `(omit from allow; or deny "${targetRule}")` : `${bucket}: ${targetRule}`,
          notes: 'Maps Claude mcp__server__tool syntax to Cursor Mcp(server:tool).'
        });
        continue;
      }

      mappings.push({
        source: `${bucket}: ${rule.raw}`,
        sourceFile: rule.file,
        sourceLine: rule.line,
        status: 'untranslatable',
        target: '(no Cursor CLI equivalent)',
        notes: `Claude tool "${rule.tool}" has no direct Cursor CLI permission rule.`
      });
    }
  }

  for (const h of claudePolicy.hooks || []) {
    const mappedEvent = CLAUDE_PASCAL_TO_CURSOR_EVENT[h.event] || null;
    if (!mappedEvent) {
      mappings.push({
        source: `hooks.${h.event}`,
        sourceFile: h.file,
        sourceLine: h.line,
        status: 'untranslatable',
        target: '(no Cursor hook event equivalent)',
        notes: `Claude hook event "${h.event}" does not exist in Cursor hooks.json.`
      });
      continue;
    }
    if (!cursorHooks[mappedEvent]) cursorHooks[mappedEvent] = [];
    cursorHooks[mappedEvent].push({
      matcher: h.matcher || '.*',
      command: h.command || '',
      failClosed: h.failClosed === true,
      ...(h.timeout ? { timeout: h.timeout } : {})
    });
    mappings.push({
      source: `hooks.${h.event} (matcher=${h.matcher || '*'})`,
      sourceFile: h.file,
      sourceLine: h.line,
      status: 'degraded',
      target: `hooks.${mappedEvent} (failClosed: ${h.failClosed ? 'true' : 'false'})`,
      notes: 'Cursor uses camelCase event names and expects top-level {"permission":"allow"|"deny"|"ask"} JSON instead of Claude hookSpecificOutput; update script stdout schema.'
    });
  }

  for (const aw of claudePolicy.sandbox?.allowWrite || []) {
    mappings.push({
      source: `sandbox.filesystem.allowWrite: ${aw.path}`,
      sourceFile: aw.file,
      sourceLine: aw.line,
      status: 'untranslatable',
      target: '(no Cursor OS sandbox allowWrite equivalent)',
      notes: 'Claude Code sandbox filesystem allowWrite/denyWithinAllow rules are specific to Claude Code.'
    });
  }

  const uniqueDeny = [...new Set(cursorDeny)];
  const uniqueAllow = [...new Set(cursorAllow)];
  const uniqueIgnore = [...new Set(cursorIgnore)];

  const drafts = [
    {
      filename: '.cursor/cli.json',
      format: 'json',
      content: JSON.stringify({ permissions: { deny: uniqueDeny, allow: uniqueAllow } }, null, 2) + '\n'
    }
  ];
  if (uniqueIgnore.length > 0) {
    drafts.push({
      filename: '.cursorignore',
      format: 'text',
      content: `# Draft .cursorignore generated by policywhy migrate\n${uniqueIgnore.join('\n')}\n`
    });
  }
  if (Object.keys(cursorHooks).length > 0) {
    drafts.push({
      filename: '.cursor/hooks.json',
      format: 'json',
      content: JSON.stringify({ version: 1, hooks: cursorHooks }, null, 2) + '\n'
    });
  }

  return { mappings, drafts };
}

function cursorToClaude(cursorPolicy) {
  const mappings = [];
  const deny = [];
  const allow = [];

  for (const bucket of ['deny', 'allow']) {
    const out = bucket === 'deny' ? deny : allow;
    for (const rule of cursorPolicy.rules[bucket] || []) {
      if (rule.tool === 'Shell') {
        const sp = (rule.specifier || '*').trim();
        const mapped = sp.endsWith(' *') ? `Bash(${sp.slice(0, -2).trim()}:*)` : `Bash(${sp})`;
        out.push(mapped);
        mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'lossless', target: `${bucket}: ${mapped}`, notes: 'Maps Cursor Shell(...) to Claude Bash(...).' });
      } else if (rule.tool === 'Write') {
        const sp = (rule.specifier || '*').trim();
        const mapped = sp === '*' ? 'Edit(*)' : `Edit(${sp})`;
        out.push(mapped);
        mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'lossless', target: `${bucket}: ${mapped}`, notes: 'Mapped Cursor Write(path) to Claude Edit(path) to avoid CC-001 dead Write(path) trap.' });
      } else if (rule.tool === 'Read') {
        const mapped = rule.raw;
        out.push(mapped);
        mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'lossless', target: `${bucket}: ${mapped}`, notes: 'Maps Cursor Read(...) to Claude Read(...).' });
      } else if (rule.tool === 'Mcp') {
        const sp = (rule.specifier || '*:*').trim();
        const [srv, tool] = sp.includes(':') ? sp.split(':') : [sp, '*'];
        const mapped = `mcp__${srv}__${tool}`;
        out.push(mapped);
        mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'lossless', target: `${bucket}: ${mapped}`, notes: 'Maps Cursor Mcp(server:tool) to bare Claude mcp__server__tool.' });
      } else {
        mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'degraded', target: `${bucket}: ${rule.raw}`, notes: 'Verify tool name compatibility in Claude Code.' });
        out.push(rule.raw);
      }
    }
  }

  for (const pat of cursorPolicy.cursorIgnore?.patterns || []) {
    if (pat.negated) continue;
    const norm = pat.pattern.endsWith('/') ? `${pat.pattern}**` : pat.pattern;
    deny.push(`Read(${norm})`);
    mappings.push({ source: `.cursorignore: ${pat.raw}`, sourceFile: pat.file, sourceLine: pat.line, status: 'degraded', target: `deny: Read(${norm})`, notes: 'Translated .cursorignore into Claude Read(...) deny; pair with Bash(...) deny to prevent CC-009.' });
  }

  return {
    mappings,
    drafts: [
      {
        filename: '.claude/settings.json',
        format: 'json',
        content: JSON.stringify({ permissions: { deny: [...new Set(deny)], allow: [...new Set(allow)] } }, null, 2) + '\n'
      }
    ]
  };
}

function codexToClaude(codexPolicy) {
  const mappings = [];
  const deny = [];
  const ask = [];
  const allow = [];

  for (const r of codexPolicy.prefixRules || []) {
    const { combos, truncated } = expandCodexPatternAlternatives(r.pattern);
    if (combos.length === 0) continue;
    const ruleStrs = combos.map((c) => `Bash(${c.join(' ')}:*)`);
    const targetBucket = r.decision === 'forbidden' ? deny : (r.decision === 'prompt' ? ask : allow);
    const bucketName = r.decision === 'forbidden' ? 'deny' : (r.decision === 'prompt' ? 'ask' : 'allow');
    for (const rs of ruleStrs) targetBucket.push(rs);

    mappings.push({
      source: `prefix_rule(${JSON.stringify(r.pattern)}, ${r.decision})`,
      sourceFile: r.file,
      sourceLine: r.line,
      status: truncated ? 'degraded' : 'lossless',
      target: `${bucketName}: ${ruleStrs.join(', ')}`,
      notes: truncated
        ? `Expanded first ${MAX_ALT_EXPANSIONS} alternative combinations; add remaining combinations manually.`
        : (ruleStrs.length > 1 ? `Expanded all ${ruleStrs.length} Codex token alternatives into explicit Claude Bash rules.` : 'Direct command-prefix translation.')
    });
  }

  return {
    mappings,
    drafts: [
      {
        filename: '.claude/settings.json',
        format: 'json',
        content: JSON.stringify({ permissions: { deny: [...new Set(deny)], ask: [...new Set(ask)], allow: [...new Set(allow)] } }, null, 2) + '\n'
      }
    ]
  };
}

function codexToCursor(codexPolicy) {
  const mappings = [];
  const deny = [];
  const allow = [];

  for (const r of codexPolicy.prefixRules || []) {
    const { combos, truncated } = expandCodexPatternAlternatives(r.pattern);
    if (combos.length === 0) continue;
    const ruleStrs = combos.map((c) => `Shell(${c.join(' ')} *)`);

    if (r.decision === 'forbidden') {
      for (const rs of ruleStrs) deny.push(rs);
      mappings.push({
        source: `prefix_rule(${JSON.stringify(r.pattern)}, forbidden)`,
        sourceFile: r.file,
        sourceLine: r.line,
        status: truncated ? 'degraded' : 'lossless',
        target: `deny: ${ruleStrs.join(', ')}`,
        notes: truncated
          ? `Expanded first ${MAX_ALT_EXPANSIONS} alternative combinations; review remaining variants manually.`
          : (ruleStrs.length > 1 ? `Expanded all ${ruleStrs.length} Codex token alternatives into Cursor Shell deny rules.` : 'Direct Shell deny mapping.')
      });
    } else if (r.decision === 'allow') {
      for (const rs of ruleStrs) allow.push(rs);
      mappings.push({
        source: `prefix_rule(${JSON.stringify(r.pattern)}, allow)`,
        sourceFile: r.file,
        sourceLine: r.line,
        status: truncated ? 'degraded' : 'lossless',
        target: `allow: ${ruleStrs.join(', ')}`,
        notes: truncated
          ? `Expanded first ${MAX_ALT_EXPANSIONS} alternative combinations.`
          : (ruleStrs.length > 1 ? `Expanded all ${ruleStrs.length} Codex token alternatives.` : 'Direct Shell allow mapping.')
      });
    } else {
      mappings.push({
        source: `prefix_rule(${JSON.stringify(r.pattern)}, prompt)`,
        sourceFile: r.file,
        sourceLine: r.line,
        status: 'degraded',
        target: `(omit from allow; or deny ${ruleStrs.join(', ')})`,
        notes: 'Cursor cli.json has no prompt/ask bucket.'
      });
    }
  }

  return {
    mappings,
    drafts: [
      {
        filename: '.cursor/cli.json',
        format: 'json',
        content: JSON.stringify({ permissions: { deny: [...new Set(deny)], allow: [...new Set(allow)] } }, null, 2) + '\n'
      }
    ]
  };
}

function cursorToCodex(cursorPolicy) {
  const mappings = [];
  const rules = [];
  const notes = [];
  let recommendedSandbox = 'workspace-write';

  for (const bucket of ['deny', 'allow']) {
    for (const rule of cursorPolicy.rules[bucket] || []) {
      if (rule.tool === 'Shell') {
        const parsed = claudeShellSpecToCodexTokens(rule.specifier);
        if (parsed.kind === 'prefix' && bucket === 'deny') {
          const patLit = `[${parsed.tokens.map(escapeStarlarkStr).join(', ')}]`;
          rules.push(`prefix_rule(\n    pattern = ${patLit},\n    decision = "forbidden",\n)`);
          mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'degraded', target: `prefix_rule(pattern=${patLit}, decision="forbidden")`, notes: 'Codex prefix_rule tokenizes shell quotes differently from Cursor string globs; conservative for deny.' });
        } else if ((parsed.kind === 'prefix' || parsed.kind === 'exact') && bucket === 'allow') {
          const patLit = `[${parsed.tokens.map(escapeStarlarkStr).join(', ')}]`;
          notes.push(`# MANUAL REVIEW (degraded allow): Cursor "${rule.raw}" -> Codex prefix_rule(${patLit}, allow)`);
          mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'degraded', target: `(review before enabling) prefix_rule(pattern=${patLit}, decision="allow")`, notes: 'Codex prefix_rule matches arbitrary trailing args and tokenizes quotes; kept commented to avoid broadening.' });
        } else if (parsed.kind === 'exact' && bucket === 'deny') {
          const patLit = `[${parsed.tokens.map(escapeStarlarkStr).join(', ')}]`;
          rules.push(`prefix_rule(\n    pattern = ${patLit},\n    decision = "forbidden",\n)`);
          mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'degraded', target: `prefix_rule(pattern=${patLit}, decision="forbidden")`, notes: 'Codex prefix_rule blocks any trailing args (stricter than exact match).' });
        } else {
          if (bucket === 'deny' && parsed.kind === 'wildcard') recommendedSandbox = 'read-only';
          mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'degraded', target: bucket === 'deny' ? `sandbox_mode = "${recommendedSandbox}" (manual prefix_rule review)` : '(omitted wildcard allow)', notes: 'Wildcard Shell specifier cannot map losslessly to Codex token prefixes.' });
        }
      } else {
        mappings.push({ source: `${bucket}: ${rule.raw}`, sourceFile: rule.file, sourceLine: rule.line, status: 'untranslatable', target: '(no Codex file/MCP rule equivalent)', notes: 'Codex CLI does not support per-file Read/Write or per-tool MCP rules.' });
      }
    }
  }
  const body = [...rules, ...notes].join('\n\n');
  return {
    mappings,
    drafts: [
      { filename: '.codex/config.toml', format: 'toml', content: `approval_policy = "on-request"\nsandbox_mode = "${recommendedSandbox}"\n` },
      { filename: '.codex/rules/migrated.rules', format: 'python', content: body ? `${body}\n` : '# No translatable rules\n' }
    ]
  };
}

/**
 * Migrate effective policies from one agent (`claude` | `codex` | `cursor`) to another,
 * classifying every source rule as `lossless`, `degraded`, or `untranslatable`.
 *
 * @param {object} policies - `{ claude, codex, cursor }`
 * @param {{ from: string, to: string }} options
 */
export function migratePolicies(policies, options = {}) {
  const from = String(options.from || 'claude').trim().toLowerCase();
  const to = String(options.to || '').trim().toLowerCase();

  if (!VALID_AGENTS.has(from)) {
    throw new Error(`Invalid --from agent "${from}". Expected claude, codex, or cursor.`);
  }
  if (!VALID_AGENTS.has(to)) {
    throw new Error(`Invalid --to agent "${to}". Expected claude, codex, or cursor.`);
  }
  if (from === to) {
    throw new Error(`Source (--from ${from}) and target (--to ${to}) agents must differ.`);
  }

  let res;
  if (from === 'claude' && to === 'codex') res = claudeToCodex(policies.claude);
  else if (from === 'claude' && to === 'cursor') res = claudeToCursor(policies.claude);
  else if (from === 'cursor' && to === 'claude') res = cursorToClaude(policies.cursor);
  else if (from === 'cursor' && to === 'codex') res = cursorToCodex(policies.cursor);
  else if (from === 'codex' && to === 'claude') res = codexToClaude(policies.codex);
  else res = codexToCursor(policies.codex);

  const counts = { lossless: 0, degraded: 0, untranslatable: 0 };
  for (const m of res.mappings) {
    if (counts[m.status] !== undefined) counts[m.status] += 1;
  }

  return {
    from,
    to,
    readOnly: true,
    summary: {
      total: res.mappings.length,
      ...counts
    },
    mappings: res.mappings,
    drafts: res.drafts
  };
}

/**
 * Format migration comparison table and reviewable target drafts as terminal text.
 */
export function formatMigrateText(mig, workspace = {}) {
  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const r = (v) => redactText(v, redactOpts);
  const s = mig.summary;
  const lines = [];

  lines.push(`policywhy — Policy Migration (${mig.from} -> ${mig.to}) [READ-ONLY STDOUT DRAFT]`);
  lines.push(`Mapped rules: ${s.total} | lossless: ${s.lossless} | degraded: ${s.degraded} | untranslatable: ${s.untranslatable}`);
  lines.push('');

  if (mig.mappings.length === 0) {
    lines.push(`No active ${mig.from} rules discovered in this workspace.`);
  } else {
    lines.push('Rule-by-Rule Equivalence Table:');
    for (const m of mig.mappings) {
      const tag = `[${m.status.toUpperCase()}]`.padEnd(16);
      lines.push(`  ${tag} ${r(m.source)} -> ${r(m.target)}`);
      if (m.sourceFile) lines.push(`                   at ${r(m.sourceFile)}:${m.sourceLine || 1}`);
      if (m.notes) lines.push(`                   note: ${r(m.notes)}`);
    }
  }

  lines.push('');
  lines.push('Reviewable Target Draft Snippets (not written to disk):');
  for (const d of mig.drafts) {
    lines.push(`--- ${d.filename} ---`);
    lines.push(d.content.trimEnd());
    lines.push('');
  }

  return lines.join('\n');
}

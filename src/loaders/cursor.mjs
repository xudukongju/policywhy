import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseJsonWithLocations, getJsonNode, getJsonLine } from '../utils/json-locator.mjs';
import { computeHookId } from '../utils/hook-id.mjs';
import { collectMcpServerRecords } from '../utils/mcp-inspect.mjs';

export const CURSOR_VALID_HOOK_EVENTS = new Set([
  'beforeShellExecution',
  'beforeReadFile',
  'beforeMCPExecution',
  'afterFileEdit',
  'beforeSubmitPrompt',
  'afterShellExecution',
  'afterMCPExecution',
  'preToolUse',
  'postToolUse',
  'stop'
]);

export const CLAUDE_PASCAL_TO_CURSOR_EVENT = {
  PreToolUse: 'preToolUse',
  PostToolUse: 'postToolUse',
  UserPromptSubmit: 'beforeSubmitPrompt',
  Stop: 'stop',
  SubagentStop: 'stop',
  SessionStart: 'beforeSubmitPrompt',
  Notification: 'postToolUse'
};

/**
 * Parse a Cursor CLI permission rule string:
 *  - Shell(git *)
 *  - Read(.env)
 *  - Write(src/**)
 *  - WebFetch(https://example.com/*)
 *  - Mcp(server:tool)
 * @param {string} rawRule
 */
export function parseCursorRule(rawRule) {
  const trimmed = String(rawRule ?? '').trim();
  const parenIdx = trimmed.indexOf('(');
  if (parenIdx > 0 && trimmed.endsWith(')')) {
    const tool = trimmed.slice(0, parenIdx).trim();
    const specifier = trimmed.slice(parenIdx + 1, -1);
    return { raw: trimmed, tool, specifier, hasParens: true };
  }
  return { raw: trimmed, tool: trimmed, specifier: null, hasParens: false };
}

function readJsonFileSafe(filePath) {
  if (!filePath) return { status: 'not_configured', data: null, ast: null, error: null };
  if (!fs.existsSync(filePath)) return { status: 'missing', data: null, ast: null, error: null };
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile()) return { status: 'error', data: null, ast: null, error: 'Not a regular file' };
    const raw = fs.readFileSync(filePath, 'utf8');
    const { value, ast } = parseJsonWithLocations(raw);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return { status: 'parse_error', data: null, ast: null, error: 'Top-level JSON must be an object' };
    }
    return { status: 'loaded', data: value, ast, error: null };
  } catch (err) {
    return { status: 'parse_error', data: null, ast: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function loadIgnoreFile(filePath, kind) {
  if (!fs.existsSync(filePath)) {
    return { file: filePath, kind, status: 'missing', active: false, patterns: [] };
  }
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const lines = raw.split(/\r?\n/);
    const patterns = [];
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const negated = trimmed.startsWith('!');
      patterns.push({
        raw: trimmed,
        pattern: negated ? trimmed.slice(1) : trimmed,
        negated,
        file: filePath,
        line: i + 1,
        kind
      });
    }
    return { file: filePath, kind, status: 'loaded', active: true, patterns };
  } catch (err) {
    return {
      file: filePath,
      kind,
      status: 'error',
      active: false,
      patterns: [],
      error: err instanceof Error ? err.message : String(err)
    };
  }
}

/**
 * Load Cursor CLI permissions, Hooks, `.cursorignore`, and `.cursorindexingignore`
 * in strict read-only mode.
 *
 * @param {string} projectDir
 * @param {{
 *   homeDir?: string,
 *   includeUser?: boolean,
 *   cursorHome?: string
 * }} [options]
 */
export function loadCursorPolicy(projectDir, options = {}) {
  const absProject = path.resolve(projectDir);
  const includeUser = options.includeUser !== false;
  const homeDir = options.homeDir ? path.resolve(options.homeDir) : os.homedir();
  const cursorHome = options.cursorHome ? path.resolve(options.cursorHome) : path.join(homeDir, '.cursor');

  const projectCliPath = path.join(absProject, '.cursor', 'cli.json');
  const userCliPath = includeUser ? path.join(cursorHome, 'cli-config.json') : null;
  const projectHooksPath = path.join(absProject, '.cursor', 'hooks.json');
  const userHooksPath = includeUser ? path.join(cursorHome, 'hooks.json') : null;
  const projectMcpPath = path.join(absProject, '.cursor', 'mcp.json');
  const userMcpPath = includeUser ? path.join(cursorHome, 'mcp.json') : null;
  const cursorIgnorePath = path.join(absProject, '.cursorignore');
  const cursorIndexingIgnorePath = path.join(absProject, '.cursorindexingignore');

  const layers = [];
  const rules = { deny: [], allow: [] };
  const hooks = [];
  const invalidHookEvents = [];
  const mcpServers = [];

  // 1. CLI permissions (project cli.json + user cli-config.json)
  const cliSources = [
    { layer: 'project_cli', label: 'Project Cursor CLI (.cursor/cli.json)', rank: 1, scope: 'project', file: projectCliPath, projectOnlyPermissions: true },
    { layer: 'user_cli', label: 'User Cursor CLI (~/.cursor/cli-config.json)', rank: 2, scope: 'user', file: userCliPath, projectOnlyPermissions: false }
  ];

  for (const src of cliSources) {
    const res = readJsonFileSafe(src.file);
    const layerInfo = {
      agent: 'cursor',
      layer: src.layer,
      label: src.label,
      rank: src.rank,
      scope: src.scope,
      file: src.file,
      status: res.status,
      active: res.status === 'loaded',
      error: res.error,
      ruleCounts: { deny: 0, allow: 0 },
      ignoredKeys: []
    };

    if (res.status === 'loaded' && res.data) {
      if (src.projectOnlyPermissions) {
        const extraKeys = Object.keys(res.data).filter((k) => k !== 'permissions');
        if (extraKeys.length > 0) layerInfo.ignoredKeys = extraKeys;
      }
      const perms = res.data.permissions && typeof res.data.permissions === 'object' ? res.data.permissions : {};
      for (const bucket of ['deny', 'allow']) {
        const arr = perms[bucket];
        if (!Array.isArray(arr)) continue;
        const arrNode = getJsonNode(res.ast, ['permissions', bucket]);
        for (let i = 0; i < arr.length; i++) {
          const val = arr[i];
          if (typeof val !== 'string' || !val.trim()) continue;
          const line = arrNode?.items?.[i]?.line || getJsonLine(res.ast, ['permissions', bucket], 1);
          rules[bucket].push({
            agent: 'cursor',
            effect: bucket,
            layer: src.layer,
            layerRank: src.rank,
            scope: src.scope,
            file: src.file,
            line,
            ...parseCursorRule(val)
          });
          layerInfo.ruleCounts[bucket] += 1;
        }
      }
    }

    layers.push(layerInfo);
  }

  // 2. Cursor Hooks (project + user)
  const hookSources = [
    { layer: 'project_hooks', label: 'Project Cursor Hooks (.cursor/hooks.json)', rank: 1, scope: 'project', file: projectHooksPath },
    { layer: 'user_hooks', label: 'User Cursor Hooks (~/.cursor/hooks.json)', rank: 2, scope: 'user', file: userHooksPath }
  ];

  for (const src of hookSources) {
    const res = readJsonFileSafe(src.file);
    const layerInfo = {
      agent: 'cursor',
      layer: src.layer,
      label: src.label,
      rank: src.rank,
      scope: src.scope,
      file: src.file,
      status: res.status,
      active: res.status === 'loaded',
      error: res.error,
      version: res.data?.version ?? null,
      hookCount: 0
    };

    if (res.status === 'loaded' && res.data) {
      const hooksObj = res.data.hooks && typeof res.data.hooks === 'object' && !Array.isArray(res.data.hooks)
        ? res.data.hooks
        : null;
      if (hooksObj) {
        for (const [eventName, entries] of Object.entries(hooksObj)) {
          const eventLine = getJsonLine(res.ast, ['hooks', eventName], 1);
          const isValidEvent = CURSOR_VALID_HOOK_EVENTS.has(eventName);
          const claudePascalSuggestion = CLAUDE_PASCAL_TO_CURSOR_EVENT[eventName] || null;

          if (!isValidEvent) {
            invalidHookEvents.push({
              event: eventName,
              suggestedEvent: claudePascalSuggestion,
              isClaudePascalCase: Boolean(claudePascalSuggestion),
              file: src.file,
              line: eventLine,
              layer: src.layer
            });
          }

          if (!Array.isArray(entries)) continue;
          for (let i = 0; i < entries.length; i++) {
            const entry = entries[i];
            if (!entry || typeof entry !== 'object') continue;
            const entryNode = getJsonNode(res.ast, ['hooks', eventName, i]);
            const line = entryNode?.line || eventLine;
            const rec = {
              hookId: '',
              agent: 'cursor',
              layer: src.layer,
              layerRank: src.rank,
              scope: src.scope,
              event: eventName,
              knownEvent: isValidEvent,
              isClaudePascalCase: Boolean(claudePascalSuggestion),
              suggestedEvent: claudePascalSuggestion,
              matcher: typeof entry.matcher === 'string' ? entry.matcher : null,
              type: typeof entry.type === 'string' ? entry.type : 'command',
              command: typeof entry.command === 'string' ? entry.command : null,
              timeout: typeof entry.timeout === 'number' ? entry.timeout : null,
              failClosed: entry.failClosed === true,
              onFailure: entry.failClosed === true ? 'block' : null,
              file: src.file,
              line
            };
            rec.hookId = computeHookId(rec);
            hooks.push(rec);
            layerInfo.hookCount += 1;
          }
        }
      }
    }

    layers.push(layerInfo);
  }

  // 3. Ignore files
  const cursorIgnore = loadIgnoreFile(cursorIgnorePath, 'cursorignore');
  const cursorIndexingIgnore = loadIgnoreFile(cursorIndexingIgnorePath, 'cursorindexingignore');

  layers.push({
    agent: 'cursor',
    layer: 'cursorignore',
    label: 'Cursor Ignore (.cursorignore)',
    rank: 1,
    scope: 'project',
    file: cursorIgnore.file,
    status: cursorIgnore.status,
    active: cursorIgnore.active,
    patternCount: cursorIgnore.patterns.length
  });
  layers.push({
    agent: 'cursor',
    layer: 'cursorindexingignore',
    label: 'Cursor Indexing Ignore (.cursorindexingignore)',
    rank: 2,
    scope: 'project',
    file: cursorIndexingIgnore.file,
    status: cursorIndexingIgnore.status,
    active: cursorIndexingIgnore.active,
    patternCount: cursorIndexingIgnore.patterns.length
  });

  // 4. Cursor MCP config (.cursor/mcp.json & ~/.cursor/mcp.json) — loaded when present
  const mcpSources = [
    { layer: 'project_mcp', label: 'Project Cursor MCP (.cursor/mcp.json)', rank: 1, scope: 'project', file: projectMcpPath },
    { layer: 'user_mcp', label: 'User Cursor MCP (~/.cursor/mcp.json)', rank: 2, scope: 'user', file: userMcpPath }
  ];
  for (const src of mcpSources) {
    if (!src.file || !fs.existsSync(src.file)) continue;
    const res = readJsonFileSafe(src.file);
    let serverCount = 0;
    if (res.status === 'loaded' && res.data) {
      const srvMap = res.data.mcpServers && typeof res.data.mcpServers === 'object' && !Array.isArray(res.data.mcpServers)
        ? res.data.mcpServers
        : null;
      if (srvMap) {
        const recs = collectMcpServerRecords(srvMap, {
          agent: 'cursor',
          layer: src.layer,
          file: src.file,
          getLine: (srvName) => getJsonLine(res.ast, ['mcpServers', srvName], 1)
        });
        mcpServers.push(...recs);
        serverCount = recs.length;
      }
    }
    layers.push({
      agent: 'cursor',
      layer: src.layer,
      label: src.label,
      rank: src.rank,
      scope: src.scope,
      file: src.file,
      status: res.status,
      active: res.status === 'loaded',
      error: res.error,
      mcpServerCount: serverCount
    });
  }

  const configured = layers.some((l) => l.active);

  return {
    agent: 'cursor',
    configured,
    layers,
    rules,
    hooks,
    invalidHookEvents,
    mcpServers,
    cursorIgnore,
    cursorIndexingIgnore
  };
}

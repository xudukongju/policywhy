import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseJsonWithLocations, getJsonNode, getJsonLine } from '../utils/json-locator.mjs';
import { computeHookId } from '../utils/hook-id.mjs';
import { collectMcpServerRecords } from '../utils/mcp-inspect.mjs';

export const CLAUDE_KNOWN_HOOK_EVENTS = new Set([
  'PreToolUse',
  'PostToolUse',
  'PostToolUseFailure',
  'PermissionRequest',
  'UserPromptSubmit',
  'Notification',
  'Stop',
  'SubagentStop',
  'PreCompact',
  'SessionStart',
  'SessionEnd'
]);

/**
 * Built-in file tools whose path-level permission rules (`Tool(path)` where path !== "*")
 * are accepted by Claude Code settings but NEVER matched at runtime (official docs:
 * permissions.md "Write(path), Glob(path), and Grep(path) rules don't match").
 * Bare tool names (`Write`) or wildcard (`Write(*)`) still match at tool level.
 */
export const CLAUDE_DEAD_PATH_TOOLS = new Set(['Write', 'Glob', 'Grep']);
export const CLAUDE_DEAD_PATH_REPLACEMENT = {
  Write: 'Edit',
  Glob: 'Read',
  Grep: 'Read'
};

/**
 * Resolve the platform-default Claude Code Managed Settings path.
 * @param {{ platform?: string, managedDir?: string, managedSettingsPath?: string }} [options]
 * @returns {string}
 */
export function getClaudeManagedSettingsPath(options = {}) {
  if (options.managedSettingsPath) {
    return path.resolve(options.managedSettingsPath);
  }
  if (options.managedDir) {
    return path.join(path.resolve(options.managedDir), 'managed-settings.json');
  }
  const platform = options.platform || process.platform;
  if (platform === 'darwin') {
    return '/Library/Application Support/ClaudeCode/managed-settings.json';
  }
  if (platform === 'win32') {
    return 'C:\\Program Files\\ClaudeCode\\managed-settings.json';
  }
  return '/etc/claude-code/managed-settings.json';
}

/**
 * Parse a single Claude Code permission rule string into structured fields.
 * Examples:
 *  - "Bash" -> { tool: "Bash", specifier: null, hasParens: false, invalidMcpParens: false }
 *  - "Bash(git push:*)" -> { tool: "Bash", specifier: "git push:*", hasParens: true, invalidMcpParens: false }
 *  - "Edit(./src/**)" -> { tool: "Edit", specifier: "./src/**", hasParens: true, invalidMcpParens: false }
 *  - "mcp__github__create_issue" -> { tool: "mcp__github__create_issue", specifier: null, hasParens: false, invalidMcpParens: false }
 *  - "mcp__foo__bar(baz)" -> { tool: "mcp__foo__bar", specifier: "baz", hasParens: true, invalidMcpParens: true }
 * @param {string} rawRule
 */
export function parseClaudeRule(rawRule) {
  const trimmed = String(rawRule ?? '').trim();
  const parenIdx = trimmed.indexOf('(');
  if (parenIdx > 0 && trimmed.endsWith(')')) {
    const tool = trimmed.slice(0, parenIdx).trim();
    const specifier = trimmed.slice(parenIdx + 1, -1);
    const specTrim = specifier.trim();
    const invalidMcpParens = tool.startsWith('mcp__');
    const deadPathRule = Boolean(
      CLAUDE_DEAD_PATH_TOOLS.has(tool) &&
      specTrim !== '' &&
      specTrim !== '*'
    );
    return {
      raw: trimmed,
      tool,
      specifier,
      hasParens: true,
      invalidMcpParens,
      deadPathRule
    };
  }
  return {
    raw: trimmed,
    tool: trimmed,
    specifier: null,
    hasParens: false,
    invalidMcpParens: false,
    deadPathRule: false
  };
}

function readJsonLayer(filePath, layerMeta) {
  if (!filePath) {
    return { ...layerMeta, file: null, status: 'not_configured', active: false, data: null, ast: null, error: null };
  }
  if (!fs.existsSync(filePath)) {
    return { ...layerMeta, file: filePath, status: 'missing', active: false, data: null, ast: null, error: null };
  }
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return { ...layerMeta, file: filePath, status: 'error', active: false, data: null, ast: null, error: 'Not a regular file' };
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    const { value, ast } = parseJsonWithLocations(raw);
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      return { ...layerMeta, file: filePath, status: 'parse_error', active: false, data: null, ast: null, error: 'Top-level JSON value must be an object' };
    }
    return { ...layerMeta, file: filePath, status: 'loaded', active: true, data: value, ast, error: null };
  } catch (err) {
    return {
      ...layerMeta,
      file: filePath,
      status: 'parse_error',
      active: false,
      data: null,
      ast: null,
      error: err instanceof Error ? err.message : String(err)
    };
  }
}

/**
 * Load all 5 Claude Code configuration layers in strict read-only mode.
 * Order (high -> low):
 *   1. managed
 *   2. cli (--claude-settings)
 *   3. project_local (<project>/.claude/settings.local.json)
 *   4. project_shared (<project>/.claude/settings.json)
 *   5. user (<CLAUDE_CONFIG_DIR || ~/.claude>/settings.json)
 *
 * @param {string} projectDir
 * @param {{
 *   homeDir?: string,
 *   includeUser?: boolean,
 *   claudeConfigDir?: string,
 *   claudeSettings?: string,
 *   managedDir?: string,
 *   managedSettingsPath?: string,
 *   platform?: string,
 *   env?: Record<string, string | undefined>
 * }} [options]
 */
export function loadClaudePolicy(projectDir, options = {}) {
  const absProject = path.resolve(projectDir);
  const absHome = options.homeDir ? path.resolve(options.homeDir) : os.homedir();
  const env = options.env || process.env;
  const includeUser = options.includeUser !== false;
  const managedPath = getClaudeManagedSettingsPath(options);
  const cliPath = options.claudeSettings ? path.resolve(options.claudeSettings) : null;
  const projectLocalPath = path.join(absProject, '.claude', 'settings.local.json');
  const projectSharedPath = path.join(absProject, '.claude', 'settings.json');
  const userConfigDir = options.claudeConfigDir
    || (options.homeDir ? path.join(absHome, '.claude') : (env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude')));
  const userPath = includeUser ? path.join(userConfigDir, 'settings.json') : null;

  const layerSpecs = [
    { name: 'managed', label: 'Managed Settings', rank: 1, scope: 'managed', file: managedPath, settingsDir: managedPath ? path.dirname(managedPath) : absProject },
    { name: 'cli', label: 'CLI Settings (--claude-settings)', rank: 2, scope: 'cli', file: cliPath, settingsDir: cliPath ? path.dirname(cliPath) : absProject },
    { name: 'project_local', label: 'Project Local (.claude/settings.local.json)', rank: 3, scope: 'project', file: projectLocalPath, settingsDir: absProject },
    { name: 'project_shared', label: 'Project Shared (.claude/settings.json)', rank: 4, scope: 'project', file: projectSharedPath, settingsDir: absProject },
    { name: 'user', label: 'User Settings (~/.claude/settings.json)', rank: 5, scope: 'user', file: userPath, settingsDir: userConfigDir }
  ];

  const layers = [];
  const rules = {
    deny: [],
    ask: [],
    allow: []
  };
  const additionalDirectories = [];
  const hooks = [];
  const settings = {
    defaultMode: null,
    disableBypassPermissionsMode: null,
    disableAutoMode: null,
    denyInsteadOfPrompting: null,
    dangerouslyDisableSandbox: null
  };
  const sandbox = {
    enabled: null,
    allowUnsandboxedCommands: null,
    dangerouslyDisableSandbox: null,
    autoAllowBashIfSandboxed: null,
    excludedCommands: [],
    allowWrite: [],
    denyWrite: [],
    denyWithinAllow: []
  };
  const mcpServers = [];

  for (const spec of layerSpecs) {
    const layer = readJsonLayer(spec.file, {
      agent: 'claude',
      layer: spec.name,
      label: spec.label,
      rank: spec.rank,
      scope: spec.scope
    });

    const layerSummary = {
      agent: 'claude',
      layer: spec.name,
      label: spec.label,
      rank: spec.rank,
      scope: spec.scope,
      file: layer.file,
      status: layer.status,
      active: layer.active,
      error: layer.error,
      ruleCounts: { deny: 0, ask: 0, allow: 0 },
      hookCount: 0
    };

    if (layer.active && layer.data) {
      const perms = layer.data.permissions && typeof layer.data.permissions === 'object'
        ? layer.data.permissions
        : {};

      // Permissions arrays: deny, ask, allow
      for (const bucket of ['deny', 'ask', 'allow']) {
        const arr = perms[bucket];
        if (!Array.isArray(arr)) continue;
        const arrNode = getJsonNode(layer.ast, ['permissions', bucket]);
        for (let i = 0; i < arr.length; i++) {
          const rawVal = arr[i];
          if (typeof rawVal !== 'string' || !rawVal.trim()) continue;
          const itemLine = arrNode?.items?.[i]?.line || getJsonLine(layer.ast, ['permissions', bucket], 1);
          const parsed = parseClaudeRule(rawVal);
          rules[bucket].push({
            agent: 'claude',
            effect: bucket,
            layer: spec.name,
            layerRank: spec.rank,
            scope: spec.scope,
            settingsDir: spec.settingsDir,
            file: layer.file,
            line: itemLine,
            ...parsed
          });
          layerSummary.ruleCounts[bucket] += 1;
        }
      }

      // additionalDirectories
      if (Array.isArray(perms.additionalDirectories)) {
        const dirArrNode = getJsonNode(layer.ast, ['permissions', 'additionalDirectories']);
        for (let i = 0; i < perms.additionalDirectories.length; i++) {
          const dirVal = perms.additionalDirectories[i];
          if (typeof dirVal !== 'string' || !dirVal.trim()) continue;
          additionalDirectories.push({
            path: dirVal,
            layer: spec.name,
            layerRank: spec.rank,
            file: layer.file,
            line: dirArrNode?.items?.[i]?.line || getJsonLine(layer.ast, ['permissions', 'additionalDirectories'], 1)
          });
        }
      }

      // Scalar permission flags (highest-priority layer wins when set)
      const scalarPaths = [
        ['defaultMode', ['permissions', 'defaultMode']],
        ['disableBypassPermissionsMode', ['permissions', 'disableBypassPermissionsMode']],
        ['disableAutoMode', ['permissions', 'disableAutoMode']],
        ['denyInsteadOfPrompting', ['permissions', 'denyInsteadOfPrompting']],
        ['dangerouslyDisableSandbox', ['permissions', 'dangerouslyDisableSandbox']]
      ];
      for (const [key, jsonPath] of scalarPaths) {
        // Also support top-level fallback for flags like disableBypassPermissionsMode / disableAutoMode
        let val = perms[key];
        let actualPath = jsonPath;
        if (val === undefined && layer.data[key] !== undefined) {
          val = layer.data[key];
          actualPath = [key];
        }
        if (val !== undefined && settings[key] === null) {
          settings[key] = {
            value: val,
            layer: spec.name,
            layerRank: spec.rank,
            file: layer.file,
            line: getJsonLine(layer.ast, actualPath, 1)
          };
        }
      }

      // Sandbox configuration (enabled, allowUnsandboxedCommands, dangerouslyDisableSandbox, excludedCommands, filesystem allowWrite/denyWrite/denyWithinAllow)
      if (layer.data.sandbox && typeof layer.data.sandbox === 'object' && !Array.isArray(layer.data.sandbox)) {
        const sb = layer.data.sandbox;
        for (const sbKey of ['enabled', 'allowUnsandboxedCommands', 'dangerouslyDisableSandbox', 'autoAllowBashIfSandboxed']) {
          if (sb[sbKey] !== undefined && sandbox[sbKey] === null) {
            sandbox[sbKey] = {
              value: sb[sbKey],
              layer: spec.name,
              layerRank: spec.rank,
              file: layer.file,
              line: getJsonLine(layer.ast, ['sandbox', sbKey], 1)
            };
          }
        }
        if (Array.isArray(sb.excludedCommands)) {
          const arrNode = getJsonNode(layer.ast, ['sandbox', 'excludedCommands']);
          for (let i = 0; i < sb.excludedCommands.length; i++) {
            const cmdVal = sb.excludedCommands[i];
            if (typeof cmdVal !== 'string' || !cmdVal.trim()) continue;
            sandbox.excludedCommands.push({
              command: cmdVal.trim(),
              layer: spec.name,
              layerRank: spec.rank,
              file: layer.file,
              line: arrNode?.items?.[i]?.line || getJsonLine(layer.ast, ['sandbox', 'excludedCommands'], 1)
            });
          }
        }
        const collectSandboxPathArray = (targetArr, basePath, arrVal) => {
          if (!Array.isArray(arrVal)) return;
          const arrNode = getJsonNode(layer.ast, basePath);
          for (let i = 0; i < arrVal.length; i++) {
            const pVal = arrVal[i];
            if (typeof pVal !== 'string' || !pVal.trim()) continue;
            targetArr.push({
              path: pVal.trim(),
              layer: spec.name,
              layerRank: spec.rank,
              settingsDir: spec.settingsDir,
              file: layer.file,
              line: arrNode?.items?.[i]?.line || getJsonLine(layer.ast, basePath, 1)
            });
          }
        };
        const fsObj = sb.filesystem && typeof sb.filesystem === 'object' && !Array.isArray(sb.filesystem)
          ? sb.filesystem
          : null;
        if (fsObj) {
          collectSandboxPathArray(sandbox.allowWrite, ['sandbox', 'filesystem', 'allowWrite'], fsObj.allowWrite);
          collectSandboxPathArray(sandbox.denyWrite, ['sandbox', 'filesystem', 'denyWrite'], fsObj.denyWrite);
          collectSandboxPathArray(sandbox.denyWithinAllow, ['sandbox', 'filesystem', 'denyWithinAllow'], fsObj.denyWithinAllow);
        }
        // Also support shorthand sandbox.allowWrite / sandbox.denyWrite / sandbox.denyWithinAllow
        collectSandboxPathArray(sandbox.allowWrite, ['sandbox', 'allowWrite'], sb.allowWrite);
        collectSandboxPathArray(sandbox.denyWrite, ['sandbox', 'denyWrite'], sb.denyWrite);
        collectSandboxPathArray(sandbox.denyWithinAllow, ['sandbox', 'denyWithinAllow'], sb.denyWithinAllow);
      }

      // Inline mcpServers inside settings files (if present)
      if (layer.data.mcpServers && typeof layer.data.mcpServers === 'object' && !Array.isArray(layer.data.mcpServers)) {
        mcpServers.push(...collectMcpServerRecords(layer.data.mcpServers, {
          agent: 'claude',
          layer: spec.name,
          file: layer.file,
          getLine: (srvName) => getJsonLine(layer.ast, ['mcpServers', srvName], 1)
        }));
      }

      // Hooks
      if (layer.data.hooks && typeof layer.data.hooks === 'object' && !Array.isArray(layer.data.hooks)) {
        for (const [eventName, eventEntries] of Object.entries(layer.data.hooks)) {
          if (!Array.isArray(eventEntries)) continue;
          const eventLine = getJsonLine(layer.ast, ['hooks', eventName], 1);
          for (let ei = 0; ei < eventEntries.length; ei++) {
            const entry = eventEntries[ei];
            if (!entry || typeof entry !== 'object') continue;
            const matcher = typeof entry.matcher === 'string' ? entry.matcher : null;
            const nestedHooks = Array.isArray(entry.hooks)
              ? entry.hooks
              : (entry.command || entry.type ? [entry] : []);
            for (let hi = 0; hi < nestedHooks.length; hi++) {
              const h = nestedHooks[hi];
              if (!h || typeof h !== 'object') continue;
              const hookNode = Array.isArray(entry.hooks)
                ? getJsonNode(layer.ast, ['hooks', eventName, ei, 'hooks', hi])
                : getJsonNode(layer.ast, ['hooks', eventName, ei]);
              const line = hookNode?.line || eventLine;
              const type = typeof h.type === 'string' ? h.type : 'command';
              const command = typeof h.command === 'string' ? h.command : null;
              const rec = {
                hookId: '',
                agent: 'claude',
                layer: spec.name,
                layerRank: spec.rank,
                scope: spec.scope,
                event: eventName,
                knownEvent: CLAUDE_KNOWN_HOOK_EVENTS.has(eventName),
                matcher,
                type,
                command,
                timeout: typeof h.timeout === 'number' ? h.timeout : null,
                ifCondition: typeof h.if === 'string' ? h.if : null,
                onFailure: typeof h.onFailure === 'string' ? h.onFailure : null,
                failClosed: h.onFailure === 'block',
                file: layer.file,
                line
              };
              rec.hookId = computeHookId(rec);
              hooks.push(rec);
              layerSummary.hookCount += 1;
            }
          }
        }
      }
    }

    layers.push(layerSummary);
  }

  // Dedicated MCP config files (.mcp.json, .claude/.mcp.json, ~/.claude/.mcp.json) — loaded only when present
  const mcpCandidates = [
    { name: 'project_mcp', label: 'Project MCP Config (.mcp.json)', rank: 4, scope: 'project', file: path.join(absProject, '.mcp.json') },
    { name: 'project_claude_mcp', label: 'Project Claude MCP (.claude/.mcp.json)', rank: 4, scope: 'project', file: path.join(absProject, '.claude', '.mcp.json') },
    includeUser
      ? { name: 'user_mcp', label: 'User Claude MCP (~/.claude/.mcp.json)', rank: 5, scope: 'user', file: path.join(userConfigDir, '.mcp.json') }
      : null
  ].filter(Boolean);

  for (const mSpec of mcpCandidates) {
    if (!mSpec.file || !fs.existsSync(mSpec.file)) continue;
    const mLayer = readJsonLayer(mSpec.file, {
      agent: 'claude',
      layer: mSpec.name,
      label: mSpec.label,
      rank: mSpec.rank,
      scope: mSpec.scope
    });
    let serverCount = 0;
    if (mLayer.active && mLayer.data) {
      const srvMap = mLayer.data.mcpServers && typeof mLayer.data.mcpServers === 'object' && !Array.isArray(mLayer.data.mcpServers)
        ? mLayer.data.mcpServers
        : null;
      if (srvMap) {
        const recs = collectMcpServerRecords(srvMap, {
          agent: 'claude',
          layer: mSpec.name,
          file: mLayer.file,
          getLine: (srvName) => getJsonLine(mLayer.ast, ['mcpServers', srvName], 1)
        });
        mcpServers.push(...recs);
        serverCount = recs.length;
      }
    }
    layers.push({
      agent: 'claude',
      layer: mSpec.name,
      label: mSpec.label,
      rank: mSpec.rank,
      scope: mSpec.scope,
      file: mLayer.file,
      status: mLayer.status,
      active: mLayer.active,
      error: mLayer.error,
      mcpServerCount: serverCount
    });
  }

  const configured = layers.some((l) => l.active);

  return {
    agent: 'claude',
    configured,
    projectDir: absProject,
    homeDir: absHome,
    layers,
    rules,
    additionalDirectories,
    settings,
    sandbox,
    mcpServers,
    hooks
  };
}

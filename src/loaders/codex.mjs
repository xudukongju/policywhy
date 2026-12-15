import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseToml, TomlParseError } from './toml.mjs';
import { parseStarlarkRules, runStarlarkSelfTests } from './starlark-rules.mjs';
import { collectMcpServerRecords } from '../utils/mcp-inspect.mjs';

function canonicalPath(p) {
  const abs = path.resolve(p);
  try {
    return fs.realpathSync(abs);
  } catch {
    return abs;
  }
}

function stripTrailingSep(p) {
  if (p.length > 1 && (p.endsWith('/') || p.endsWith('\\'))) {
    return p.slice(0, -1);
  }
  return p;
}

/**
 * Check whether `projectDir` (or any of its ancestor directories) is explicitly marked
 * `trust_level = "trusted"` in user `~/.codex/config.toml` under `[projects."<path>"]`.
 * Most-specific (deepest) matching path wins.
 *
 * @param {string} projectDir
 * @param {object|null} userConfigData
 * @param {((segs: Array<string|number>, fallback?: number) => number)|null} getLine
 * @param {string|null} userConfigFile
 */
export function resolveCodexProjectTrust(projectDir, userConfigData, getLine, userConfigFile) {
  const absProject = stripTrailingSep(path.resolve(projectDir));
  const realProject = stripTrailingSep(canonicalPath(projectDir));
  const isWin = process.platform === 'win32';
  const norm = (p) => (isWin ? stripTrailingSep(p).toLowerCase() : stripTrailingSep(p));

  const projectsTable = userConfigData && typeof userConfigData.projects === 'object'
    ? userConfigData.projects
    : null;

  if (!projectsTable) {
    return {
      trusted: false,
      trustLevel: null,
      matchedPath: null,
      file: userConfigFile,
      line: null,
      reason: 'No [projects] trust entries found in ~/.codex/config.toml'
    };
  }

  let bestMatch = null;
  for (const [rawKey, entry] of Object.entries(projectsTable)) {
    if (!entry || typeof entry !== 'object') continue;
    const keyAbs = stripTrailingSep(path.resolve(rawKey));
    const keyReal = stripTrailingSep(canonicalPath(rawKey));

    const pairs = [
      [norm(keyAbs), norm(absProject)],
      [norm(keyReal), norm(realProject)],
      [norm(keyAbs), norm(realProject)],
      [norm(keyReal), norm(absProject)]
    ];

    let matched = false;
    for (const [k, proj] of pairs) {
      if (proj === k || proj.startsWith(k + path.sep) || (k === path.sep && proj.startsWith(path.sep))) {
        matched = true;
        break;
      }
    }

    if (matched) {
      const specificity = norm(keyAbs).length;
      if (!bestMatch || specificity > bestMatch.specificity) {
        bestMatch = {
          specificity,
          rawKey,
          trustLevel: typeof entry.trust_level === 'string' ? entry.trust_level : null,
          line: getLine ? getLine(['projects', rawKey, 'trust_level'], getLine(['projects', rawKey], 1)) : 1
        };
      }
    }
  }

  if (!bestMatch) {
    return {
      trusted: false,
      trustLevel: null,
      matchedPath: null,
      file: userConfigFile,
      line: null,
      reason: 'Current project path (and ancestors) not listed as trusted in ~/.codex/config.toml'
    };
  }

  const trusted = bestMatch.trustLevel === 'trusted';
  return {
    trusted,
    trustLevel: bestMatch.trustLevel,
    matchedPath: bestMatch.rawKey,
    file: userConfigFile,
    line: bestMatch.line,
    reason: trusted
      ? `Trusted via [projects."${bestMatch.rawKey}"]`
      : `Project matched [projects."${bestMatch.rawKey}"] with trust_level="${bestMatch.trustLevel}" (not "trusted")`
  };
}

function loadTomlFile(filePath, meta) {
  if (!filePath) {
    return { ...meta, file: null, status: 'not_configured', active: false, parsed: null, error: null, errorLine: null };
  }
  if (!fs.existsSync(filePath)) {
    return { ...meta, file: filePath, status: 'missing', active: false, parsed: null, error: null, errorLine: null };
  }
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return { ...meta, file: filePath, status: 'error', active: false, parsed: null, error: 'Not a regular file', errorLine: 1 };
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = parseToml(raw);
    return { ...meta, file: filePath, status: 'loaded', active: true, parsed, error: null, errorLine: null };
  } catch (err) {
    const errLine = typeof err?.line === 'number' ? err.line : 1;
    const errCol = typeof err?.column === 'number' ? err.column : 1;
    // Only surface structured TomlParseError messages (already value-free) or generic category
    const safeError = err instanceof TomlParseError
      ? err.message
      : `TOML parse error (line ${errLine}, col ${errCol})`;
    return {
      ...meta,
      file: filePath,
      status: 'parse_error',
      active: false,
      parsed: null,
      error: safeError,
      errorLine: errLine
    };
  }
}

function loadRulesDir(rulesDir, meta) {
  if (!rulesDir || !fs.existsSync(rulesDir)) return [];
  let entries;
  try {
    entries = fs.readdirSync(rulesDir, { withFileTypes: true });
  } catch {
    return [];
  }
  const files = entries
    .filter((d) => d.isFile() && d.name.endsWith('.rules'))
    .map((d) => path.join(rulesDir, d.name))
    .sort();

  const out = [];
  for (const file of files) {
    try {
      const raw = fs.readFileSync(file, 'utf8');
      const parsed = parseStarlarkRules(raw, file);
      out.push({
        ...meta,
        file,
        status: parsed.errors.length > 0 ? 'parse_warning' : 'loaded',
        active: meta.active,
        parsed,
        error: parsed.errors.length > 0 ? parsed.errors.map((e) => `L${e.line}: ${e.message}`).join('; ') : null
      });
    } catch (err) {
      out.push({
        ...meta,
        file,
        status: 'parse_error',
        active: false,
        parsed: { prefixRules: [], hostExecutables: [], errors: [] },
        error: err instanceof Error ? err.message : String(err)
      });
    }
  }
  return out;
}

/**
 * Load Codex CLI configuration and Starlark `.rules` in strict read-only mode.
 *
 * @param {string} projectDir
 * @param {{
 *   homeDir?: string,
 *   includeUser?: boolean,
 *   codexHome?: string,
 *   env?: Record<string, string | undefined>
 * }} [options]
 */
export function loadCodexPolicy(projectDir, options = {}) {
  const absProject = path.resolve(projectDir);
  const env = options.env || process.env;
  const includeUser = options.includeUser !== false;
  const codexHome = options.codexHome
    || (options.homeDir ? path.join(path.resolve(options.homeDir), '.codex') : (env.CODEX_HOME || path.join(os.homedir(), '.codex')));

  const userConfigPath = includeUser ? path.join(codexHome, 'config.toml') : null;
  const userRulesDir = includeUser ? path.join(codexHome, 'rules') : null;
  const projectConfigPath = path.join(absProject, '.codex', 'config.toml');
  const projectRulesDir = path.join(absProject, '.codex', 'rules');

  // 1. Load user config first so we can evaluate project trust gate
  const userCfg = loadTomlFile(userConfigPath, {
    agent: 'codex',
    layer: 'user_config',
    label: 'User Codex Config (~/.codex/config.toml)',
    rank: 2,
    scope: 'user'
  });

  const projectTrust = userCfg.status === 'parse_error'
    ? {
        trusted: false,
        trustLevel: null,
        matchedPath: null,
        file: userCfg.file,
        line: userCfg.errorLine || 1,
        reason: `User ~/.codex/config.toml failed TOML parsing (${userCfg.error}); Codex CLI rejects the entire file and all [projects] trust entries.`
      }
    : resolveCodexProjectTrust(
        absProject,
        userCfg.parsed?.data || null,
        userCfg.parsed?.getLine || null,
        userCfg.file
      );

  // 2. Load project config (active ONLY if projectTrust.trusted === true; preserve parse_error so CDX-004 catches broken TOML)
  const rawProjectCfg = loadTomlFile(projectConfigPath, {
    agent: 'codex',
    layer: 'project_config',
    label: 'Project Codex Config (.codex/config.toml)',
    rank: 1,
    scope: 'project'
  });
  const projectCfgExists = rawProjectCfg.status !== 'missing';
  if (rawProjectCfg.status === 'loaded' && !projectTrust.trusted) {
    rawProjectCfg.status = 'ignored_untrusted';
    rawProjectCfg.active = false;
  }

  // 3. Load user and project `.rules` files
  const userRuleFiles = loadRulesDir(userRulesDir, {
    agent: 'codex',
    layer: 'user_rules',
    label: 'User Codex Rules (~/.codex/rules/*.rules)',
    rank: 2,
    scope: 'user',
    active: true
  });

  const projectRuleFiles = loadRulesDir(projectRulesDir, {
    agent: 'codex',
    layer: 'project_rules',
    label: 'Project Codex Rules (.codex/rules/*.rules)',
    rank: 1,
    scope: 'project',
    active: projectTrust.trusted
  }).map((rf) => {
    if (!projectTrust.trusted) {
      return { ...rf, status: 'ignored_untrusted', active: false };
    }
    return rf;
  });

  // Collect layers list
  const layers = [
    {
      agent: 'codex',
      layer: rawProjectCfg.layer,
      label: rawProjectCfg.label,
      rank: rawProjectCfg.rank,
      scope: 'project',
      file: rawProjectCfg.file,
      status: rawProjectCfg.status,
      active: rawProjectCfg.active,
      error: rawProjectCfg.error,
      errorLine: rawProjectCfg.errorLine
    },
    ...projectRuleFiles.map((rf) => ({
      agent: 'codex',
      layer: 'project_rules',
      label: `Project Rules (${path.basename(rf.file)})`,
      rank: 1,
      scope: 'project',
      file: rf.file,
      status: rf.status,
      active: rf.active,
      error: rf.error,
      ruleCount: rf.parsed.prefixRules.length
    })),
    {
      agent: 'codex',
      layer: userCfg.layer,
      label: userCfg.label,
      rank: userCfg.rank,
      scope: 'user',
      file: userCfg.file,
      status: userCfg.status,
      active: userCfg.active,
      error: userCfg.error,
      errorLine: userCfg.errorLine
    },
    ...userRuleFiles.map((rf) => ({
      agent: 'codex',
      layer: 'user_rules',
      label: `User Rules (${path.basename(rf.file)})`,
      rank: 2,
      scope: 'user',
      file: rf.file,
      status: rf.status,
      active: rf.active,
      error: rf.error,
      ruleCount: rf.parsed.prefixRules.length
    }))
  ];

  // Effective config extraction (project overrides user ONLY when trusted)
  const effectiveConfigs = [];
  if (rawProjectCfg.active && rawProjectCfg.parsed) {
    effectiveConfigs.push({ layer: 'project_config', file: rawProjectCfg.file, parsed: rawProjectCfg.parsed });
  }
  if (userCfg.active && userCfg.parsed) {
    effectiveConfigs.push({ layer: 'user_config', file: userCfg.file, parsed: userCfg.parsed });
  }

  function pickSetting(key) {
    for (const cfg of effectiveConfigs) {
      if (cfg.parsed.data[key] !== undefined) {
        return {
          value: cfg.parsed.data[key],
          layer: cfg.layer,
          file: cfg.file,
          line: cfg.parsed.getLine([key], 1)
        };
      }
    }
    return null;
  }

  const approvalPolicy = pickSetting('approval_policy');
  const sandboxMode = pickSetting('sandbox_mode');
  const sandboxWorkspaceWrite = pickSetting('sandbox_workspace_write');

  // Extract MCP servers from active Codex configs ([mcp_servers.<name>])
  const mcpServers = [];
  const seenMcpNames = new Set();
  for (const cfg of effectiveConfigs) {
    const rawMap = cfg.parsed.data.mcp_servers;
    if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) continue;
    const recs = collectMcpServerRecords(rawMap, {
      agent: 'codex',
      layer: cfg.layer,
      file: cfg.file,
      getLine: (srvName) => cfg.parsed.getLine(['mcp_servers', srvName, 'url'], cfg.parsed.getLine(['mcp_servers', srvName], 1))
    });
    for (const r of recs) {
      if (!seenMcpNames.has(r.name)) {
        seenMcpNames.add(r.name);
        mcpServers.push(r);
      }
    }
  }

  // Collect active & ignored rules
  const prefixRules = [];
  const ignoredPrefixRules = [];
  const hostExecutables = [];

  for (const rf of [...projectRuleFiles, ...userRuleFiles]) {
    for (const r of rf.parsed.prefixRules) {
      const enriched = {
        ...r,
        agent: 'codex',
        layer: rf.layer,
        scope: rf.scope,
        active: rf.active
      };
      if (rf.active) prefixRules.push(enriched);
      else ignoredPrefixRules.push(enriched);
    }
    for (const he of rf.parsed.hostExecutables) {
      hostExecutables.push({
        ...he,
        agent: 'codex',
        layer: rf.layer,
        scope: rf.scope,
        active: rf.active
      });
    }
  }

  const parseErrors = layers
    .filter((l) => l.status === 'parse_error')
    .map((l) => ({
      layer: l.layer,
      file: l.file,
      error: l.error,
      line: l.errorLine || 1
    }));

  const selfTests = runStarlarkSelfTests(prefixRules);
  const hasIgnoredProjectCodex = (
    rawProjectCfg.status === 'ignored_untrusted' ||
    projectRuleFiles.some((rf) => rf.status === 'ignored_untrusted')
  );
  const configured = layers.some((l) => l.active || l.status === 'ignored_untrusted' || l.status === 'parse_error');

  // Also extract repository-declared project settings when .codex/config.toml exists
  // but is currently untrusted (e.g. CI with includeUser:false), so repo-declared
  // critical hazards are still surfaced separately from effective local runtime state.
  let declaredProject = null;
  if (rawProjectCfg.status === 'ignored_untrusted' && rawProjectCfg.parsed) {
    const pData = rawProjectCfg.parsed.data;
    const pickProj = (key) => (pData[key] !== undefined
      ? {
          value: pData[key],
          layer: 'project_config',
          file: rawProjectCfg.file,
          line: rawProjectCfg.parsed.getLine([key], 1),
          declaredOnly: true
        }
      : null);
    const projMcp = (pData.mcp_servers && typeof pData.mcp_servers === 'object' && !Array.isArray(pData.mcp_servers))
      ? collectMcpServerRecords(pData.mcp_servers, {
          agent: 'codex',
          layer: 'project_config',
          file: rawProjectCfg.file,
          declaredOnly: true,
          getLine: (srvName) => rawProjectCfg.parsed.getLine(['mcp_servers', srvName, 'url'], rawProjectCfg.parsed.getLine(['mcp_servers', srvName], 1))
        })
      : [];
    declaredProject = {
      approvalPolicy: pickProj('approval_policy'),
      sandboxMode: pickProj('sandbox_mode'),
      sandboxWorkspaceWrite: pickProj('sandbox_workspace_write'),
      mcpServers: projMcp
    };
  }

  return {
    agent: 'codex',
    configured,
    projectTrust,
    hasIgnoredProjectCodex,
    parseErrors,
    layers,
    settings: {
      approvalPolicy,
      sandboxMode,
      sandboxWorkspaceWrite
    },
    declaredProject,
    prefixRules,
    ignoredPrefixRules,
    hostExecutables,
    selfTests,
    mcpServers,
    hooks: []
  };
}

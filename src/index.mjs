import os from 'node:os';
import path from 'node:path';
import { loadClaudePolicy } from './loaders/claude.mjs';
import { loadCodexPolicy } from './loaders/codex.mjs';
import { loadCursorPolicy } from './loaders/cursor.mjs';
import { evaluateWhy, parseAction } from './engine/evaluator.mjs';
import { detectTraps, buildCrossAgentMatrix, SEVERITY_RANK, STANDARD_HIGH_RISK_PROBES } from './engine/traps.mjs';
import { dryRunHook, buildOfficialHookPayload, buildSanitizedEnv, CLAUDE_STDOUT_TRUNCATION_LIMIT } from './engine/hook-runner.mjs';
import { generateHtmlReport } from './engine/report.mjs';
import { createDemoWorkspace } from './engine/demo.mjs';
import {
  parseHookSuiteFile,
  createDemoHookSuiteWorkspace,
  runHookSuite,
  formatHookSuiteText,
  normalizeDecision
} from './engine/hook-suite.mjs';
import { migratePolicies, formatMigrateText } from './engine/migrate.mjs';
import {
  generateBaseline,
  formatBaselineText,
  safeWriteBaselineFile
} from './engine/baseline.mjs';
import {
  escapeMarkdownCell,
  escapeMarkdownText,
  safeCodeSpan,
  formatAuditMarkdown,
  formatWhyMarkdown,
  formatHookSuiteMarkdown,
  formatMigrateMarkdown,
  formatBaselineMarkdown
} from './engine/markdown.mjs';

import { splitShellCommands, splitShellSegments, extractShellFileReadTargets } from './utils/matcher.mjs';

export const VERSION = '0.2.0';

/**
 * Load all three agent policies (Claude Code, Codex CLI, Cursor) in strict read-only mode.
 * @param {string} projectDir
 * @param {object} [options]
 */
export function loadAllPolicies(projectDir, options = {}) {
  const absProject = path.resolve(projectDir);
  const claude = loadClaudePolicy(absProject, options);
  const codex = loadCodexPolicy(absProject, options);
  const cursor = loadCursorPolicy(absProject, options);
  return { claude, codex, cursor };
}

/**
 * Run a full read-only multi-agent permission & hook audit on `projectDir`.
 *
 * @param {string} projectDir
 * @param {{
 *   homeDir?: string,
 *   includeUser?: boolean,
 *   claudeConfigDir?: string,
 *   claudeSettings?: string,
 *   managedDir?: string,
 *   managedSettingsPath?: string,
 *   codexHome?: string,
 *   cursorHome?: string,
 *   demo?: boolean,
 *   env?: Record<string, string | undefined>
 * }} [options]
 */
export function auditWorkspace(projectDir, options = {}) {
  const absProject = path.resolve(projectDir);
  const homeDir = options.homeDir ? path.resolve(options.homeDir) : os.homedir();
  const policies = loadAllPolicies(absProject, options);
  const { traps, matrix } = detectTraps(absProject, policies);

  const layers = [
    ...policies.claude.layers,
    ...policies.codex.layers,
    ...policies.cursor.layers
  ];

  const hooks = [
    ...policies.claude.hooks,
    ...policies.codex.hooks,
    ...policies.cursor.hooks
  ].map((h) => ({
    ...h,
    defaultPayload: buildOfficialHookPayload(h, { cwd: absProject })
  }));

  const mcpServers = [
    ...(policies.claude.mcpServers || []),
    ...(policies.codex.mcpServers || []),
    ...(policies.cursor.mcpServers || [])
  ];

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const t of traps) {
    if (severityCounts[t.severity] !== undefined) severityCounts[t.severity] += 1;
  }

  const configuredAgents = ['claude', 'codex', 'cursor'].filter((ag) => policies[ag].configured);
  const layerCounts = {
    total: layers.length,
    loaded: layers.filter((l) => l.status === 'loaded' || l.status === 'parse_warning').length,
    ignoredUntrusted: layers.filter((l) => l.status === 'ignored_untrusted').length,
    missing: layers.filter((l) => l.status === 'missing' || l.status === 'not_configured').length,
    errors: layers.filter((l) => l.status === 'parse_error' || l.status === 'error').length
  };

  const matrixGaps = matrix.filter((m) => m.hasGap).length;

  return {
    version: VERSION,
    generatedAt: new Date().toISOString(),
    workspace: {
      projectDir: absProject,
      projectName: path.basename(absProject),
      homeDir,
      includeUser: options.includeUser !== false,
      demo: Boolean(options.demo)
    },
    summary: {
      totalTraps: traps.length,
      severityCounts,
      configuredAgents,
      layerCounts,
      hookCount: hooks.length,
      mcpServerCount: mcpServers.length,
      matrixGaps,
      matrixTotal: matrix.length,
      codexProjectTrusted: policies.codex.projectTrust.trusted
    },
    agents: {
      claude: {
        configured: policies.claude.configured,
        settings: policies.claude.settings,
        ruleCounts: {
          deny: policies.claude.rules.deny.length,
          ask: policies.claude.rules.ask.length,
          allow: policies.claude.rules.allow.length
        },
        additionalDirectories: policies.claude.additionalDirectories
      },
      codex: {
        configured: policies.codex.configured,
        projectTrust: policies.codex.projectTrust,
        hasIgnoredProjectCodex: policies.codex.hasIgnoredProjectCodex,
        settings: policies.codex.settings,
        ruleCount: policies.codex.prefixRules.length,
        ignoredRuleCount: policies.codex.ignoredPrefixRules.length,
        hostExecutableCount: policies.codex.hostExecutables.length,
        selfTests: {
          totalAssertions: policies.codex.selfTests.totalAssertions,
          passedAssertions: policies.codex.selfTests.passedAssertions,
          failureCount: policies.codex.selfTests.failures.length,
          deadRuleCount: policies.codex.selfTests.deadRules.length
        }
      },
      cursor: {
        configured: policies.cursor.configured,
        ruleCounts: {
          deny: policies.cursor.rules.deny.length,
          allow: policies.cursor.rules.allow.length
        },
        cursorIgnoreCount: policies.cursor.cursorIgnore.patterns.length,
        cursorIndexingIgnoreCount: policies.cursor.cursorIndexingIgnore.patterns.length,
        invalidHookEvents: policies.cursor.invalidHookEvents
      }
    },
    layers,
    traps,
    matrix,
    hooks,
    mcpServers,
    rules: {
      claude: policies.claude.rules,
      codex: {
        active: policies.codex.prefixRules,
        ignored: policies.codex.ignoredPrefixRules,
        hostExecutables: policies.codex.hostExecutables
      },
      cursor: {
        ...policies.cursor.rules,
        cursorIgnore: policies.cursor.cursorIgnore.patterns,
        cursorIndexingIgnore: policies.cursor.cursorIndexingIgnore.patterns
      }
    },
    policies
  };
}

/**
 * Strip internal raw `policies` tree for clean HTTP/CLI JSON serialization.
 */
export function serializeAuditForApi(auditResult) {
  const { policies: _policies, ...rest } = auditResult;
  return {
    ...rest,
    workspace: {
      projectDir: auditResult.workspace.projectDir,
      projectName: auditResult.workspace.projectName,
      includeUser: auditResult.workspace.includeUser,
      demo: auditResult.workspace.demo
    }
  };
}

export {
  loadClaudePolicy,
  loadCodexPolicy,
  loadCursorPolicy,
  evaluateWhy,
  parseAction,
  detectTraps,
  buildCrossAgentMatrix,
  SEVERITY_RANK,
  STANDARD_HIGH_RISK_PROBES,
  dryRunHook,
  buildOfficialHookPayload,
  buildSanitizedEnv,
  CLAUDE_STDOUT_TRUNCATION_LIMIT,
  generateHtmlReport,
  createDemoWorkspace,
  parseHookSuiteFile,
  createDemoHookSuiteWorkspace,
  runHookSuite,
  formatHookSuiteText,
  normalizeDecision,
  migratePolicies,
  formatMigrateText,
  generateBaseline,
  formatBaselineText,
  safeWriteBaselineFile,
  escapeMarkdownCell,
  escapeMarkdownText,
  safeCodeSpan,
  formatAuditMarkdown,
  formatWhyMarkdown,
  formatHookSuiteMarkdown,
  formatMigrateMarkdown,
  formatBaselineMarkdown,
  splitShellCommands,
  splitShellSegments,
  extractShellFileReadTargets
};

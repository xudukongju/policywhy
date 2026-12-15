#!/usr/bin/env node
/**
 * Safe GitHub Actions runner for `action.yml`.
 *
 * Security & robustness invariants (B5, B6, B8, N4):
 * - Reads ALL inputs exclusively from `process.env.INPUT_*` (never interpolated into bash).
 * - Validates `fail-on` with strict `Object.hasOwn(SEVERITY_RANK, ...)` + numeric check
 *   (rejects prototype keys such as `constructor` or `__proto__`).
 * - Validates `INPUT_PATH` exists, is a directory, and is readable before auditing.
 * - Confines `INPUT_REPORT_OUT` strictly inside the workspace (`withinBaseDir: true`).
 * - Appends injection-safe, redacted Markdown to `$GITHUB_STEP_SUMMARY` and logs only
 *   trusted numeric counts to runner stdout (never replays arbitrary free text to stdout).
 * - Uses `fs.realpathSync` when checking direct CLI invocation so symlinked entrypoints work.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  auditWorkspace,
  createDemoWorkspace,
  generateHtmlReport,
  SEVERITY_RANK
} from './index.mjs';
import {
  createDemoHookSuiteWorkspace,
  parseHookSuiteFile,
  runHookSuite
} from './engine/hook-suite.mjs';
import {
  formatAuditMarkdown,
  formatHookSuiteMarkdown
} from './engine/markdown.mjs';
import { safeWriteBaselineFile } from './engine/baseline.mjs';

function parseBoolEnv(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function getStrictSeverityRank(raw) {
  const key = String(raw || '').trim().toLowerCase();
  if (key === 'none') return null;
  if (!Object.hasOwn(SEVERITY_RANK, key) || typeof SEVERITY_RANK[key] !== 'number') {
    throw new Error(`Invalid fail-on input "${raw}". Expected critical, high, medium, low, or none.`);
  }
  return SEVERITY_RANK[key];
}

function appendGithubOutput(outputFile, entries) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(entries)) {
    const cleanVal = String(v ?? '').replace(/[\r\n]/g, ' ');
    lines.push(`${k}=${cleanVal}`);
  }
  fs.appendFileSync(outputFile, lines.join('\n') + '\n', 'utf8');
}

function assertReadableDirectory(dirPath) {
  if (!fs.existsSync(dirPath)) {
    throw new Error(`Audit path does not exist: ${dirPath}`);
  }
  const st = fs.statSync(dirPath);
  if (!st.isDirectory()) {
    throw new Error(`Audit path is not a directory: ${dirPath}`);
  }
  fs.accessSync(dirPath, fs.constants.R_OK);
}

/**
 * Execute the GitHub Action workflow programmatically (exported for unit tests).
 * @param {Record<string, string | undefined>} [env=process.env]
 */
export async function runGitHubAction(env = process.env) {
  const inputPath = (env.INPUT_PATH || '.').trim() || '.';
  const failOn = (env.INPUT_FAIL_ON || 'high').trim().toLowerCase();
  const hookSuitePath = (env.INPUT_HOOK_SUITE || '').trim();
  const hookSuiteRun = parseBoolEnv(env.INPUT_HOOK_SUITE_RUN, false);
  const includeUser = parseBoolEnv(env.INPUT_INCLUDE_USER, false);
  const demo = parseBoolEnv(env.INPUT_DEMO, false);
  const writeSummary = parseBoolEnv(env.INPUT_STEP_SUMMARY, true);
  const reportOut = (env.INPUT_REPORT_OUT || '').trim();
  const workspaceRoot = path.resolve(env.GITHUB_WORKSPACE || process.cwd());

  const minRank = getStrictSeverityRank(failOn);

  let demoCtx = null;
  let hookDemoCtx = null;

  try {
    let projectDir;
    let auditOptions;
    if (demo) {
      demoCtx = createDemoWorkspace();
      projectDir = demoCtx.projectDir;
      auditOptions = {
        homeDir: demoCtx.homeDir,
        managedDir: demoCtx.managedDir,
        includeUser: true,
        demo: true
      };
    } else {
      projectDir = path.resolve(workspaceRoot, inputPath);
      assertReadableDirectory(projectDir);
      auditOptions = {
        includeUser,
        demo: false
      };
    }

    const audit = auditWorkspace(projectDir, auditOptions);
    const mdParts = [formatAuditMarkdown(audit)];

    let suiteResult = null;
    if (hookSuitePath) {
      if (hookSuitePath === '--demo' || hookSuitePath === 'demo') {
        hookDemoCtx = createDemoHookSuiteWorkspace();
        const hookAudit = auditWorkspace(hookDemoCtx.projectDir, hookDemoCtx.auditOptions);
        suiteResult = await runHookSuite(hookDemoCtx.suite, {
          audit: hookAudit,
          projectDir: hookDemoCtx.projectDir,
          runHooks: hookSuiteRun,
          demo: true
        });
        mdParts.push(formatHookSuiteMarkdown(suiteResult, hookAudit.workspace));
      } else {
        const resolvedSuitePath = path.isAbsolute(hookSuitePath)
          ? hookSuitePath
          : path.resolve(workspaceRoot, hookSuitePath);
        const suiteSpec = parseHookSuiteFile(resolvedSuitePath);
        suiteResult = await runHookSuite(suiteSpec, {
          audit,
          projectDir,
          runHooks: hookSuiteRun,
          demo: false
        });
        mdParts.push(formatHookSuiteMarkdown(suiteResult, audit.workspace));
      }
    }

    if (reportOut) {
      const report = generateHtmlReport(audit, {
        homeDir: audit.workspace.homeDir,
        projectDir: audit.workspace.projectDir,
        hookSuite: suiteResult
      });
      // B6: Confine Action report-out strictly to a brand-new file inside workspaceRoot
      safeWriteBaselineFile(reportOut, report.html, {
        cwd: workspaceRoot,
        withinBaseDir: true
      });
    }

    const summaryMd = mdParts.join('\n---\n\n');
    if (writeSummary && env.GITHUB_STEP_SUMMARY) {
      fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summaryMd + '\n', 'utf8');
    }

    let exitCode = 0;
    if (minRank !== null) {
      const triggered = audit.traps.some((t) => {
        const r = Object.hasOwn(SEVERITY_RANK, t.severity) ? SEVERITY_RANK[t.severity] : 0;
        return r >= minRank;
      });
      if (triggered) exitCode = 1;
    }
    if (suiteResult && !suiteResult.passed) {
      exitCode = 1;
    }

    const outputs = {
      'findings-count': audit.summary.totalTraps,
      'critical-count': audit.summary.severityCounts.critical,
      'high-count': audit.summary.severityCounts.high,
      'hook-suite-passed': suiteResult ? suiteResult.summary.passed : 0,
      'hook-suite-failed': suiteResult ? suiteResult.summary.failed : 0,
      'exit-code': exitCode
    };
    appendGithubOutput(env.GITHUB_OUTPUT, outputs);

    const logLine = `policywhy action: findings=${outputs['findings-count']} (critical=${outputs['critical-count']}, high=${outputs['high-count']})`
      + (suiteResult ? ` hook-suite=${outputs['hook-suite-passed']}/${suiteResult.summary.total} (failed=${outputs['hook-suite-failed']})` : '')
      + ` exit=${exitCode}`;

    return { exitCode, outputs, summaryMd, logLine, audit, suiteResult };
  } finally {
    if (demoCtx) demoCtx.cleanup();
    if (hookDemoCtx) hookDemoCtx.cleanup();
  }
}

function isDirectInvocation() {
  if (!process.argv[1]) return false;
  const selfPath = fileURLToPath(import.meta.url);
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(selfPath);
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(selfPath);
  }
}

if (isDirectInvocation()) {
  runGitHubAction(process.env)
    .then((res) => {
      // B8: Emit only concise trusted numeric counts to runner stdout (never replay free text)
      process.stdout.write(`${res.logLine}\n`);
      process.exitCode = res.exitCode;
    })
    .catch((err) => {
      process.stderr.write(`policywhy action error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    });
}

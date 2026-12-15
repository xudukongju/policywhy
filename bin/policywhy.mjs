#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  VERSION,
  auditWorkspace,
  serializeAuditForApi,
  evaluateWhy,
  dryRunHook,
  generateHtmlReport,
  createDemoWorkspace,
  SEVERITY_RANK,
  parseHookSuiteFile,
  createDemoHookSuiteWorkspace,
  runHookSuite,
  formatHookSuiteText,
  migratePolicies,
  formatMigrateText,
  generateBaseline,
  formatBaselineText,
  safeWriteBaselineFile,
  formatAuditMarkdown,
  formatWhyMarkdown,
  formatHookSuiteMarkdown,
  formatMigrateMarkdown,
  formatBaselineMarkdown
} from '../src/index.mjs';
import { startServer } from '../src/server.mjs';
import { redactText } from '../src/utils/redact.mjs';

const HELP_TEXT = `policywhy v${VERSION} — Read-only permission & hook explainer for Claude Code, Codex CLI, and Cursor

Usage:
  policywhy [ui] [dir] [options]                 Launch local 127.0.0.1 web inspector (default port 4319)
  policywhy audit|scan [dir] [options]           Audit layers, 23 silent traps, MCP endpoints, and 11-probe matrix
  policywhy why <action> [dir] [options]         Explain how an action resolves across all 3 agents
  policywhy hook-test [dir] [options]            Preview official 2026 hook payloads (add --run to dry-run)
  policywhy hook-suite [suite.json] [options]    Run declarative hook & policy regression suite (--demo for 60s matrix)
  policywhy migrate --from A --to B [options]    Read-only cross-agent migration table (lossless/degraded/untranslatable)
  policywhy baseline [options]                   Generate minimal-privilege baseline configs (stdout by default)
  policywhy report [dir] --out <file>            Generate a standalone zero-script redacted HTML report

Options:
  --cwd <dir>                           Target project directory (alternative to positional [dir])
  --demo                                Run against a built-in temporary multi-agent sandbox
  --json                                Output structured JSON (alias for --format json)
  --format <text|json|md>               Output format (md produces GitHub Step Summary / PR-safe Markdown)
  --ci                                  CI gate mode (exits 1 if traps >= --fail-on, default: high)
  --fail-on <critical|high|medium|low>  Severity threshold for non-zero exit code
  --no-user                             Skip user home-directory configs (~/.claude, ~/.codex, ~/.cursor)
  --claude-settings <file>              Include a Claude CLI-layer settings JSON file
  --run                                 Execute registered local command hooks in sanitized sandbox (hook-test / hook-suite)
  --hook <hookId>                       Run/preview a specific hookId (hook-test)
  --suite <file>                        Declarative hook suite JSON path (hook-suite)
  --mode <default|bypassPermissions|acceptEdits|auto>  Permission mode override (hook-suite / why)
  --fail-fast                           Stop hook-suite after first failed case
  --from <claude|codex|cursor>          Source agent for migrate (default: claude)
  --to <claude|codex|cursor>            Target agent for migrate
  --target <claude|codex|cursor|all>    Target agent for baseline (default: all)
  --profile <safe-readonly|standard-dev|ci-strict|standard|strict>  Security profile for baseline (default: standard-dev)
  --timeout <ms>                        Hook dry-run timeout cap override in ms (max 30000)
  --out <file>                          New output file path (report/baseline: refuses overwrite, symlinks, traversal, and agent dirs)
  --port <n>                            HTTP port for ui mode (default 4319)
  --no-open                             Do not auto-open browser in ui mode
  -v, --version                         Print version
  -h, --help                            Show this help
`;

function parseArgs(argv) {
  const positionals = [];
  const flags = {
    cwd: null,
    demo: false,
    json: false,
    format: null,
    ci: false,
    failOn: null,
    includeUser: true,
    claudeSettings: null,
    run: false,
    hook: null,
    suite: null,
    mode: null,
    failFast: false,
    from: null,
    to: null,
    target: null,
    profile: null,
    timeout: null,
    out: null,
    port: undefined,
    noOpen: false,
    help: false,
    version: false
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') flags.help = true;
    else if (arg === '-v' || arg === '--version') flags.version = true;
    else if (arg === '--cwd' && i + 1 < argv.length) flags.cwd = argv[++i];
    else if (arg.startsWith('--cwd=')) flags.cwd = arg.slice('--cwd='.length);
    else if (arg === '--demo') flags.demo = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--format' && i + 1 < argv.length) flags.format = argv[++i].toLowerCase();
    else if (arg.startsWith('--format=')) flags.format = arg.slice('--format='.length).toLowerCase();
    else if (arg === '--ci') flags.ci = true;
    else if (arg === '--no-user') flags.includeUser = false;
    else if (arg === '--run') flags.run = true;
    else if (arg === '--fail-fast') flags.failFast = true;
    else if (arg === '--no-open') flags.noOpen = true;
    else if (arg === '--fail-on' && i + 1 < argv.length) flags.failOn = argv[++i].toLowerCase();
    else if (arg.startsWith('--fail-on=')) flags.failOn = arg.slice('--fail-on='.length).toLowerCase();
    else if (arg === '--claude-settings' && i + 1 < argv.length) flags.claudeSettings = argv[++i];
    else if (arg.startsWith('--claude-settings=')) flags.claudeSettings = arg.slice('--claude-settings='.length);
    else if (arg === '--hook' && i + 1 < argv.length) flags.hook = argv[++i];
    else if (arg.startsWith('--hook=')) flags.hook = arg.slice('--hook='.length);
    else if (arg === '--suite' && i + 1 < argv.length) flags.suite = argv[++i];
    else if (arg.startsWith('--suite=')) flags.suite = arg.slice('--suite='.length);
    else if (arg === '--mode' && i + 1 < argv.length) flags.mode = argv[++i];
    else if (arg.startsWith('--mode=')) flags.mode = arg.slice('--mode='.length);
    else if (arg === '--from' && i + 1 < argv.length) flags.from = argv[++i].toLowerCase();
    else if (arg.startsWith('--from=')) flags.from = arg.slice('--from='.length).toLowerCase();
    else if (arg === '--to' && i + 1 < argv.length) flags.to = argv[++i].toLowerCase();
    else if (arg.startsWith('--to=')) flags.to = arg.slice('--to='.length).toLowerCase();
    else if (arg === '--target' && i + 1 < argv.length) flags.target = argv[++i].toLowerCase();
    else if (arg.startsWith('--target=')) flags.target = arg.slice('--target='.length).toLowerCase();
    else if (arg === '--profile' && i + 1 < argv.length) flags.profile = argv[++i].toLowerCase();
    else if (arg.startsWith('--profile=')) flags.profile = arg.slice('--profile='.length).toLowerCase();
    else if (arg === '--timeout' && i + 1 < argv.length) flags.timeout = Number(argv[++i]);
    else if (arg.startsWith('--timeout=')) flags.timeout = Number(arg.slice('--timeout='.length));
    else if (arg === '--out' && i + 1 < argv.length) flags.out = argv[++i];
    else if (arg.startsWith('--out=')) flags.out = arg.slice('--out='.length);
    else if (arg === '--port' && i + 1 < argv.length) flags.port = Number(argv[++i]);
    else if (arg.startsWith('--port=')) flags.port = Number(arg.slice('--port='.length));
    else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function resolveOutputFormat(flags) {
  if (flags.format) {
    if (flags.format === 'markdown') return 'md';
    if (flags.format === 'text' || flags.format === 'json' || flags.format === 'md') {
      return flags.format;
    }
    throw new Error(`Invalid --format value "${flags.format}". Use text, json, or md.`);
  }
  return flags.json ? 'json' : 'text';
}

function openBrowser(url) {
  try {
    const cmd = process.platform === 'darwin' ? 'open' : (process.platform === 'win32' ? 'cmd' : 'xdg-open');
    const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
    const child = spawn(cmd, args, { detached: true, stdio: 'ignore' });
    child.unref();
  } catch {
    // Best-effort browser open
  }
}

function formatAuditText(audit) {
  const redactOpts = { homeDir: audit.workspace.homeDir, projectDir: audit.workspace.projectDir };
  const r = (v) => redactText(v, redactOpts);
  const { summary, traps, matrix, layers, hooks } = audit;
  const c = summary.severityCounts;
  const lines = [];

  lines.push(`policywhy v${audit.version} — Audit (${audit.workspace.demo ? 'DEMO SANDBOX' : r(audit.workspace.projectDir)})`);
  lines.push(`Agents configured: ${summary.configuredAgents.join(', ') || 'none'} | Layers loaded: ${summary.layerCounts.loaded}/${summary.layerCounts.total} (ignored untrusted: ${summary.layerCounts.ignoredUntrusted})`);
  lines.push(`Traps: ${summary.totalTraps} (critical: ${c.critical}, high: ${c.high}, medium: ${c.medium}, low: ${c.low}) | Hooks: ${summary.hookCount} | Matrix gaps: ${summary.matrixGaps}/${summary.matrixTotal}`);
  lines.push('');

  lines.push(`Cross-Agent ${matrix.length}-Probe Protection Matrix:`);
  for (const row of matrix) {
    const fmt = (ag) => {
      const cell = row.agents[ag];
      if (!cell.configured) return '-';
      return cell.protected ? cell.decision : `${cell.decision}!`;
    };
    const gapTag = row.hasGap ? ' [GAP]' : '';
    lines.push(`  ${row.action.padEnd(40)} claude=${fmt('claude').padEnd(8)} codex=${fmt('codex').padEnd(8)} cursor=${fmt('cursor').padEnd(8)}${gapTag}`);
  }
  lines.push('');

  lines.push(`Silent Traps (${traps.length}):`);
  if (traps.length === 0) {
    lines.push('  None detected.');
  } else {
    for (const t of traps) {
      lines.push(`  [${t.severity.toUpperCase()}] ${t.id} (${t.agent}) ${t.title}`);
      if (t.file) lines.push(`    at ${r(t.file)}:${t.line || 1}`);
      if (t.fix) lines.push(`    fix: ${r(t.fix)}`);
    }
  }
  lines.push('');

  lines.push(`Loaded / Notable Layers (${layers.filter((l) => l.status !== 'missing' && l.status !== 'not_configured').length}):`);
  for (const l of layers) {
    if (l.status === 'missing' || l.status === 'not_configured') continue;
    lines.push(`  [${l.agent}] ${l.layer} (${l.status}) -> ${r(l.file)}`);
  }

  if (hooks.length > 0) {
    lines.push('');
    lines.push(`Hooks (${hooks.length}):`);
    for (const h of hooks) {
      lines.push(`  ${h.hookId} [${h.agent}] ${h.event} matcher=${h.matcher || '*'} (${h.failClosed ? 'fail-closed' : 'fail-open'}) ${r(h.file)}:${h.line}`);
    }
  }

  return lines.join('\n') + '\n';
}

function formatWhyText(whyRes, workspace) {
  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const r = (v) => redactText(v, redactOpts);
  const lines = [];
  lines.push(`policywhy — Why: ${whyRes.action}`);
  lines.push('');

  for (const agentKey of ['claude', 'codex', 'cursor']) {
    const res = whyRes.agents[agentKey];
    if (!res) continue;
    lines.push(`[${agentKey.toUpperCase()}] decision=${res.decision} protected=${res.protected} (mapped: ${res.mappedAction})`);
    lines.push(`  reason: ${r(res.reason)}`);
    if (res.winningRule) {
      lines.push(`  winner: ${res.winningRule.raw} (${res.winningRule.layer} @ ${r(res.winningRule.file)}:${res.winningRule.line})`);
    }
    if (res.shadowedRules.length > 0) {
      lines.push(`  shadowed (${res.shadowedRules.length}):`);
      for (const s of res.shadowedRules) {
        lines.push(`    - ${s.effect}: ${s.raw} (${s.layer} @ ${r(s.file)}:${s.line})`);
      }
    }
    if (res.skippedRules.length > 0) {
      lines.push(`  skipped (${res.skippedRules.length}):`);
      for (const sk of res.skippedRules) {
        lines.push(`    - [${sk.reason}] ${sk.raw} (${sk.layer} @ ${r(sk.file)}:${sk.line})`);
      }
    }
    if (res.matchingHooks.length > 0) {
      lines.push(`  hooks (${res.matchingHooks.length}):`);
      for (const h of res.matchingHooks) {
        lines.push(`    - ${h.hookId} ${h.event} matcher=${h.matcher || '*'} (${h.failClosed ? 'fail-closed' : 'fail-open'})`);
      }
    }
    for (const cav of res.caveats) {
      lines.push(`  caveat: ${r(cav)}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

function formatHookTestText(results, ran, workspace) {
  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const r = (v) => redactText(v, redactOpts);
  const lines = [];
  lines.push(`policywhy — Hook ${ran ? 'Dry-Run Results' : 'Payload Preview (pass --run to execute)'}`);
  lines.push('');

  if (results.length === 0) {
    lines.push('No command hooks discovered.');
    return lines.join('\n') + '\n';
  }

  for (const item of results) {
    if (!ran) {
      lines.push(`${item.hookId} [${item.agent}] ${item.event} matcher=${item.matcher || '*'}`);
      lines.push(`  command: ${r(item.command || '(none)')}`);
      lines.push(`  source:  ${r(item.file)}:${item.line}`);
      lines.push(`  payload: ${JSON.stringify(item.defaultPayload)}`);
      lines.push('');
    } else {
      lines.push(`${item.hookId} [${item.agent}] ${item.event} -> outcome=${item.outcome} effective=${item.effectiveAction} exit=${item.exitCode} (${item.durationMs}ms)`);
      lines.push(`  command: ${r(item.command)}`);
      lines.push(`  stdout:  ${item.stdoutBytes} bytes (${item.stdoutChars} code points)${item.truncationWarning ? ' [TRUNCATION WARNING >10,000 CHARS]' : ''}`);
      lines.push(`  stderr:  ${item.stderrBytes} bytes`);
      lines.push(`  env:     ${item.envKeysPassed.join(', ')}`);
      if (item.exitSemantics) lines.push(`  detail:  ${item.exitSemantics}`);
      for (const w of item.warnings || []) {
        lines.push(`  warn:    ${w}`);
      }
      lines.push('');
    }
  }

  return lines.join('\n');
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    process.stdout.write(`policywhy ${VERSION}\n`);
    return;
  }
  if (flags.help) {
    process.stdout.write(HELP_TEXT);
    return;
  }

  const KNOWN_SUBCOMMANDS = new Set([
    'ui', 'audit', 'scan', 'why', 'hook-test', 'hook-suite', 'migrate', 'baseline', 'report'
  ]);
  let subcommand = 'ui';
  let rest = positionals;
  if (positionals.length > 0 && KNOWN_SUBCOMMANDS.has(positionals[0])) {
    subcommand = positionals[0];
    rest = positionals.slice(1);
  }

  const outFormat = resolveOutputFormat(flags);

  // Prepare demo sandbox if --demo (hook-suite --demo uses its own specialized demo workspace)
  let demoCtx = null;
  let hookDemoCtx = null;
  const cleanupDemo = () => {
    if (demoCtx) {
      demoCtx.cleanup();
      demoCtx = null;
    }
    if (hookDemoCtx) {
      hookDemoCtx.cleanup();
      hookDemoCtx = null;
    }
  };

  if (flags.demo && subcommand !== 'hook-suite') {
    demoCtx = createDemoWorkspace();
  }

  const resolveContext = (dirArg) => {
    if (demoCtx) {
      return {
        projectDir: demoCtx.projectDir,
        auditOptions: {
          homeDir: demoCtx.homeDir,
          managedDir: demoCtx.managedDir,
          includeUser: flags.includeUser,
          claudeSettings: flags.claudeSettings || undefined,
          demo: true
        }
      };
    }
    return {
      projectDir: path.resolve(dirArg || flags.cwd || process.cwd()),
      auditOptions: {
        includeUser: flags.includeUser,
        claudeSettings: flags.claudeSettings || undefined,
        demo: false
      }
    };
  };

  try {
    if (subcommand === 'audit' || subcommand === 'scan') {
      const { projectDir, auditOptions } = resolveContext(rest[0]);
      const audit = auditWorkspace(projectDir, auditOptions);
      if (outFormat === 'json') {
        process.stdout.write(JSON.stringify(serializeAuditForApi(audit), null, 2) + '\n');
      } else if (outFormat === 'md') {
        process.stdout.write(formatAuditMarkdown(audit));
      } else {
        process.stdout.write(formatAuditText(audit));
      }

      const failThreshold = flags.failOn || (flags.ci ? 'high' : null);
      if (failThreshold) {
        if (!Object.hasOwn(SEVERITY_RANK, failThreshold) || typeof SEVERITY_RANK[failThreshold] !== 'number') {
          throw new Error(`Invalid --fail-on value "${failThreshold}". Use critical, high, medium, or low.`);
        }
        const minRank = SEVERITY_RANK[failThreshold];
        const triggered = audit.traps.some((t) => (Object.hasOwn(SEVERITY_RANK, t.severity) ? SEVERITY_RANK[t.severity] : 0) >= minRank);
        if (triggered) process.exitCode = 1;
      }
      return;
    }

    if (subcommand === 'why') {
      const action = rest[0];
      if (!action) {
        throw new Error('Missing <action> argument. Example: policywhy why "Write(.env)"');
      }
      const { projectDir, auditOptions } = resolveContext(rest[1]);
      const audit = auditWorkspace(projectDir, auditOptions);
      const whyRes = evaluateWhy(action, audit.policies, {
        permissionMode: flags.mode || undefined
      });
      if (outFormat === 'json') {
        process.stdout.write(JSON.stringify(whyRes, null, 2) + '\n');
      } else if (outFormat === 'md') {
        process.stdout.write(formatWhyMarkdown(whyRes, audit.workspace));
      } else {
        process.stdout.write(formatWhyText(whyRes, audit.workspace));
      }
      return;
    }

    if (subcommand === 'hook-suite') {
      let suiteSpec;
      let projectDir;
      let auditOptions;

      if (flags.demo) {
        hookDemoCtx = createDemoHookSuiteWorkspace();
        suiteSpec = hookDemoCtx.suite;
        projectDir = hookDemoCtx.projectDir;
        auditOptions = hookDemoCtx.auditOptions;
      } else {
        const ctx = resolveContext(null);
        projectDir = ctx.projectDir;
        auditOptions = ctx.auditOptions;
        const suiteArg = flags.suite || rest[0] || path.join(projectDir, 'policywhy-hooks.json');
        suiteSpec = parseHookSuiteFile(suiteArg);
      }

      const audit = auditWorkspace(projectDir, auditOptions);
      const suiteRes = await runHookSuite(suiteSpec, {
        audit,
        projectDir,
        runHooks: flags.run,
        modeOverride: flags.mode || null,
        failFast: flags.failFast,
        timeoutMs: flags.timeout || undefined,
        demo: flags.demo
      });

      if (outFormat === 'json') {
        process.stdout.write(JSON.stringify(suiteRes, null, 2) + '\n');
      } else if (outFormat === 'md') {
        process.stdout.write(formatHookSuiteMarkdown(suiteRes, audit.workspace));
      } else {
        process.stdout.write(formatHookSuiteText(suiteRes, audit.workspace));
      }

      if (!suiteRes.passed) {
        process.exitCode = 1;
      }
      return;
    }

    if (subcommand === 'migrate') {
      const fromAgent = flags.from || 'claude';
      const toAgent = flags.to;
      if (!toAgent) {
        throw new Error('Missing required --to <codex|cursor|claude> option. Example: policywhy migrate --from claude --to codex');
      }
      const { projectDir, auditOptions } = resolveContext(rest[0]);
      const audit = auditWorkspace(projectDir, auditOptions);
      const migRes = migratePolicies(audit.policies, { from: fromAgent, to: toAgent });

      if (outFormat === 'json') {
        process.stdout.write(JSON.stringify(migRes, null, 2) + '\n');
      } else if (outFormat === 'md') {
        process.stdout.write(formatMigrateMarkdown(migRes, audit.workspace));
      } else {
        process.stdout.write(formatMigrateText(migRes, audit.workspace));
      }
      return;
    }

    if (subcommand === 'baseline') {
      const baseline = generateBaseline({
        target: flags.target || 'all',
        profile: flags.profile || 'standard-dev'
      });

      let rendered;
      if (outFormat === 'json') {
        rendered = JSON.stringify(baseline, null, 2) + '\n';
      } else if (outFormat === 'md') {
        rendered = formatBaselineMarkdown(baseline);
      } else {
        rendered = formatBaselineText(baseline);
      }

      if (flags.out) {
        const written = safeWriteBaselineFile(flags.out, rendered, { cwd: flags.cwd || process.cwd() });
        if (outFormat === 'json') {
          process.stdout.write(JSON.stringify({ written: true, ...written, target: baseline.target, profile: baseline.profile }, null, 2) + '\n');
        } else {
          process.stdout.write(`Wrote ${baseline.target}/${baseline.profile} baseline to ${written.outPath} (${written.bytes} bytes)\n`);
        }
      } else {
        process.stdout.write(rendered);
      }
      return;
    }

    if (subcommand === 'hook-test') {
      const { projectDir, auditOptions } = resolveContext(rest[0]);
      const audit = auditWorkspace(projectDir, auditOptions);
      let hooks = audit.hooks.filter((h) => h.type === 'command' && h.command);
      if (flags.hook) {
        hooks = hooks.filter((h) => h.hookId === flags.hook);
        if (hooks.length === 0) {
          throw new Error(`No command hook found with hookId "${flags.hook}".`);
        }
      }

      if (!flags.run) {
        const preview = hooks.map((h) => ({
          hookId: h.hookId,
          agent: h.agent,
          layer: h.layer,
          event: h.event,
          matcher: h.matcher,
          command: h.command,
          failClosed: h.failClosed,
          file: h.file,
          line: h.line,
          defaultPayload: h.defaultPayload
        }));
        if (outFormat === 'json') {
          process.stdout.write(JSON.stringify({ mode: 'preview', hooks: preview }, null, 2) + '\n');
        } else {
          process.stdout.write(formatHookTestText(preview, false, audit.workspace));
        }
        return;
      }

      const runResults = [];
      for (const h of hooks) {
        const res = await dryRunHook(h, {
          cwd: projectDir,
          permissionMode: flags.mode || undefined,
          timeoutMs: flags.timeout || undefined
        });
        runResults.push(res);
      }

      if (outFormat === 'json') {
        process.stdout.write(JSON.stringify({ mode: 'run', results: runResults }, null, 2) + '\n');
      } else {
        process.stdout.write(formatHookTestText(runResults, true, audit.workspace));
      }
      return;
    }

    if (subcommand === 'report') {
      const { projectDir, auditOptions } = resolveContext(rest[0]);
      const audit = auditWorkspace(projectDir, auditOptions);
      const report = generateHtmlReport(audit, {
        homeDir: audit.workspace.homeDir,
        projectDir: audit.workspace.projectDir
      });
      if (flags.out && flags.out !== '-') {
        const written = safeWriteBaselineFile(flags.out, report.html, { cwd: process.cwd() });
        if (outFormat === 'json') {
          process.stdout.write(JSON.stringify({ outPath: written.outPath, ...report.stats }, null, 2) + '\n');
        } else {
          process.stdout.write(`Wrote redacted zero-script HTML report to ${written.outPath} (${report.stats.bytes} bytes)\n`);
        }
      } else {
        process.stdout.write(report.html);
      }
      return;
    }

    // Default: `ui` server mode
    const { projectDir, auditOptions } = resolveContext(rest[0]);
    const started = await startServer({
      port: flags.port,
      projectDir,
      ...auditOptions
    });
    process.stdout.write(`policywhy v${VERSION} UI running at ${started.url} (${auditOptions.demo ? 'demo sandbox' : projectDir})\n`);
    if (!flags.noOpen) {
      openBrowser(started.url);
    }

    const shutdown = async () => {
      await started.close().catch(() => {});
      cleanupDemo();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return; // keep process alive while server listens
  } finally {
    if (subcommand !== 'ui') {
      cleanupDemo();
    }
  }
}

main().catch((err) => {
  process.stderr.write(`policywhy error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});

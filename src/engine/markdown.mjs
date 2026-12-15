/**
 * Compact, context-aware, injection-safe Markdown formatters (`--format md`) for
 * GitHub Step Summary and PR comments across `audit`, `why`, `hook-suite`, `migrate`,
 * and `baseline`.
 *
 * Security & GFM rendering invariants (B8):
 * - Separates 3 distinct escaping contexts:
 *   1. Code spans (`safeCodeSpan`): holds raw redacted text WITHOUT HTML entity encoding
 *      (so `&&` renders as `&&`, never `&amp;&amp;`), uses a backtick delimiter strictly
 *      longer than the longest internal backtick run, pads spaces per CommonMark when
 *      starting/ending with `` ` `` or space, and escapes `|` only when inside a GFM table.
 *   2. Plain inline prose (`escapeMarkdownText`) & plain table cells (`escapeMarkdownCell`):
 *      collapses newlines (preventing `\n## heading` injection), escapes HTML (`<`, `>`, `&`),
 *      and escapes Markdown link/formatting syntax (`[`, `]`, `(`, `)`, `` ` ``, `*`, `_`, `~`, `#`, `|`).
 *   3. Fenced code blocks (`safeFence`): dynamic backtick fence longer than any internal run.
 */

import { redactText } from '../utils/redact.mjs';

/**
 * Escape untrusted text for safe inline Markdown prose (headings, list items, notes).
 * Collapses newlines, escapes raw HTML, and neutralizes Markdown links/headings/formatting.
 *
 * @param {unknown} value
 * @param {{ homeDir?: string, projectDir?: string }} [redactOpts]
 * @returns {string}
 */
export function escapeMarkdownText(value, redactOpts = {}) {
  const redacted = redactText(String(value ?? ''), redactOpts);
  return redacted
    .replace(/[\r\n]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/([[\]()*_`~|#])/g, '\\$1')
    .trim();
}

/**
 * Escape untrusted text for safe placement inside a plain GFM Markdown table cell.
 * @param {unknown} value
 * @param {{ homeDir?: string, projectDir?: string }} [redactOpts]
 * @returns {string}
 */
export function escapeMarkdownCell(value, redactOpts = {}) {
  return escapeMarkdownText(value, redactOpts);
}

/**
 * Format a redacted value as a CommonMark/GFM inline code span WITHOUT HTML entity encoding
 * (GFM code spans treat `&`, `<`, `>` literally, so `&&` renders cleanly as `&&`).
 *
 * @param {unknown} value
 * @param {{ homeDir?: string, projectDir?: string }} [redactOpts]
 * @param {{ inTable?: boolean }} [opts]
 * @returns {string}
 */
export function safeCodeSpan(value, redactOpts = {}, opts = {}) {
  let text = redactText(String(value ?? ''), redactOpts)
    .replace(/[\r\n]+/g, ' ')
    .trim();
  if (!text) return '—';
  if (opts.inTable) {
    // In GFM pipe tables, unescaped `|` splits cells even inside inline code spans
    text = text.replace(/\|/g, '\\|');
  }
  const longestRun = (text.match(/`+/g) || []).reduce((m, s) => Math.max(m, s.length), 0);
  const delim = '`'.repeat(longestRun + 1);
  const needsPad = text.startsWith('`') || text.endsWith('`') || text.startsWith(' ') || text.endsWith(' ');
  return needsPad ? `${delim} ${text} ${delim}` : `${delim}${text}${delim}`;
}

function safeFence(content, lang = '') {
  const cleanLang = String(lang || '').replace(/[^A-Za-z0-9_-]/g, '');
  const text = String(content ?? '').trimEnd();
  const longest = (text.match(/`+/g) || []).reduce((m, s) => Math.max(m, s.length), 0);
  const fence = '`'.repeat(Math.max(3, longest + 1));
  return `${fence}${cleanLang}\n${text}\n${fence}`;
}

/**
 * Format `audit` / `scan` output as compact GFM Markdown.
 */
export function formatAuditMarkdown(audit) {
  const redactOpts = { homeDir: audit.workspace?.homeDir, projectDir: audit.workspace?.projectDir };
  const s = audit.summary || {};
  const c = s.severityCounts || { critical: 0, high: 0, medium: 0, low: 0 };
  const lines = [];

  const targetCode = audit.workspace?.demo
    ? '`DEMO SANDBOX`'
    : safeCodeSpan(audit.workspace?.projectDir || '<workspace>', redactOpts);

  lines.push(`## policywhy v${escapeMarkdownText(audit.version || '0.2.0')} Audit Summary`);
  lines.push('');
  lines.push(`- **Workspace:** ${targetCode}`);
  lines.push(`- **Configured agents:** ${escapeMarkdownText((s.configuredAgents || []).join(', ') || 'none', redactOpts)}`);
  lines.push(`- **Traps:** **${s.totalTraps || 0}** (critical: ${c.critical || 0}, high: ${c.high || 0}, medium: ${c.medium || 0}, low: ${c.low || 0})`);
  lines.push(`- **Matrix gaps:** ${s.matrixGaps || 0}/${s.matrixTotal || 0} | **Hooks:** ${s.hookCount || 0} | **Layers loaded:** ${s.layerCounts?.loaded || 0}/${s.layerCounts?.total || 0}`);
  if ((s.layerCounts?.ignoredUntrusted || 0) > 0) {
    lines.push(`- **Note:** ${s.layerCounts.ignoredUntrusted} project \`.codex/\` layer(s) are currently \`ignored_untrusted\` locally; repository-declared critical risks are audited and labeled separately.`);
  }
  lines.push('');

  const matrix = audit.matrix || [];
  if (matrix.length > 0) {
    lines.push(`### Cross-Agent ${matrix.length}-Probe Protection Matrix`);
    lines.push('');
    lines.push('| Probe Action | Claude Code | Codex CLI | Cursor | Status |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const row of matrix) {
      const fmtCell = (cell) => {
        if (!cell || !cell.configured) return '—';
        const d = escapeMarkdownCell(cell.decision || 'default', redactOpts);
        return cell.protected ? d : `**${d}!**`;
      };
      const status = row.hasGap ? '**GAP**' : (row.protectedAgents?.length > 0 ? 'Aligned' : '**EXPOSED**');
      lines.push(`| ${safeCodeSpan(row.action, redactOpts, { inTable: true })} | ${fmtCell(row.agents?.claude)} | ${fmtCell(row.agents?.codex)} | ${fmtCell(row.agents?.cursor)} | ${status} |`);
    }
    lines.push('');
  }

  const traps = audit.traps || [];
  lines.push(`### Silent Traps (${traps.length})`);
  lines.push('');
  if (traps.length === 0) {
    lines.push('No silent permission, sandbox, MCP, or hook traps detected.');
  } else {
    lines.push('| Severity | ID | Agent | Location | Finding |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const t of traps) {
      const loc = t.file ? `${t.file}:${t.line || 1}` : '';
      lines.push(
        `| **${escapeMarkdownCell(String(t.severity || 'medium').toUpperCase(), redactOpts)}** | ${safeCodeSpan(t.id, redactOpts, { inTable: true })} | ${escapeMarkdownCell(t.agent, redactOpts)} | ${safeCodeSpan(loc, redactOpts, { inTable: true })} | ${escapeMarkdownCell(t.title, redactOpts)} |`
      );
    }
  }
  lines.push('');
  return lines.join('\n');
}

/**
 * Format `why` output as compact GFM Markdown.
 */
export function formatWhyMarkdown(whyRes, workspace = {}) {
  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const lines = [];

  lines.push(`## policywhy Why: ${safeCodeSpan(whyRes.action, redactOpts)}`);
  lines.push('');
  lines.push('| Agent | Decision | Protected | Winning Rule | Location |');
  lines.push('| --- | --- | --- | --- | --- |');

  for (const agentKey of ['claude', 'codex', 'cursor']) {
    const res = whyRes.agents?.[agentKey];
    if (!res) continue;
    const winRaw = res.winningRule?.raw ? safeCodeSpan(res.winningRule.raw, redactOpts, { inTable: true }) : '—';
    const winLoc = res.winningRule?.file ? safeCodeSpan(`${res.winningRule.file}:${res.winningRule.line || 1}`, redactOpts, { inTable: true }) : '—';
    lines.push(`| ${escapeMarkdownCell(agentKey, redactOpts)} | **${escapeMarkdownCell(res.decision, redactOpts)}** | ${res.protected ? 'yes' : 'no'} | ${winRaw} | ${winLoc} |`);
  }

  lines.push('');
  for (const agentKey of ['claude', 'codex', 'cursor']) {
    const res = whyRes.agents?.[agentKey];
    if (!res) continue;
    lines.push(`### ${agentKey}`);
    lines.push(`- **Reason:** ${escapeMarkdownText(res.reason, redactOpts)}`);
    for (const sk of res.skippedRules || []) {
      lines.push(`- **Skipped [${escapeMarkdownText(sk.reason, redactOpts)}]:** ${safeCodeSpan(sk.raw, redactOpts)} (${safeCodeSpan(`${sk.file}:${sk.line || 1}`, redactOpts)})`);
    }
    for (const cav of res.caveats || []) {
      lines.push(`- **Caveat:** ${escapeMarkdownText(cav, redactOpts)}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Format `hook-suite` red/green regression matrix as compact GFM Markdown.
 */
export function formatHookSuiteMarkdown(suiteResult, workspace = {}) {
  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const s = suiteResult.summary || {};
  const lines = [];

  lines.push(`## policywhy Hook Suite: ${escapeMarkdownText(suiteResult.name, redactOpts)}`);
  lines.push('');
  lines.push(`- **Mode:** ${suiteResult.mode === 'run' ? 'live sandbox run' : 'safe dry-run simulation'}`);
  lines.push(`- **Result:** **${s.passed || 0}/${s.total || 0} passed**, **${s.failed || 0} failed**`
    + (s.collapsedByBypassCount > 0 ? ` (${s.collapsedByBypassCount} silent \`ask\` -> \`allow\` collapse under \`bypassPermissions\`)` : ''));
  lines.push('');
  lines.push('| Status | Case | Mode | Action | Expected | Actual | Notes |');
  lines.push('| --- | --- | --- | --- | --- | --- | --- |');

  for (const row of suiteResult.results || []) {
    const status = row.passed ? 'PASS' : '**FAIL**';
    const noteParts = [];
    if (row.actual?.collapsedByBypass) noteParts.push('SILENT COLLAPSE ask->allow (#77212)');
    if (row.mismatches?.length > 0) noteParts.push(...row.mismatches);
    const noteText = noteParts.length > 0 ? escapeMarkdownCell(noteParts.join('; '), redactOpts) : 'OK';
    lines.push(
      `| ${status} | ${safeCodeSpan(row.id, redactOpts, { inTable: true })} | ${safeCodeSpan(row.mode, redactOpts, { inTable: true })} | ${safeCodeSpan(row.action, redactOpts, { inTable: true })} | ${safeCodeSpan(row.expected?.decision || '—', redactOpts, { inTable: true })} | ${safeCodeSpan(row.actual?.decision || '—', redactOpts, { inTable: true })} | ${noteText} |`
    );
  }
  lines.push('');
  return lines.join('\n');
}

/**
 * Format `migrate` comparison table and reviewable draft snippets as GFM Markdown.
 */
export function formatMigrateMarkdown(mig, workspace = {}) {
  const redactOpts = { homeDir: workspace.homeDir, projectDir: workspace.projectDir };
  const s = mig.summary || {};
  const lines = [];

  lines.push(`## policywhy Policy Migration: ${escapeMarkdownText(mig.from)} to ${escapeMarkdownText(mig.to)}`);
  lines.push('');
  lines.push(`- **Summary:** ${s.total || 0} rules (`
    + `lossless: **${s.lossless || 0}**, `
    + `degraded: **${s.degraded || 0}**, `
    + `untranslatable: **${s.untranslatable || 0}**)`);
  lines.push('');

  if ((mig.mappings || []).length > 0) {
    lines.push('| Classification | Source Rule | Target Mapping | Semantic Difference / Notes |');
    lines.push('| --- | --- | --- | --- |');
    for (const m of mig.mappings) {
      lines.push(
        `| **${escapeMarkdownCell(m.status, redactOpts)}** | ${safeCodeSpan(m.source, redactOpts, { inTable: true })} | ${safeCodeSpan(m.target, redactOpts, { inTable: true })} | ${escapeMarkdownCell(m.notes || '', redactOpts)} |`
      );
    }
    lines.push('');
  }

  for (const d of mig.drafts || []) {
    lines.push(`### Draft: ${safeCodeSpan(d.filename, redactOpts)}`);
    lines.push('');
    lines.push(safeFence(redactText(d.content, redactOpts), d.format || ''));
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Format `baseline` minimal-privilege drafts as GFM Markdown.
 */
export function formatBaselineMarkdown(baseline) {
  const lines = [];
  lines.push(`## policywhy Security Baseline (${escapeMarkdownText(baseline.target)} / ${escapeMarkdownText(baseline.profile)})`);
  lines.push('');
  for (const n of baseline.notes || []) {
    lines.push(`- ${escapeMarkdownText(n)}`);
  }
  lines.push('');
  for (const f of baseline.files || []) {
    lines.push(`### [${escapeMarkdownText(f.agent)}] ${safeCodeSpan(f.suggestedPath)}`);
    lines.push('');
    lines.push(safeFence(f.content, f.format || ''));
    lines.push('');
  }
  return lines.join('\n');
}

import { escapeHtml, redactText } from '../utils/redact.mjs';

const SEVERITY_COLORS = {
  critical: { bg: '#fdecec', fg: '#9f1239', border: '#f5b8c2' },
  high: { bg: '#fff3e6', fg: '#9a3412', border: '#f7cfa5' },
  medium: { bg: '#fef9e7', fg: '#854d0e', border: '#f2dd96' },
  low: { bg: '#eef6ff', fg: '#1d4ed8', border: '#bfdbfe' }
};

function badge(label, style) {
  return `<span class="badge" style="background:${style.bg};color:${style.fg};border-color:${style.border}">${escapeHtml(label)}</span>`;
}

function decisionPill(cell) {
  if (!cell.configured) {
    return '<span class="pill pill-muted">unconfigured</span>';
  }
  const d = cell.decision || 'default';
  if (cell.protected && d === 'deny') return '<span class="pill pill-safe">deny</span>';
  if (cell.protected && d === 'ask') return '<span class="pill pill-warn">ask</span>';
  if (d === 'deny' && !cell.protected) return '<span class="pill pill-danger">deny (bypassable)</span>';
  if (d === 'allow') return '<span class="pill pill-danger">allow (exposed)</span>';
  return `<span class="pill pill-neutral">${escapeHtml(d)}</span>`;
}

/**
 * Generate a standalone, zero-<script>, HTML-escaped, redacted HTML audit report.
 *
 * @param {object} auditResult
 * @param {{ homeDir?: string, projectDir?: string, hookSuite?: object | null, migration?: object | null }} [options]
 * @returns {{ html: string, stats: { bytes: number, trapCount: number, hookCount: number } }}
 */
export function generateHtmlReport(auditResult, options = {}) {
  const redactOpts = {
    homeDir: options.homeDir || auditResult.workspace?.homeDir,
    projectDir: options.projectDir || auditResult.workspace?.projectDir
  };
  const r = (v) => redactText(v, redactOpts);
  const esc = (v) => escapeHtml(r(v));

  const summary = auditResult.summary || {};
  const counts = summary.severityCounts || { critical: 0, high: 0, medium: 0, low: 0 };
  const matrix = auditResult.matrix || [];
  const traps = auditResult.traps || [];
  const layers = auditResult.layers || [];
  const hooks = auditResult.hooks || [];
  const mcpServers = auditResult.mcpServers || [];
  const hookSuite = options.hookSuite || null;
  const migration = options.migration || null;

  const matrixRows = matrix.map((row) => `
    <tr class="${row.hasGap ? 'row-gap' : ''}">
      <td><code>${esc(row.action)}</code><div class="sub">${esc(row.risk)}</div></td>
      <td>${decisionPill(row.agents.claude)}<div class="sub">${esc(row.agents.claude.winningRule?.raw || '')}</div></td>
      <td>${decisionPill(row.agents.codex)}<div class="sub">${esc(row.agents.codex.winningRule?.raw || '')}</div></td>
      <td>${decisionPill(row.agents.cursor)}<div class="sub">${esc(row.agents.cursor.winningRule?.raw || '')}</div></td>
      <td>${row.hasGap ? '<span class="pill pill-danger">GAP</span>' : '<span class="pill pill-safe">Aligned</span>'}</td>
    </tr>`).join('\n');

  const trapCards = traps.length === 0
    ? '<div class="empty">No silent permission or hook traps detected.</div>'
    : traps.map((t) => {
      const style = SEVERITY_COLORS[t.severity] || SEVERITY_COLORS.medium;
      const loc = t.file ? `${r(t.file)}:${t.line || 1}` : '';
      return `
      <article class="trap-card">
        <div class="trap-head">
          <div class="trap-id-wrap">
            ${badge(t.severity.toUpperCase(), style)}
            <code class="trap-code">${esc(t.id)}</code>
            <span class="agent-tag">${esc(t.agent)}</span>
          </div>
          <span class="loc">${escapeHtml(loc)}</span>
        </div>
        <h3>${esc(t.title)}</h3>
        <p class="trap-exp">${esc(t.explanation)}</p>
        ${t.evidence ? `<div class="kv"><strong>Evidence:</strong> <code>${esc(t.evidence)}</code></div>` : ''}
        ${t.fix ? `<div class="kv"><strong>Fix:</strong> ${esc(t.fix)}</div>` : ''}
      </article>`;
    }).join('\n');

  const layerRows = layers.map((l) => `
    <tr>
      <td><span class="agent-tag">${esc(l.agent)}</span></td>
      <td>${esc(l.label || l.layer)}</td>
      <td><span class="pill ${l.status === 'loaded' ? 'pill-safe' : l.status === 'ignored_untrusted' ? 'pill-danger' : 'pill-muted'}">${esc(l.status)}</span></td>
      <td><code>${esc(l.file || '(not configured)')}</code></td>
    </tr>`).join('\n');

  const hookRows = hooks.length === 0
    ? '<tr><td colspan="6" class="empty-cell">No hooks discovered across configured layers.</td></tr>'
    : hooks.map((h) => `
    <tr>
      <td><code>${esc(h.hookId)}</code></td>
      <td><span class="agent-tag">${esc(h.agent)}</span></td>
      <td><code>${esc(h.event)}</code></td>
      <td><code>${esc(h.matcher || '*')}</code></td>
      <td>${h.failClosed ? '<span class="pill pill-safe">fail-closed</span>' : '<span class="pill pill-warn">fail-open</span>'}</td>
      <td><code>${esc(h.file)}:${escapeHtml(String(h.line || 1))}</code><div class="sub"><code>${esc(h.command || '')}</code></div></td>
    </tr>`).join('\n');

  const mcpSection = mcpServers.length === 0 ? '' : `
    <section>
      <h2>Discovered MCP Servers (${escapeHtml(String(mcpServers.length))})</h2>
      <table>
        <thead>
          <tr>
            <th>Server</th>
            <th>Agent</th>
            <th>Transport</th>
            <th>Sanitized Endpoint</th>
            <th>Auth Metadata</th>
            <th>Source</th>
          </tr>
        </thead>
        <tbody>
          ${mcpServers.map((m) => `
          <tr>
            <td><code>${esc(m.name)}</code></td>
            <td><span class="agent-tag">${esc(m.agent)}</span></td>
            <td><code>${esc(m.transport || 'unknown')}</code></td>
            <td><code>${esc(m.url || '(stdio / local)')}</code></td>
            <td>${m.isLoopback
              ? '<span class="pill pill-safe">loopback</span>'
              : m.hasAuth
                ? `<span class="pill pill-safe">auth keys: ${esc((m.authKeys || []).join(', '))}</span>`
                : '<span class="pill pill-danger">no auth ref</span>'}</td>
            <td><code>${esc(m.file)}:${escapeHtml(String(m.line || 1))}</code></td>
          </tr>`).join('\n')}
        </tbody>
      </table>
    </section>`;

  const hookSuiteSection = !hookSuite ? '' : `
    <section>
      <h2>Hook Regression Suite (${escapeHtml(String(hookSuite.summary?.passed || 0))}/${escapeHtml(String(hookSuite.summary?.total || 0))} Passed)</h2>
      <table>
        <thead>
          <tr>
            <th>Status</th>
            <th>Case</th>
            <th>Mode</th>
            <th>Action</th>
            <th>Expected</th>
            <th>Actual</th>
          </tr>
        </thead>
        <tbody>
          ${(hookSuite.results || []).map((row) => `
          <tr class="${row.passed ? '' : 'row-gap'}">
            <td>${row.passed ? '<span class="pill pill-safe">PASS</span>' : '<span class="pill pill-danger">FAIL</span>'}</td>
            <td><code>${esc(row.id)}</code><div class="sub">${esc(row.title)}</div></td>
            <td><code>${esc(row.mode)}</code></td>
            <td><code>${esc(row.action)}</code></td>
            <td><code>${esc(row.expected?.decision || '-')}</code></td>
            <td><code>${esc(row.actual?.decision || '-')}</code>${row.actual?.collapsedByBypass ? '<div class="sub">Collapsed ask -&gt; allow (#77212)</div>' : ''}</td>
          </tr>`).join('\n')}
        </tbody>
      </table>
    </section>`;

  const migrationSection = !migration ? '' : `
    <section>
      <h2>Policy Migration Drift (${esc(migration.from)} -&gt; ${esc(migration.to)})</h2>
      <p class="sub">Lossless: ${escapeHtml(String(migration.summary?.lossless || 0))} · Degraded: ${escapeHtml(String(migration.summary?.degraded || 0))} · Untranslatable: ${escapeHtml(String(migration.summary?.untranslatable || 0))}</p>
      <table>
        <thead>
          <tr>
            <th>Status</th>
            <th>Source Rule</th>
            <th>Target Mapping</th>
            <th>Notes</th>
          </tr>
        </thead>
        <tbody>
          ${(migration.mappings || []).map((m) => `
          <tr class="${m.status === 'untranslatable' ? 'row-gap' : ''}">
            <td><span class="pill ${m.status === 'lossless' ? 'pill-safe' : m.status === 'degraded' ? 'pill-warn' : 'pill-danger'}">${esc(m.status)}</span></td>
            <td><code>${esc(m.source)}</code></td>
            <td><code>${esc(m.target)}</code></td>
            <td>${esc(m.notes || '')}</td>
          </tr>`).join('\n')}
        </tbody>
      </table>
    </section>`;

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;" />
  <title>policywhy Audit Report</title>
  <style>
    :root {
      --bg: #f8f9fb;
      --surface: #ffffff;
      --border: #e5e7eb;
      --ink: #111827;
      --muted: #6b7280;
      --accent: #0f766e;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      line-height: 1.55;
      padding: 32px 20px 64px;
    }
    main { max-width: 1080px; margin: 0 auto; }
    header {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px 28px;
      margin-bottom: 24px;
    }
    .eyebrow {
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      margin-bottom: 6px;
    }
    h1 { margin: 0 0 8px; font-size: 24px; font-weight: 700; }
    .meta { color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; gap: 16px; }
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 12px;
      margin-top: 20px;
    }
    .stat {
      background: #f9fafb;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
    }
    .stat-num { font-size: 22px; font-weight: 700; }
    .stat-lbl { font-size: 12px; color: var(--muted); }
    section {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px 24px;
      margin-bottom: 20px;
    }
    h2 { margin: 0 0 14px; font-size: 17px; font-weight: 650; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td {
      text-align: left;
      padding: 10px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th { font-weight: 600; color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
    tr.row-gap td { background: #fffafb; }
    code { font-family: var(--mono); font-size: 12px; word-break: break-word; }
    .sub { color: var(--muted); font-size: 11px; margin-top: 3px; }
    .badge, .pill, .agent-tag {
      display: inline-block;
      font-size: 11px;
      font-weight: 600;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid transparent;
      white-space: nowrap;
    }
    .pill-safe { background: #ecfdf5; color: #065f46; border-color: #a7f3d0; }
    .pill-warn { background: #fef9e7; color: #854d0e; border-color: #f2dd96; }
    .pill-danger { background: #fdecec; color: #9f1239; border-color: #f5b8c2; }
    .pill-muted { background: #f3f4f6; color: #6b7280; border-color: #e5e7eb; }
    .pill-neutral { background: #eff6ff; color: #1e40af; border-color: #bfdbfe; }
    .agent-tag { background: #f3f4f6; color: #374151; border-color: #d1d5db; }
    .trap-card {
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 12px;
      background: #fcfcfd;
    }
    .trap-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 8px; }
    .trap-id-wrap { display: flex; align-items: center; gap: 8px; }
    .trap-code { font-weight: 700; color: var(--ink); }
    .loc { font-family: var(--mono); font-size: 12px; color: var(--muted); }
    .trap-card h3 { margin: 0 0 6px; font-size: 15px; }
    .trap-exp { margin: 0 0 8px; font-size: 13px; color: #374151; }
    .kv { font-size: 12px; color: #374151; margin-top: 4px; }
    .empty, .empty-cell { color: var(--muted); font-size: 13px; padding: 12px 0; }
    footer { text-align: center; color: var(--muted); font-size: 12px; margin-top: 28px; }
  </style>
</head>
<body>
  <main>
    <header>
      <div class="eyebrow">policywhy v${escapeHtml(auditResult.version || '0.2.0')} · Redacted Offline Policy Audit</div>
      <h1>Multi-Agent Permission &amp; Hook Audit</h1>
      <div class="meta">
        <span>Workspace: <code>${esc(auditResult.workspace?.projectDir || '<workspace>')}</code></span>
        <span>Generated: ${escapeHtml(auditResult.generatedAt || new Date().toISOString())}</span>
        <span>Mode: ${auditResult.workspace?.demo ? 'Demo Sandbox' : 'Read-Only Local Scan'}</span>
      </div>
      <div class="stats">
        <div class="stat"><div class="stat-num">${escapeHtml(String(counts.critical || 0))}</div><div class="stat-lbl">Critical</div></div>
        <div class="stat"><div class="stat-num">${escapeHtml(String(counts.high || 0))}</div><div class="stat-lbl">High</div></div>
        <div class="stat"><div class="stat-num">${escapeHtml(String(counts.medium || 0))}</div><div class="stat-lbl">Medium</div></div>
        <div class="stat"><div class="stat-num">${escapeHtml(String(counts.low || 0))}</div><div class="stat-lbl">Low</div></div>
        <div class="stat"><div class="stat-num">${escapeHtml(String(hooks.length))}</div><div class="stat-lbl">Hooks Found</div></div>
      </div>
    </header>

    <section>
      <h2>Cross-Agent High-Risk Protection Matrix</h2>
      <table>
        <thead>
          <tr>
            <th>Probe Action</th>
            <th>Claude Code</th>
            <th>Codex CLI</th>
            <th>Cursor</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          ${matrixRows}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Silent Traps (${escapeHtml(String(traps.length))})</h2>
      ${trapCards}
    </section>

    <section>
      <h2>Discovered Policy Layers (${escapeHtml(String(layers.length))})</h2>
      <table>
        <thead>
          <tr>
            <th>Agent</th>
            <th>Layer</th>
            <th>Status</th>
            <th>Path</th>
          </tr>
        </thead>
        <tbody>
          ${layerRows}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Discovered Hooks (${escapeHtml(String(hooks.length))})</h2>
      <table>
        <thead>
          <tr>
            <th>Hook ID</th>
            <th>Agent</th>
            <th>Event</th>
            <th>Matcher</th>
            <th>Failure Mode</th>
            <th>Source &amp; Command</th>
          </tr>
        </thead>
        <tbody>
          ${hookRows}
        </tbody>
      </table>
    </section>
    ${mcpSection}
    ${hookSuiteSection}
    ${migrationSection}

    <footer>Generated offline by policywhy v${escapeHtml(auditResult.version || '0.2.0')} — zero scripts, redacted paths &amp; credentials.</footer>
  </main>
</body>
</html>
`;

  return {
    html,
    stats: {
      bytes: Buffer.byteLength(html, 'utf8'),
      trapCount: traps.length,
      hookCount: hooks.length
    }
  };
}

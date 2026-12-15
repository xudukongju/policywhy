const csrfToken = document.querySelector('meta[name="policywhy-token"]')?.content || '';

const AGENT_META = {
  claude: { name: 'Claude Code', short: 'Claude' },
  codex: { name: 'Codex CLI', short: 'Codex' },
  cursor: { name: 'Cursor', short: 'Cursor' },
  'cross-agent': { name: 'Cross-Agent', short: 'Cross' }
};

const state = {
  activeTab: 'audit',
  audit: null,
  severityFilter: 'all',
  openTrapKeys: new Set(),
  whyAction: 'Write(.env)',
  whyResult: null,
  whyLoading: false,
  whyLoadedOnce: false,
  selectedHookId: null,
  hookRunResult: null,
  hookRunning: false,
  activeStream: 'stdout'
};

// Safe DOM builder — all dynamic text strictly enters via textContent, never innerHTML.
function el(tag, attrs = null, children = null) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') {
        node.className = value;
      } else if (key === 'text') {
        node.textContent = String(value);
      } else if (key === 'dataset' && typeof value === 'object') {
        for (const [dk, dv] of Object.entries(value)) {
          if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
        }
      } else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (value === true) {
        node.setAttribute(key, '');
      } else {
        node.setAttribute(key, String(value));
      }
    }
  }
  if (children !== null && children !== undefined) {
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === null || child === undefined || child === false) continue;
      if (typeof child === 'string' || typeof child === 'number') {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
  }
  return node;
}

function makeChevronSvg(className = 'trap-chevron') {
  const svgNS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNS, 'svg');
  svg.setAttribute('class', className);
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svgNS, 'path');
  path.setAttribute('d', 'M6 3.5L10.5 8L6 12.5');
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', '1.5');
  path.setAttribute('stroke-linecap', 'round');
  path.setAttribute('stroke-linejoin', 'round');
  svg.appendChild(path);
  return svg;
}

function formatShortPath(filePath, line = null) {
  if (!filePath) return '(not configured)';
  const raw = String(filePath);
  const projectDir = state.audit?.workspace?.projectDir || '';
  const isDemo = Boolean(state.audit?.workspace?.demo);
  let display = raw;

  if (projectDir && (raw === projectDir || raw.startsWith(projectDir + '/'))) {
    display = raw === projectDir ? '.' : './' + raw.slice(projectDir.length + 1);
  } else if (isDemo && projectDir) {
    const parentDir = projectDir.slice(0, projectDir.lastIndexOf('/'));
    if (parentDir && raw.startsWith(parentDir + '/home/')) {
      display = '~/' + raw.slice((parentDir + '/home/').length);
    } else if (parentDir && raw.startsWith(parentDir + '/managed/')) {
      display = '<managed>/' + raw.slice((parentDir + '/managed/').length);
    }
  } else {
    const homeMatch = raw.match(/^\/(?:Users|home)\/[^/]+\/(.+)$/);
    if (homeMatch) {
      display = '~/' + homeMatch[1];
    }
  }

  return line ? `${display}:${line}` : display;
}

function formatNumber(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function isDeadPathRuleCell(cell) {
  if (!cell) return false;
  if (/dead rule|silently ignored/i.test(String(cell.reason || ''))) return true;
  return (cell.caveats || []).some((c) => /CC-001|silently ignored|NEVER matches/i.test(String(c)));
}

function extractDeadRuleSubtext(cell) {
  const m = String(cell?.reason || '').match(/dead rule\s+"([^"]+)"/i);
  if (m) return `${m[1]} silently ignored`;
  return 'Dead path rule silently ignored';
}

function formatSkippedReason(reason) {
  switch (String(reason || '')) {
    case 'dead_path_rule':
      return { label: 'Dead path rule', tone: 'danger' };
    case 'regexUnsafe':
      return { label: 'Unsafe regex (ReDoS)', tone: 'danger' };
    case 'regexInvalid':
      return { label: 'Invalid regex', tone: 'danger' };
    case 'skipped_invalid_mcp_parens':
      return { label: 'Invalid MCP parens', tone: 'warn' };
    case 'invalid_cursor_pascalcase_event':
      return { label: 'Invalid PascalCase event', tone: 'warn' };
    case 'ignored_untrusted':
      return { label: 'Ignored (untrusted)', tone: 'danger' };
    default:
      return {
        label: reason ? String(reason).replaceAll('_', ' ') : 'Skipped',
        tone: 'neutral'
      };
  }
}

function buildPill(label, tone, withDot = false) {
  const children = [];
  if (withDot) children.push(el('span', { class: 'pill-dot', 'aria-hidden': 'true' }));
  children.push(label);
  return el('span', { class: `pill pill-${tone}` }, children);
}

async function apiFetch(url, options = {}) {
  const headers = {
    'X-PolicyWhy-Token': csrfToken,
    ...(options.headers || {})
  };
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(url, { ...options, headers });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const errData = await res.json();
      if (errData && typeof errData.error === 'string') msg = errData.error;
    } catch {
      // keep default status error
    }
    throw new Error(msg);
  }
  return res;
}

function showGlobalError(message) {
  const box = document.getElementById('global-error');
  if (!message) {
    box.hidden = true;
    box.textContent = '';
    return;
  }
  box.textContent = message;
  box.hidden = false;
}

/* ==================== TAB SWITCHING ==================== */

function switchTab(tabName) {
  if (!['audit', 'why', 'hooks'].includes(tabName)) return;
  state.activeTab = tabName;

  for (const btn of document.querySelectorAll('.tab-btn')) {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  }

  document.getElementById('panel-audit').hidden = tabName !== 'audit';
  document.getElementById('panel-why').hidden = tabName !== 'why';
  document.getElementById('panel-hooks').hidden = tabName !== 'hooks';

  if (tabName === 'why' && !state.whyLoadedOnce && !state.whyLoading) {
    runWhyQuery(state.whyAction);
  }
}

/* ==================== AUDIT & MATRIX VIEW ==================== */

function renderWorkspaceHeader(audit) {
  document.getElementById('app-version').textContent = `v${audit.version || '0.2.0'}`;
  const wsName = document.getElementById('workspace-name');
  wsName.textContent = audit.workspace?.projectName || 'workspace';
  wsName.title = audit.workspace?.projectDir || '';

  const modeBadge = document.getElementById('workspace-mode');
  modeBadge.hidden = false;
  if (audit.workspace?.demo) {
    modeBadge.textContent = 'Demo Sandbox';
    modeBadge.classList.add('is-demo');
  } else {
    modeBadge.textContent = 'Read-Only Local';
    modeBadge.classList.remove('is-demo');
  }
}

function renderKpis(audit) {
  const summary = audit.summary || {};
  const sev = summary.severityCounts || { critical: 0, high: 0, medium: 0, low: 0 };
  const lc = summary.layerCounts || { loaded: 0, total: 0, ignoredUntrusted: 0 };
  const hooks = audit.hooks || [];
  const failClosedCount = hooks.filter((h) => h.failClosed).length;
  const failOpenCount = hooks.length - failClosedCount;

  const trapsVal = document.getElementById('kpi-traps');
  trapsVal.textContent = String(summary.totalTraps ?? 0);
  trapsVal.className = `kpi-value ${sev.critical > 0 ? 'is-danger' : sev.high > 0 ? 'is-warn' : 'is-safe'}`;
  document.getElementById('kpi-traps-sub').textContent =
    `${sev.critical} critical · ${sev.high} high · ${sev.medium} medium`;

  const gapsVal = document.getElementById('kpi-gaps');
  const matrixTotal = summary.matrixTotal ?? (audit.matrix?.length || 0);
  const gapCount = summary.matrixGaps ?? 0;
  gapsVal.textContent = `${gapCount} / ${matrixTotal}`;
  gapsVal.className = `kpi-value ${gapCount > 0 ? 'is-danger' : 'is-safe'}`;
  const allExposed = (audit.matrix || []).filter((r) => !r.hasGap && r.protectedAgents.length === 0).length;
  document.getElementById('kpi-gaps-sub').textContent = allExposed > 0
    ? `${gapCount} split gaps · ${allExposed} unguarded everywhere`
    : 'High-risk probes with agent drift';

  const layersVal = document.getElementById('kpi-layers');
  layersVal.textContent = `${lc.loaded} / ${lc.total}`;
  layersVal.className = `kpi-value ${lc.ignoredUntrusted > 0 ? 'is-warn' : ''}`;
  document.getElementById('kpi-layers-sub').textContent = lc.ignoredUntrusted > 0
    ? `${lc.ignoredUntrusted} ignored (untrusted project)`
    : `${lc.missing || 0} missing · ${lc.errors || 0} errors`;

  const hooksVal = document.getElementById('kpi-hooks');
  hooksVal.textContent = String(summary.hookCount ?? hooks.length);
  hooksVal.className = 'kpi-value';
  document.getElementById('kpi-hooks-sub').textContent = hooks.length > 0
    ? `${failClosedCount} fail-closed · ${failOpenCount} fail-open`
    : 'No hooks registered';
}

function renderMatrixCell(cell) {
  const td = el('td');
  if (!cell || !cell.configured) {
    td.appendChild(el('div', { class: 'cell-verdict-row' }, buildPill('UNCONFIGURED', 'neutral')));
    td.appendChild(el('span', { class: 'cell-rule is-muted', text: 'Not configured' }));
    return td;
  }

  const decision = String(cell.decision || 'default').toLowerCase();
  const deadRule = decision === 'default' && !cell.protected && isDeadPathRuleCell(cell);
  let label = decision.toUpperCase();
  let pillTone = 'neutral';
  let flagText = '';
  let flagWarn = false;

  if (decision === 'deny' && !cell.protected) {
    pillTone = 'danger';
    flagText = 'Unenforced';
  } else if (decision === 'deny' && cell.protected) {
    pillTone = 'safe';
  } else if (decision === 'ask' && cell.protected) {
    pillTone = 'warn';
  } else if (decision === 'allow') {
    pillTone = 'danger';
    flagText = 'Exposed';
  } else if (decision === 'default' && cell.protected) {
    pillTone = 'safe';
    flagText = 'Prompt';
    flagWarn = false;
  } else if (deadRule) {
    label = 'UNRULED';
    pillTone = 'danger';
    flagText = 'Dead rule';
    flagWarn = false;
  } else {
    pillTone = 'neutral';
    flagText = 'Unruled';
    flagWarn = true;
  }

  const verdictRow = el('div', { class: 'cell-verdict-row' }, [
    buildPill(label, pillTone, true),
    flagText && (!cell.protected || decision !== 'default')
      ? el('span', { class: `inline-flag${flagWarn ? ' is-warn' : ''}`, text: flagText })
      : null
  ]);
  td.appendChild(verdictRow);

  const ruleText = cell.winningRule?.raw
    ? cell.winningRule.raw
    : deadRule
      ? extractDeadRuleSubtext(cell)
      : decision === 'default'
        ? (cell.protected ? 'Interactive prompt' : 'No matching rule')
        : 'No file-read deny rule';
  td.appendChild(
    el('span', {
      class: `cell-rule${cell.winningRule?.raw || deadRule ? '' : ' is-muted'}`,
      title: cell.winningRule?.raw || cell.reason || '',
      text: ruleText
    })
  );
  return td;
}

function renderMatrix(audit) {
  const tbody = document.getElementById('matrix-tbody');
  const rows = audit.matrix || [];
  const subtitle = document.getElementById('matrix-subtitle');
  if (subtitle) {
    subtitle.textContent = `${rows.length} high-risk probe${rows.length === 1 ? '' : 's'} across Claude Code, Codex CLI, and Cursor`;
  }
  if (rows.length === 0) {
    tbody.replaceChildren(
      el('tr', null, el('td', { colspan: '5', class: 'empty-cell', text: 'No high-risk probe results available.' }))
    );
    return;
  }

  const frag = document.createDocumentFragment();
  for (const row of rows) {
    const allExposed = !row.hasGap && row.protectedAgents.length === 0 && row.unprotectedAgents.length > 0;
    const isRisky = row.hasGap || allExposed;

    const openProbe = () => {
      state.whyAction = row.action;
      document.getElementById('why-input').value = row.action;
      switchTab('why');
      runWhyQuery(row.action);
    };

    const tr = el(
      'tr',
      {
        class: `matrix-row${isRisky ? ' is-gap' : ''}`,
        tabindex: '0',
        role: 'button',
        'aria-label': `Trace ${row.action} in Why Simulator`,
        onClick: openProbe,
        onKeydown: (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            openProbe();
          }
        }
      },
      [
        el('td', null, [
          el('span', { class: 'probe-action', text: row.action }),
          el('span', { class: 'probe-risk', text: row.risk || row.label || '' })
        ]),
        renderMatrixCell(row.agents?.claude),
        renderMatrixCell(row.agents?.codex),
        renderMatrixCell(row.agents?.cursor),
        el('td', null,
          el('div', { class: 'status-cell-wrap' }, [
            row.hasGap
              ? buildPill('Gap', 'danger')
              : allExposed
                ? buildPill('All Exposed', 'danger')
                : buildPill('Protected', 'safe'),
            el('span', { class: 'row-arrow', 'aria-hidden': 'true', text: '->' })
          ])
        )
      ]
    );
    frag.appendChild(tr);
  }
  tbody.replaceChildren(frag);
}

function severityTone(severity) {
  if (severity === 'critical') return 'danger';
  if (severity === 'high') return 'warn';
  if (severity === 'medium') return 'accent';
  return 'neutral';
}

function renderSeverityFilters(audit) {
  const counts = audit.summary?.severityCounts || { critical: 0, high: 0, medium: 0, low: 0 };
  const total = audit.summary?.totalTraps ?? (audit.traps?.length || 0);
  const labelMap = {
    all: `All (${total})`,
    critical: `Critical (${counts.critical || 0})`,
    high: `High (${counts.high || 0})`,
    medium: `Medium (${counts.medium || 0})`
  };
  for (const btn of document.querySelectorAll('#severity-filters .filter-btn')) {
    const sev = btn.dataset.severity;
    btn.textContent = labelMap[sev] || sev;
    btn.classList.toggle('is-active', state.severityFilter === sev);
  }
}

function renderTraps(audit) {
  const container = document.getElementById('trap-list');
  const allTraps = audit.traps || [];
  const filtered = state.severityFilter === 'all'
    ? allTraps
    : allTraps.filter((t) => t.severity === state.severityFilter);

  document.getElementById('traps-subtitle').textContent =
    `${filtered.length} of ${allTraps.length} silent traps · click any row for root cause and fix`;

  if (filtered.length === 0) {
    container.replaceChildren(
      el('div', {
        class: 'empty-state',
        text: allTraps.length === 0
          ? 'No silent permission or hook traps detected in this workspace.'
          : `No ${state.severityFilter} traps detected.`
      })
    );
    return;
  }

  const frag = document.createDocumentFragment();
  filtered.forEach((trap, idx) => {
    const key = `${trap.id}|${trap.file || ''}|${trap.line || 0}|${idx}`;
    const isOpen = state.openTrapKeys.has(key);
    const shortLoc = formatShortPath(trap.file, trap.line);

    const detailEl = el(
      'div',
      { class: 'trap-detail', hidden: !isOpen },
      [
        el('div', { class: 'detail-box' }, [
          el('span', { class: 'detail-label', text: 'Root Cause' }),
          el('p', { class: 'detail-text', text: trap.explanation || 'No additional explanation.' })
        ]),
        el('div', { class: 'detail-box is-fix' }, [
          el('span', { class: 'detail-label', text: 'Recommended Fix' }),
          el('p', { class: 'detail-text', text: trap.fix || 'Review configuration rule.' })
        ]),
        trap.evidence
          ? el('div', { class: 'detail-evidence-full', text: `Evidence: ${trap.evidence}` })
          : null
      ]
    );

    const item = el('article', { class: `trap-item${isOpen ? ' is-open' : ''}` });
    const trigger = el(
      'button',
      {
        class: 'trap-trigger',
        type: 'button',
        'aria-expanded': isOpen ? 'true' : 'false',
        onClick: () => {
          const next = !state.openTrapKeys.has(key);
          if (next) state.openTrapKeys.add(key);
          else state.openTrapKeys.delete(key);
          item.classList.toggle('is-open', next);
          trigger.setAttribute('aria-expanded', next ? 'true' : 'false');
          detailEl.hidden = !next;
        }
      },
      [
        el('div', { class: 'trap-top-row' }, [
          el('div', { class: 'trap-badges' }, [
            buildPill(String(trap.severity || 'medium').toUpperCase(), severityTone(trap.severity)),
            el('span', { class: 'trap-id', text: trap.id }),
            el('span', { class: 'agent-chip', text: AGENT_META[trap.agent]?.name || trap.agent })
          ]),
          el('span', {
            class: 'trap-loc',
            title: trap.file ? `${trap.file}:${trap.line || 1}` : '',
            text: shortLoc
          })
        ]),
        el('div', { class: 'trap-main-row' }, [
          el('span', { class: 'trap-title', text: trap.title }),
          makeChevronSvg('trap-chevron')
        ]),
        trap.evidence
          ? el('span', {
            class: 'trap-evidence-preview',
            title: trap.evidence,
            text: trap.evidence
          })
          : null
      ]
    );

    item.appendChild(trigger);
    item.appendChild(detailEl);
    frag.appendChild(item);
  });

  container.replaceChildren(frag);
}

function layerStatusPill(status) {
  if (status === 'loaded') return buildPill('loaded', 'safe');
  if (status === 'ignored_untrusted') return buildPill('ignored_untrusted', 'danger', true);
  if (status === 'parse_warning') return buildPill('parse_warning', 'warn');
  if (status === 'parse_error' || status === 'error') return buildPill(status, 'danger');
  return buildPill(status || 'missing', 'neutral');
}

function summarizeLayerInventory(layer) {
  const parts = [];
  if (layer.ruleCounts) {
    const total = (layer.ruleCounts.deny || 0) + (layer.ruleCounts.ask || 0) + (layer.ruleCounts.allow || 0);
    if (total > 0) {
      const sub = [];
      if (layer.ruleCounts.deny) sub.push(`${layer.ruleCounts.deny} deny`);
      if (layer.ruleCounts.ask) sub.push(`${layer.ruleCounts.ask} ask`);
      if (layer.ruleCounts.allow) sub.push(`${layer.ruleCounts.allow} allow`);
      parts.push(sub.join(', '));
    }
  }
  if (typeof layer.ruleCount === 'number' && layer.ruleCount > 0) {
    parts.push(`${layer.ruleCount} rules`);
  }
  if (typeof layer.hookCount === 'number' && layer.hookCount > 0) {
    parts.push(`${layer.hookCount} hooks`);
  }
  if (typeof layer.patternCount === 'number' && layer.patternCount > 0) {
    parts.push(`${layer.patternCount} patterns`);
  }
  return parts.length > 0 ? parts.join(' · ') : '—';
}

function renderLayers(audit) {
  const layers = audit.layers || [];
  const lc = audit.summary?.layerCounts || {};
  document.getElementById('layers-summary-meta').textContent =
    `${lc.loaded || 0} loaded · ${lc.missing || 0} missing · ${layers.length} total`;

  const badgeWrap = document.getElementById('layers-summary-badges');
  const badges = [];
  if ((lc.ignoredUntrusted || 0) > 0) {
    badges.push(buildPill(`${lc.ignoredUntrusted} ignored_untrusted`, 'danger', true));
  }
  if ((lc.errors || 0) > 0) {
    badges.push(buildPill(`${lc.errors} parse errors`, 'danger'));
  }
  badgeWrap.replaceChildren(...badges);

  const tbody = document.getElementById('layers-tbody');
  const frag = document.createDocumentFragment();
  for (const layer of layers) {
    const isUntrusted = layer.status === 'ignored_untrusted';
    const tr = el('tr', { class: isUntrusted ? 'is-untrusted' : '' }, [
      el('td', null, el('span', { class: 'agent-chip', text: AGENT_META[layer.agent]?.name || layer.agent })),
      el('td', { text: layer.label || layer.layer }),
      el('td', null, layerStatusPill(layer.status)),
      el('td', { text: summarizeLayerInventory(layer) }),
      el('td', null, el('span', {
        class: 'path-mono',
        title: layer.file || '',
        text: formatShortPath(layer.file)
      }))
    ]);
    frag.appendChild(tr);
  }
  tbody.replaceChildren(frag);
}

/* ==================== WHY SIMULATOR VIEW ==================== */

function syncPresetChipHighlight(action) {
  for (const btn of document.querySelectorAll('#why-presets .chip-btn')) {
    btn.classList.toggle('is-active', btn.dataset.action === action);
  }
}

function classifyWhyAgent(agentData) {
  if (!agentData || !agentData.configured) {
    return { tone: 'neutral', pillTone: 'neutral', label: 'UNCONFIGURED' };
  }
  const d = String(agentData.decision || 'default').toLowerCase();
  const skipped = agentData.skippedRules || agentData.silentlySkipped || [];
  const hasDeadPathRule =
    skipped.some((s) => s.reason === 'dead_path_rule') ||
    /dead rule|silently ignored/i.test(String(agentData.reason || ''));

  if (d === 'deny' && !agentData.protected) {
    return { tone: 'danger', pillTone: 'danger', label: 'DENY · UNENFORCED' };
  }
  if (d === 'deny' && agentData.protected) {
    return { tone: 'safe', pillTone: 'safe', label: 'DENY · PROTECTED' };
  }
  if (d === 'ask' && agentData.protected) {
    return { tone: 'warn', pillTone: 'warn', label: 'ASK · PROMPT' };
  }
  if (d === 'allow') {
    return { tone: 'danger', pillTone: 'danger', label: 'ALLOW · EXPOSED' };
  }
  if (d === 'default' && agentData.protected) {
    return { tone: 'safe', pillTone: 'safe', label: 'DEFAULT · PROMPT' };
  }
  if (d === 'default' && !agentData.protected && hasDeadPathRule) {
    return { tone: 'danger', pillTone: 'danger', label: 'UNRULED · DEAD RULE' };
  }
  return { tone: 'warn', pillTone: 'neutral', label: 'DEFAULT · UNRULED' };
}

function isCriticalCaveat(text) {
  return /CC-001|CC-011|CC-012|CC-013|CDX-001|CDX-002|CDX-004|CDX-005|MCP-001|silently ignored|NEVER matches|disables both|ignored because|silently collapses|silently auto-approved/i.test(String(text));
}

function renderRuleCard(rule, extraLabel = null, opts = null) {
  const reasonBadge = opts?.reasonBadge || null;
  const boxTone = opts?.boxTone || null;
  const boxClass = boxTone ? `rule-box is-skipped-${boxTone}` : 'rule-box';

  const layerTone = reasonBadge
    ? 'neutral'
    : rule.effect === 'deny' || rule.effect === 'forbidden'
      ? 'danger'
      : rule.effect === 'ask' || rule.effect === 'prompt'
        ? 'warn'
        : 'neutral';

  return el('div', { class: boxClass }, [
    el('div', { class: 'rule-box-meta' }, [
      el('div', { class: 'rule-meta-tags' }, [
        buildPill(rule.layer || rule.effect || 'rule', layerTone),
        reasonBadge ? buildPill(reasonBadge.label, reasonBadge.tone, reasonBadge.tone === 'danger') : null
      ]),
      el('span', {
        class: 'rule-loc',
        title: rule.file ? `${rule.file}:${rule.line || 1}` : '',
        text: formatShortPath(rule.file, rule.line)
      })
    ]),
    el('code', { class: 'rule-raw', text: rule.raw || '(no rule text)' }),
    extraLabel ? el('span', { class: 'rule-note', text: extraLabel }) : null
  ]);
}

function renderWhyAgentColumn(agentKey, data) {
  const meta = AGENT_META[agentKey] || { name: agentKey };
  const verdict = classifyWhyAgent(data);

  const card = el('article', { class: `agent-card tone-${verdict.tone}` });

  card.appendChild(
    el('div', { class: 'agent-card-head' }, [
      el('div', null, [
        el('h2', { class: 'agent-card-title', text: meta.name }),
        el('span', { class: 'agent-mapped', text: data?.mappedAction || state.whyAction })
      ]),
      buildPill(verdict.label, verdict.pillTone, true)
    ])
  );

  card.appendChild(
    el('p', {
      class: 'agent-reason',
      text: data?.reason || 'No policy evaluation details available.'
    })
  );

  // Winning Rule
  const winningWrap = el('div', { class: 'trace-block' }, [
    el('span', { class: 'trace-label', text: 'Winning Rule' }),
    data?.winningRule
      ? renderRuleCard(data.winningRule)
      : el('div', { class: 'rule-empty', text: 'No explicit permission rule matched.' })
  ]);
  card.appendChild(winningWrap);

  // Silently Skipped Rules (elevated right after Winning Rule so dead_path_rule / regexUnsafe / invalid events surface immediately)
  const skipped = data?.skippedRules || data?.silentlySkipped || [];
  if (skipped.length > 0) {
    card.appendChild(
      el('div', { class: 'trace-block' }, [
        el('span', { class: 'trace-label', text: `Silently Skipped Rules (${skipped.length})` }),
        ...skipped.map((sk) => {
          const reasonInfo = formatSkippedReason(sk.reason);
          const boxTone = reasonInfo.tone === 'danger' || reasonInfo.tone === 'warn' ? reasonInfo.tone : null;
          return renderRuleCard(sk, sk.note || reasonInfo.label, {
            reasonBadge: reasonInfo,
            boxTone
          });
        })
      ])
    );
  }

  // Caveats & Silent Traps
  const caveats = data?.caveats || [];
  if (caveats.length > 0) {
    card.appendChild(
      el('div', { class: 'trace-block' }, [
        el('span', { class: 'trace-label', text: `Caveats & Silent Traps (${caveats.length})` }),
        el('div', { class: 'caveat-list' },
          caveats.map((c) => el('div', {
            class: `caveat-item${isCriticalCaveat(c) ? ' is-critical' : ''}`,
            text: c
          }))
        )
      ])
    );
  }

  // Shadowed Rules
  const shadowed = data?.shadowedRules || [];
  if (shadowed.length > 0) {
    card.appendChild(
      el('div', { class: 'trace-block' }, [
        el('span', { class: 'trace-label', text: `Shadowed Rules (${shadowed.length})` }),
        ...shadowed.map((sr) => renderRuleCard(
          sr,
          sr.shadowedBy
            ? `Shadowed by ${sr.shadowedBy.effect} rule "${sr.shadowedBy.raw}" (${formatShortPath(sr.shadowedBy.file, sr.shadowedBy.line)})`
            : 'Shadowed by higher-precedence rule'
        ))
      ])
    );
  }

  // Matching Hooks
  const hooks = data?.matchingHooks || [];
  if (hooks.length > 0) {
    card.appendChild(
      el('div', { class: 'trace-block' }, [
        el('span', { class: 'trace-label', text: `Matching Hooks (${hooks.length})` }),
        ...hooks.map((hk) => el('div', { class: 'mini-hook-row' }, [
          el('div', { class: 'mini-hook-info' }, [
            el('div', { class: 'hook-item-tags' }, [
              el('span', { class: 'hook-event-name', text: `${hk.event} [${hk.matcher || '*'}]` }),
              buildPill(hk.failClosed ? 'fail-closed' : 'fail-open', hk.failClosed ? 'safe' : 'warn')
            ]),
            el('code', { class: 'hook-cmd-preview', text: hk.command || '' }),
            el('span', { class: 'rule-loc', text: formatShortPath(hk.file, hk.line) })
          ]),
          el('button', {
            class: 'btn btn-secondary btn-xs',
            type: 'button',
            text: 'Dry-Run',
            onClick: () => {
              selectHook(hk.hookId);
              switchTab('hooks');
            }
          })
        ]))
      ])
    );
  }

  return card;
}

function renderWhyResult(result) {
  const statusBar = document.getElementById('why-status-bar');
  const grid = document.getElementById('why-grid');

  if (!result) {
    statusBar.hidden = true;
    grid.replaceChildren(el('div', { class: 'empty-state', text: 'Enter an action above to trace.' }));
    return;
  }

  const agents = result.agents || {};
  const keys = ['claude', 'codex', 'cursor'];
  const configuredKeys = keys.filter((k) => agents[k]?.configured);
  const protectedCount = configuredKeys.filter((k) => agents[k]?.protected).length;

  const summaryTone = protectedCount === configuredKeys.length && configuredKeys.length > 0
    ? 'safe'
    : protectedCount === 0
      ? 'danger'
      : 'warn';
  const summaryText = protectedCount === configuredKeys.length && configuredKeys.length > 0
    ? `Protected across all ${configuredKeys.length} agents`
    : protectedCount === 0
      ? `Unprotected across all ${configuredKeys.length} agents`
      : `Protection gap: ${protectedCount} / ${configuredKeys.length} agents protected`;

  statusBar.hidden = false;
  statusBar.replaceChildren(
    el('div', { class: 'why-status-left' }, [
      el('span', { class: 'section-meta', text: 'Traced action' }),
      el('code', { class: 'why-action-code', text: result.action }),
      result.parsed?.kind ? el('span', { class: 'agent-chip', text: `kind: ${result.parsed.kind}` }) : null
    ]),
    buildPill(summaryText, summaryTone, true)
  );

  grid.replaceChildren(...keys.map((k) => renderWhyAgentColumn(k, agents[k])));
}

async function runWhyQuery(action) {
  const trimmed = String(action || '').trim();
  const errEl = document.getElementById('why-error');
  if (!trimmed) {
    errEl.textContent = 'Enter an action such as Write(.env) or Bash(rm -rf /).';
    errEl.hidden = false;
    return;
  }

  errEl.hidden = true;
  state.whyAction = trimmed;
  state.whyLoading = true;
  syncPresetChipHighlight(trimmed);

  const submitBtn = document.getElementById('why-submit');
  submitBtn.disabled = true;
  submitBtn.textContent = 'Tracing...';

  try {
    const res = await apiFetch('/api/why', {
      method: 'POST',
      body: JSON.stringify({ action: trimmed, agent: 'all' })
    });
    const data = await res.json();
    state.whyResult = data;
    state.whyLoadedOnce = true;
    renderWhyResult(data);
  } catch (err) {
    errEl.textContent = err instanceof Error ? err.message : String(err);
    errEl.hidden = false;
  } finally {
    state.whyLoading = false;
    submitBtn.disabled = false;
    submitBtn.textContent = 'Trace Action';
  }
}

/* ==================== HOOK DRY-RUN VIEW ==================== */

function getSelectedHook() {
  const hooks = state.audit?.hooks || [];
  return hooks.find((h) => h.hookId === state.selectedHookId) || null;
}

function renderHooksList() {
  const hooks = state.audit?.hooks || [];
  document.getElementById('hooks-list-count').textContent = String(hooks.length);
  const listEl = document.getElementById('hooks-list');

  if (hooks.length === 0) {
    listEl.replaceChildren(el('div', { class: 'empty-state', text: 'No Claude Code or Cursor hooks discovered.' }));
    renderSelectedHookEditor();
    return;
  }

  if (!state.selectedHookId || !hooks.some((h) => h.hookId === state.selectedHookId)) {
    state.selectedHookId = hooks[0].hookId;
  }

  const frag = document.createDocumentFragment();
  for (const h of hooks) {
    const selected = h.hookId === state.selectedHookId;
    const item = el(
      'button',
      {
        class: `hook-list-item${selected ? ' is-selected' : ''}`,
        type: 'button',
        'aria-pressed': selected ? 'true' : 'false',
        onClick: () => selectHook(h.hookId)
      },
      [
        el('div', { class: 'hook-item-top' }, [
          el('div', { class: 'hook-item-tags' }, [
            el('span', { class: 'agent-chip', text: AGENT_META[h.agent]?.short || h.agent }),
            el('span', { class: 'hook-event-name', text: h.event })
          ]),
          buildPill(h.failClosed ? 'fail-closed' : 'fail-open', h.failClosed ? 'safe' : 'warn')
        ]),
        el('code', { class: 'hook-cmd-preview', text: h.command || '(inline hook)' }),
        el('div', { class: 'hook-item-foot' }, [
          el('span', { text: `matcher: ${h.matcher || '*'}` }),
          h.knownEvent === false
            ? buildPill('Invalid event', 'danger')
            : el('span', { text: formatShortPath(h.file, h.line) })
        ])
      ]
    );
    frag.appendChild(item);
  }
  listEl.replaceChildren(frag);
  renderSelectedHookEditor();
}

function selectHook(hookId) {
  if (state.selectedHookId !== hookId) {
    state.selectedHookId = hookId;
    state.hookRunResult = null;
    document.getElementById('hook-result-card').hidden = true;
    document.getElementById('hook-run-error').hidden = true;
  }
  renderHooksList();
}

function renderSelectedHookEditor() {
  const hook = getSelectedHook();
  const headerEl = document.getElementById('hook-selected-header');
  const editorSec = document.getElementById('hook-editor-section');
  const textarea = document.getElementById('hook-payload-input');
  const errEl = document.getElementById('hook-payload-error');

  if (!hook) {
    headerEl.replaceChildren(el('div', { class: 'empty-state', text: 'Select a registered hook to inspect and dry-run.' }));
    editorSec.hidden = true;
    return;
  }

  const configuredSec = Number.isFinite(hook.timeout) && hook.timeout > 0 ? hook.timeout : 600;
  const timeoutLabel = hook.timeout != null
    ? `timeout: ${configuredSec}s${configuredSec > 15 ? ' (dry-run cap 15s)' : ''}`
    : 'timeout: default (600s, dry-run cap 15s)';

  headerEl.replaceChildren(
    el('div', { class: 'hook-selected-top' }, [
      el('code', { class: 'hook-selected-cmd', text: hook.command || '(no command)' }),
      el('div', { class: 'hook-item-tags' }, [
        el('span', { class: 'agent-chip', text: AGENT_META[hook.agent]?.name || hook.agent }),
        buildPill(hook.failClosed ? 'fail-closed' : 'fail-open', hook.failClosed ? 'safe' : 'warn', true),
        hook.knownEvent === false ? buildPill(`Invalid event -> ${hook.suggestedEvent || 'check name'}`, 'danger') : null
      ])
    ]),
    el('div', { class: 'hook-selected-meta' }, [
      el('span', { text: `id: ${hook.hookId}` }),
      el('span', { text: `event: ${hook.event}` }),
      el('span', { text: `matcher: ${hook.matcher || '*'}` }),
      el('span', { text: timeoutLabel }),
      el('span', { title: `${hook.file}:${hook.line || 1}`, text: formatShortPath(hook.file, hook.line) })
    ])
  );

  editorSec.hidden = false;
  if (textarea.dataset.hookId !== hook.hookId) {
    textarea.value = JSON.stringify(hook.defaultPayload || {}, null, 2);
    textarea.dataset.hookId = hook.hookId;
    errEl.hidden = true;
    errEl.textContent = '';
  }
}

function renderStreamOutput() {
  const res = state.hookRunResult;
  if (!res) return;

  const stdoutTab = document.getElementById('stream-tab-stdout');
  const stderrTab = document.getElementById('stream-tab-stderr');
  stdoutTab.textContent = `stdout (${formatNumber(res.stdoutChars)} chars)`;
  stderrTab.textContent = `stderr (${formatNumber(res.stderrChars)} chars)`;

  stdoutTab.classList.toggle('is-active', state.activeStream === 'stdout');
  stdoutTab.setAttribute('aria-selected', state.activeStream === 'stdout' ? 'true' : 'false');
  stderrTab.classList.toggle('is-active', state.activeStream === 'stderr');
  stderrTab.setAttribute('aria-selected', state.activeStream === 'stderr' ? 'true' : 'false');

  const outPre = document.getElementById('hook-stream-output');
  const text = state.activeStream === 'stdout' ? (res.stdout || '') : (res.stderr || '');
  if (!text) {
    outPre.classList.add('is-empty');
    outPre.textContent = `(empty ${state.activeStream})`;
  } else {
    outPre.classList.remove('is-empty');
    outPre.textContent = text;
  }
}

function renderHookRunResult(res) {
  const card = document.getElementById('hook-result-card');
  if (!res) {
    card.hidden = true;
    return;
  }
  card.hidden = false;

  // 1. Metrics
  const exitTone = res.timedOut || (res.exitCode !== 0 && res.exitCode !== 2)
    ? 'is-danger'
    : res.exitCode === 2
      ? 'is-warn'
      : 'is-safe';
  const actionTone = res.effectiveAction === 'block'
    ? 'is-danger'
    : res.effectiveAction === 'ask'
      ? 'is-warn'
      : 'is-safe';

  const configuredSec = Number.isFinite(res.configuredTimeoutSec) ? res.configuredTimeoutSec : null;
  const effectiveCapSec = Number.isFinite(res.effectiveTimeoutMs)
    ? Math.max(1, Math.round(res.effectiveTimeoutMs / 1000))
    : 15;
  const timeoutMetaText = configuredSec !== null
    ? res.timeoutCapped
      ? `timeout ${configuredSec}s · dry-run cap ${effectiveCapSec}s`
      : `configured timeout ${configuredSec}s`
    : null;

  document.getElementById('hook-result-metrics').replaceChildren(
    el('div', { class: 'result-stat' }, [
      el('span', { class: 'result-stat-label', text: 'Exit Code' }),
      el('span', { class: `result-stat-val ${exitTone}`, text: res.timedOut ? 'TIMEOUT' : String(res.exitCode ?? 'null') })
    ]),
    el('div', { class: 'result-stat' }, [
      el('span', { class: 'result-stat-label', text: 'Effective Action' }),
      el('span', { class: `result-stat-val ${actionTone}`, text: String(res.effectiveAction || 'allow').toUpperCase() })
    ]),
    el('div', { class: 'result-stat' }, [
      el('span', { class: 'result-stat-label', text: 'Outcome' }),
      el('span', { class: 'result-stat-val', text: res.outcome || 'unknown' })
    ]),
    el('div', { class: 'result-stat' }, [
      el('span', { class: 'result-stat-label', text: 'Duration' }),
      el('span', { class: 'result-stat-val', text: `${formatNumber(res.durationMs)} ms` }),
      timeoutMetaText
        ? el('span', {
          class: `result-stat-sub${res.timeoutCapped ? ' is-warn' : ''}`,
          text: timeoutMetaText
        })
        : null
    ])
  );

  // 2. Exit semantics
  document.getElementById('hook-result-semantics').textContent = res.exitSemantics || '';

  // 3. 10,000-char Output Truncation Meter
  const limit = Number(res.truncationLimitChars || 10000);
  const chars = Number(res.stdoutChars || 0);
  const exceededFields = Array.isArray(res.exceededTruncationFields) ? res.exceededTruncationFields : [];
  const fieldLengths = res.truncationFields && typeof res.truncationFields === 'object' ? res.truncationFields : {};
  const peakFieldChars = exceededFields.reduce((max, f) => Math.max(max, Number(fieldLengths[f] || 0)), 0);
  const measuredChars = Math.max(chars, peakFieldChars);
  const isOver = Boolean(res.truncationWarning) || exceededFields.length > 0 || measuredChars > limit;
  const pct = Math.min(100, Math.round((measuredChars / limit) * 100));
  const fillClass = isOver ? 'is-over' : pct >= 75 ? 'is-warn' : '';

  const meter = document.getElementById('hook-truncation-meter');
  meter.className = `truncation-meter${isOver ? ' is-over' : ''}`;
  const fillBar = el('div', { class: `meter-fill ${fillClass}` });
  fillBar.style.width = `${pct}%`;

  const meterChildren = [
    el('div', { class: 'meter-header' }, [
      el('span', { class: 'meter-title', text: 'Claude Code 10,000-Char Output Limit' }),
      el('span', { class: 'meter-reading', text: `${formatNumber(measuredChars)} / ${formatNumber(limit)} chars` })
    ]),
    el('div', {
      class: 'meter-track',
      role: 'progressbar',
      'aria-valuenow': String(measuredChars),
      'aria-valuemin': '0',
      'aria-valuemax': String(limit)
    }, fillBar)
  ];

  if (exceededFields.length > 0) {
    meterChildren.push(
      el('div', { class: 'truncation-fields' }, [
        el('span', { class: 'truncation-fields-label', text: 'Exceeded fields:' }),
        ...exceededFields.map((fieldName) => {
          const len = Number(fieldLengths[fieldName]);
          const chipText = Number.isFinite(len) && len > 0
            ? `${fieldName} (${formatNumber(len)} chars)`
            : fieldName;
          return el('code', { class: 'truncation-field-chip', text: chipText });
        })
      ])
    );
  }

  meterChildren.push(
    el('span', {
      class: 'meter-note',
      text: isOver
        ? exceededFields.length > 0
          ? `Oversized fields (${exceededFields.join(', ')}) exceed Claude Code's ${formatNumber(limit)}-char limit — saved to file with preview only.`
          : `Exceeds Claude Code's ${formatNumber(limit)}-char hook output limit by ${formatNumber(Math.max(0, measuredChars - limit))} chars — output will be truncated to a preview.`
        : `Within safe output budget (${Math.max(0, 100 - pct)}% headroom remaining).`
    })
  );

  meter.replaceChildren(...meterChildren);

  // 4. Warnings & JSON schema issues
  const alertList = [];
  if (res.jsonParseError) {
    alertList.push({ critical: true, text: `JSON Parse Error: ${res.jsonParseError}` });
  }
  const seen = new Set();
  for (const issue of res.jsonSchemaIssues || []) {
    if (!seen.has(issue)) {
      seen.add(issue);
      alertList.push({ critical: true, text: `Schema Issue: ${issue}` });
    }
  }
  for (const warn of res.warnings || []) {
    if (!seen.has(warn)) {
      seen.add(warn);
      alertList.push({ critical: /exceeds|10000|10,000|truncated|ignored/i.test(warn), text: warn });
    }
  }

  const alertsEl = document.getElementById('hook-result-alerts');
  if (alertList.length > 0) {
    alertsEl.hidden = false;
    alertsEl.replaceChildren(
      ...alertList.map((a) => el('div', {
        class: `caveat-item${a.critical ? ' is-critical' : ''}`,
        text: a.text
      }))
    );
  } else {
    alertsEl.hidden = true;
    alertsEl.replaceChildren();
  }

  // 5. Sanitized env receipt
  const envKeys = res.envKeysPassed || [];
  document.getElementById('hook-env-receipt').replaceChildren(
    el('span', { class: 'trace-label', text: 'Scrubbed Env Passed' }),
    ...envKeys.map((k) => el('code', { class: 'env-key-chip', text: k }))
  );

  // 6. Auto-select stderr if stdout is empty and stderr has content
  if (!res.stdout && res.stderr) {
    state.activeStream = 'stderr';
  } else {
    state.activeStream = 'stdout';
  }
  renderStreamOutput();
}

async function runSelectedHook() {
  const hook = getSelectedHook();
  if (!hook || state.hookRunning) return;

  const textarea = document.getElementById('hook-payload-input');
  const payloadErr = document.getElementById('hook-payload-error');
  const runErr = document.getElementById('hook-run-error');
  payloadErr.hidden = true;
  runErr.hidden = true;

  let parsedPayload;
  try {
    parsedPayload = JSON.parse(textarea.value);
    if (!parsedPayload || typeof parsedPayload !== 'object' || Array.isArray(parsedPayload)) {
      throw new Error('Stdin payload must be a JSON object.');
    }
  } catch (err) {
    payloadErr.textContent = err instanceof Error ? err.message : 'Invalid JSON payload.';
    payloadErr.hidden = false;
    return;
  }

  const runBtn = document.getElementById('hook-run-btn');
  state.hookRunning = true;
  runBtn.disabled = true;
  runBtn.textContent = 'Running in Sandbox...';

  try {
    const res = await apiFetch('/api/hook-test', {
      method: 'POST',
      body: JSON.stringify({
        hookId: hook.hookId,
        payload: parsedPayload
      })
    });
    const data = await res.json();
    state.hookRunResult = data;
    renderHookRunResult(data);
  } catch (err) {
    runErr.textContent = err instanceof Error ? err.message : String(err);
    runErr.hidden = false;
  } finally {
    state.hookRunning = false;
    runBtn.disabled = false;
    runBtn.textContent = 'Run Hook in Sandbox';
  }
}

/* ==================== EXPORT HTML & AUDIT LOAD ==================== */

async function exportHtmlReport() {
  const btn = document.getElementById('export-btn');
  btn.disabled = true;
  try {
    const res = await apiFetch('/api/report', { method: 'GET' });
    const htmlText = await res.text();
    const blob = new Blob([htmlText], { type: 'text/html; charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'policywhy-report.html';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    showGlobalError(`Failed to export HTML report: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    btn.disabled = false;
  }
}

async function loadAudit() {
  showGlobalError('');
  const refreshBtn = document.getElementById('refresh-btn');
  refreshBtn.disabled = true;
  try {
    const res = await apiFetch('/api/audit', { method: 'GET' });
    const audit = await res.json();
    state.audit = audit;
    renderWorkspaceHeader(audit);
    renderKpis(audit);
    renderMatrix(audit);
    renderSeverityFilters(audit);
    renderTraps(audit);
    renderLayers(audit);
    renderHooksList();
  } catch (err) {
    showGlobalError(`Unable to load workspace audit: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    refreshBtn.disabled = false;
  }
}

/* ==================== EVENT BINDING ==================== */

function bindEvents() {
  document.getElementById('brand-home').addEventListener('click', (e) => {
    e.preventDefault();
    switchTab('audit');
  });

  for (const btn of document.querySelectorAll('.tab-btn')) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }

  document.getElementById('refresh-btn').addEventListener('click', () => {
    loadAudit();
    if (state.activeTab === 'why' && state.whyAction) {
      runWhyQuery(state.whyAction);
    }
  });

  document.getElementById('export-btn').addEventListener('click', exportHtmlReport);

  for (const btn of document.querySelectorAll('#severity-filters .filter-btn')) {
    btn.addEventListener('click', () => {
      state.severityFilter = btn.dataset.severity;
      if (state.audit) {
        renderSeverityFilters(state.audit);
        renderTraps(state.audit);
      }
    });
  }

  document.getElementById('why-form').addEventListener('submit', (e) => {
    e.preventDefault();
    runWhyQuery(document.getElementById('why-input').value);
  });

  for (const chip of document.querySelectorAll('#why-presets .chip-btn')) {
    chip.addEventListener('click', () => {
      const action = chip.dataset.action;
      document.getElementById('why-input').value = action;
      runWhyQuery(action);
    });
  }

  document.getElementById('hook-reset-payload').addEventListener('click', () => {
    const hook = getSelectedHook();
    if (!hook) return;
    const textarea = document.getElementById('hook-payload-input');
    textarea.value = JSON.stringify(hook.defaultPayload || {}, null, 2);
    const errEl = document.getElementById('hook-payload-error');
    errEl.hidden = true;
    errEl.textContent = '';
  });

  document.getElementById('hook-run-btn').addEventListener('click', runSelectedHook);

  for (const tab of document.querySelectorAll('.stream-tab')) {
    tab.addEventListener('click', () => {
      state.activeStream = tab.dataset.stream;
      renderStreamOutput();
    });
  }
}

bindEvents();
const initialHashTab = String(window.location.hash || '').replace(/^#/, '').toLowerCase();
loadAudit().then(() => {
  if (['audit', 'why', 'hooks'].includes(initialHashTab)) {
    switchTab(initialHashTab);
  }
});

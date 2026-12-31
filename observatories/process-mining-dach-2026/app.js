// SPDX-License-Identifier: MIT
// Zero-dependency interactive client for PM-DACH-2026 Observatory.
// Uses safe DOM construction (createElement + textContent; zero innerHTML).

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined) continue;
    if (key === 'className') {
      node.className = value;
    } else if (key === 'dataset') {
      for (const [dk, dv] of Object.entries(value)) {
        node.dataset[dk] = dv;
      }
    } else if (key.startsWith('aria-') || key === 'role' || key === 'scope' || key === 'href' || key === 'target' || key === 'rel' || key === 'type' || key === 'style') {
      node.setAttribute(key, String(value));
    } else {
      node[key] = value;
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function formatHostname(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return url;
  }
}

function tierBadgeClass(tier) {
  if (tier === 'Academic') return 'badge badge-academic';
  if (tier === 'Independent') return 'badge badge-independent';
  if (tier === 'Vendor') return 'badge badge-coi';
  return 'badge badge-neutral';
}

function makeBadge(text, className) {
  return el('span', { className }, text);
}

function makeExternalLink(url, label) {
  let isSafeHttps = false;
  try {
    isSafeHttps = new URL(url).protocol === 'https:';
  } catch {
    isSafeHttps = false;
  }
  if (!isSafeHttps) {
    return el('span', { className: 'finding-id' }, label ?? String(url));
  }
  return el('a', {
    href: url,
    target: '_blank',
    rel: 'noopener noreferrer',
  }, label ?? formatHostname(url));
}

function safeStorageGet(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeStorageSet(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore storage quota/SecurityError in sandboxed or strict privacy contexts.
  }
}

function initThemeToggle() {
  const root = document.documentElement;
  const button = document.getElementById('theme-toggle');
  if (!button) return;

  const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  const saved = safeStorageGet('pm-dach-theme');
  let theme = saved || (prefersDark ? 'dark' : 'light');

  function applyTheme(next) {
    theme = next;
    root.setAttribute('data-theme', next);
    button.setAttribute('aria-pressed', String(next === 'dark'));
    button.textContent = next === 'dark' ? 'Light theme' : 'Dark theme';
  }

  applyTheme(theme);
  button.addEventListener('click', () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    safeStorageSet('pm-dach-theme', next);
    applyTheme(next);
  });
}

function renderKpis(data) {
  const grid = document.getElementById('kpi-grid');
  grid.replaceChildren();

  const totalFindings = data.dach_findings.length;
  const coiFreeCount = data.dach_findings.filter((f) => f.coi_flag === false).length;
  const coiFlaggedCount = data.dach_findings.filter((f) => f.coi_flag === true).length;
  const nullGapsCount = data.explicit_gaps.length;

  const cards = [
    {
      label: 'DACH Structural Findings',
      value: `${totalFindings} (C01–C11)`,
      note: `${coiFreeCount} COI-free (Academic/Primary Law/Independent) · ${coiFlaggedCount} Vendor/COI-flagged`,
    },
    {
      label: 'Global Benchmark Matrix',
      value: '4 Axes × 4 Regions',
      note: 'DACH vs. USA vs. China vs. Rest of Europe — strictly comparable axes only',
    },
    {
      label: 'Explicit NULL Data Gaps',
      value: `${nullGapsCount} (N01–N04)`,
      note: 'Unverified / paywalled metrics kept strictly NULL — zero fabricated bars',
    },
    {
      label: 'DSAG ERP Proxy Cohorts',
      value: 'n=243 | n=198',
      note: '2025 (SAP joint bias) & 2026 (independent) strictly separated — ERP proxy only',
    },
  ];

  for (const c of cards) {
    grid.appendChild(
      el('article', { className: 'kpi-card' }, [
        el('div', { className: 'kpi-label' }, c.label),
        el('div', { className: 'kpi-value' }, c.value),
        el('p', { className: 'kpi-note' }, c.note),
      ]),
    );
  }
}

function renderDachExplorer(data) {
  const axisSelect = document.getElementById('filter-axis');
  const tierSelect = document.getElementById('filter-tier');
  const coiSelect = document.getElementById('filter-coi');
  const searchInput = document.getElementById('filter-search');
  const resetBtn = document.getElementById('filter-reset');
  const listEl = document.getElementById('dach-findings-list');
  const countEl = document.getElementById('dach-count');

  const axes = [...new Set(data.dach_findings.map((f) => f.axis))];
  for (const axis of axes) {
    axisSelect.appendChild(el('option', { value: axis }, axis));
  }

  function render() {
    const axisVal = axisSelect.value;
    const tierVal = tierSelect.value;
    const coiVal = coiSelect.value;
    const query = searchInput.value.trim().toLowerCase();

    const filtered = data.dach_findings.filter((item) => {
      if (axisVal !== 'ALL' && item.axis !== axisVal) return false;
      if (tierVal !== 'ALL' && item.source_tier !== tierVal) return false;
      if (coiVal !== 'ALL' && String(item.coi_flag) !== coiVal) return false;
      if (query) {
        const hay = `${item.id} ${item.axis} ${item.title} ${item.metric_definition} ${item.region}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    countEl.textContent = `Showing ${filtered.length} of ${data.dach_findings.length} findings`;
    listEl.replaceChildren();

    if (filtered.length === 0) {
      listEl.appendChild(
        el('p', { className: 'alert' }, 'No findings match the active filter combination.'),
      );
      return;
    }

    for (const item of filtered) {
      const accentClass = item.coi_flag
        ? 'has-coi'
        : item.source_tier === 'Academic'
          ? 'is-academic'
          : 'is-independent';

      const badges = [
        makeBadge(item.source_tier, tierBadgeClass(item.source_tier)),
        item.coi_flag
          ? makeBadge('Vendor / COI: true', 'badge badge-coi')
          : makeBadge('COI: false', 'badge badge-independent'),
        makeBadge(`Level ${item.level}`, 'badge badge-neutral'),
      ];

      const metaParts = [
        `Axis: ${item.axis}`,
        `Region: ${item.region}`,
        `Year: ${item.year}`,
      ];
      if (item.sample_size !== null) {
        metaParts.push(`Sample: n=${item.sample_size.toLocaleString('en-US')}`);
      }

      const cardChildren = [
        el('div', { className: 'finding-top' }, [
          el('span', { className: 'finding-id' }, item.id),
          el('div', { className: 'pill-row' }, badges),
        ]),
        el('h3', { className: 'finding-title' }, item.title),
        el('p', { className: 'finding-body' }, item.metric_definition),
        el('div', { className: 'finding-meta' }, metaParts.map((m) => el('span', {}, m))),
      ];

      if (item.coi_note) {
        cardChildren.push(
          el('p', { className: 'finding-meta' }, [
            el('strong', {}, 'COI / Bias Note: '),
            item.coi_note,
          ]),
        );
      }

      cardChildren.push(
        el(
          'div',
          { className: 'finding-links' },
          item.urls.map((u) => makeExternalLink(u)),
        ),
      );

      listEl.appendChild(el('article', { className: `finding-card ${accentClass}` }, cardChildren));
    }
  }

  axisSelect.addEventListener('change', render);
  tierSelect.addEventListener('change', render);
  coiSelect.addEventListener('change', render);
  searchInput.addEventListener('input', render);
  resetBtn.addEventListener('click', () => {
    axisSelect.value = 'ALL';
    tierSelect.value = 'ALL';
    coiSelect.value = 'ALL';
    searchInput.value = '';
    render();
  });

  render();
}

function renderDsagProxy(data) {
  const warningEl = document.getElementById('dsag-warning');
  const container = document.getElementById('dsag-cohorts');
  warningEl.replaceChildren(
    el('strong', {}, 'Methodological Guardrail (@DataScientist & @BILead): '),
    data.dsag_erp_proxy.methodology_warning,
  );
  container.replaceChildren();

  for (const cohort of data.dsag_erp_proxy.cohorts) {
    const cardClass = cohort.coi_flag ? 'cohort-card cohort-coi' : 'cohort-card cohort-independent';
    const badges = [
      makeBadge(`n=${cohort.sample_size}`, 'badge badge-neutral'),
      cohort.coi_flag
        ? makeBadge('COI / SAP Bias: true', 'badge badge-coi')
        : makeBadge('Independent · COI: false', 'badge badge-independent'),
    ];

    const bars = cohort.metrics.map((m) => {
      const barClass =
        m.category === 'intent'
          ? 'bar-fill bar-intent'
          : m.category === 'readiness'
            ? 'bar-fill bar-readiness'
            : 'bar-fill bar-usage';
      return el('div', { className: 'bar-row' }, [
        el('div', { className: 'bar-row-head' }, [
          el('span', {}, m.label),
          el('strong', {}, m.display),
        ]),
        el('div', { className: 'bar-track', role: 'img', 'aria-label': `${m.label}: ${m.display}` }, [
          el('div', { className: barClass, style: `width: ${Math.min(100, Math.max(0, m.value_pct))}%` }),
        ]),
      ]);
    });

    container.appendChild(
      el('article', { className: cardClass }, [
        el('div', { className: 'cohort-header' }, [
          el('div', {}, [
            el('h3', {}, `${cohort.label} (${cohort.finding_ref})`),
            el('p', { className: 'cohort-sub' }, cohort.distribution),
          ]),
          el('div', { className: 'pill-row' }, badges),
        ]),
        el('div', { className: 'bar-list' }, bars),
        el('div', { className: 'finding-links' }, [
          makeExternalLink(cohort.url, 'dsag.de (official source)'),
          el('span', { className: 'finding-id' }, 'Direct Process Mining adoption % = NULL'),
        ]),
      ]),
    );
  }
}

function renderBenchmarkMatrix(data) {
  const tbody = document.getElementById('benchmark-tbody');
  const controls = document.getElementById('region-focus-controls');
  const regions = ['DACH', 'USA', 'China', 'RoE'];
  tbody.replaceChildren();

  for (const row of data.global_benchmarks) {
    const tr = el('tr', {}, [
      el('th', { scope: 'row' }, row.axis),
    ]);

    for (const reg of regions) {
      const cell = row.regions[reg];
      const tdAttrs = { dataset: { regionCol: reg } };
      if (cell.is_null) tdAttrs.className = 'cell-null';

      const badges = [];
      if (cell.is_null) {
        badges.push(makeBadge('NULL — Unverified', 'badge badge-null'));
      } else {
        badges.push(makeBadge(cell.source_tier, tierBadgeClass(cell.source_tier)));
        badges.push(
          cell.coi_flag
            ? makeBadge('Vendor / COI: true', 'badge badge-coi')
            : makeBadge('COI: false', 'badge badge-independent'),
        );
        if (cell.level) badges.push(makeBadge(cell.level, 'badge badge-neutral'));
      }
      if (Array.isArray(cell.partial_null_metrics)) {
        badges.push(makeBadge('Sub-metrics: NULL', 'badge badge-null'));
      }

      const cellNodes = [
        el('div', {}, cell.summary),
        el('div', { className: 'cell-badges' }, badges),
      ];
      if (Array.isArray(cell.urls) && cell.urls.length > 0) {
        cellNodes.push(
          el(
            'div',
            { className: 'finding-links' },
            cell.urls.map((u) => makeExternalLink(u)),
          ),
        );
      }

      tr.appendChild(el('td', tdAttrs, cellNodes));
    }

    tbody.appendChild(tr);
  }

  controls.addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-region]');
    if (!btn) return;
    const selected = btn.dataset.region;

    for (const b of controls.querySelectorAll('button[data-region]')) {
      b.classList.toggle('is-active', b === btn);
    }

    const table = document.getElementById('benchmark-table');
    for (const cell of table.querySelectorAll('[data-region-col]')) {
      const col = cell.dataset.regionCol;
      cell.classList.toggle('is-dimmed', selected !== 'ALL' && col !== selected);
      cell.classList.toggle('is-highlighted', selected !== 'ALL' && col === selected);
    }
  });
}

function renderExplicitGaps(data) {
  const tbody = document.getElementById('gaps-tbody');
  tbody.replaceChildren();

  for (const gap of data.explicit_gaps) {
    tbody.appendChild(
      el('tr', {}, [
        el('th', { scope: 'row' }, el('code', {}, gap.id)),
        el('td', {}, gap.metric_definition),
        el('td', {}, gap.region),
        el('td', {}, gap.year),
        el('td', { className: 'cell-null' }, makeBadge('NULL (unverified = pending)', 'badge badge-null')),
        el('td', {}, gap.reason),
      ]),
    );
  }
}

function renderGovernanceAndTraceability(data) {
  const govGrid = document.getElementById('governance-cards');
  govGrid.replaceChildren();

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'COI Transparency Map'),
      el('ul', {}, data.governance.coi_map.map((line) => el('li', {}, line))),
    ]),
  );

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Adversarial LENS Review'),
      el(
        'ul',
        {},
        data.governance.lens_review.map((entry) =>
          el('li', {}, [el('strong', {}, `${entry.role}: `), entry.requirement]),
        ),
      ),
    ]),
  );

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Steelman Editorial Pivot'),
      el('p', { className: 'finding-body' }, data.governance.steelman_pivot),
    ]),
  );

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Pre-Mortem (30–60d Triggers)'),
      el('ul', {}, [
        ...data.governance.premortem_30_60d.tune_triggers.map((t) =>
          el('li', {}, [el('strong', {}, 'TUNE: '), t]),
        ),
        ...data.governance.premortem_30_60d.kill_triggers.map((k) =>
          el('li', {}, [el('strong', {}, 'KILL: '), k]),
        ),
      ]),
    ]),
  );

  const tbody = document.getElementById('traceability-tbody');
  tbody.replaceChildren();

  for (const row of data.traceability) {
    const linkList = [];
    row.urls.forEach((u, idx) => {
      if (idx > 0) linkList.push(' · ');
      linkList.push(makeExternalLink(u));
    });

    tbody.appendChild(
      el('tr', {}, [
        el('td', {}, [
          el('div', {}, [el('strong', {}, row.source_label), ' ', makeBadge(row.level, 'badge badge-neutral')]),
          el('div', { className: 'finding-links' }, linkList),
        ]),
        el('td', {}, row.date),
        el('td', {}, row.version),
        el('td', {}, row.method),
        el('td', {}, row.scope_limits),
      ]),
    );
  }
}

async function boot() {
  initThemeToggle();
  const errBox = document.getElementById('load-error');

  try {
    const response = await fetch('./data/observatory.json', { cache: 'no-store' });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status} while loading ./data/observatory.json`);
    }
    const data = await response.json();

    document.getElementById('obs-title').textContent = data.metadata.title;
    document.getElementById('obs-subtitle').textContent = data.metadata.subtitle;
    document.getElementById('as-of-label').textContent = `As of ${data.metadata.as_of} · ${data.metadata.provenance} · Okabe-Ito WCAG 2.1 AA`;

    renderKpis(data);
    renderDachExplorer(data);
    renderDsagProxy(data);
    renderBenchmarkMatrix(data);
    renderExplicitGaps(data);
    renderGovernanceAndTraceability(data);
  } catch (error) {
    errBox.hidden = false;
    errBox.replaceChildren(
      el('strong', {}, 'Unable to load ./data/observatory.json: '),
      `${error.message}. If opening directly via file://, serve locally with: `,
      el('code', {}, 'python3 -m http.server 8080'),
      ' inside this directory.',
    );
  }
}

boot();

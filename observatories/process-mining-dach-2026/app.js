// SPDX-License-Identifier: MIT
// Zero-dependency interactive client for PM-DACH-2026 Observatory.
// Uses safe DOM & SVG construction (createElement / createElementNS + textContent; zero innerHTML).

const SVG_NS = 'http://www.w3.org/2000/svg';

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
    } else if (
      key.startsWith('aria-') ||
      key === 'role' ||
      key === 'scope' ||
      key === 'href' ||
      key === 'target' ||
      key === 'rel' ||
      key === 'type' ||
      key === 'tabindex'
    ) {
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

function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined) continue;
    node.setAttribute(key, String(value));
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

function initOfflineMonitor() {
  const banner = document.getElementById('offline-banner');
  if (!banner) return;
  const sync = () => {
    banner.hidden = navigator.onLine !== false;
  };
  sync();
  window.addEventListener('online', sync);
  window.addEventListener('offline', sync);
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

function renderKpisAndInsights(data) {
  const grid = document.getElementById('kpi-grid');
  grid.replaceChildren();

  const totalFindings = data.dach_findings.length;
  const coiFreeCount = data.dach_findings.filter((f) => f.coi_flag === false).length;
  const coiFlaggedCount = data.dach_findings.filter((f) => f.coi_flag === true).length;

  const cards = [
    {
      label: 'DACH Evidence Base',
      value: `${totalFindings} Findings`,
      note: `${coiFreeCount} COI-free (Academic/Law/Independent) · ${coiFlaggedCount} Vendor/COI-flagged`,
    },
    {
      label: 'S/4HANA End-2027 Readiness',
      value: '37% (DSAG 2026)',
      note: 'Independent member survey (n=198) — ERP modernization proxy only',
    },
    {
      label: 'AI Needs Process Context',
      value: '89% (COI: true)',
      note: 'Celonis executive survey (n=1,649; 10 countries excl. China)',
    },
    {
      label: 'Explicit NULL Data Gaps',
      value: `${data.explicit_gaps.length} (N01–N04)`,
      note: 'Direct country adoption %, vendor shares & CN sizing kept strictly NULL',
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

  const insightsGrid = document.getElementById('insights-grid');
  insightsGrid.replaceChildren();

  for (const item of data.executive_synthesis) {
    const badges = [
      makeBadge(item.tag, item.coi_flag ? 'badge badge-coi' : 'badge badge-academic'),
      item.coi_flag
        ? makeBadge('Includes Vendor/COI', 'badge badge-coi')
        : makeBadge('COI-Free Synthesis', 'badge badge-independent'),
    ];

    insightsGrid.appendChild(
      el('article', { className: item.coi_flag ? 'insight-card insight-coi' : 'insight-card' }, [
        el('div', { className: 'pill-row' }, badges),
        el('h3', {}, item.title),
        el('p', { className: 'finding-body' }, item.insight),
        el('p', { className: 'insight-implication' }, [
          el('strong', {}, 'Practical takeaway: '),
          item.implication,
        ]),
        el(
          'div',
          { className: 'pill-row' },
          item.evidence_refs.map((ref) => makeBadge(ref, ref.startsWith('N') ? 'badge badge-null' : 'badge badge-neutral')),
        ),
      ]),
    );
  }
}

function renderMaturityConceptMap(data) {
  const host = document.getElementById('concept-map-svg-host');
  const stageBtns = document.getElementById('stage-buttons');
  const inspector = document.getElementById('stage-inspector');
  const stages = data.maturity_stages;
  let activeId = stages[0].id;

  function renderInspector(stage) {
    inspector.className = stage.coi_flag ? 'inspector-card inspector-coi' : 'inspector-card';
    inspector.replaceChildren(
      el('div', { className: 'inspector-head' }, [
        el('div', {}, [
          el('h3', {}, stage.title),
          el('p', { className: 'cohort-sub' }, `Maturity tier: ${stage.maturity_level}`),
        ]),
        el('div', { className: 'pill-row' }, [
          stage.coi_flag
            ? makeBadge('Contains Vendor/COI Evidence', 'badge badge-coi')
            : makeBadge('COI-Free Evidence', 'badge badge-independent'),
          ...stage.evidence_refs.map((r) => makeBadge(r, 'badge badge-neutral')),
        ]),
      ]),
      el('p', { className: 'finding-body' }, stage.summary),
      el('div', { className: 'inspector-cols' }, [
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Tool Combination'),
          el('ul', {}, stage.tools.map((t) => el('li', {}, t))),
        ]),
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Enterprise Challenges'),
          el('ul', {}, stage.challenges.map((c) => el('li', {}, c))),
        ]),
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Mandatory Legal & Governance Gates'),
          el('ul', {}, stage.legal_gates.map((g) => el('li', {}, g))),
        ]),
      ]),
    );
  }

  function renderMap() {
    stageBtns.replaceChildren();
    for (const s of stages) {
      const btn = el(
        'button',
        {
          type: 'button',
          className: s.id === activeId ? 'btn btn-chip is-active' : 'btn btn-chip',
        },
        `${s.step}. ${s.short_label}`,
      );
      btn.addEventListener('click', () => {
        activeId = s.id;
        renderMap();
      });
      stageBtns.appendChild(btn);
    }

    const svg = svgEl('svg', {
      viewBox: '0 0 980 215',
      role: 'img',
      'aria-label': 'Interactive 4-stage Process Mining adoption and maturity concept map in DACH',
    });

    const defs = svgEl('defs', {}, [
      svgEl(
        'marker',
        {
          id: 'pm-arrow',
          viewBox: '0 0 10 10',
          refX: '9',
          refY: '5',
          markerWidth: '7',
          markerHeight: '7',
          orient: 'auto-start-reverse',
        },
        [svgEl('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: 'var(--border-strong)' })],
      ),
    ]);
    svg.appendChild(defs);

    const nodeW = 205;
    const nodeH = 112;
    const gap = 36;
    const startX = 24;
    const yTop = 26;

    // Feedback governance arc from Stage 4 back to Stage 2
    svg.appendChild(
      svgEl('path', {
        d: `M ${startX + 3 * (nodeW + gap) + nodeW / 2} ${yTop + nodeH} C ${startX + 3 * (nodeW + gap)} 198, ${startX + 1 * (nodeW + gap) + 40} 198, ${startX + 1 * (nodeW + gap) + nodeW / 2} ${yTop + nodeH + 4}`,
        fill: 'none',
        stroke: 'var(--oi-purple)',
        'stroke-width': '2',
        'stroke-dasharray': '6 5',
        'marker-end': 'url(#pm-arrow)',
      }),
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: '590',
          y: '204',
          'text-anchor': 'middle',
          fill: 'var(--oi-purple)',
          'font-size': '12',
          'font-weight': '700',
        },
        'Continuous Compliance Loop: EU AI Act Art. 26(7) & Betriebsrat re-audit',
      ),
    );

    stages.forEach((stage, idx) => {
      const x = startX + idx * (nodeW + gap);
      const isSelected = stage.id === activeId;
      const accent = stage.coi_flag
        ? 'var(--oi-coi)'
        : idx === 1
          ? 'var(--oi-independent)'
          : 'var(--oi-academic)';
      const bgFill = isSelected
        ? stage.coi_flag
          ? 'var(--oi-coi-bg)'
          : idx === 1
            ? 'var(--oi-independent-bg)'
            : 'var(--oi-academic-bg)'
        : 'var(--surface-alt)';

      if (idx < stages.length - 1) {
        svg.appendChild(
          svgEl('line', {
            x1: x + nodeW + 2,
            y1: yTop + nodeH / 2,
            x2: x + nodeW + gap - 4,
            y2: yTop + nodeH / 2,
            stroke: 'var(--border-strong)',
            'stroke-width': '2.5',
            'marker-end': 'url(#pm-arrow)',
          }),
        );
      }

      const g = svgEl('g', {
        class: 'concept-node',
        role: 'button',
        tabindex: '0',
        'aria-pressed': String(isSelected),
        'aria-label': `Stage ${stage.step}: ${stage.short_label}`,
      });

      g.appendChild(
        svgEl('rect', {
          x,
          y: yTop,
          width: nodeW,
          height: nodeH,
          rx: '12',
          fill: bgFill,
          stroke: accent,
          'stroke-width': isSelected ? '3.5' : '1.75',
        }),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 14,
            y: yTop + 26,
            fill: accent,
            'font-size': '11.5',
            'font-weight': '800',
          },
          `STAGE ${stage.step} · ${stage.coi_flag ? 'COI MIXED' : 'COI-FREE'}`,
        ),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 14,
            y: yTop + 52,
            fill: 'var(--text)',
            'font-size': '15',
            'font-weight': '800',
          },
          stage.short_label,
        ),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 14,
            y: yTop + 74,
            fill: 'var(--text-muted)',
            'font-size': '11.5',
          },
          stage.maturity_level,
        ),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 14,
            y: yTop + 96,
            fill: 'var(--text-muted)',
            'font-size': '11',
            'font-family': 'var(--font-mono)',
          },
          `Refs: ${stage.evidence_refs.join(', ')}`,
        ),
      );

      const activate = () => {
        activeId = stage.id;
        renderMap();
      };
      g.addEventListener('click', activate);
      g.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          activate();
        }
      });

      svg.appendChild(g);
    });

    host.replaceChildren(svg);
    renderInspector(stages.find((s) => s.id === activeId));
  }

  renderMap();
}

function renderExecutiveAiChart(data) {
  const ai = data.executive_ai_signals;
  document.getElementById('chart-ai-sub').textContent = ai.source_label;
  const caveatEl = document.getElementById('chart-ai-caveat');
  caveatEl.replaceChildren(
    el('strong', {}, 'Methodological Caveat: '),
    ai.caveat,
    ' ',
    makeExternalLink(ai.url, 'celonis.com'),
  );

  const host = document.getElementById('chart-ai-svg');
  const svg = svgEl('svg', {
    viewBox: '0 0 540 210',
    role: 'img',
    'aria-label': 'Executive AI and departmental silo survey signals (Celonis n=1649, COI flagged)',
  });

  // Grid lines 0%, 25%, 50%, 75%, 100%
  const left = 18;
  const right = 492;
  const span = right - left;
  for (const pct of [0, 25, 50, 75, 100]) {
    const gx = left + (pct / 100) * span;
    svg.appendChild(
      svgEl('line', {
        x1: gx,
        y1: 12,
        x2: gx,
        y2: 184,
        stroke: 'var(--border)',
        'stroke-width': '1',
        'stroke-dasharray': pct === 0 ? '' : '3 3',
      }),
    );
    svg.appendChild(
      svgEl(
        'text',
        {
          x: gx,
          y: 202,
          'text-anchor': 'middle',
          fill: 'var(--text-muted)',
          'font-size': '11',
        },
        `${pct}%`,
      ),
    );
  }

  ai.metrics.forEach((m, idx) => {
    const yBase = 24 + idx * 56;
    const barW = (m.value_pct / 100) * span;
    const fill =
      m.theme === 'silos'
        ? 'var(--oi-coi)'
        : m.theme === 'agentic'
          ? 'var(--oi-bar-intent)'
          : 'var(--oi-bar-usage)';

    svg.appendChild(
      svgEl(
        'text',
        {
          x: left,
          y: yBase + 10,
          fill: 'var(--text)',
          'font-size': '12.5',
          'font-weight': '600',
        },
        m.label,
      ),
    );

    svg.appendChild(
      svgEl('rect', {
        x: left,
        y: yBase + 18,
        width: span,
        height: 18,
        rx: '9',
        fill: 'var(--surface-alt)',
        stroke: 'var(--border)',
      }),
    );

    svg.appendChild(
      svgEl('rect', {
        x: left,
        y: yBase + 18,
        width: barW,
        height: 18,
        rx: '9',
        fill,
      }),
    );

    svg.appendChild(
      svgEl(
        'text',
        {
          x: Math.min(right + 36, left + barW + 8),
          y: yBase + 31,
          fill: 'var(--text)',
          'font-size': '12.5',
          'font-weight': '800',
        },
        m.display,
      ),
    );
  });

  host.replaceChildren(svg);
}

function renderAsymmetryMap(data) {
  const host = document.getElementById('chart-asym-svg');
  const detailBox = document.getElementById('asym-detail');
  const matrix = data.structural_profile_matrix;
  const regions = ['DACH', 'USA', 'China', 'RoE'];

  let selected = { axis: matrix.axes[0], region: 'DACH' };

  function tierStyle(tier) {
    if (tier === 'High') return { fill: 'var(--oi-academic)', stroke: 'var(--oi-academic)', r: 13, dashed: false };
    if (tier === 'Moderate') return { fill: 'var(--oi-bar-intent)', stroke: 'var(--oi-bar-intent)', r: 10, dashed: false };
    if (tier === 'Emerging' || tier === 'Low-Mod') return { fill: 'var(--oi-bar-readiness)', stroke: 'var(--oi-bar-readiness)', r: 8, dashed: false };
    if (tier === 'Proxy Only' || tier === 'Vendor Only') return { fill: 'var(--oi-coi)', stroke: 'var(--oi-coi)', r: 9, dashed: false };
    return { fill: 'none', stroke: 'var(--border-strong)', r: 11, dashed: true };
  }

  function updateDetail() {
    const cell = selected.axis[selected.region];
    detailBox.replaceChildren(
      el('strong', {}, `${selected.region} · ${selected.axis.label} [${cell.tier}]: `),
      cell.detail,
    );
  }

  function draw() {
    const svg = svgEl('svg', {
      viewBox: '0 0 540 225',
      role: 'img',
      'aria-label': 'Qualitative global structural asymmetry map across DACH, USA, China, and RoE',
    });

    const colStart = 228;
    const colStep = 76;

    regions.forEach((reg, cIdx) => {
      svg.appendChild(
        svgEl(
          'text',
          {
            x: colStart + cIdx * colStep,
            y: 22,
            'text-anchor': 'middle',
            fill: 'var(--text)',
            'font-size': '12',
            'font-weight': '800',
          },
          reg,
        ),
      );
    });

    matrix.axes.forEach((axis, rIdx) => {
      const cy = 58 + rIdx * 44;
      svg.appendChild(
        svgEl('line', {
          x1: 8,
          y1: cy + 21,
          x2: 530,
          y2: cy + 21,
          stroke: 'var(--border)',
          'stroke-width': '1',
        }),
      );
      svg.appendChild(
        svgEl(
          'text',
          {
            x: 8,
            y: cy + 4,
            fill: 'var(--text)',
            'font-size': '11.5',
            'font-weight': '700',
          },
          axis.label,
        ),
      );

      regions.forEach((reg, cIdx) => {
        const cx = colStart + cIdx * colStep;
        const cell = axis[reg];
        const st = tierStyle(cell.tier);
        const isSel = selected.axis.id === axis.id && selected.region === reg;

        const g = svgEl('g', {
          class: 'asym-dot-btn',
          role: 'button',
          tabindex: '0',
          'aria-label': `${reg} ${axis.label}: ${cell.tier}`,
        });

        // WCAG 2.2 AA 2.5.8 Target Size (>= 24x24 CSS px hit area)
        g.appendChild(
          svgEl('circle', {
            cx,
            cy,
            r: '15',
            fill: 'transparent',
          }),
        );

        if (isSel) {
          g.appendChild(
            svgEl('circle', {
              cx,
              cy,
              r: st.r + 5,
              fill: 'none',
              stroke: 'var(--focus-ring)',
              'stroke-width': '2',
            }),
          );
        }

        g.appendChild(
          svgEl('circle', {
            cx,
            cy,
            r: st.r,
            fill: st.fill,
            stroke: st.stroke,
            'stroke-width': st.dashed ? '2' : '1.5',
            'stroke-dasharray': st.dashed ? '3 3' : '',
          }),
        );

        g.appendChild(
          svgEl(
            'text',
            {
              x: cx,
              y: cy + 25,
              'text-anchor': 'middle',
              fill: 'var(--text-muted)',
              'font-size': '9.5',
              'font-weight': '700',
            },
            cell.tier,
          ),
        );

        const pick = () => {
          selected = { axis, region: reg };
          draw();
        };
        g.addEventListener('click', pick);
        g.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            pick();
          }
        });

        svg.appendChild(g);
      });
    });

    host.replaceChildren(svg);
    updateDetail();
  }

  draw();
}

function renderDsagProxy(data) {
  const warningEl = document.getElementById('dsag-warning');
  const container = document.getElementById('dsag-cohorts');
  const filterGroup = document.getElementById('dsag-category-filter');
  warningEl.replaceChildren(
    el('strong', {}, 'Methodological Guardrail (@DataScientist & @BILead): '),
    data.dsag_erp_proxy.methodology_warning,
  );

  let activeCat = 'all';

  function drawCohorts() {
    container.replaceChildren();

    for (const cohort of data.dsag_erp_proxy.cohorts) {
      const cardClass = cohort.coi_flag ? 'cohort-card cohort-coi' : 'cohort-card cohort-independent';
      const badges = [
        makeBadge(`n=${cohort.sample_size}`, 'badge badge-neutral'),
        cohort.coi_flag
          ? makeBadge('COI / SAP Bias: true', 'badge badge-coi')
          : makeBadge('Independent · COI: false', 'badge badge-independent'),
      ];

      const visibleMetrics = cohort.metrics.filter((m) => activeCat === 'all' || m.category === activeCat);
      const bars =
        visibleMetrics.length === 0
          ? [el('p', { className: 'cohort-sub' }, 'Not measured in this cohort (explicitly omitted — zero imputed bars).')]
          : visibleMetrics.map((m) => {
              const barFill =
                m.category === 'intent'
                  ? 'var(--oi-bar-intent)'
                  : m.category === 'readiness'
                    ? 'var(--oi-bar-readiness)'
                    : 'var(--oi-bar-usage)';
              const pct = Math.min(100, Math.max(0, m.value_pct));
              const barSvg = svgEl(
                'svg',
                {
                  viewBox: '0 0 100 6',
                  preserveAspectRatio: 'none',
                  role: 'img',
                  'aria-label': `${m.label}: ${m.display}`,
                },
                [
                  svgEl('rect', { x: '0', y: '0', width: '100', height: '6', rx: '3', fill: 'var(--surface-alt)' }),
                  svgEl('rect', { x: '0', y: '0', width: String(pct), height: '6', rx: '3', fill: barFill }),
                ],
              );
              return el('div', { className: 'bar-row' }, [
                el('div', { className: 'bar-row-head' }, [
                  el('span', {}, m.label),
                  el('strong', {}, m.display),
                ]),
                el('div', { className: 'bar-track' }, [barSvg]),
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

  filterGroup.addEventListener('click', (event) => {
    const btn = event.target.closest('button[data-cat]');
    if (!btn) return;
    activeCat = btn.dataset.cat;
    for (const b of filterGroup.querySelectorAll('button[data-cat]')) {
      b.classList.toggle('is-active', b === btn);
    }
    drawCohorts();
  });

  drawCohorts();
}

function renderScenarioExplorer(data) {
  const tabsEl = document.getElementById('scenario-tabs');
  const panelEl = document.getElementById('scenario-panel');
  const scenarios = data.scenario_playbooks;
  let activeId = scenarios[0].id;

  function draw() {
    tabsEl.replaceChildren();
    for (const sc of scenarios) {
      const btn = el(
        'button',
        {
          type: 'button',
          role: 'tab',
          className: 'scenario-tab',
          'aria-selected': String(sc.id === activeId),
        },
        sc.profile,
      );
      btn.addEventListener('click', () => {
        activeId = sc.id;
        draw();
      });
      tabsEl.appendChild(btn);
    }

    const active = scenarios.find((s) => s.id === activeId);
    panelEl.replaceChildren(
      el('div', { className: 'inspector-head' }, [
        el('div', {}, [
          el('h3', {}, active.profile),
          el('p', { className: 'cohort-sub' }, active.context),
        ]),
        el('div', { className: 'pill-row' }, [
          makeBadge(active.maturity_badge, 'badge badge-academic'),
          active.coi_flag
            ? makeBadge('Includes Vendor/COI Signals', 'badge badge-coi')
            : makeBadge('COI-Free Sources', 'badge badge-independent'),
          ...active.evidence_refs.map((r) => makeBadge(r, 'badge badge-neutral')),
        ]),
      ]),
      el(
        'div',
        { className: 'stack-layers' },
        active.tool_combination.map((layer) =>
          el('div', { className: 'stack-layer-card' }, [
            el('div', { className: 'stack-layer-name' }, layer.layer),
            el('div', { className: 'stack-layer-val' }, layer.stack),
          ]),
        ),
      ),
      el('div', { className: 'inspector-cols' }, [
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Key Problems & Friction Points'),
          el('ul', {}, active.key_problems.map((p) => el('li', {}, p))),
        ]),
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Recommended Adoption Moves'),
          el('ul', {}, active.recommended_moves.map((m) => el('li', {}, m))),
        ]),
      ]),
    );
  }

  draw();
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

  let currentState = { axis: 'ALL', tier: 'ALL', coi: 'ALL', search: '' };
  let previousState = null;

  function applyFilterState(next, recordUndo = true) {
    if (recordUndo) {
      previousState = { ...currentState };
    }
    currentState = { ...next };
    axisSelect.value = currentState.axis;
    tierSelect.value = currentState.tier;
    coiSelect.value = currentState.coi;
    searchInput.value = currentState.search;
    render();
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

    const countChildren = [`Showing ${filtered.length} of ${data.dach_findings.length} findings`];
    if (previousState) {
      const undoBtn = el('button', { type: 'button', className: 'btn btn-secondary' }, 'Undo filter');
      undoBtn.addEventListener('click', () => {
        const target = previousState;
        previousState = null;
        applyFilterState(target, false);
      });
      countChildren.push(el('span', { className: 'state-actions' }, [undoBtn]));
    }
    countEl.replaceChildren(...countChildren);
    listEl.replaceChildren();

    if (filtered.length === 0) {
      const resetCta = el('button', { type: 'button', className: 'btn btn-secondary' }, 'Reset all filters');
      resetCta.addEventListener('click', () => {
        applyFilterState({ axis: 'ALL', tier: 'ALL', coi: 'ALL', search: '' }, true);
      });
      listEl.appendChild(
        el('div', { className: 'empty-state', role: 'status' }, [
          el('div', {}, [
            el('strong', {}, 'No findings match the active filters. '),
            'Clear one or more filters to view the full DACH catalog (C01–C11).',
          ]),
          resetCta,
        ]),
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

  const onFilterChange = () => {
    applyFilterState(
      {
        axis: axisSelect.value,
        tier: tierSelect.value,
        coi: coiSelect.value,
        search: searchInput.value,
      },
      true,
    );
  };

  axisSelect.addEventListener('change', onFilterChange);
  tierSelect.addEventListener('change', onFilterChange);
  coiSelect.addEventListener('change', onFilterChange);
  searchInput.addEventListener('input', onFilterChange);
  resetBtn.addEventListener('click', () => {
    applyFilterState({ axis: 'ALL', tier: 'ALL', coi: 'ALL', search: '' }, true);
  });

  render();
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

async function loadObservatory() {
  const mainEl = document.getElementById('main-content');
  const skeleton = document.getElementById('loading-skeleton');
  const errBox = document.getElementById('load-error');

  mainEl.setAttribute('aria-busy', 'true');
  errBox.hidden = true;
  if (skeleton) skeleton.hidden = false;

  try {
    const response = await fetch('./data/observatory.json', { cache: 'no-store' });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status} while loading ./data/observatory.json`);
    }
    const data = await response.json();

    document.getElementById('obs-title').textContent = data.metadata.title;
    document.getElementById('obs-subtitle').textContent = data.metadata.subtitle;
    document.getElementById('as-of-label').textContent = `As of ${data.metadata.as_of} · ${data.metadata.provenance} · OKLCH Okabe-Ito WCAG 2.2 AA`;

    renderKpisAndInsights(data);
    renderMaturityConceptMap(data);
    renderExecutiveAiChart(data);
    renderAsymmetryMap(data);
    renderDsagProxy(data);
    renderScenarioExplorer(data);
    renderDachExplorer(data);
    renderBenchmarkMatrix(data);
    renderExplicitGaps(data);
    renderGovernanceAndTraceability(data);
  } catch (error) {
    errBox.hidden = false;
    const retryBtn = el('button', { type: 'button', className: 'btn btn-secondary' }, 'Retry loading dataset');
    retryBtn.addEventListener('click', () => {
      loadObservatory();
    });
    errBox.replaceChildren(
      el('strong', {}, 'Unable to load ./data/observatory.json: '),
      `${error.message}. If opening directly via file://, serve locally with: `,
      el('code', {}, 'python3 -m http.server 8080 --bind 127.0.0.1'),
      el('span', { className: 'state-actions' }, [retryBtn]),
    );
  } finally {
    if (skeleton) skeleton.hidden = true;
    mainEl.setAttribute('aria-busy', 'false');
  }
}

initThemeToggle();
initOfflineMonitor();
loadObservatory();

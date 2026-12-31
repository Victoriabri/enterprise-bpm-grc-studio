// SPDX-License-Identifier: MIT
// Zero-dependency interactive client for Process Mining Observatory (DACH vs. Global, 2026).
// Uses safe DOM & SVG construction (createElement / createElementNS + textContent; zero innerHTML).

const SVG_NS = 'http://www.w3.org/2000/svg';

const UI_COPY = {
  themeLight: 'Light theme',
  themeDark: 'Dark theme',
  independentBadge: 'Independent sources',
  independentSingleBadge: 'Independent source',
  vendorBadge: 'Vendor-sponsored source',
  mixedVendorBadge: 'Includes vendor data',
  vendorDistributionBadge: 'Joint vendor distribution',
  noPublicDataBadge: 'No public data',
  noPublicDataShort: 'No data',
  subMetricsMissing: 'Some sub-metrics unavailable',
  practicalTakeaway: 'Practical takeaway: ',
  methodologicalNote: 'Methodological note: ',
  dsagGuardrailLead: 'Why these two cohorts are shown separately: ',
  sourceNoteLead: 'Source independence note: ',
  undoFilter: 'Undo filter',
  resetFilters: 'Reset filters',
  tryAgain: 'Try again',
  emptyTitle: 'No results match these filters. ',
  emptyBody: 'Try resetting filters to see all 11 DACH evidence entries.',
  loadErrorTitle: 'We could not load the observatory data right now. ',
  loadErrorLocalHint: 'If you opened this file directly from disk, run a local server and try again: ',
};

const QUALITY_CHECK_LABELS = {
  '@DataScientist': 'Statistical integrity',
  '@BILead': 'Metric scope & comparability',
  '@DataVizLead': 'Visual & accessibility transparency',
};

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

// Deterministic presentation sanitizer so raw internal governance tokens in canonical JSON
// never leak into external UI prose while keeping observatory.json byte-for-byte untouched.
function humanizeText(raw) {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/\(\s*coi_flag:\s*true\s*\)/gi, '(vendor-sponsored survey)')
    .replace(/\(\s*Vendor\/COI:\s*true\s*\)/gi, '(vendor-sponsored survey)')
    .replace(/,\s*coi_flag:\s*true/gi, ', vendor-sponsored survey')
    .replace(/,\s*coi_flag:\s*false/gi, ', independent distribution')
    .replace(/with coi_flag:\s*true/gi, 'as vendor-sponsored sources')
    .replace(/an explicit boolean coi_flag/gi, 'an explicit source-independence label')
    .replace(/coi_flag:\s*true/gi, 'vendor-sponsored source')
    .replace(/coi_flag:\s*false/gi, 'independent source')
    .replace(/Vendor\/COI badge/gi, 'vendor-sponsored source label')
    .replace(/Vendor\/COI/gi, 'vendor-sponsored')
    .replace(/High COI\s*\([^)]*\)/gi, 'Vendor-sponsored source (potential conflict of interest)')
    .replace(/High COI/gi, 'Potential conflict of interest')
    .replace(/RO Web Search\s*\(Pool A\)/gi, 'Verified public sources')
    .replace(/\bPool A\b/g, 'verified public sources')
    .replace(/direct % = NULL/gi, 'direct adoption % not publicly reported')
    .replace(/market share = NULL/gi, 'market share not publicly reported')
    .replace(/= NULL\b/gi, 'is not publicly reported')
    .replace(/\(\s*NULL\s*\)/gi, '(no public data)')
    .replace(/explicitly NULL/gi, 'not publicly reported')
    .replace(/strictly NULL/gi, 'not publicly reported')
    .replace(/stays NULL/gi, 'remains unavailable')
    .replace(/explicit NULLs/gi, 'missing public data')
    .replace(/explicit NULL cells/gi, 'explicit no-data cells')
    .replace(/non-NULL/gi, 'reported')
    .replace(/^NULL\b/g, 'No public data')
    .replace(/\bNULL\b/g, 'no public data')
    .replace(/remain N1 \/ unverified/gi, 'remain unverified')
    .replace(/\bCOI\b/g, 'conflict of interest');
}

function formatEditorialDate(isoDate) {
  if (typeof isoDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(isoDate)) {
    return 'Dec 31, 2026';
  }
  const [y, m, d] = isoDate.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });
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
  return el(
    'a',
    {
      href: url,
      target: '_blank',
      rel: 'noopener noreferrer',
    },
    label ?? formatHostname(url),
  );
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
    button.textContent = next === 'dark' ? UI_COPY.themeLight : UI_COPY.themeDark;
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
  const independentCount = data.dach_findings.filter((f) => f.coi_flag === false).length;
  const vendorFlaggedCount = data.dach_findings.filter((f) => f.coi_flag === true).length;

  const cards = [
    {
      label: 'Verified DACH evidence',
      value: `${totalFindings} primary records`,
      note: `${independentCount} independent (academic, law, member survey) · ${vendorFlaggedCount} vendor-flagged`,
    },
    {
      label: 'S/4HANA ready by end-2027',
      value: '37%',
      note: 'Independent DSAG 2026 member survey (n = 198) · ERP migration proxy only',
    },
    {
      label: 'Executives linking AI ROI to process context',
      value: '89%',
      note: 'Vendor-sponsored Celonis survey (n = 1,649; 10 countries excl. China)',
    },
    {
      label: 'Open-data gaps kept unestimated',
      value: `${data.explicit_gaps.length} key metrics`,
      note: 'Country adoption %, vendor market shares, China sizing, and official salary medians',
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
    const sourceBadge = item.coi_flag
      ? makeBadge(UI_COPY.mixedVendorBadge, 'badge badge-coi')
      : makeBadge(UI_COPY.independentBadge, 'badge badge-independent');

    insightsGrid.appendChild(
      el('article', { className: item.coi_flag ? 'insight-card insight-coi' : 'insight-card' }, [
        el('div', { className: 'insight-top' }, [
          el('p', { className: 'card-eyebrow' }, item.tag),
          sourceBadge,
        ]),
        el('h3', {}, humanizeText(item.title)),
        el('p', { className: 'finding-body' }, humanizeText(item.insight)),
        el('p', { className: 'insight-implication' }, [
          el('strong', {}, UI_COPY.practicalTakeaway),
          humanizeText(item.implication),
        ]),
        el('div', { className: 'insight-foot' }, [
          el('a', { href: '#methodology' }, `Inspect ${item.evidence_refs.length} linked records in methodology`),
        ]),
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
          el('p', { className: 'card-eyebrow' }, `Stage ${stage.step} · ${stage.maturity_level}`),
          el('h3', {}, stage.title.replace(/^Stage \d+\s*·\s*/, '')),
        ]),
        stage.coi_flag
          ? makeBadge(UI_COPY.mixedVendorBadge, 'badge badge-coi')
          : makeBadge(UI_COPY.independentBadge, 'badge badge-independent'),
      ]),
      el('p', { className: 'finding-body' }, humanizeText(stage.summary)),
      el('div', { className: 'inspector-cols' }, [
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Typical tool stack'),
          el('ul', {}, stage.tools.map((t) => el('li', {}, humanizeText(t)))),
        ]),
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Enterprise blockers'),
          el('ul', {}, stage.challenges.map((c) => el('li', {}, humanizeText(c)))),
        ]),
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Mandatory legal & governance gates'),
          el('ul', {}, stage.legal_gates.map((g) => el('li', {}, humanizeText(g)))),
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
      viewBox: '0 0 980 210',
      role: 'img',
      'aria-label': 'Interactive 4-stage process mining adoption and maturity journey in DACH',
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

    const nodeW = 206;
    const nodeH = 108;
    const gap = 36;
    const startX = 24;
    const yTop = 24;

    // Feedback compliance arc from Stage 4 back to Stage 2
    svg.appendChild(
      svgEl('path', {
        d: `M ${startX + 3 * (nodeW + gap) + nodeW / 2} ${yTop + nodeH} C ${startX + 3 * (nodeW + gap)} 192, ${startX + 1 * (nodeW + gap) + 40} 192, ${startX + 1 * (nodeW + gap) + nodeW / 2} ${yTop + nodeH + 4}`,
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
          y: '198',
          'text-anchor': 'middle',
          fill: 'var(--oi-purple)',
          'font-size': '12',
          'font-weight': '600',
        },
        'Continuous compliance loop: EU AI Act Art. 26(7) & works-council review',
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
            'stroke-width': '2',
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
          'stroke-width': isSelected ? '3' : '1.5',
        }),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 16,
            y: yTop + 26,
            fill: accent,
            'font-size': '11.5',
            'font-weight': '700',
          },
          `STAGE ${stage.step} · ${stage.coi_flag ? 'MIXED SOURCES' : 'INDEPENDENT'}`,
        ),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 16,
            y: yTop + 54,
            fill: 'var(--text)',
            'font-size': '15',
            'font-weight': '700',
          },
          stage.short_label,
        ),
      );

      g.appendChild(
        svgEl(
          'text',
          {
            x: x + 16,
            y: yTop + 78,
            fill: 'var(--text-muted)',
            'font-size': '11.5',
          },
          stage.maturity_level,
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
  document.getElementById('chart-ai-sub').textContent = `${ai.source_label}`;
  const caveatEl = document.getElementById('chart-ai-caveat');
  caveatEl.replaceChildren(
    el('strong', {}, UI_COPY.methodologicalNote),
    humanizeText(ai.caveat),
    ' ',
    makeExternalLink(ai.url, 'celonis.com'),
  );

  const host = document.getElementById('chart-ai-svg');
  const svg = svgEl('svg', {
    viewBox: '0 0 540 210',
    role: 'img',
    'aria-label': 'Executive AI and departmental silo survey signals from vendor-sponsored Celonis report (n = 1,649)',
  });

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
          'font-weight': '700',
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

  function displayTier(tier) {
    if (tier === 'NULL') return UI_COPY.noPublicDataShort;
    return tier;
  }

  function displayTierFull(tier) {
    if (tier === 'NULL') return UI_COPY.noPublicDataBadge;
    return tier;
  }

  function tierStyle(tier) {
    if (tier === 'High') return { fill: 'var(--oi-academic)', stroke: 'var(--oi-academic)', r: 12, dashed: false };
    if (tier === 'Moderate') return { fill: 'var(--oi-bar-intent)', stroke: 'var(--oi-bar-intent)', r: 9.5, dashed: false };
    if (tier === 'Emerging' || tier === 'Low-Mod') return { fill: 'var(--oi-bar-readiness)', stroke: 'var(--oi-bar-readiness)', r: 8, dashed: false };
    if (tier === 'Proxy Only' || tier === 'Vendor Only') return { fill: 'var(--oi-coi)', stroke: 'var(--oi-coi)', r: 9, dashed: false };
    return { fill: 'none', stroke: 'var(--border-strong)', r: 10.5, dashed: true };
  }

  function updateDetail() {
    const cell = selected.axis[selected.region];
    const regionLabel = selected.region === 'RoE' ? 'Rest of Europe' : selected.region;
    detailBox.replaceChildren(
      el('strong', {}, `${regionLabel} · ${selected.axis.label} (${displayTierFull(cell.tier)}): `),
      humanizeText(cell.detail),
    );
  }

  function draw() {
    const svg = svgEl('svg', {
      viewBox: '0 0 540 228',
      role: 'img',
      'aria-label': 'Qualitative global structural comparison across DACH, USA, China, and Rest of Europe',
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
            'font-weight': '700',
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
            'font-weight': '600',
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
          'aria-label': `${reg} ${axis.label}: ${displayTierFull(cell.tier)}`,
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
              'font-weight': '600',
            },
            displayTier(cell.tier),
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
    el('strong', {}, UI_COPY.dsagGuardrailLead),
    humanizeText(data.dsag_erp_proxy.methodology_warning),
  );

  let activeCat = 'all';

  function drawCohorts() {
    container.replaceChildren();

    for (const cohort of data.dsag_erp_proxy.cohorts) {
      const cardClass = cohort.coi_flag ? 'cohort-card cohort-coi' : 'cohort-card';
      const sourceBadge = cohort.coi_flag
        ? makeBadge(UI_COPY.vendorDistributionBadge, 'badge badge-coi')
        : makeBadge(UI_COPY.independentSingleBadge, 'badge badge-independent');

      const visibleMetrics = cohort.metrics.filter((m) => activeCat === 'all' || m.category === activeCat);
      const bars =
        visibleMetrics.length === 0
          ? [el('p', { className: 'cohort-sub' }, 'Not measured in this survey cohort (omitted rather than estimated).')]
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
              el('h3', {}, cohort.label),
              el('p', { className: 'cohort-sub' }, `n = ${cohort.sample_size} · ${humanizeText(cohort.distribution)}`),
            ]),
            sourceBadge,
          ]),
          el('div', { className: 'bar-list' }, bars),
          el('div', { className: 'finding-links' }, [
            makeExternalLink(cohort.url, 'dsag.de (official source)'),
            el('span', { className: 'cohort-sub' }, 'Direct process mining adoption: not reported'),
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
          el('p', { className: 'card-eyebrow' }, active.maturity_badge),
          el('h3', {}, active.profile),
          el('p', { className: 'cohort-sub' }, humanizeText(active.context)),
        ]),
        active.coi_flag
          ? makeBadge(UI_COPY.mixedVendorBadge, 'badge badge-coi')
          : makeBadge(UI_COPY.independentBadge, 'badge badge-independent'),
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
          el('h4', {}, 'Common blockers'),
          el('ul', {}, active.key_problems.map((p) => el('li', {}, humanizeText(p)))),
        ]),
        el('div', { className: 'inspector-box' }, [
          el('h4', {}, 'Recommended moves'),
          el('ul', {}, active.recommended_moves.map((m) => el('li', {}, humanizeText(m)))),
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

    const countChildren = [`Showing ${filtered.length} of ${data.dach_findings.length} evidence records`];
    if (previousState) {
      const undoBtn = el('button', { type: 'button', className: 'btn btn-ghost' }, UI_COPY.undoFilter);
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
      const resetCta = el('button', { type: 'button', className: 'btn btn-secondary' }, UI_COPY.resetFilters);
      resetCta.addEventListener('click', () => {
        applyFilterState({ axis: 'ALL', tier: 'ALL', coi: 'ALL', search: '' }, true);
      });
      listEl.appendChild(
        el('div', { className: 'empty-state', role: 'status' }, [
          el('div', {}, [
            el('strong', {}, UI_COPY.emptyTitle),
            UI_COPY.emptyBody,
          ]),
          resetCta,
        ]),
      );
      return;
    }

    for (const item of filtered) {
      const badges = [
        makeBadge(item.source_tier, tierBadgeClass(item.source_tier)),
        item.coi_flag
          ? makeBadge(UI_COPY.vendorBadge, 'badge badge-coi')
          : makeBadge(UI_COPY.independentSingleBadge, 'badge badge-independent'),
      ];

      const metaParts = [
        `${item.axis}`,
        `${item.region}`,
        `${item.year}`,
      ];
      if (item.sample_size !== null) {
        metaParts.push(`n = ${item.sample_size.toLocaleString('en-US')}`);
      }

      const cardChildren = [
        el('div', { className: 'finding-top' }, [
          el('span', { className: 'finding-id' }, item.id),
          el('div', { className: 'pill-row' }, badges),
        ]),
        el('h3', { className: 'finding-title' }, item.title),
        el('p', { className: 'finding-body' }, humanizeText(item.metric_definition)),
        el('p', { className: 'finding-meta' }, metaParts.join(' · ')),
      ];

      if (item.coi_note) {
        cardChildren.push(
          el('p', { className: 'finding-meta' }, [
            el('strong', {}, UI_COPY.sourceNoteLead),
            humanizeText(item.coi_note),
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

      listEl.appendChild(
        el('article', { className: item.coi_flag ? 'finding-card has-coi' : 'finding-card' }, cardChildren),
      );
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
        badges.push(makeBadge(UI_COPY.noPublicDataBadge, 'badge badge-null'));
      } else {
        badges.push(makeBadge(cell.source_tier, tierBadgeClass(cell.source_tier)));
        badges.push(
          cell.coi_flag
            ? makeBadge(UI_COPY.vendorBadge, 'badge badge-coi')
            : makeBadge(UI_COPY.independentSingleBadge, 'badge badge-independent'),
        );
      }

      const cellNodes = [
        el('div', {}, humanizeText(cell.summary)),
        el('div', { className: 'cell-badges' }, badges),
      ];
      if (Array.isArray(cell.partial_null_metrics)) {
        cellNodes.push(el('p', { className: 'finding-meta' }, UI_COPY.subMetricsMissing));
      }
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
        el('td', {}, humanizeText(gap.metric_definition)),
        el('td', {}, gap.region),
        el('td', {}, gap.year),
        el('td', { className: 'cell-null' }, makeBadge(UI_COPY.noPublicDataBadge, 'badge badge-null')),
        el('td', {}, humanizeText(gap.reason)),
      ]),
    );
  }
}

function renderGovernanceAndTraceability(data) {
  const govGrid = document.getElementById('governance-cards');
  govGrid.replaceChildren();

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Source independence disclosures'),
      el('ul', {}, data.governance.coi_map.map((line) => el('li', {}, humanizeText(line)))),
    ]),
  );

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Quality & methodology checks'),
      el(
        'ul',
        {},
        data.governance.lens_review.map((entry) =>
          el('li', {}, [
            el('strong', {}, `${QUALITY_CHECK_LABELS[entry.role] ?? 'Editorial review'}: `),
            humanizeText(entry.requirement),
          ]),
        ),
      ),
    ]),
  );

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Editorial scope'),
      el('p', { className: 'finding-body' }, humanizeText(data.governance.steelman_pivot)),
    ]),
  );

  govGrid.appendChild(
    el('article', { className: 'gov-card' }, [
      el('h3', {}, 'Update & quality criteria'),
      el('ul', {}, [
        ...data.governance.premortem_30_60d.tune_triggers.map((t) =>
          el('li', {}, [el('strong', {}, 'Review trigger: '), humanizeText(t)]),
        ),
        ...data.governance.premortem_30_60d.kill_triggers.map((k) =>
          el('li', {}, [el('strong', {}, 'Publication block: '), humanizeText(k)]),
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
          el('div', {}, el('strong', {}, row.source_label)),
          el('div', { className: 'finding-links' }, linkList),
        ]),
        el('td', {}, row.date),
        el('td', {}, row.version),
        el('td', {}, humanizeText(row.method)),
        el('td', {}, humanizeText(row.scope_limits)),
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
      throw new Error(`HTTP ${response.status}`);
    }
    const data = await response.json();

    const formattedDate = formatEditorialDate(data.metadata.as_of);
    document.getElementById('as-of-label').textContent =
      `Updated ${formattedDate} · Verified public sources · No paywalled copies · MIT open dataset`;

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
    const retryBtn = el('button', { type: 'button', className: 'btn btn-secondary' }, UI_COPY.tryAgain);
    retryBtn.addEventListener('click', () => {
      loadObservatory();
    });
    errBox.replaceChildren(
      el('strong', {}, UI_COPY.loadErrorTitle),
      `${UI_COPY.loadErrorLocalHint}`,
      el('code', {}, 'python3 -m http.server 8088 --bind 127.0.0.1'),
      el('span', { className: 'state-actions' }, [retryBtn]),
    );
  } finally {
    if (skeleton) skeleton.hidden = true;
    mainEl.setAttribute('aria-busy', 'false');
  }
}

export { UI_COPY, humanizeText, formatEditorialDate };

if (typeof document !== 'undefined') {
  initThemeToggle();
  initOfflineMonitor();
  loadObservatory();
}

// SPDX-License-Identifier: MIT
// Deterministic integrity, KILL-gate, CSV parity, and UI guardrail tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { validateObservatoryData, isValidHttpsUrl } from '../scripts/validate-data.mjs';
import { buildCsvOutputs } from '../scripts/export-csv.mjs';
import { UI_COPY, humanizeText } from '../app.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const canonical = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'observatory.json'), 'utf8'));

test('canonical observatory.json passes all integrity and KILL-gate checks', () => {
  const errors = validateObservatoryData(canonical);
  assert.deepEqual(errors, []);
  assert.equal(canonical.executive_synthesis.length, 4);
  assert.equal(canonical.maturity_stages.length, 4);
  assert.equal(canonical.scenario_playbooks.length, 3);
  assert.equal(canonical.dach_findings.length, 11);
  assert.equal(canonical.global_benchmarks.length, 4);
  assert.equal(canonical.explicit_gaps.length, 4);
  assert.equal(canonical.traceability.length, 10);
});

test('synthesis, maturity stages, and playbooks reject unknown evidence references', () => {
  const brokenRef = structuredClone(canonical);
  brokenRef.maturity_stages[0].evidence_refs.push('C99');
  const errors = validateObservatoryData(brokenRef);
  assert.ok(errors.some((e) => e.includes('unknown evidence_ref: C99')));
});

test('KILL-gate rejects finding missing https:// URL or non-boolean coi_flag', () => {
  const brokenUrl = structuredClone(canonical);
  brokenUrl.dach_findings[0].urls = ['http://insecure.example.com'];
  const urlErrors = validateObservatoryData(brokenUrl);
  assert.ok(urlErrors.some((e) => e.includes('KILL-GATE [C01]') && e.includes('https://')));

  const brokenCoi = structuredClone(canonical);
  brokenCoi.dach_findings[1].coi_flag = 'unknown';
  const coiErrors = validateObservatoryData(brokenCoi);
  assert.ok(coiErrors.some((e) => e.includes('KILL-GATE [C02]') && e.includes('coi_flag')));
});

test('@DataScientist guardrail rejects merging DSAG 2025 and 2026 into homogeneous series', () => {
  const merged = structuredClone(canonical);
  merged.dsag_erp_proxy.non_homogeneous_series = false;
  const errors = validateObservatoryData(merged);
  assert.ok(errors.some((e) => e.includes('non_homogeneous_series')));
});

test('explicit NULL gaps reject fabricated values or non-null metadata', () => {
  const fabricated = structuredClone(canonical);
  fabricated.explicit_gaps[0].value = 42;
  const errors = validateObservatoryData(fabricated);
  assert.ok(errors.some((e) => e.includes('Gap N01')));
});

test('provenance hygiene rejects PII emails and sanctioned geographies', () => {
  const withEmail = structuredClone(canonical);
  withEmail.dach_findings[0].metric_definition += ' contact analyst@example.com';
  assert.ok(validateObservatoryData(withEmail).some((e) => e.includes('PII')));

  const withSanctioned = structuredClone(canonical);
  withSanctioned.dach_findings[0].region = 'RU';
  assert.ok(validateObservatoryData(withSanctioned).some((e) => e.includes('Sanctioned geography')));
});

test('exported CSV files match canonical observatory.json byte-for-byte', () => {
  const expected = buildCsvOutputs(canonical);
  for (const [relPath, content] of Object.entries(expected)) {
    const actual = fs.readFileSync(path.join(ROOT, relPath), 'utf8');
    assert.equal(actual, content, `CSV drift detected in ${relPath}`);
  }
});

test('UI assets enforce 0-deps, Strict CSP (no inline style/innerHTML), WCAG 2.2 AA, and OKLCH tokens', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(ROOT, 'styles.css'), 'utf8');
  const js = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');

  assert.equal(/https?:\/\/cdn|unpkg\.com|jsdelivr\.net|fonts\.googleapis\.com/i.test(html), false, 'HTML must have zero external CDN dependencies');
  assert.equal(/\.innerHTML\b|document\.write\b|eval\s*\(/i.test(js), false, 'app.js must use safe DOM construction without innerHTML/eval');
  assert.equal(/\bstyle\s*=/.test(html), false, 'HTML must have zero inline style attributes (Strict CSP style-src self)');
  assert.equal(/style:\s*`width:/.test(js), false, 'app.js must not inject inline style attributes');
  assert.ok(html.includes('id="offline-banner"') && html.includes('id="loading-skeleton"') && html.includes('id="load-error"'), 'HTML must define loading, error, and offline state containers');
  assert.ok(css.includes('oklch(') && css.includes('[data-theme="dark"]'), 'styles.css must define OKLCH dual-theme tokens');
  assert.ok(css.includes('scroll-padding-top') && css.includes('prefers-reduced-motion'), 'styles.css must enforce WCAG 2.2 AA 2.4.11 focus-not-obscured and reduced-motion');
  assert.ok(css.includes('--oi-academic') && css.includes('--oi-coi') && css.includes('--oi-null'), 'styles.css must define Okabe-Ito semantic tokens');
  assert.equal(isValidHttpsUrl('https://www.ocel-standard.org/'), true);
  assert.equal(isValidHttpsUrl('javascript:alert(1)'), false);
});

test('external UI enforces ui-ux-studio v1.2.0 denylist (zero internal governance jargon) and 3-layer progressive disclosure', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const visibleHtml = html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ');

  const forbiddenPhrases = [
    'Pool A',
    'Pool B',
    'ORIGINAL_SYNTHESIS',
    'T4_AI_SYNTHESIS',
    'Grounded Claims',
    'Task Mini-Contract',
    'DMN-02',
    'PROC-04',
    'PROC-07',
    'Gate #3a',
    'Data SBOM',
    '@Builder',
    '@Guardian',
    '@RightsLead',
    '@Architect',
    '@UXDesignLead',
    '@QATechWriter',
    '@DataScientist',
    '@BILead',
    '@DataVizLead',
  ];
  const forbiddenTokenRegex = /\b(COI|H2|H3|NULL|NaN|undefined|SPDX|D6|KILL|TUNE)\b/;

  const checkClean = (text, label) => {
    for (const phrase of forbiddenPhrases) {
      assert.equal(text.includes(phrase), false, `Forbidden internal term "${phrase}" leaked in ${label}`);
    }
    assert.equal(forbiddenTokenRegex.test(text), false, `Forbidden standalone token leaked in ${label}: ${text}`);
  };

  checkClean(visibleHtml, 'index.html visible text');
  for (const [k, v] of Object.entries(UI_COPY)) {
    checkClean(v, `UI_COPY.${k}`);
  }

  // Verify humanized narrative fields from canonical observatory.json remain denylist-clean
  const narrativeSamples = [
    ...canonical.executive_synthesis.flatMap((i) => [i.title, i.insight, i.implication]),
    ...canonical.maturity_stages.flatMap((s) => [s.summary, ...s.tools, ...s.challenges, ...s.legal_gates]),
    canonical.executive_ai_signals.caveat,
    canonical.dsag_erp_proxy.methodology_warning,
    ...canonical.scenario_playbooks.flatMap((p) => [p.context, ...p.key_problems, ...p.recommended_moves]),
    ...canonical.dach_findings.flatMap((f) => [f.title, f.metric_definition, f.coi_note ?? '']),
    ...canonical.global_benchmarks.flatMap((row) => Object.values(row.regions).map((c) => c.summary)),
    ...canonical.structural_profile_matrix.axes.flatMap((ax) => ['DACH', 'USA', 'China', 'RoE'].map((r) => ax[r].detail)),
    ...canonical.explicit_gaps.flatMap((g) => [g.metric_definition, g.reason]),
    ...canonical.traceability.flatMap((t) => [t.method, t.scope_limits]),
    ...canonical.governance.coi_map,
    ...canonical.governance.lens_review.map((r) => r.requirement),
    canonical.governance.steelman_pivot,
    ...canonical.governance.premortem_30_60d.tune_triggers,
    ...canonical.governance.premortem_30_60d.kill_triggers,
  ];
  for (const raw of narrativeSamples) {
    checkClean(humanizeText(raw), 'humanizeText(observatory.json)');
  }

  // 3-layer progressive disclosure & restrained above-the-fold checks
  assert.ok(html.includes('id="overview"') && html.includes('id="methodology"'), 'Must define Layer 1 overview and Layer 3 methodology');
  assert.ok(html.includes('<details id="evidence-catalog-disclosure"') && html.includes('<details id="data-gaps-disclosure"') && html.includes('<details id="sources-governance-disclosure"'), 'Layer 3 must use collapsible <details> disclosures');
  const heroMatch = html.match(/<header class="site-hero">[\s\S]*?<\/header>/);
  assert.ok(heroMatch, 'Must contain editorial hero');
  assert.equal((heroMatch[0].match(/class="[^"]*btn-primary/g) ?? []).length, 1, 'Hero must have exactly 1 primary CTA');
  assert.equal((heroMatch[0].match(/class="[^"]*badge/g) ?? []).length <= 2, true, 'Hero must have <= 2 badges');
});

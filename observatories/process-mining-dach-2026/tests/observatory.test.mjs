// SPDX-License-Identifier: MIT
// Deterministic integrity, KILL-gate, CSV parity, and UI guardrail tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { validateObservatoryData, isValidHttpsUrl } from '../scripts/validate-data.mjs';
import { buildCsvOutputs } from '../scripts/export-csv.mjs';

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

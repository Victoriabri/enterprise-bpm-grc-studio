#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Fail-closed data integrity & KILL-gate validator for PM-DACH-2026 Observatory.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA_PATH = path.join(ROOT, 'data', 'observatory.json');

const ALLOWED_TIERS = new Set(['Academic', 'Independent', 'Vendor', 'Academic / Vendor', 'Independent / Vendor']);
const SANCTIONED_GEO_PATTERN = /\b(ru|russia|russian federation|mm|myanmar|burma)\b/i;
const PII_PATTERN = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/;

export function isValidHttpsUrl(value) {
  if (typeof value !== 'string') return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' && parsed.hostname.includes('.');
  } catch {
    return false;
  }
}

export function validateObservatoryData(data) {
  const errors = [];

  if (!data || typeof data !== 'object') {
    return ['Root payload must be a JSON object'];
  }

  // 1. Metadata & provenance checks
  if (data.metadata?.provenance !== 'ORIGINAL_SYNTHESIS') {
    errors.push('metadata.provenance must equal "ORIGINAL_SYNTHESIS"');
  }
  if (data.metadata?.license !== 'MIT') {
    errors.push('metadata.license must equal "MIT"');
  }

  // 2. DACH findings (C01..C11) — KILL-gate: every finding MUST have valid https:// URL(s) and boolean coi_flag
  const knownRefs = new Set();
  if (!Array.isArray(data.dach_findings) || data.dach_findings.length === 0) {
    errors.push('dach_findings must be a non-empty array');
  } else {
    for (const item of data.dach_findings) {
      if (!/^C\d{2}$/.test(String(item.id))) {
        errors.push(`Invalid finding id: ${item.id}`);
      }
      if (knownRefs.has(item.id)) {
        errors.push(`Duplicate finding id: ${item.id}`);
      }
      knownRefs.add(item.id);

      if (typeof item.coi_flag !== 'boolean') {
        errors.push(`KILL-GATE [${item.id}]: coi_flag must be a boolean`);
      }
      if (!ALLOWED_TIERS.has(item.source_tier)) {
        errors.push(`Invalid source_tier for ${item.id}: ${item.source_tier}`);
      }
      if (!Array.isArray(item.urls) || item.urls.length === 0 || !item.urls.every(isValidHttpsUrl)) {
        errors.push(`KILL-GATE [${item.id}]: must include at least one valid https:// URL`);
      }
      if (!item.metric_definition || typeof item.metric_definition !== 'string') {
        errors.push(`Missing metric_definition for ${item.id}`);
      }
    }
  }

  // 3. Explicit NULL gaps (N01..N04) — must remain strictly NULL with zero fabricated values
  if (!Array.isArray(data.explicit_gaps) || data.explicit_gaps.length < 4) {
    errors.push('explicit_gaps must contain at least 4 explicit NULL gap entries (N01–N04)');
  } else {
    for (const gap of data.explicit_gaps) {
      if (!/^N\d{2}$/.test(String(gap.id))) {
        errors.push(`Invalid gap id: ${gap.id}`);
      }
      knownRefs.add(gap.id);
      if (gap.value !== null || gap.source_tier !== null || gap.coi_flag !== null || gap.url !== null) {
        errors.push(`Gap ${gap.id} must keep value, source_tier, coi_flag, and url strictly null`);
      }
      if (gap.status !== 'NULL') {
        errors.push(`Gap ${gap.id} status must equal "NULL"`);
      }
    }
  }

  // 4. Adoption synthesis, maturity concept map, and scenario playbooks must cite valid refs & boolean coi_flag
  for (const [sectionName, list] of [
    ['executive_synthesis', data.executive_synthesis],
    ['maturity_stages', data.maturity_stages],
    ['scenario_playbooks', data.scenario_playbooks],
  ]) {
    if (!Array.isArray(list) || list.length === 0) {
      errors.push(`${sectionName} must be a non-empty array`);
      continue;
    }
    for (const entry of list) {
      if (typeof entry.coi_flag !== 'boolean') {
        errors.push(`KILL-GATE [${sectionName}.${entry.id}]: coi_flag must be a boolean`);
      }
      if (!Array.isArray(entry.evidence_refs) || entry.evidence_refs.length === 0) {
        errors.push(`${sectionName}.${entry.id} must cite at least one evidence_ref`);
      } else {
        for (const ref of entry.evidence_refs) {
          if (!knownRefs.has(ref)) {
            errors.push(`${sectionName}.${entry.id} cites unknown evidence_ref: ${ref}`);
          }
        }
      }
    }
  }

  // 5. Executive AI signals (C07, Vendor/COI)
  const aiSignals = data.executive_ai_signals;
  if (!aiSignals || aiSignals.coi_flag !== true || !isValidHttpsUrl(aiSignals.url) || !knownRefs.has(aiSignals.finding_ref)) {
    errors.push('executive_ai_signals must reference a valid finding, carry coi_flag=true, and a valid https:// URL');
  }

  // 6. DSAG ERP Proxy separation (@DataScientist + @BILead guardrail)
  if (data.dsag_erp_proxy?.non_homogeneous_series !== true) {
    errors.push('dsag_erp_proxy.non_homogeneous_series must be true (DSAG 2025 vs 2026 cannot be merged)');
  }
  const cohorts = data.dsag_erp_proxy?.cohorts ?? [];
  if (cohorts.length !== 2) {
    errors.push('dsag_erp_proxy.cohorts must contain exactly 2 separated cohorts (2025 and 2026)');
  } else {
    const c2025 = cohorts.find((c) => c.year === 2025);
    const c2026 = cohorts.find((c) => c.year === 2026);
    if (!c2025 || c2025.sample_size !== 243 || c2025.coi_flag !== true) {
      errors.push('DSAG 2025 cohort must have sample_size=243 and coi_flag=true');
    }
    if (!c2026 || c2026.sample_size !== 198 || c2026.coi_flag !== false) {
      errors.push('DSAG 2026 cohort must have sample_size=198 and coi_flag=false');
    }
    for (const c of cohorts) {
      if (!isValidHttpsUrl(c.url)) {
        errors.push(`KILL-GATE [${c.id}]: invalid https:// URL`);
      }
    }
  }

  // 7. Global 4-axis benchmarks
  const expectedRegions = ['DACH', 'USA', 'China', 'RoE'];
  if (!Array.isArray(data.global_benchmarks) || data.global_benchmarks.length !== 4) {
    errors.push('global_benchmarks must contain exactly 4 comparable axes');
  } else {
    for (const row of data.global_benchmarks) {
      for (const reg of expectedRegions) {
        const cell = row.regions?.[reg];
        if (!cell) {
          errors.push(`Missing benchmark cell ${row.axis_id}.${reg}`);
          continue;
        }
        if (cell.is_null === true) {
          if (cell.source_tier !== null || cell.coi_flag !== null) {
            errors.push(`NULL benchmark cell ${row.axis_id}.${reg} must have null source_tier and coi_flag`);
          }
        } else {
          if (typeof cell.coi_flag !== 'boolean') {
            errors.push(`KILL-GATE [${row.axis_id}.${reg}]: non-NULL cell must have boolean coi_flag`);
          }
          if (!Array.isArray(cell.urls) || cell.urls.length === 0 || !cell.urls.every(isValidHttpsUrl)) {
            errors.push(`KILL-GATE [${row.axis_id}.${reg}]: non-NULL cell must have valid https:// URL(s)`);
          }
        }
      }
    }
  }

  // 8. Traceability URLs
  if (!Array.isArray(data.traceability) || data.traceability.length === 0) {
    errors.push('traceability must be a non-empty array');
  } else {
    for (const row of data.traceability) {
      if (!Array.isArray(row.urls) || row.urls.length === 0 || !row.urls.every(isValidHttpsUrl)) {
        errors.push(`Traceability row "${row.source_label}" missing valid https:// URL(s)`);
      }
    }
  }

  // 9. Zero PII & Zero sanctioned geographies across serialized payload
  const serialized = JSON.stringify(data);
  if (PII_PATTERN.test(serialized)) {
    errors.push('PII email pattern detected in observatory.json');
  }
  const scrubbed = JSON.stringify({ ...data, metadata: { ...data.metadata, provenance_guarantees: [] } });
  if (SANCTIONED_GEO_PATTERN.test(scrubbed)) {
    errors.push('Sanctioned geography reference (ru/mm) detected in dataset payload');
  }

  return errors;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const raw = fs.readFileSync(DATA_PATH, 'utf8');
  const data = JSON.parse(raw);
  const errors = validateObservatoryData(data);
  const report = {
    tool: 'validate-data',
    dataset: path.relative(ROOT, DATA_PATH),
    executive_insights: data.executive_synthesis?.length ?? 0,
    maturity_stages: data.maturity_stages?.length ?? 0,
    scenario_playbooks: data.scenario_playbooks?.length ?? 0,
    dach_findings: data.dach_findings?.length ?? 0,
    global_axes: data.global_benchmarks?.length ?? 0,
    explicit_gaps: data.explicit_gaps?.length ?? 0,
    traceability_rows: data.traceability?.length ?? 0,
    errors_count: errors.length,
    errors,
    status: errors.length === 0 ? 'PASS' : 'FAIL',
  };
  console.log(JSON.stringify(report, null, 2));
  if (errors.length > 0) process.exit(1);
}

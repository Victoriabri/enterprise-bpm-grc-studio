#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Offline Process Mining CLI & Library (Zero-Dep Node.js ESM)
// Computes process variants, CHG-01 conformance, p50/p90 cycle time, first-pass rate, and DMN distribution.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const CANONICAL_CHG01_PATHS = [
  ['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_DECIDED', 'CHANGE_DEPLOYED', 'CLOSED'],
  ['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_DECIDED', 'CHANGE_DEPLOYED', 'COMPENSATED_AND_ESCALATED', 'CLOSED'],
  ['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_DECIDED', 'CLOSED'],
];

function percentile(sortedValues, p) {
  if (sortedValues.length === 0) return null;
  const idx = Math.ceil((p / 100) * sortedValues.length) - 1;
  const clamped = Math.max(0, Math.min(sortedValues.length - 1, idx));
  return Math.round(sortedValues[clamped] * 100) / 100;
}

function arraysEqual(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/**
 * Compute process mining KPIs from an array of event objects.
 */
export function mineEventLog(events, options = {}) {
  const processFilter = options.processId ?? null;
  const minCases = Number.isInteger(options.minCases) && options.minCases >= 1 ? options.minCases : 5;

  if (!Array.isArray(events)) {
    throw new TypeError('events must be an array');
  }

  const filtered = processFilter
    ? events.filter((e) => e && e.process_id === processFilter)
    : events.filter((e) => e && typeof e.case_id === 'string');

  const casesMap = new Map();
  const dmnCounts = Object.create(null);
  let validEventsCount = 0;

  for (const ev of filtered) {
    if (!ev.case_id || !ev.activity) continue;
    validEventsCount += 1;
    if (!casesMap.has(ev.case_id)) {
      casesMap.set(ev.case_id, {
        case_id: ev.case_id,
        process_id: ev.process_id ?? 'UNKNOWN',
        events: [],
      });
    }
    casesMap.get(ev.case_id).events.push(ev);
    if (typeof ev.dmn_rule === 'string' && ev.dmn_rule.length > 0) {
      dmnCounts[ev.dmn_rule] = (dmnCounts[ev.dmn_rule] ?? 0) + 1;
    }
  }

  const casesCount = casesMap.size;
  if (casesCount < minCases) {
    return {
      tool: 'event-log-miner',
      version: '1.0.0',
      status: 'SKIP',
      reason: 'insufficient_sample_size',
      process_filter: processFilter ?? 'ALL',
      min_cases_required: minCases,
      cases_count: casesCount,
      events_count: validEventsCount,
      variants_count: 0,
      top_variants: [],
      cycle_time_minutes: { p50: null, p90: null, valid_samples: 0 },
      chg01_conformance_pct: null,
      chg01_first_pass_pct: null,
      dmn_rule_distribution: dmnCounts,
    };
  }

  const variantCounts = new Map();
  const durationsMin = [];
  let chg01Total = 0;
  let chg01Conformant = 0;
  let chg01FirstPass = 0;

  for (const c of casesMap.values()) {
    c.events.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    const trace = c.events.map((e) => e.activity);
    const variantKey = `${c.process_id}: ${trace.join(' -> ')}`;
    variantCounts.set(variantKey, (variantCounts.get(variantKey) ?? 0) + 1);

    const startMs = Date.parse(c.events[0].timestamp);
    const endMs = Date.parse(c.events[c.events.length - 1].timestamp);
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      durationsMin.push((endMs - startMs) / 60000);
    }

    if (c.process_id === 'CHG-01') {
      chg01Total += 1;
      const isConformant = CANONICAL_CHG01_PATHS.some((canon) => arraysEqual(trace, canon));
      if (isConformant) {
        chg01Conformant += 1;
      }
      const hasCompensation = trace.includes('COMPENSATED_AND_ESCALATED');
      const lastOutcome = c.events[c.events.length - 1]?.outcome;
      if (isConformant && !hasCompensation && lastOutcome === 'success') {
        chg01FirstPass += 1;
      }
    }
  }

  durationsMin.sort((a, b) => a - b);
  const topVariants = [...variantCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([variant, count]) => ({ variant, count }));

  return {
    tool: 'event-log-miner',
    version: '1.0.0',
    status: 'PASS',
    reason: null,
    process_filter: processFilter ?? 'ALL',
    min_cases_required: minCases,
    cases_count: casesCount,
    events_count: validEventsCount,
    variants_count: variantCounts.size,
    top_variants: topVariants,
    cycle_time_minutes: {
      p50: percentile(durationsMin, 50),
      p90: percentile(durationsMin, 90),
      valid_samples: durationsMin.length,
    },
    chg01_conformance_pct: chg01Total > 0 ? Math.round((chg01Conformant / chg01Total) * 10000) / 100 : null,
    chg01_first_pass_pct: chg01Total > 0 ? Math.round((chg01FirstPass / chg01Total) * 10000) / 100 : null,
    dmn_rule_distribution: dmnCounts,
  };
}

function parseCliArgs(argv) {
  const args = { inFile: null, processId: null, minCases: 5, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--in' && argv[i + 1]) {
      args.inFile = argv[++i];
    } else if (token === '--process-id' && argv[i + 1]) {
      args.processId = argv[++i];
    } else if (token === '--min-cases' && argv[i + 1]) {
      const parsedMin = Number(argv[++i]);
      if (!Number.isInteger(parsedMin) || parsedMin < 1) {
        throw new Error('--min-cases must be a positive integer');
      }
      args.minCases = parsedMin;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const cli = parseCliArgs(process.argv.slice(2));
    if (cli.help) {
      console.log('Usage: node automation/event-log-miner.mjs --in <file.json> [--process-id CHG-01] [--min-cases 5] [--json]');
      process.exit(0);
    }
    const defaultInput = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'sample-event-log.json');
    const targetPath = path.resolve(cli.inFile ?? defaultInput);
    const raw = fs.readFileSync(targetPath, 'utf8');
    const parsed = JSON.parse(raw);
    const events = Array.isArray(parsed) ? parsed : parsed.events;
    const report = mineEventLog(events, { processId: cli.processId, minCases: cli.minCases });
    if (cli.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`[${report.status}] cases=${report.cases_count} variants=${report.variants_count} chg01_conformance=${report.chg01_conformance_pct}% p50=${report.cycle_time_minutes.p50}m p90=${report.cycle_time_minutes.p90}m`);
    }
    process.exit(0);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Deterministic CSV exporter & parity checker from canonical data/observatory.json.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA_PATH = path.join(ROOT, 'data', 'observatory.json');

function csvEscape(value) {
  const str = value === null || value === undefined ? 'NULL' : String(value);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function toCsv(headers, rows) {
  const lines = [headers.map(csvEscape).join(',')];
  for (const row of rows) {
    lines.push(headers.map((h) => csvEscape(row[h])).join(','));
  }
  return `${lines.join('\n')}\n`;
}

export function buildCsvOutputs(data) {
  const findingsCsv = toCsv(
    ['id', 'axis', 'title', 'metric_definition', 'region', 'year', 'source_tier', 'coi_flag', 'level', 'sample_size', 'urls'],
    data.dach_findings.map((f) => ({
      ...f,
      urls: f.urls.join(' | '),
    })),
  );

  const gapsCsv = toCsv(
    ['id', 'metric_definition', 'region', 'year', 'source_tier', 'coi_flag', 'url', 'value', 'status', 'reason'],
    data.explicit_gaps,
  );

  const benchmarkRows = [];
  for (const axis of data.global_benchmarks) {
    for (const [regionKey, cell] of Object.entries(axis.regions)) {
      benchmarkRows.push({
        axis_id: axis.axis_id,
        axis: axis.axis,
        region_key: regionKey,
        region_label: cell.region_label,
        summary: cell.summary,
        source_tier: cell.source_tier,
        coi_flag: cell.coi_flag,
        level: cell.level,
        is_null: cell.is_null,
        urls: cell.urls.length > 0 ? cell.urls.join(' | ') : 'NULL',
      });
    }
  }
  const benchmarksCsv = toCsv(
    ['axis_id', 'axis', 'region_key', 'region_label', 'summary', 'source_tier', 'coi_flag', 'level', 'is_null', 'urls'],
    benchmarkRows,
  );

  return {
    'data/dach_findings.csv': findingsCsv,
    'data/explicit_gaps.csv': gapsCsv,
    'data/global_benchmarks.csv': benchmarksCsv,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const checkOnly = process.argv.includes('--check');
  const data = JSON.parse(fs.readFileSync(DATA_PATH, 'utf8'));
  const outputs = buildCsvOutputs(data);
  const drifts = [];

  for (const [relPath, expected] of Object.entries(outputs)) {
    const absPath = path.join(ROOT, relPath);
    if (checkOnly) {
      const actual = fs.existsSync(absPath) ? fs.readFileSync(absPath, 'utf8') : null;
      if (actual !== expected) {
        drifts.push(relPath);
      }
    } else {
      fs.writeFileSync(absPath, expected, 'utf8');
    }
  }

  if (checkOnly) {
    console.log(JSON.stringify({ tool: 'export-csv', mode: 'check', drifts, status: drifts.length === 0 ? 'PASS' : 'FAIL' }, null, 2));
    if (drifts.length > 0) process.exit(1);
  } else {
    console.log(JSON.stringify({ tool: 'export-csv', mode: 'write', files: Object.keys(outputs), status: 'PASS' }, null, 2));
  }
}

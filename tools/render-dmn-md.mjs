#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Deterministic 0-deps DMN 1.5 XML -> Markdown Mirror Generator (Dual Standard)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseDmnDecisionTable } from '../automation/dmn-evaluator.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DMN_DIR = path.join(REPO_ROOT, 'models', 'dmn');
const OUT_DIR = path.join(REPO_ROOT, 'docs', 'decisions');

function escCell(val) {
  return String(val ?? '-').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function renderDmnToMarkdown(rawXml, sourceRelPath) {
  const table = parseDmnDecisionTable(rawXml, sourceRelPath);
  const lines = [
    '<!-- SPDX-License-Identifier: MIT -->',
    `# ${table.name || table.id} (Derived Markdown Mirror)`,
    '',
    `> **Dual Standard Notice:** Derived deterministically from canonical OMG DMN 1.5 XML [\`${sourceRelPath}\`](../../${sourceRelPath}). Do not edit manually; regenerate via \`node tools/render-dmn-md.mjs\`.`,
    '',
    `- **Decision ID:** \`${table.decisionId || table.id}\``,
    `- **Decision Table ID:** \`${table.id}\``,
    `- **Hit Policy:** \`${table.hitPolicy}${table.aggregation ? ` (${table.aggregation})` : ''}\``,
    '',
  ];

  const headers = [
    'Rule ID',
    ...table.inputs.map((i) => `Input: \`${i.name || i.label || i.id}\` (\`${i.typeRef || 'Any'}\`)`),
    ...table.outputs.map((o) => `Output: \`${o.name}\` (\`${o.typeRef || 'Any'}\`)`),
  ];
  lines.push(`| ${headers.map(escCell).join(' | ')} |`);
  lines.push(`| ${headers.map(() => ':---').join(' | ')} |`);

  for (const r of table.rules) {
    const row = [
      `\`${r.id}\``,
      ...r.inputEntries.map((c) => `\`${c || '-'}\``),
      ...r.outputEntries.map((c) => `\`${c}\``),
    ];
    lines.push(`| ${row.map(escCell).join(' | ')} |`);
  }

  if (table.outputs.some((o) => o.hasDefault)) {
    const defRow = [
      '`DEFAULT (Fail-Closed)`',
      ...table.inputs.map(() => '*(no rule matched)*'),
      ...table.outputs.map((o) => (o.hasDefault ? `\`${JSON.stringify(o.defaultValue)}\`` : '`null`')),
    ];
    lines.push(`| ${defRow.map(escCell).join(' | ')} |`);
  }

  lines.push('');
  return `${lines.join('\n')}`;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const checkMode = process.argv.includes('--check');
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const files = fs.readdirSync(DMN_DIR).filter((f) => f.endsWith('.dmn')).sort();
  let drift = 0;
  for (const f of files) {
    const srcRel = `models/dmn/${f}`;
    const rawXml = fs.readFileSync(path.join(DMN_DIR, f), 'utf8');
    const md = renderDmnToMarkdown(rawXml, srcRel);
    const outPath = path.join(OUT_DIR, f.replace(/\.dmn$/, '.md'));
    if (checkMode) {
      const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : null;
      if (existing !== md) {
        console.error(`[DRIFT] ${path.relative(REPO_ROOT, outPath)} does not match canonical ${srcRel}`);
        drift += 1;
      }
    } else {
      fs.writeFileSync(outPath, md, 'utf8');
      console.log(`[OK] Derived ${path.relative(REPO_ROOT, outPath)} from ${srcRel}`);
    }
  }
  if (checkMode && drift > 0) process.exit(1);
}

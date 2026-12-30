#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Deterministic 0-deps DMN 1.5 Level 3 XML -> Markdown Mirror Generator (Dual Standard)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DMN_DIR = path.join(REPO_ROOT, 'models', 'dmn');
const OUT_DIR = path.join(REPO_ROOT, 'docs', 'decisions');

const esc = (s) => String(s ?? '-').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
const unescXml = (s) => String(s ?? '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"');
const attr = (tag, name) => {
  const m = tag.match(new RegExp(`${name}="([^"]*)"`));
  return m ? unescXml(m[1]) : '';
};

export function renderDmnToMarkdown(rawXml, sourceRelPath) {
  const defMatch = rawXml.match(/<definitions\b[^>]*>/);
  const title = attr(defMatch?.[0] || '', 'name') || path.basename(sourceRelPath);
  const lines = [
    '<!-- SPDX-License-Identifier: MIT -->',
    `# ${title} (Derived Markdown Mirror)`,
    '',
    `> **Dual Standard Notice:** Derived deterministically from canonical OMG DMN 1.5 XML [\`${sourceRelPath}\`](../../${sourceRelPath}). Do not edit manually; regenerate via \`node tools/render-dmn-md.mjs\`.`,
    '',
  ];

  const dsMatch = rawXml.match(/<decisionService\b([^>]*)>/);
  if (dsMatch) {
    lines.push(`- **Decision Service:** \`${attr(dsMatch[0], 'id')}\` (${attr(dsMatch[0], 'name')})`);
  }
  const bkms = [...rawXml.matchAll(/<businessKnowledgeModel\b[^>]*>/g)].map((m) => `\`${attr(m[0], 'id')}\``);
  if (bkms.length) lines.push(`- **Business Knowledge Models (BKM):** ${bkms.join(', ')}`);
  lines.push('');

  const decRe = /<decision\b([^>]*)>([\s\S]*?)<\/decision>/g;
  for (const dm of rawXml.matchAll(decRe)) {
    const decId = attr(dm[1], 'id');
    const decName = attr(dm[1], 'name') || decId;
    const body = dm[2];
    const dtMatch = body.match(/<decisionTable\b([^>]*)>([\s\S]*?)<\/decisionTable>/);
    if (!dtMatch) {
      lines.push(`## \`${decId}\` — ${decName} (Full FEEL Context Expression)`, '');
      for (const ce of body.matchAll(/<contextEntry\b[^>]*>([\s\S]*?)<\/contextEntry>/g)) {
        const vName = attr(ce[1].match(/<variable\b[^>]*>/)?.[0] || '', 'name') || 'result';
        const expr = unescXml(ce[1].match(/<text>([\s\S]*?)<\/text>/)?.[1] || '');
        lines.push(`- \`${vName}\` = \`${esc(expr)}\``);
      }
      lines.push('');
      continue;
    }

    const dtId = attr(dtMatch[1], 'id');
    const hitPolicy = attr(dtMatch[1], 'hitPolicy') || 'UNIQUE';
    const dtBody = dtMatch[2];
    const inputs = [...dtBody.matchAll(/<input\b([^>]*)>([\s\S]*?)<\/input>/g)].map((m) => ({
      label: attr(m[1], 'label') || attr(m[1], 'id'),
      expr: unescXml(m[2].match(/<text>([\s\S]*?)<\/text>/)?.[1] || ''),
    }));
    const outputs = [...dtBody.matchAll(/<output\b([^>]*)>([\s\S]*?)<\/output>/g)].map((m) => ({
      name: attr(m[1], 'name') || attr(m[1], 'label') || attr(m[1], 'id'),
      def: m[2].match(/<defaultOutputEntry\b[^>]*>\s*<text>([\s\S]*?)<\/text>/)?.[1] ?? null,
    }));

    lines.push(`## \`${decId}\` — ${decName}`, '');
    lines.push(`- **Decision Table ID:** \`${dtId}\` · **Hit Policy:** \`${hitPolicy}\``, '');
    const headers = ['Rule ID', ...inputs.map((i) => `In: ${i.label}`), ...outputs.map((o) => `Out: \`${o.name}\``)];
    lines.push(`| ${headers.map(esc).join(' | ')} |`);
    lines.push(`| ${headers.map(() => ':---').join(' | ')} |`);

    for (const rm of dtBody.matchAll(/<rule\b([^>]*)>([\s\S]*?)<\/rule>/g)) {
      const rId = attr(rm[1], 'id');
      const rBody = rm[2];
      const ins = [...rBody.matchAll(/<inputEntry\b[^>]*>\s*<text>([\s\S]*?)<\/text>/g)].map((x) => `\`${esc(unescXml(x[1]))}\``);
      const outs = [...rBody.matchAll(/<outputEntry\b[^>]*>\s*<text>([\s\S]*?)<\/text>/g)].map((x) => `\`${esc(unescXml(x[1]))}\``);
      lines.push(`| \`${rId}\` | ${[...ins, ...outs].join(' | ')} |`);
    }
    if (outputs.some((o) => o.def !== null)) {
      const defCells = outputs.map((o) => (o.def !== null ? `\`${esc(unescXml(o.def))}\`` : '`null`'));
      lines.push(`| \`DEFAULT (Fail-Closed)\` | ${inputs.map(() => '*(no match)*').join(' | ')} | ${defCells.join(' | ')} |`);
    }
    lines.push('');
  }
  return `${lines.join('\n')}`;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const checkMode = process.argv.includes('--check');
  fs.mkdirSync(OUT_DIR, { recursive: true });
  let drift = 0;
  for (const f of fs.readdirSync(DMN_DIR).filter((x) => x.endsWith('.dmn')).sort()) {
    const srcRel = `models/dmn/${f}`;
    const md = renderDmnToMarkdown(fs.readFileSync(path.join(DMN_DIR, f), 'utf8'), srcRel);
    const outPath = path.join(OUT_DIR, f.replace(/\.dmn$/, '.md'));
    if (checkMode) {
      if (!fs.existsSync(outPath) || fs.readFileSync(outPath, 'utf8') !== md) {
        console.error(`[DRIFT] ${path.relative(REPO_ROOT, outPath)} out of sync with ${srcRel}`);
        drift += 1;
      }
    } else {
      fs.writeFileSync(outPath, md, 'utf8');
      console.log(`[OK] Derived ${path.relative(REPO_ROOT, outPath)}`);
    }
  }
  if (checkMode && drift > 0) process.exit(1);
}

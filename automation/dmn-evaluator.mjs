// SPDX-License-Identifier: MIT
// Zero-Dependency OMG DMN 1.5 / FEEL 1.5 XML Decision Table Evaluator (ORIGINAL_SYNTHESIS)
// Enforces anti-XXE, XML size cap, and anti-symlink (lstatSync) guards.

import fs from 'node:fs';

const MAX_XML_BYTES = 1_048_576; // 1 MiB cap

function unescapeXml(str) {
  return str
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function stripComments(xml) {
  return xml.replace(/<!--[\s\S]*?-->/g, '');
}

function parseAttrs(raw) {
  const attrs = Object.create(null);
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*"([^"]*)"/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1]] = unescapeXml(m[2]);
  }
  return attrs;
}

function extractTags(xml, tagName) {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${tagName}\\b([^>]*?)(?:/>|>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${tagName}>)`,
    'g',
  );
  const results = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    results.push({ attrs: parseAttrs(m[1] ?? ''), body: m[2] ?? '' });
  }
  return results;
}

function extractText(body) {
  const textTags = extractTags(body, 'text');
  if (textTags.length === 0) return '';
  return unescapeXml(textTags[0].body).trim();
}

/**
 * Split a FEEL comma-separated expression list while respecting double quotes and parentheses/brackets.
 */
export function splitFeelList(expr) {
  const items = [];
  let current = '';
  let inString = false;
  let depth = 0;

  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (ch === '"' && expr[i - 1] !== '\\') {
      inString = !inString;
      current += ch;
    } else if (!inString && (ch === '(' || ch === '[')) {
      depth += 1;
      current += ch;
    } else if (!inString && (ch === ')' || ch === ']')) {
      depth = Math.max(0, depth - 1);
      current += ch;
    } else if (!inString && depth === 0 && ch === ',') {
      items.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim().length > 0) {
    items.push(current.trim());
  }
  return items;
}

/**
 * Parse a FEEL scalar literal (string, boolean, number, null).
 */
export function parseFeelLiteral(raw) {
  const trimmed = raw.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null') return null;
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    return Number(trimmed);
  }
  return trimmed;
}

function matchSingleFeelTest(testExpr, value) {
  const t = testExpr.trim();
  if (t === '-' || t === '') return true;

  // Negation: not(...)
  const notMatch = /^not\s*\(([\s\S]+)\)$/.exec(t);
  if (notMatch) {
    return !matchesFeelUnaryTest(notMatch[1], value);
  }

  // Numeric interval: [a..b], (a..b), ]a..b[, [a..b), (a..b], ]a..b], [a..b[
  const rangeMatch = /^([\[\(\]])\s*(-?\d+(?:\.\d+)?)\s*\.\.\s*(-?\d+(?:\.\d+)?)\s*([\]\)\[])$/.exec(t);
  if (rangeMatch) {
    if (typeof value !== 'number' || !Number.isFinite(value)) return false;
    const [, leftBracket, loRaw, hiRaw, rightBracket] = rangeMatch;
    const lo = Number(loRaw);
    const hi = Number(hiRaw);
    const leftOk = leftBracket === '[' ? value >= lo : value > lo;
    const rightOk = rightBracket === ']' ? value <= hi : value < hi;
    return leftOk && rightOk;
  }

  // Numeric comparison: <=, >=, <, >, !=, =
  const cmpMatch = /^(<=|>=|<|>|!=|=)\s*(-?\d+(?:\.\d+)?)$/.exec(t);
  if (cmpMatch) {
    if (typeof value !== 'number' || !Number.isFinite(value)) return false;
    const [, op, numRaw] = cmpMatch;
    const rhs = Number(numRaw);
    if (op === '<=') return value <= rhs;
    if (op === '>=') return value >= rhs;
    if (op === '<') return value < rhs;
    if (op === '>') return value > rhs;
    if (op === '!=') return value !== rhs;
    if (op === '=') return value === rhs;
  }

  // Literal equality (string, boolean, number, null)
  const lit = parseFeelLiteral(t);
  return value === lit;
}

/**
 * Evaluate a FEEL 1.5 unary test expression against a runtime value.
 */
export function matchesFeelUnaryTest(expr, value) {
  const trimmed = (expr ?? '').trim();
  if (trimmed === '-' || trimmed === '') return true;

  const notMatch = /^not\s*\(([\s\S]+)\)$/.exec(trimmed);
  if (notMatch) {
    return !matchesFeelUnaryTest(notMatch[1], value);
  }

  const parts = splitFeelList(trimmed);
  return parts.some((part) => matchSingleFeelTest(part, value));
}

/**
 * Parse a DMN 1.5 XML string into an executable decision table model (anti-XXE).
 */
export function parseDmnDecisionTable(rawXml, fileLabel = '<memory.dmn>') {
  if (typeof rawXml !== 'string') {
    throw new TypeError(`DMN XML must be a string (${fileLabel})`);
  }
  if (Buffer.byteLength(rawXml, 'utf8') > MAX_XML_BYTES) {
    throw new Error(`DMN XML exceeds ${MAX_XML_BYTES} byte cap (${fileLabel})`);
  }
  if (/<!DOCTYPE\b/i.test(rawXml) || /<!ENTITY\b/i.test(rawXml) || /<!NOTATION\b/i.test(rawXml)) {
    throw new Error(`Forbidden XXE declaration in DMN XML (${fileLabel})`);
  }

  const xml = stripComments(rawXml);
  const tables = extractTags(xml, 'decisionTable');
  if (tables.length === 0) {
    throw new Error(`No <decisionTable> found in ${fileLabel}`);
  }
  const tbl = tables[0];
  const hitPolicy = (tbl.attrs.hitPolicy ?? 'UNIQUE').toUpperCase();

  // Collect itemDefinitions for enum domain resolution
  const itemDefs = new Map();
  for (const idef of extractTags(xml, 'itemDefinition')) {
    const name = idef.attrs.name;
    if (!name) continue;
    const typeRefTags = extractTags(idef.body, 'typeRef');
    const avTags = extractTags(idef.body, 'allowedValues');
    const allowedValues = avTags.length > 0
      ? splitFeelList(extractText(avTags[0].body)).map(parseFeelLiteral)
      : null;
    itemDefs.set(name, {
      baseType: typeRefTags.length > 0 ? typeRefTags[0].body.trim() : null,
      allowedValues,
    });
  }

  const inputs = extractTags(tbl.body, 'input').map((inp) => {
    const exprTags = extractTags(inp.body, 'inputExpression');
    const exprName = exprTags.length > 0 ? extractText(exprTags[0].body) : (inp.attrs.label ?? inp.attrs.id);
    const declaredType = exprTags[0]?.attrs?.typeRef ?? 'string';
    const def = itemDefs.get(declaredType);
    const baseType = def?.baseType ?? declaredType;
    const ivTags = extractTags(inp.body, 'inputValues');
    const allowedValues = ivTags.length > 0
      ? splitFeelList(extractText(ivTags[0].body)).map(parseFeelLiteral)
      : (def?.allowedValues ?? null);
    return {
      id: inp.attrs.id ?? '',
      label: inp.attrs.label ?? '',
      name: exprName,
      typeRef: baseType,
      allowedValues,
    };
  });

  const outputs = extractTags(tbl.body, 'output').map((out) => {
    const ovTags = extractTags(out.body, 'outputValues');
    const defTags = extractTags(out.body, 'defaultOutputEntry');
    return {
      id: out.attrs.id ?? '',
      name: out.attrs.name ?? out.attrs.id ?? '',
      typeRef: out.attrs.typeRef ?? 'string',
      outputValues: ovTags.length > 0 ? splitFeelList(extractText(ovTags[0].body)).map(parseFeelLiteral) : null,
      hasDefault: defTags.length > 0,
      defaultValue: defTags.length > 0 ? parseFeelLiteral(extractText(defTags[0].body)) : undefined,
    };
  });

  const rules = extractTags(tbl.body, 'rule').map((r) => {
    const inputEntries = extractTags(r.body, 'inputEntry').map((ie) => extractText(ie.body));
    const outputEntries = extractTags(r.body, 'outputEntry').map((oe) => parseFeelLiteral(extractText(oe.body)));
    const isCatchAll = inputEntries.length > 0 && inputEntries.every((e) => e === '-' || e === '');
    return {
      id: r.attrs.id ?? '',
      inputEntries,
      outputEntries,
      isCatchAll,
    };
  });

  return {
    id: tbl.attrs.id ?? '',
    hitPolicy,
    inputs,
    outputs,
    rules,
  };
}

/**
 * Safely load and parse a DMN XML file from disk (rejects symlinks and oversized files).
 */
export function loadDmnTableFromFile(filePath) {
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink()) {
    throw new Error(`Symlink rejected for DMN model: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`DMN model path is not a regular file: ${filePath}`);
  }
  if (stat.size > MAX_XML_BYTES) {
    throw new Error(`DMN file exceeds ${MAX_XML_BYTES} byte cap: ${filePath}`);
  }
  const rawXml = fs.readFileSync(filePath, 'utf8');
  return parseDmnDecisionTable(rawXml, filePath);
}

function isValidInputValue(inp, value) {
  if (inp.typeRef === 'boolean') return typeof value === 'boolean';
  if (inp.typeRef === 'number') return typeof value === 'number' && Number.isFinite(value);
  if (inp.typeRef === 'string') {
    if (typeof value !== 'string') return false;
    if (inp.allowedValues && !inp.allowedValues.includes(value)) return false;
    return true;
  }
  return value !== undefined && value !== null;
}

function buildRuleOutput(table, rule) {
  const out = {};
  for (let i = 0; i < table.outputs.length; i += 1) {
    out[table.outputs[i].name] = rule.outputEntries[i];
  }
  return { ruleId: rule.id, matched: true, output: out };
}

function buildDefaultOutput(table) {
  const catchAll = table.rules.find((r) => r.isCatchAll);
  if (catchAll) {
    return buildRuleOutput(table, catchAll);
  }
  const out = {};
  for (const col of table.outputs) {
    out[col.name] = col.hasDefault ? col.defaultValue : null;
  }
  return { ruleId: null, matched: false, output: out };
}

/**
 * Evaluate a parsed DMN 1.5 decision table against an input object.
 * Supports FIRST, UNIQUE, and PRIORITY hit policies with fail-closed domain enforcement.
 */
export function evaluateDmnTable(table, input, options = {}) {
  const enforceCompleteDomain = options.enforceCompleteDomain ?? false;

  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return buildDefaultOutput(table);
  }

  if (enforceCompleteDomain) {
    for (const inp of table.inputs) {
      if (!isValidInputValue(inp, input[inp.name])) {
        return buildDefaultOutput(table);
      }
    }
  }

  const matchedRules = [];
  for (const rule of table.rules) {
    let allMatch = true;
    for (let i = 0; i < table.inputs.length; i += 1) {
      const inp = table.inputs[i];
      const expr = rule.inputEntries[i] ?? '-';
      const val = input[inp.name];
      if (expr !== '-' && !isValidInputValue(inp, val)) {
        allMatch = false;
        break;
      }
      if (!matchesFeelUnaryTest(expr, val)) {
        allMatch = false;
        break;
      }
    }
    if (allMatch) {
      if (table.hitPolicy === 'FIRST') {
        return buildRuleOutput(table, rule);
      }
      matchedRules.push(rule);
    }
  }

  if (matchedRules.length === 0) {
    return buildDefaultOutput(table);
  }

  if (table.hitPolicy === 'PRIORITY') {
    matchedRules.sort((a, b) => {
      for (let i = 0; i < table.outputs.length; i += 1) {
        const ov = table.outputs[i].outputValues;
        if (!ov) continue;
        const ra = ov.indexOf(a.outputEntries[i]);
        const rb = ov.indexOf(b.outputEntries[i]);
        const normA = ra === -1 ? Number.MAX_SAFE_INTEGER : ra;
        const normB = rb === -1 ? Number.MAX_SAFE_INTEGER : rb;
        if (normA !== normB) return normA - normB;
      }
      return 0;
    });
    return buildRuleOutput(table, matchedRules[0]);
  }

  return buildRuleOutput(table, matchedRules[0]);
}

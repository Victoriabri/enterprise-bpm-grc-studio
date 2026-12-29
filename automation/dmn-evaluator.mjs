// SPDX-License-Identifier: MIT
// Zero-Dependency OMG DMN 1.5 / S-FEEL 1.5 XML Decision Table Evaluator
// Enforces anti-XXE, XML size cap, anti-symlink (lstatSync), trivalent FEEL logic,
// ISO-31-11 intervals, and all 7 OMG DMN 1.5 hit policies.

import fs from 'node:fs';

const MAX_XML_BYTES = 1_048_576; // 1 MiB cap
const ISO_INTERVAL_AT_RE = /^[\[\(\]]\s*-?\d+(?:\.\d+)?\s*\.\.\s*-?\d+(?:\.\d+)?\s*[\]\)\[]/;
const ISO_INTERVAL_FULL_RE = /^([\[\(\]])\s*(-?\d+(?:\.\d+)?)\s*\.\.\s*(-?\d+(?:\.\d+)?)\s*([\]\)\[])$/;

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
 * Split a FEEL 1.5 comma-separated expression list while respecting double quotes,
 * nested parentheses/brackets, and ISO-31-11 open/half-open intervals (e.g. `]1..5[, [10..20]`).
 */
export function splitFeelList(expr) {
  const items = [];
  let current = '';
  let inString = false;
  let escaped = false;
  let parenDepth = 0;
  let bracketDepth = 0;

  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (inString) {
      current += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      current += ch;
      continue;
    }

    if (!inString && parenDepth === 0 && bracketDepth === 0 && (ch === '[' || ch === ']' || ch === '(')) {
      const intervalMatch = ISO_INTERVAL_AT_RE.exec(expr.slice(i));
      if (intervalMatch) {
        current += intervalMatch[0];
        i += intervalMatch[0].length - 1;
        continue;
      }
    }

    if (!inString && ch === '(') {
      parenDepth += 1;
      current += ch;
    } else if (!inString && ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
      current += ch;
    } else if (!inString && ch === '[') {
      bracketDepth += 1;
      current += ch;
    } else if (!inString && ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
      current += ch;
    } else if (!inString && parenDepth === 0 && bracketDepth === 0 && ch === ',') {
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
 * Parse a FEEL scalar or list literal (string, boolean, number, null, list).
 */
export function parseFeelLiteral(raw) {
  const trimmed = (raw ?? '').trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null') return null;
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) {
    return Number(trimmed);
  }
  if (trimmed.startsWith('[') && trimmed.endsWith(']') && !ISO_INTERVAL_FULL_RE.test(trimmed)) {
    const inner = trimmed.slice(1, -1).trim();
    if (inner === '') return [];
    return splitFeelList(inner).map(parseFeelLiteral);
  }
  return trimmed;
}

function feelDeepEqual(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, idx) => feelDeepEqual(v, b[idx]));
  }
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    return keysA.every((k) => Object.prototype.hasOwnProperty.call(b, k) && feelDeepEqual(a[k], b[k]));
  }
  return false;
}

/**
 * Evaluate a single S-FEEL 1.5 unary test atom using three-valued logic (true | false | null).
 * Per OMG DMN 1.5 §10.3.2.15, relational/interval comparisons against null or NaN yield null,
 * and not(null) yields null (fail-closed, never true).
 */
function evalSingleFeelAtom(testExpr, value) {
  const t = testExpr.trim();
  if (t === '-' || t === '') return true;

  // Negation: not(...)
  const notMatch = /^not\s*\(([\s\S]+)\)$/.exec(t);
  if (notMatch) {
    const inner = evalFeelUnaryTest(notMatch[1], value);
    return inner === null ? null : !inner;
  }

  // Numeric interval: [a..b], (a..b), ]a..b[, [a..b), (a..b], ]a..b], [a..b[
  const rangeMatch = ISO_INTERVAL_FULL_RE.exec(t);
  if (rangeMatch) {
    const [, leftBracket, loRaw, hiRaw, rightBracket] = rangeMatch;
    const lo = Number(loRaw);
    const hi = Number(hiRaw);
    const loInc = leftBracket === '[';
    const hiInc = rightBracket === ']';
    if (lo > hi || (lo === hi && (!loInc || !hiInc))) {
      throw new Error(`Invalid empty/inverted FEEL interval: ${t}`);
    }
    if (value === null || value === undefined || typeof value !== 'number' || !Number.isFinite(value)) {
      return null;
    }
    const leftOk = loInc ? value >= lo : value > lo;
    const rightOk = hiInc ? value <= hi : value < hi;
    return leftOk && rightOk;
  }

  // Numeric comparison: <=, >=, <, >, !=
  const cmpMatch = /^(<=|>=|<|>|!=)\s*(-?\d+(?:\.\d+)?)$/.exec(t);
  if (cmpMatch) {
    if (value === null || value === undefined || typeof value !== 'number' || !Number.isFinite(value)) {
      return null;
    }
    const [, op, numRaw] = cmpMatch;
    const rhs = Number(numRaw);
    if (op === '<=') return value <= rhs;
    if (op === '>=') return value >= rhs;
    if (op === '<') return value < rhs;
    if (op === '>') return value > rhs;
    if (op === '!=') return value !== rhs;
  }

  // Literal equality (string, boolean, number, null, list)
  const lit = parseFeelLiteral(t);
  if (lit === null) return value === null || value === undefined;
  if (value === null || value === undefined) return false;
  if (typeof value === 'number' && !Number.isFinite(value)) return null;
  return feelDeepEqual(value, lit);
}

/**
 * Evaluate a FEEL 1.5 unary test expression using three-valued logic (returns true | false | null).
 */
export function evalFeelUnaryTest(expr, value) {
  const trimmed = (expr ?? '').trim();
  if (trimmed === '-' || trimmed === '') return true;

  const notMatch = /^not\s*\(([\s\S]+)\)$/.exec(trimmed);
  if (notMatch) {
    const inner = evalFeelUnaryTest(notMatch[1], value);
    return inner === null ? null : !inner;
  }

  const parts = splitFeelList(trimmed);
  let sawNull = false;
  for (const part of parts) {
    const res = evalSingleFeelAtom(part, value);
    if (res === true) return true;
    if (res === null) sawNull = true;
  }
  return sawNull ? null : false;
}

/**
 * Boolean convenience wrapper: returns true strictly when FEEL unary test evaluates to true.
 */
export function matchesFeelUnaryTest(expr, value) {
  return evalFeelUnaryTest(expr, value) === true;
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
  const aggregation = tbl.attrs.aggregation ? tbl.attrs.aggregation.toUpperCase() : null;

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
    const rawOv = ovTags.length > 0 ? splitFeelList(extractText(ovTags[0].body)) : null;
    return {
      id: out.attrs.id ?? '',
      name: out.attrs.name ?? out.attrs.id ?? '',
      typeRef: out.attrs.typeRef ?? 'string',
      outputValues: rawOv ? rawOv.map((v) => (ISO_INTERVAL_FULL_RE.test(v) ? v : parseFeelLiteral(v))) : null,
      outputValuesRaw: rawOv,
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
    aggregation,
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

function buildRuleOutputObj(table, rule) {
  const out = {};
  for (let i = 0; i < table.outputs.length; i += 1) {
    out[table.outputs[i].name] = rule.outputEntries[i];
  }
  return out;
}

function buildRuleOutput(table, rule) {
  return { ruleId: rule.id, matched: true, output: buildRuleOutputObj(table, rule) };
}

function buildDefaultOutput(table) {
  if (table.hitPolicy === 'RULE ORDER' || table.hitPolicy === 'OUTPUT ORDER') {
    return { ruleId: null, matched: false, output: [] };
  }
  if (table.hitPolicy === 'COLLECT') {
    if (table.aggregation === 'COUNT') {
      return { ruleId: null, matched: false, output: 0 };
    }
    if (table.aggregation === 'SUM' || table.aggregation === 'MIN' || table.aggregation === 'MAX') {
      return { ruleId: null, matched: false, output: null };
    }
    return { ruleId: null, matched: false, output: [] };
  }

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

function compareByPriority(table, a, b) {
  for (let i = 0; i < table.outputs.length; i += 1) {
    const ov = table.outputs[i].outputValues;
    if (!ov) continue;
    const ra = ov.findIndex((v) => feelDeepEqual(v, a.outputEntries[i]));
    const rb = ov.findIndex((v) => feelDeepEqual(v, b.outputEntries[i]));
    const normA = ra === -1 ? Number.MAX_SAFE_INTEGER : ra;
    const normB = rb === -1 ? Number.MAX_SAFE_INTEGER : rb;
    if (normA !== normB) return normA - normB;
  }
  return 0;
}

/**
 * Evaluate a parsed DMN 1.5 decision table against an input object.
 * Supports all 7 OMG DMN 1.5 hit policies: UNIQUE, FIRST, PRIORITY, ANY,
 * COLLECT (+ / < / > / #), RULE ORDER, and OUTPUT ORDER.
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
      if (expr !== '-' && expr !== '' && !matchesFeelUnaryTest(expr, val)) {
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

  if (table.hitPolicy === 'UNIQUE') {
    if (matchedRules.length > 1) {
      const ids = matchedRules.map((r) => r.id).join(', ');
      throw new Error(`DMN_UNIQUE_MULTI_MATCH: UNIQUE table '${table.id}' matched multiple rules (${ids})`);
    }
    return buildRuleOutput(table, matchedRules[0]);
  }

  if (table.hitPolicy === 'ANY') {
    const firstOut = buildRuleOutputObj(table, matchedRules[0]);
    for (let i = 1; i < matchedRules.length; i += 1) {
      const otherOut = buildRuleOutputObj(table, matchedRules[i]);
      if (!feelDeepEqual(firstOut, otherOut)) {
        throw new Error(
          `DMN_ANY_CONFLICT: ANY table '${table.id}' matched rules '${matchedRules[0].id}' and '${matchedRules[i].id}' with conflicting outputs`,
        );
      }
    }
    return buildRuleOutput(table, matchedRules[0]);
  }

  if (table.hitPolicy === 'PRIORITY') {
    matchedRules.sort((a, b) => compareByPriority(table, a, b));
    return buildRuleOutput(table, matchedRules[0]);
  }

  if (table.hitPolicy === 'RULE ORDER') {
    return {
      ruleId: matchedRules.map((r) => r.id),
      matched: true,
      output: matchedRules.map((r) => buildRuleOutputObj(table, r)),
    };
  }

  if (table.hitPolicy === 'OUTPUT ORDER') {
    matchedRules.sort((a, b) => compareByPriority(table, a, b));
    return {
      ruleId: matchedRules.map((r) => r.id),
      matched: true,
      output: matchedRules.map((r) => buildRuleOutputObj(table, r)),
    };
  }

  if (table.hitPolicy === 'COLLECT') {
    if (!table.aggregation) {
      return {
        ruleId: matchedRules.map((r) => r.id),
        matched: true,
        output: matchedRules.map((r) => buildRuleOutputObj(table, r)),
      };
    }
    if (table.aggregation === 'COUNT') {
      return {
        ruleId: matchedRules.map((r) => r.id),
        matched: true,
        output: matchedRules.length,
      };
    }
    const vals = matchedRules.map((r) => r.outputEntries[0]);
    if (vals.some((v) => typeof v !== 'number' || !Number.isFinite(v))) {
      throw new Error(`DMN_COLLECT_NON_NUMERIC: COLLECT ${table.aggregation} requires finite numeric outputs in '${table.id}'`);
    }
    if (table.aggregation === 'SUM') {
      return { ruleId: matchedRules.map((r) => r.id), matched: true, output: vals.reduce((acc, v) => acc + v, 0) };
    }
    if (table.aggregation === 'MIN') {
      return { ruleId: matchedRules.map((r) => r.id), matched: true, output: Math.min(...vals) };
    }
    if (table.aggregation === 'MAX') {
      return { ruleId: matchedRules.map((r) => r.id), matched: true, output: Math.max(...vals) };
    }
    throw new Error(`Unsupported COLLECT aggregation '${table.aggregation}' in '${table.id}'`);
  }

  throw new Error(`Unsupported DMN hitPolicy '${table.hitPolicy}' in '${table.id}'`);
}

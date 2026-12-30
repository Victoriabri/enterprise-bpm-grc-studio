#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Standalone Zero-Dependency Strict OMG BPMN 2.0.2 & DMN 1.5 XML Validator (RCM-03 / RCM-04)
// Enforces anti-XXE, anti-symlink (lstatSync), XSD tProcess order, BPMN DI geometry (Liang-Barsky, anchoring,
// Pool/Lane containment, z-order, BPMNLabel), DMNDI, FEEL 1.5 syntax, unreachable defaults, and numeric range overlap.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  evalFeelUnaryTest,
  extractTopLevelNot,
  FEEL_RESERVED_KEYWORD_RE,
  isValidDmnInputExpression,
  parseFeelLiteral,
  parseXmlStrict,
  resolveXmlQName,
  SIMPLE_INPUT_EXPR_RE,
  splitFeelList,
} from '../automation/dmn-evaluator.mjs';
import { walkAst as safeWalkAst, XML_NCNAME_RE as SHARED_NCNAME_RE } from '../automation/xml-ast.mjs';

const SUBPROCESS_CONTAINER_TAGS = new Set(['subProcess', 'transaction']);
const MAX_ERRORS = 250;
const MAX_DI_EDGE_NODE_CHECKS = 100_000;
const MAX_DI_SHAPE_PAIRS = 50_000;
const MAX_DMN_RULE_PAIRS = 50_000;
const ALLOWED_EXPRESSION_LANGUAGES = new Set([
  'https://www.omg.org/spec/DMN/20230324/FEEL/',
  'https://www.omg.org/spec/DMN/20211108/FEEL/',
  'https://www.omg.org/spec/DMN/20191111/FEEL/',
  'http://www.omg.org/spec/FEEL/20140401',
]);

const BPMN_NS = 'http://www.omg.org/spec/BPMN/20100524/MODEL';
const BPMNDI_NS = 'http://www.omg.org/spec/BPMN/20100524/DI';
const BPMN_DC_NS = 'http://www.omg.org/spec/DD/20100524/DC';
const BPMN_DI_NS = 'http://www.omg.org/spec/DD/20100524/DI';
const DMN15_NS = 'https://www.omg.org/spec/DMN/20230324/MODEL/';
const DMNDI_NS = 'https://www.omg.org/spec/DMN/20230324/DMNDI/';
const DMN_DC_NS = 'https://www.omg.org/spec/DMN/20180521/DC/';
const DMN_DI_NS = 'https://www.omg.org/spec/DMN/20180521/DI/';
const MAX_XML_BYTES = 1_048_576; // 1 MiB XML size cap
const MAX_FEEL_COMPLEMENT_ITEMS = 16_384;

const ACTIVITY_TAGS = new Set([
  'task',
  'userTask',
  'serviceTask',
  'sendTask',
  'receiveTask',
  'businessRuleTask',
  'scriptTask',
  'manualTask',
  'callActivity',
  'subProcess',
  'transaction',
]);

const EVENT_SUBPROCESS_START_ALLOWED_DEFS = new Set([
  'messageEventDefinition',
  'timerEventDefinition',
  'errorEventDefinition',
  'escalationEventDefinition',
  'compensateEventDefinition',
  'conditionalEventDefinition',
  'signalEventDefinition',
]);

// OMG BPMN 2.0.2 §10.4.4 Table 10.91: allowed EventDefinitions by event type
const TOP_START_EVENT_ALLOWED_DEFS = new Set([
  'messageEventDefinition',
  'timerEventDefinition',
  'conditionalEventDefinition',
  'signalEventDefinition',
]);

const INTERMEDIATE_CATCH_ALLOWED_DEFS = new Set([
  'messageEventDefinition',
  'timerEventDefinition',
  'conditionalEventDefinition',
  'linkEventDefinition',
  'signalEventDefinition',
]);

const INTERMEDIATE_THROW_ALLOWED_DEFS = new Set([
  'messageEventDefinition',
  'escalationEventDefinition',
  'compensateEventDefinition',
  'linkEventDefinition',
  'signalEventDefinition',
]);

const EBG_CATCH_ALLOWED_DEFS = new Set([
  'messageEventDefinition',
  'timerEventDefinition',
  'conditionalEventDefinition',
  'signalEventDefinition',
]);

const XML_NCNAME_RE = /^[A-Za-z_][A-Za-z0-9._-]*$/;

// OMG BPMN 2.0.2 §10.4.4 Table 10.91: allowed EventDefinitions on boundaryEvent
const BOUNDARY_ALLOWED_EVENT_DEFS = new Set([
  'messageEventDefinition',
  'timerEventDefinition',
  'errorEventDefinition',
  'escalationEventDefinition',
  'cancelEventDefinition',
  'compensateEventDefinition',
  'conditionalEventDefinition',
  'signalEventDefinition',
]);

// OMG BPMN 2.0.2 §10.4.4 Table 10.91: allowed EventDefinitions on endEvent
const END_EVENT_ALLOWED_DEFS = new Set([
  'messageEventDefinition',
  'errorEventDefinition',
  'escalationEventDefinition',
  'cancelEventDefinition',
  'compensateEventDefinition',
  'signalEventDefinition',
  'terminateEventDefinition',
]);

const FEEL_RESERVED_KEYWORDS = new Set([
  'and',
  'or',
  'not',
  'if',
  'then',
  'else',
  'for',
  'in',
  'return',
  'some',
  'every',
  'satisfies',
  'instance',
  'of',
  'function',
  'external',
  'between',
  'true',
  'false',
  'null',
]);

function resolveQName(node, ref, expectedTargetNs = null) {
  return resolveXmlQName(node, ref, { expectedTargetNs: expectedTargetNs ?? '' });
}

const VALID_DMN_HIT_POLICIES = new Set([
  'UNIQUE',
  'FIRST',
  'PRIORITY',
  'ANY',
  'COLLECT',
  'RULE ORDER',
  'OUTPUT ORDER',
]);

const FLOW_NODE_TAGS = new Set([
  'startEvent',
  'endEvent',
  'intermediateCatchEvent',
  'intermediateThrowEvent',
  'boundaryEvent',
  'task',
  'userTask',
  'serviceTask',
  'sendTask',
  'receiveTask',
  'businessRuleTask',
  'scriptTask',
  'manualTask',
  'callActivity',
  'subProcess',
  'transaction',
  'exclusiveGateway',
  'parallelGateway',
  'inclusiveGateway',
  'eventBasedGateway',
  'complexGateway',
]);

const LABEL_REQUIRED_NODE_TAGS = new Set([
  'startEvent',
  'endEvent',
  'intermediateCatchEvent',
  'intermediateThrowEvent',
  'boundaryEvent',
  'exclusiveGateway',
  'parallelGateway',
  'inclusiveGateway',
  'eventBasedGateway',
  'complexGateway',
]);

const ARTIFACT_TAGS = new Set(['association', 'textAnnotation', 'group']);

function walkAst(node, visitor, opts) {
  safeWalkAst(node, visitor, opts);
}

function matchesLocalName(node, target, requiredNs = null) {
  if (!node) return false;
  if (requiredNs !== null && node.namespaceUri !== requiredNs) return false;
  return target instanceof Set ? target.has(node.localName) : node.localName === target;
}

function findNodesByLocalName(root, localNameOrSet, requiredNs = null) {
  const out = [];
  walkAst(root, (node) => {
    if (matchesLocalName(node, localNameOrSet, requiredNs)) out.push(node);
  });
  return out;
}

function getDirectChildren(node, localNameOrSet = null, requiredNs = null) {
  const children = node?.children ?? [];
  if (localNameOrSet === null && requiredNs === null) return children;
  return children.filter((c) =>
    localNameOrSet === null
      ? requiredNs === null || c.namespaceUri === requiredNs
      : matchesLocalName(c, localNameOrSet, requiredNs),
  );
}

function getChildText(node, localName, requiredNs = null) {
  const ch = (node?.children ?? []).find(
    (c) => c.localName === localName && (requiredNs === null || c.namespaceUri === requiredNs),
  );
  return ch ? (ch.text ?? '').trim() : '';
}

function validateRootNamespace(astRoot, expectedNs) {
  if (!astRoot || astRoot.localName !== 'definitions') return false;
  return astRoot.namespaceUri === expectedNs;
}

function checkAntiXxeAndWellFormed(xml, fileLabel, errors) {
  if (typeof xml === 'string' && Buffer.byteLength(xml, 'utf8') > MAX_XML_BYTES) {
    errors.push({ code: 'XML_SIZE_LIMIT_EXCEEDED', file: fileLabel, detail: `XML exceeds ${MAX_XML_BYTES} byte cap` });
    return null;
  }
  try {
    return parseXmlStrict(xml, fileLabel);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const code = /XXE/i.test(msg)
      ? 'XML_XXE_FORBIDDEN'
      : /element count/i.test(msg)
        ? 'XML_ELEMENT_CAP_EXCEEDED'
        : 'XML_WELLFORMEDNESS_ERROR';
    errors.push({ code, file: fileLabel, detail: msg });
    return null;
  }
}

/**
 * Liang-Barsky parametric clipping test: returns true if open segment (p1->p2) strictly
 * intersects the interior of axis-aligned box `box` (shrunk by `pad` px to ignore boundary grazing).
 */
function segmentIntersectsBoxInterior(p1, p2, box, pad = 2) {
  const xMin = box.x + pad;
  const xMax = box.x + box.w - pad;
  const yMin = box.y + pad;
  const yMax = box.y + box.h - pad;
  if (xMin >= xMax || yMin >= yMax) return false;

  const dx = p2.x - p1.x;
  const dy = p2.y - p1.y;
  const p = [-dx, dx, -dy, dy];
  const q = [p1.x - xMin, xMax - p1.x, p1.y - yMin, yMax - p1.y];

  let u1 = 0;
  let u2 = 1;
  for (let i = 0; i < 4; i += 1) {
    if (p[i] === 0) {
      if (q[i] <= 0) return false;
    } else {
      const t = q[i] / p[i];
      if (p[i] < 0) {
        if (t > u2) return false;
        if (t > u1) u1 = t;
      } else {
        if (t < u1) return false;
        if (t < u2) u2 = t;
      }
    }
  }
  return u1 < u2;
}

function pointOnBoxBorder(pt, box, tol = 4) {
  const withinX = pt.x >= box.x - tol && pt.x <= box.x + box.w + tol;
  const withinY = pt.y >= box.y - tol && pt.y <= box.y + box.h + tol;
  if (!withinX || !withinY) return false;
  const nearLeft = Math.abs(pt.x - box.x) <= tol;
  const nearRight = Math.abs(pt.x - (box.x + box.w)) <= tol;
  const nearTop = Math.abs(pt.y - box.y) <= tol;
  const nearBottom = Math.abs(pt.y - (box.y + box.h)) <= tol;
  return nearLeft || nearRight || nearTop || nearBottom;
}

function boxContainedIn(inner, outer, tol = 2) {
  return (
    inner.x >= outer.x - tol &&
    inner.y >= outer.y - tol &&
    inner.x + inner.w <= outer.x + outer.w + tol &&
    inner.y + inner.h <= outer.y + outer.h + tol
  );
}

const ISO_INTERVAL_AT_RE = /^[\[\(\]]\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*\.\.\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*[\]\)\[]/;
const ISO_INTERVAL_STICKY_RE = /[\[\(\]]\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*\.\.\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*[\]\)\[]/y;
const AND_OR_STICKY_RE = /\s+(?:and|or)\s+/y;
const ISO_INTERVAL_FULL_RE = /^([\[\(\]])\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*\.\.\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*([\]\)\[])$/;
const VALID_DMN_AGGREGATIONS = new Set(['SUM', 'COUNT', 'MIN', 'MAX']);
const MAX_FEEL_CONDITION_DEPTH = 32;

function stripQuotedFeelStrings(raw) {
  let out = '';
  let inStr = false;
  let esc = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') {
        inStr = false;
        out += '""';
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    out += ch;
  }
  return out;
}

function isValidFeelUnaryAtom(atom) {
  const t = atom.trim();
  if (t === '' || t === '-') return false;
  if (t === 'true' || t === 'false' || t === 'null') return true;
  if (extractTopLevelNot(t) !== null) return false;
  const rm = ISO_INTERVAL_FULL_RE.exec(t);
  if (rm) {
    const lo = Number(rm[2]);
    const hi = Number(rm[3]);
    const loInc = rm[1] === '[';
    const hiInc = rm[4] === ']';
    return Number.isFinite(lo) && Number.isFinite(hi) && (lo < hi || (lo === hi && loInc && hiInc));
  }
  const cmpMatch = /^(<=|>=|<|>|=(?!=))\s*(.+)$/.exec(t);
  if (cmpMatch) {
    const op = cmpMatch[1];
    const rhsRaw = cmpMatch[2].trim();
    if (op === '=') {
      try {
        parseFeelLiteral(rhsRaw);
        return true;
      } catch {
        return false;
      }
    }
    // Ordering (<, <=, >, >=) per OMG FEEL 1.5 §10.3.2.15 Table 68 (parity with dmn-evaluator.mjs: scalar literals yield null on incompatible types)
    try {
      const parsed = parseFeelLiteral(rhsRaw);
      return (typeof parsed === 'number' && Number.isFinite(parsed)) || typeof parsed === 'string' || typeof parsed === 'boolean' || parsed === null;
    } catch {
      return false;
    }
  }
  try {
    parseFeelLiteral(t);
    return true;
  } catch {
    return false;
  }
}

/**
 * Validate FEEL 1.5 unary test syntax for DMN <inputEntry>.
 */
export function isValidFeelUnaryTest(raw) {
  const t = (raw ?? '').trim();
  if (t === '' || t === '-') return true;
  if (/==|\bin\s*\(/.test(stripQuotedFeelStrings(t))) return false;
  const notInner = extractTopLevelNot(t);
  if (notInner !== null) {
    const trimmedInner = notInner.trim();
    if (trimmedInner === '' || trimmedInner === '-' || extractTopLevelNot(trimmedInner) !== null) return false;
    try {
      const innerParts = splitFeelList(trimmedInner);
      if (innerParts.length === 0) return false;
      return innerParts.every((p) => p !== '-' && isValidFeelUnaryAtom(p));
    } catch {
      return false;
    }
  }
  try {
    const parts = splitFeelList(t);
    if (parts.length === 0) return false;
    return parts.every(isValidFeelUnaryAtom);
  } catch {
    return false;
  }
}

function isValidFeelOutputExpr(raw) {
  const t = (raw ?? '').trim();
  if (t === '' || /==/.test(stripQuotedFeelStrings(t))) return false;
  try {
    parseFeelLiteral(t);
    return true;
  } catch {
    return false;
  }
}

/**
 * Validate S-FEEL boolean predicate syntax for BPMN <conditionExpression>.
 * Rejects empty strings, JS/Python operators (==, ===, !==, &&, ||, in (...), ;),
 * unbalanced quotes/parentheses/brackets, and malformed clauses.
 */
function unwrapMatchingOuterParens(expr) {
  if (!expr.startsWith('(') || !expr.endsWith(')')) return null;
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    // Skip ISO 31-11 numeric intervals inside outer parens (e.g. ([1..5)) or ([1..5), [10..20]))
    if (depth > 0 && (ch === '[' || ch === '(' || ch === ']')) {
      ISO_INTERVAL_STICKY_RE.lastIndex = i;
      const ivM = ISO_INTERVAL_STICKY_RE.exec(expr);
      if (ivM) {
        i += ivM[0].length - 1;
        continue;
      }
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        return i === expr.length - 1 ? expr.slice(1, -1).trim() : null;
      }
    }
  }
  return null;
}

export function isValidBpmnFeelCondition(raw, depth = 0) {
  if (depth > MAX_FEEL_CONDITION_DEPTH) return false;
  const s = (raw ?? '').trim();
  if (!s) return false;
  // Strip string literals temporarily to check forbidden operators & balanced delimiters
  let stripped = '';
  let inStr = false;
  let esc = false;
  let parenDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (inStr) {
      if (esc) {
        esc = false;
      } else if (ch === '\\') {
        esc = true;
      } else if (ch === '"') {
        inStr = false;
        stripped += '""';
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      continue;
    }
    if (bracketDepth === 0 && (ch === '[' || ch === ']' || ch === '(')) {
      ISO_INTERVAL_STICKY_RE.lastIndex = i;
      const ivMatch = ISO_INTERVAL_STICKY_RE.exec(s);
      if (ivMatch) {
        stripped += '[]';
        i += ivMatch[0].length - 1;
        continue;
      }
    }
    if (ch === '(') parenDepth += 1;
    else if (ch === ')') {
      parenDepth -= 1;
      if (parenDepth < 0) return false;
    } else if (ch === '[') bracketDepth += 1;
    else if (ch === ']') {
      bracketDepth -= 1;
      if (bracketDepth < 0) return false;
    }
    stripped += ch;
  }
  if (inStr || parenDepth !== 0 || bracketDepth !== 0) return false;
  if (/==|&&|\|\||;/.test(stripped)) return false;
  // Disallow non-FEEL punctuation outside strings (e.g., ???, +++, @, $, `, ~)
  if (/[?@$~`\\{}|^]|\+\+|--/.test(stripped)) return false;

  // Split top-level 'and' / 'or' clauses (case-sensitive per FEEL 1.5 §10.3.1.2)
  const clauses = [];
  let start = 0;
  let pDepth = 0;
  let bDepth = 0;
  let q = false;
  let e = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (q) {
      if (e) e = false;
      else if (ch === '\\') e = true;
      else if (ch === '"') q = false;
      continue;
    }
    if (ch === '"') {
      q = true;
      continue;
    }
    if (bDepth === 0 && (ch === '[' || ch === ']' || ch === '(')) {
      ISO_INTERVAL_STICKY_RE.lastIndex = i;
      const ivMatch = ISO_INTERVAL_STICKY_RE.exec(s);
      if (ivMatch) {
        i += ivMatch[0].length - 1;
        continue;
      }
    }
    if (ch === '(') pDepth += 1;
    else if (ch === ')') pDepth -= 1;
    else if (ch === '[') bDepth += 1;
    else if (ch === ']') bDepth -= 1;
    else if (pDepth === 0 && bDepth === 0) {
      AND_OR_STICKY_RE.lastIndex = i;
      const m = AND_OR_STICKY_RE.exec(s);
      if (m) {
        clauses.push(s.slice(start, i).trim());
        i += m[0].length - 1;
        start = i + 1;
      }
    }
  }
  clauses.push(s.slice(start).trim());
  if (clauses.some((c) => c.length === 0)) return false;

  const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/;
  const isValidFeelIdent = (tok) => {
    if (!IDENT_RE.test(tok)) return false;
    return tok.split('.').every((seg) => !FEEL_RESERVED_KEYWORDS.has(seg));
  };
  const isOperand = (tok) => {
    const t = tok.trim();
    if (!t) return false;
    if (isValidFeelIdent(t)) return true;
    try {
      parseFeelLiteral(t);
      return true;
    } catch {
      return false;
    }
  };
  const isBooleanOrNullLiteral = (tok) => {
    const t = tok.trim();
    return t === 'true' || t === 'false' || t === 'null';
  };

  for (const clause of clauses) {
    const unwrapped = unwrapMatchingOuterParens(clause);
    if (unwrapped !== null) {
      if (!isValidBpmnFeelCondition(unwrapped, depth + 1)) return false;
      continue;
    }
    const notInner = extractTopLevelNot(clause);
    if (notInner !== null) {
      if (!isValidBpmnFeelCondition(notInner, depth + 1)) return false;
      continue;
    }
    if (clause === 'true' || clause === 'false' || isValidFeelIdent(clause)) continue;
    // Comparison: lhs (= | != | <= | >= | < | >) rhs
    const cmpM = /^(.+?)\s*(!=|<=|>=|=|<|>)\s*(.+)$/.exec(clause);
    if (cmpM) {
      const [, lhs, op, rhs] = cmpM;
      if (!isOperand(lhs) || !isOperand(rhs)) return false;
      // OMG FEEL 1.5 §10.3.2.15 Table 68: booleans and null are not orderable
      if ((op === '<' || op === '<=' || op === '>' || op === '>=') && (isBooleanOrNullLiteral(lhs) || isBooleanOrNullLiteral(rhs))) {
        return false;
      }
      continue;
    }
    // FEEL 1.5 §10.3.1.2 rule 51: lhs in ( positive_unary_tests ) OR lhs in unary_test
    const inM = /^([A-Za-z_][A-Za-z0-9_.]*)\s+in\s+(.+)$/.exec(clause);
    if (inM) {
      if (!isValidFeelIdent(inM[1])) return false;
      let rhs = inM[2].trim();
      const isIntervalLiteral = ISO_INTERVAL_FULL_RE.test(rhs);
      if (!isIntervalLiteral) {
        const innerParen = unwrapMatchingOuterParens(rhs);
        if (innerParen !== null) {
          rhs = innerParen.trim();
        }
      }
      if (!rhs || !isValidFeelUnaryTest(rhs)) return false;
      continue;
    }
    return false;
  }
  return true;
}

/**
 * Parse a numeric FEEL unary test into an interval { lo, loInc, hi, hiInc } or null if not numeric.
 */
function parseNumericInterval(expr) {
  const t = (expr ?? '').trim();
  const rangeMatch = /^([\[\(\]])\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*\.\.\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*([\]\)\[])$/.exec(t);
  if (rangeMatch) {
    return {
      lo: Number(rangeMatch[2]),
      loInc: rangeMatch[1] === '[',
      hi: Number(rangeMatch[3]),
      hiInc: rangeMatch[4] === ']',
    };
  }
  const cmpMatch = /^(<=|>=|<|>|=(?!=))\s*(-?(?:\d+(?:\.\d+)?|\.\d+))$/.exec(t);
  if (cmpMatch) {
    const [, op, numRaw] = cmpMatch;
    const n = Number(numRaw);
    if (op === '<=') return { lo: -Infinity, loInc: false, hi: n, hiInc: true };
    if (op === '<') return { lo: -Infinity, loInc: false, hi: n, hiInc: false };
    if (op === '>=') return { lo: n, loInc: true, hi: Infinity, hiInc: false };
    if (op === '>') return { lo: n, loInc: false, hi: Infinity, hiInc: false };
    if (op === '=') return { lo: n, loInc: true, hi: n, hiInc: true };
  }
  if (/^-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(t)) {
    const n = Number(t);
    return { lo: n, loInc: true, hi: n, hiInc: true };
  }
  return null;
}

function intervalsOverlap(a, b) {
  if (a.hi < b.lo || b.hi < a.lo) return false;
  if (a.hi === b.lo && !(a.hiInc && b.loInc)) return false;
  if (b.hi === a.lo && !(b.hiInc && a.loInc)) return false;
  return true;
}

function intersectTwoIntervals(a, b) {
  let lo;
  let loInc;
  if (a.lo > b.lo) {
    lo = a.lo;
    loInc = a.loInc;
  } else if (b.lo > a.lo) {
    lo = b.lo;
    loInc = b.loInc;
  } else {
    lo = a.lo;
    loInc = a.loInc && b.loInc;
  }
  let hi;
  let hiInc;
  if (a.hi < b.hi) {
    hi = a.hi;
    hiInc = a.hiInc;
  } else if (b.hi < a.hi) {
    hi = b.hi;
    hiInc = b.hiInc;
  } else {
    hi = a.hi;
    hiInc = a.hiInc && b.hiInc;
  }
  if (lo > hi || (lo === hi && (!loInc || !hiInc))) return null;
  return { lo, loInc, hi, hiInc };
}

function complementSingleInterval(iv) {
  const out = [];
  if (iv.lo > -Infinity) {
    out.push({ lo: -Infinity, loInc: false, hi: iv.lo, hiInc: !iv.loInc });
  }
  if (iv.hi < Infinity) {
    out.push({ lo: iv.hi, loInc: !iv.hiInc, hi: Infinity, hiInc: false });
  }
  return out;
}

function complementNumericIntervals(intervals) {
  if (!intervals || intervals.length === 0) {
    return [{ lo: -Infinity, loInc: false, hi: Infinity, hiInc: false }];
  }
  // O(N log N) sort-merge-complement (eliminates O(N^2) algorithmic DoS)
  const sorted = [...intervals].sort((a, b) => {
    if (a.lo !== b.lo) return a.lo - b.lo;
    if (a.loInc !== b.loInc) return a.loInc ? -1 : 1;
    if (a.hi !== b.hi) return a.hi - b.hi;
    return a.hiInc === b.hiInc ? 0 : a.hiInc ? 1 : -1;
  });
  const merged = [];
  for (const iv of sorted) {
    if (merged.length === 0) {
      merged.push({ ...iv });
      continue;
    }
    const prev = merged[merged.length - 1];
    const touchesOrOverlaps =
      iv.lo < prev.hi || (iv.lo === prev.hi && (prev.hiInc || iv.loInc));
    if (touchesOrOverlaps) {
      if (iv.hi > prev.hi || (iv.hi === prev.hi && iv.hiInc)) {
        prev.hi = iv.hi;
        prev.hiInc = iv.hiInc;
      }
    } else {
      merged.push({ ...iv });
    }
  }
  const out = [];
  let cursor = -Infinity;
  let cursorInc = false;
  for (const iv of merged) {
    if (iv.lo > cursor || (iv.lo === cursor && cursorInc && !iv.loInc)) {
      out.push({ lo: cursor, loInc: cursorInc, hi: iv.lo, hiInc: !iv.loInc });
    }
    if (iv.hi === Infinity) {
      cursor = Infinity;
      cursorInc = false;
      break;
    }
    cursor = iv.hi;
    cursorInc = !iv.hiInc;
  }
  if (cursor < Infinity) {
    out.push({ lo: cursor, loInc: cursorInc, hi: Infinity, hiInc: false });
  }
  return out;
}

function parseStringInterval(expr) {
  const t = (expr ?? '').trim();
  const cmpMatch = /^(<=|>=|<|>|=(?!=))\s*("(?:[^"\\]|\\.)*")$/.exec(t);
  if (cmpMatch) {
    const [, op, strRaw] = cmpMatch;
    const s = parseFeelLiteral(strRaw);
    if (op === '<=') return { lo: null, loInc: false, hi: s, hiInc: true };
    if (op === '<') return { lo: null, loInc: false, hi: s, hiInc: false };
    if (op === '>=') return { lo: s, loInc: true, hi: null, hiInc: false };
    if (op === '>') return { lo: s, loInc: false, hi: null, hiInc: false };
    if (op === '=') return { lo: s, loInc: true, hi: s, hiInc: true };
  }
  if (/^"(?:[^"\\]|\\.)*"$/.test(t)) {
    const s = parseFeelLiteral(t);
    return { lo: s, loInc: true, hi: s, hiInc: true };
  }
  return null;
}

function cmpStrBound(a, b, isLo) {
  if (a === b) return 0;
  if (a === null) return isLo ? -1 : 1;
  if (b === null) return isLo ? 1 : -1;
  return a < b ? -1 : 1;
}

function stringIntervalsOverlap(a, b) {
  if (a.hi !== null && b.lo !== null) {
    if (a.hi < b.lo) return false;
    if (a.hi === b.lo && !(a.hiInc && b.loInc)) return false;
  }
  if (b.hi !== null && a.lo !== null) {
    if (b.hi < a.lo) return false;
    if (b.hi === a.lo && !(b.hiInc && a.loInc)) return false;
  }
  return true;
}

function intersectTwoStringIntervals(a, b) {
  let lo;
  let loInc;
  const loCmp = cmpStrBound(a.lo, b.lo, true);
  if (loCmp > 0) {
    lo = a.lo;
    loInc = a.loInc;
  } else if (loCmp < 0) {
    lo = b.lo;
    loInc = b.loInc;
  } else {
    lo = a.lo;
    loInc = a.loInc && b.loInc;
  }
  let hi;
  let hiInc;
  const hiCmp = cmpStrBound(a.hi, b.hi, false);
  if (hiCmp < 0) {
    hi = a.hi;
    hiInc = a.hiInc;
  } else if (hiCmp > 0) {
    hi = b.hi;
    hiInc = b.hiInc;
  } else {
    hi = a.hi;
    hiInc = a.hiInc && b.hiInc;
  }
  if (lo !== null && hi !== null && (lo > hi || (lo === hi && (!loInc || !hiInc)))) return null;
  return { lo, loInc, hi, hiInc };
}

function complementStringIntervals(intervals) {
  if (!intervals || intervals.length === 0) {
    return [{ lo: null, loInc: false, hi: null, hiInc: false }];
  }
  // O(N log N) sort-merge-complement (eliminates O(N^2) algorithmic DoS)
  const sorted = [...intervals].sort((a, b) => {
    const loCmp = cmpStrBound(a.lo, b.lo, true);
    if (loCmp !== 0) return loCmp;
    if (a.loInc !== b.loInc) return a.loInc ? -1 : 1;
    const hiCmp = cmpStrBound(a.hi, b.hi, false);
    if (hiCmp !== 0) return hiCmp;
    return a.hiInc === b.hiInc ? 0 : a.hiInc ? 1 : -1;
  });
  const merged = [];
  for (const iv of sorted) {
    if (merged.length === 0) {
      merged.push({ ...iv });
      continue;
    }
    const prev = merged[merged.length - 1];
    const touchesOrOverlaps =
      prev.hi === null ||
      iv.lo === null ||
      iv.lo < prev.hi ||
      (iv.lo === prev.hi && (prev.hiInc || iv.loInc));
    if (touchesOrOverlaps) {
      const hiCmp = cmpStrBound(iv.hi, prev.hi, false);
      if (hiCmp > 0 || (hiCmp === 0 && iv.hiInc)) {
        prev.hi = iv.hi;
        prev.hiInc = iv.hiInc;
      }
    } else {
      merged.push({ ...iv });
    }
  }
  const out = [];
  let cursor = null;
  let cursorInc = false;
  for (const iv of merged) {
    if (iv.lo !== null) {
      const cmp = cmpStrBound(iv.lo, cursor, true);
      if (cmp > 0 || (cmp === 0 && cursorInc && !iv.loInc)) {
        out.push({ lo: cursor, loInc: cursorInc, hi: iv.lo, hiInc: !iv.loInc });
      }
    }
    if (iv.hi === null) {
      cursor = undefined;
      break;
    }
    cursor = iv.hi;
    cursorInc = !iv.hiInc;
  }
  if (cursor !== undefined) {
    out.push({ lo: cursor, loInc: cursorInc, hi: null, hiInc: false });
  }
  return out;
}

function mergeNumericIntervals(intervals) {
  if (!intervals || intervals.length <= 1) return intervals ?? [];
  const sorted = [...intervals].sort((a, b) => (a.lo !== b.lo ? a.lo - b.lo : a.loInc === b.loInc ? 0 : a.loInc ? -1 : 1));
  const merged = [{ ...sorted[0] }];
  for (let i = 1; i < sorted.length; i += 1) {
    const iv = sorted[i];
    const prev = merged[merged.length - 1];
    if (iv.lo < prev.hi || (iv.lo === prev.hi && (prev.hiInc || iv.loInc))) {
      if (iv.hi > prev.hi || (iv.hi === prev.hi && iv.hiInc)) {
        prev.hi = iv.hi;
        prev.hiInc = iv.hiInc;
      }
    } else {
      merged.push({ ...iv });
    }
  }
  return merged;
}

function mergeStringIntervals(intervals) {
  if (!intervals || intervals.length <= 1) return intervals ?? [];
  const sorted = [...intervals].sort((a, b) => {
    const loCmp = cmpStrBound(a.lo, b.lo, true);
    if (loCmp !== 0) return loCmp;
    return a.loInc === b.loInc ? 0 : a.loInc ? -1 : 1;
  });
  const merged = [{ ...sorted[0] }];
  for (let i = 1; i < sorted.length; i += 1) {
    const iv = sorted[i];
    const prev = merged[merged.length - 1];
    const touches = prev.hi === null || iv.lo === null || iv.lo < prev.hi || (iv.lo === prev.hi && (prev.hiInc || iv.loInc));
    if (touches) {
      const hiCmp = cmpStrBound(iv.hi, prev.hi, false);
      if (hiCmp > 0 || (hiCmp === 0 && iv.hiInc)) {
        prev.hi = iv.hi;
        prev.hiInc = iv.hiInc;
      }
    } else {
      merged.push({ ...iv });
    }
  }
  return merged;
}

function sortedNumericIntervalsOverlap(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (intervalsOverlap(a[i], b[j])) return true;
    if (a[i].hi < b[j].hi || (a[i].hi === b[j].hi && !a[i].hiInc)) i += 1;
    else j += 1;
  }
  return false;
}

function sortedStringIntervalsOverlap(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (stringIntervalsOverlap(a[i], b[j])) return true;
    const hiCmp = cmpStrBound(a[i].hi, b[j].hi, false);
    if (hiCmp < 0 || (hiCmp === 0 && !a[i].hiInc)) i += 1;
    else j += 1;
  }
  return false;
}

function parseFeelCellDomain(expr, typeRef = 'string', isCollection = false) {
  const s = (expr ?? '').trim();
  if (s === '' || s === '-') {
    return { isWildcard: true, opaque: false, includesNull: true, numericIntervals: [], stringIntervals: [], exactValues: new Set(), negatedExact: false };
  }
  const notInner = extractTopLevelNot(s);
  if (notInner !== null) {
    const inner = parseFeelCellDomain(notInner, typeRef, isCollection);
    if (inner.opaque) {
      return { isWildcard: false, opaque: true, includesNull: true, numericIntervals: [], stringIntervals: [], exactValues: new Set(), negatedExact: false };
    }
    const hasOrderedOrInterval = inner.hasOrderedComparison;
    const isAnyLike = !typeRef || typeRef === 'Any';
    const hasNumInner = inner.numericIntervals.length > 0;
    const hasStrInner = inner.stringIntervals.length > 0;
    const hasExactNonNull = inner.exactValues.size > 0;
    const hasOnlyNullInner = inner.includesNull && !hasNumInner && !hasStrInner && !hasExactNonNull;
    // OMG DMN 1.5 §10.3.2.15 Table 68 (Kleene trivalent): not(5, "a") on 10 is not(false or null) = null, not true
    const numericIntervals =
      !isCollection && !hasStrInner && !hasExactNonNull && (typeRef === 'number' || hasNumInner || (isAnyLike && hasOnlyNullInner))
        ? complementNumericIntervals(inner.numericIntervals)
        : [];
    const stringIntervals =
      !isCollection && !hasNumInner && !hasExactNonNull && (typeRef === 'string' || hasStrInner || (isAnyLike && hasOnlyNullInner))
        ? complementStringIntervals(inner.stringIntervals)
        : [];
    let exactValues = new Set();
    let negatedExact = false;
    let negatedExactKind = null; // 'boolean' | 'list' | 'any'
    const innerVals = [...inner.exactValues];
    const hasBoolInner = innerVals.some((v) => v === 'true' || v === 'false');
    const hasListInner = innerVals.some((v) => v.startsWith('['));
    if (!isCollection && (typeRef === 'boolean' || (isAnyLike && hasBoolInner && !hasListInner && !hasNumInner && !hasStrInner))) {
      if (!hasNumInner && !hasStrInner && !hasListInner) {
        for (const bv of ['true', 'false']) {
          if (!inner.exactValues.has(bv)) exactValues.add(bv);
        }
      }
    } else if (!hasNumInner && !hasStrInner && !hasBoolInner && (hasListInner || ((isAnyLike || isCollection) && inner.includesNull))) {
      exactValues = new Set(inner.exactValues);
      negatedExact = true;
      negatedExactKind = hasListInner ? 'list' : 'any';
    }
    // Under FEEL trivalent logic: not(null) is false; not(> 5) on null is null (no match); not("a") on null is true
    const includesNull = !inner.includesNull && !hasOrderedOrInterval;
    return {
      isWildcard: false,
      opaque: false,
      includesNull,
      numericIntervals,
      stringIntervals,
      exactValues,
      negatedExact,
      negatedExactKind,
      hasOrderedComparison: false,
    };
  }

  let parts;
  try {
    parts = splitFeelList(s);
  } catch {
    return { isWildcard: false, opaque: true, includesNull: true, numericIntervals: [], stringIntervals: [], exactValues: new Set(), negatedExact: false };
  }
  if (parts.length > MAX_FEEL_COMPLEMENT_ITEMS) {
    return { isWildcard: false, opaque: true, includesNull: true, numericIntervals: [], stringIntervals: [], exactValues: new Set(), negatedExact: false };
  }
  const domain = {
    isWildcard: false,
    opaque: false,
    includesNull: false,
    numericIntervals: [],
    stringIntervals: [],
    exactValues: new Set(),
    negatedExact: false,
    hasOrderedComparison: false,
  };
  for (const rawPart of parts) {
    const p = rawPart.trim();
    if (p === '-' || p === '') {
      domain.isWildcard = true;
      return domain;
    }
    if (p === 'null' || p === '= null') {
      domain.includesNull = true;
      continue;
    }
    const numIv = parseNumericInterval(p);
    if (numIv) {
      domain.numericIntervals.push(numIv);
      if (ISO_INTERVAL_FULL_RE.test(p) || numIv.lo !== numIv.hi || !numIv.loInc || !numIv.hiInc) {
        domain.hasOrderedComparison = true;
      }
      continue;
    }
    const strIv = parseStringInterval(p);
    if (strIv) {
      domain.stringIntervals.push(strIv);
      if (strIv.lo !== strIv.hi || !strIv.loInc || !strIv.hiInc) domain.hasOrderedComparison = true;
      continue;
    }
    const eqRaw = p.startsWith('=') && !p.startsWith('==') ? p.slice(1).trim() : p;
    try {
      const lit = parseFeelLiteral(eqRaw);
      if (lit === null) {
        domain.includesNull = true;
      } else {
        domain.exactValues.add(JSON.stringify(lit));
      }
    } catch {
      domain.opaque = true;
    }
  }
  domain.numericIntervals = mergeNumericIntervals(domain.numericIntervals);
  domain.stringIntervals = mergeStringIntervals(domain.stringIntervals);
  return domain;
}

function domainsCanOverlap(a, b) {
  if (a.isWildcard || b.isWildcard || a.opaque || b.opaque) return true;
  if (a.includesNull && b.includesNull) return true;
  if (sortedNumericIntervalsOverlap(a.numericIntervals, b.numericIntervals)) return true;
  if (sortedStringIntervalsOverlap(a.stringIntervals, b.stringIntervals)) return true;
  const valMatchesNegKind = (v, kind) => {
    if (!kind || kind === 'any') return true;
    if (kind === 'list') return v.startsWith('[');
    if (kind === 'boolean') return v === 'true' || v === 'false';
    return true;
  };
  if (a.negatedExact && b.negatedExact) {
    if (!a.negatedExactKind || !b.negatedExactKind || a.negatedExactKind === 'any' || b.negatedExactKind === 'any' || a.negatedExactKind === b.negatedExactKind) {
      return true;
    }
  }
  if (a.negatedExact && b.exactValues.size > 0) {
    for (const v of b.exactValues) {
      if (valMatchesNegKind(v, a.negatedExactKind) && !a.exactValues.has(v)) return true;
    }
  } else if (b.negatedExact && a.exactValues.size > 0) {
    for (const v of a.exactValues) {
      if (valMatchesNegKind(v, b.negatedExactKind) && !b.exactValues.has(v)) return true;
    }
  } else if (!a.negatedExact && !b.negatedExact && a.exactValues.size > 0 && b.exactValues.size > 0) {
    const [smaller, larger] = a.exactValues.size <= b.exactValues.size ? [a.exactValues, b.exactValues] : [b.exactValues, a.exactValues];
    for (const v of smaller) {
      if (larger.has(v)) return true;
    }
  }
  return false;
}

/**
 * Validate a single BPMN 2.0.2 XML string (OMG XSD order, Analytic typing, FEEL 1.5, Structural Soundness Heuristic, strict DI).
 */
export function validateBpmnXml(rawXml, fileLabel = '<memory.bpmn>') {
  const errors = [];
  const astRoot = checkAntiXxeAndWellFormed(rawXml, fileLabel, errors);
  if (!astRoot) {
    return errors;
  }

  // OMG BPMN 2.0.2 §8.3.1: global xsd:ID uniqueness + NCName syntax + global event definition targets + AST node index
  const targetNs = astRoot.attrs?.targetNamespace?.trim() ?? '';
  const seenXmlIds = new Set();
  const astNodesById = new Map();
  const definedErrorIds = new Set();
  const definedMessageIds = new Set();
  const definedEscalationIds = new Set();
  const definedSignalIds = new Set();
  const walkBpmnAst = (node) => {
    const id = node.attrs?.id;
    if (id !== undefined) {
      if (!XML_NCNAME_RE.test(id)) {
        errors.push({ code: 'BPMN_INVALID_ID', file: fileLabel, detail: `Invalid xsd:ID/NCName '${id}' on <${node.localName}> (OMG BPMN 2.0.2 §8.3.1)` });
      }
      if (seenXmlIds.has(id)) {
        errors.push({ code: 'BPMN_DUPLICATE_ID', file: fileLabel, detail: `Duplicate xsd:ID '${id}' violates OMG BPMN 2.0.2 §8.3.1` });
      } else {
        seenXmlIds.add(id);
        astNodesById.set(id, node);
      }
    }
    if (node.localName === 'error' && node.namespaceUri === BPMN_NS && id) definedErrorIds.add(id);
    if (node.localName === 'message' && node.namespaceUri === BPMN_NS && id) definedMessageIds.add(id);
    if (node.localName === 'escalation' && node.namespaceUri === BPMN_NS && id) definedEscalationIds.add(id);
    if (node.localName === 'signal' && node.namespaceUri === BPMN_NS && id) definedSignalIds.add(id);
    for (const ch of node.children ?? []) walkBpmnAst(ch);
  };
  walkBpmnAst(astRoot);

  // OMG XSD tDefinitions element order: import* -> extension* -> rootElement* -> BPMNDiagram* -> relationship*
  let defOrderStage = 0;
  for (const child of getDirectChildren(astRoot)) {
    let stage = -1;
    if (child.namespaceUri === BPMN_NS) {
      if (child.localName === 'import') stage = 0;
      else if (child.localName === 'extension') stage = 1;
      else if (child.localName === 'relationship') stage = 4;
      else stage = 2;
    } else if (child.namespaceUri === BPMNDI_NS && child.localName === 'BPMNDiagram') {
      stage = 3;
    }
    if (stage !== -1) {
      if (stage < defOrderStage) {
        errors.push({
          code: 'BPMN_XSD_ELEMENT_ORDER',
          file: fileLabel,
          detail: `<${child.localName}> violates OMG XSD tDefinitions element order (import* -> extension* -> rootElement* -> BPMNDiagram* -> relationship*)`,
        });
      } else {
        defOrderStage = stage;
      }
    }
  }

  // Validate errorRef / messageRef / escalationRef / signalRef resolution (§10.4.5, §9.2; strict xsd:QName resolution)
  const checkEventDefRefs = (node) => {
    if (node.namespaceUri === BPMN_NS) {
      if (node.localName === 'errorEventDefinition' && node.attrs?.errorRef) {
        const q = resolveQName(node, node.attrs.errorRef, targetNs);
        if (!q.ok || !definedErrorIds.has(q.local)) {
          errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `errorEventDefinition references unknown or invalid QName errorRef '${node.attrs.errorRef}'` });
        }
      }
      if (node.localName === 'messageEventDefinition' && node.attrs?.messageRef) {
        const q = resolveQName(node, node.attrs.messageRef, targetNs);
        if (!q.ok || !definedMessageIds.has(q.local)) {
          errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `messageEventDefinition references unknown or invalid QName messageRef '${node.attrs.messageRef}'` });
        }
      }
      if (node.localName === 'escalationEventDefinition' && node.attrs?.escalationRef) {
        const q = resolveQName(node, node.attrs.escalationRef, targetNs);
        if (!q.ok || !definedEscalationIds.has(q.local)) {
          errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `escalationEventDefinition references unknown or invalid QName escalationRef '${node.attrs.escalationRef}'` });
        }
      }
      if (node.localName === 'signalEventDefinition' && node.attrs?.signalRef) {
        const q = resolveQName(node, node.attrs.signalRef, targetNs);
        if (!q.ok || !definedSignalIds.has(q.local)) {
          errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `signalEventDefinition references unknown or invalid QName signalRef '${node.attrs.signalRef}'` });
        }
      }
      if ((node.localName === 'messageFlow' || node.localName === 'sendTask' || node.localName === 'receiveTask') && node.attrs?.messageRef) {
        const q = resolveQName(node, node.attrs.messageRef, targetNs);
        if (!q.ok || !definedMessageIds.has(q.local)) {
          errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `${node.localName} '${node.attrs?.id ?? '?'}' references unknown or invalid QName messageRef '${node.attrs.messageRef}'` });
        }
      }
    }
    for (const ch of node.children ?? []) checkEventDefRefs(ch);
  };
  checkEventDefRefs(astRoot);

  if (!validateRootNamespace(astRoot, BPMN_NS)) {
    errors.push({ code: 'BPMN_MISSING_OMG_NS', file: fileLabel, detail: `Missing OMG BPMN 2.0.2 namespace (${BPMN_NS}) on <definitions>` });
  }
  if (!targetNs) {
    errors.push({ code: 'BPMN_MISSING_TARGET_NAMESPACE', file: fileLabel, detail: 'Missing required targetNamespace attribute on <definitions> (OMG BPMN 2.0.2 §8.2 Table 8.1)' });
  }

  // Reject same-namespace BPMN elements smuggled inside <bpmn:extensionElements> (OMG XSD namespace="##other" / CWE-436)
  safeWalkAst(
    astRoot,
    (node) => {
      if (node.namespaceUri === BPMN_NS && node.localName === 'extensionElements') {
        for (const extCh of node.children ?? []) {
          if (extCh.namespaceUri === BPMN_NS) {
            errors.push({
              code: 'BPMN_EXTENSION_SAME_NS_FORBIDDEN',
              file: fileLabel,
              detail: `<${extCh.name}> in BPMN namespace is forbidden inside <bpmn:extensionElements> (OMG XSD namespace="##other" / CWE-436)`,
            });
          }
        }
      }
    },
    { skipExtensionElements: false },
  );

  // Enforce explicit allowlisted expressionLanguage if declared (fail-closed on XPath/JS/etc.)
  const defExprLang = (astRoot.attrs?.expressionLanguage ?? '').trim();
  if (defExprLang && !ALLOWED_EXPRESSION_LANGUAGES.has(defExprLang)) {
    errors.push({
      code: 'BPMN_UNSUPPORTED_EXPRESSION_LANGUAGE',
      file: fileLabel,
      detail: `definitions/@expressionLanguage '${defExprLang}' is outside the supported OMG FEEL subset`,
    });
  }

  // Collect collaborations & participants / pools (strictly BPMN_NS) + XSD tCollaboration order
  const validPlaneTargets = new Set();
  const collaborations = getDirectChildren(astRoot, 'collaboration', BPMN_NS);
  const CONVERSATION_NODE_TAGS = new Set(['conversation', 'subConversation', 'callConversation', 'conversationNode']);
  for (const col of collaborations) {
    if (col.attrs?.id) validPlaneTargets.add(col.attrs.id);
    let colStage = 0;
    for (const ch of getDirectChildren(col).filter((c) => c.namespaceUri === BPMN_NS)) {
      let stage = -1;
      if (ch.localName === 'documentation') stage = 0;
      else if (ch.localName === 'extensionElements') stage = 1;
      else if (ch.localName === 'participant') stage = 2;
      else if (ch.localName === 'messageFlow') stage = 3;
      else if (ARTIFACT_TAGS.has(ch.localName)) stage = 4;
      else if (CONVERSATION_NODE_TAGS.has(ch.localName)) stage = 5;
      else if (ch.localName === 'conversationAssociation') stage = 6;
      else if (ch.localName === 'participantAssociation') stage = 7;
      else if (ch.localName === 'messageFlowAssociation') stage = 8;
      else if (ch.localName === 'correlationKey') stage = 9;
      else if (ch.localName === 'choreographyRef') stage = 10;
      else if (ch.localName === 'conversationLink') stage = 11;
      if (stage !== -1) {
        if (stage < colStage) {
          errors.push({
            code: 'BPMN_XSD_ELEMENT_ORDER',
            file: fileLabel,
            detail: `<${ch.localName}> violates OMG XSD tCollaboration element order (documentation* -> extensionElements? -> participant* -> messageFlow* -> artifact* -> conversation* -> correlationKey* -> choreographyRef* -> conversationLink*) in '${col.attrs?.id ?? '?'}'`,
          });
        } else {
          colStage = stage;
        }
      }
    }
  }
  const participants = findNodesByLocalName(astRoot, 'participant', BPMN_NS);
  const processToPool = new Map();
  const poolIds = new Set();
  for (const p of participants) {
    if (p.attrs?.id) poolIds.add(p.attrs.id);
    if (p.attrs?.processRef && p.attrs?.id) {
      const q = resolveQName(p, p.attrs.processRef, targetNs);
      if (q.ok) {
        processToPool.set(q.local, p.attrs.id);
      }
    }
  }

  const processes = getDirectChildren(astRoot, 'process', BPMN_NS);
  if (processes.length === 0) {
    errors.push({ code: 'BPMN_NO_PROCESS', file: fileLabel, detail: 'No <bpmn:process> element found' });
    return errors;
  }
  const processIds = new Set(processes.map((p) => p.attrs?.id).filter(Boolean));
  for (const pid of processIds) validPlaneTargets.add(pid);
  for (const p of participants) {
    if (p.attrs?.processRef) {
      const q = resolveQName(p, p.attrs.processRef, targetNs);
      if (!q.ok || !processIds.has(q.local)) {
        errors.push({
          code: 'BPMN_PARTICIPANT_BROKEN_REF',
          file: fileLabel,
          detail: `Participant '${p.attrs.id ?? '?'}' references unknown or invalid QName processRef '${p.attrs.processRef}'`,
        });
      }
    }
  }

  const nodeToPool = new Map();
  const nodeToLane = new Map();
  const nodeToSubProcess = new Map();
  const allFlowNodes = new Map();
  const allBoundaries = new Set();
  const allNamedFlows = new Map();
  const requiredShapeIds = new Set([...poolIds]);
  const requiredEdgeIds = new Set();
  const edgeEndpoints = new Map();
  const processGraphs = new Map();

  const DATA_FLOW_ELEMENTS = new Set(['dataObject', 'dataObjectReference', 'dataStoreReference']);

  for (const proc of processes) {
    const procId = proc.attrs?.id ?? '<unnamed>';
    const poolId = processToPool.get(procId) ?? (collaborations.length > 0 ? null : procId);

    // OMG Semantic.xsd tProcess (extends tCallableElement) element order:
    // documentation -> extensionElements -> supportedInterfaceRef -> ioSpecification -> ioBinding -> auditing -> monitoring -> property -> laneSet -> flowElement* -> artifact* -> resourceRole* -> correlationSubscription -> supports
    let procOrderStage = 0;
    for (const child of getDirectChildren(proc).filter((c) => c.namespaceUri === BPMN_NS)) {
      const tag = child.localName;
      let stage = -1;
      if (tag === 'documentation') stage = 0;
      else if (tag === 'extensionElements') stage = 1;
      else if (tag === 'supportedInterfaceRef') stage = 2;
      else if (tag === 'ioSpecification') stage = 3;
      else if (tag === 'ioBinding') stage = 4;
      else if (tag === 'auditing') stage = 5;
      else if (tag === 'monitoring') stage = 6;
      else if (tag === 'property') stage = 7;
      else if (tag === 'laneSet') stage = 8;
      else if (tag === 'sequenceFlow' || FLOW_NODE_TAGS.has(tag) || DATA_FLOW_ELEMENTS.has(tag)) stage = 9;
      else if (ARTIFACT_TAGS.has(tag)) stage = 10;
      else if (tag === 'resourceRole' || tag === 'performer' || tag === 'humanPerformer' || tag === 'potentialOwner') stage = 11;
      else if (tag === 'correlationSubscription') stage = 12;
      else if (tag === 'supports') stage = 13;
      if (stage !== -1) {
        if (stage < procOrderStage) {
          errors.push({
            code: 'BPMN_XSD_ELEMENT_ORDER',
            file: fileLabel,
            detail: `<${tag}> violates OMG Semantic.xsd tProcess element order in '${procId}'`,
          });
        } else {
          procOrderStage = stage;
        }
      }
    }

    // Lanes & flowNodeRef mapping (validated against process flowNodes below)
    const laneRefsToValidate = [];
    for (const laneSet of findNodesByLocalName(proc, 'laneSet', BPMN_NS)) {
      const seenInLaneSet = new Set();
      for (const lane of getDirectChildren(laneSet, 'lane', BPMN_NS)) {
        const laneId = lane.attrs?.id;
        if (!laneId) continue;
        requiredShapeIds.add(laneId);
        for (const ref of getDirectChildren(lane, 'flowNodeRef', BPMN_NS)) {
          const refId = (ref.text ?? '').trim();
          if (!refId) continue;
          if (seenInLaneSet.has(refId)) {
            errors.push({
              code: 'BPMN_LANE_DUPLICATE_REF',
              file: fileLabel,
              detail: `FlowNode '${refId}' appears in multiple lanes of the same laneSet in '${procId}'`,
            });
          } else {
            seenInLaneSet.add(refId);
          }
          nodeToLane.set(refId, laneId);
          laneRefsToValidate.push({ laneId, refId });
        }
      }
    }

    // Collect top-level and nested flow nodes via AST (strictly BPMN_NS, supports nested <subProcess>)
    const flowNodes = new Map();
    const boundaryInfo = new Map();
    const compTargets = new Set();
    const subProcessNodes = findNodesByLocalName(proc, SUBPROCESS_CONTAINER_TAGS, BPMN_NS);

    for (const el of findNodesByLocalName(proc, FLOW_NODE_TAGS, BPMN_NS)) {
      const tag = el.localName;
      const id = el.attrs?.id;
      if (!id) {
        errors.push({
          code: 'BPMN_MISSING_ID',
          file: fileLabel,
          detail: `<bpmn:${tag}> in '${procId}' is missing required xsd:ID attribute (OMG BPMN 2.0.2 §8.3.1)`,
        });
        continue;
      }
      if (tag === 'task') {
        errors.push({
          code: 'BPMN_GENERIC_TASK_ANALYTIC',
          file: fileLabel,
          detail: `Generic <bpmn:task> '${id}' is forbidden in Analytic strict mode (use typed task)`,
        });
      }
      if (tag === 'complexGateway') {
        errors.push({
          code: 'BPMN_UNSUPPORTED_COMPLEX_GATEWAY',
          file: fileLabel,
          detail: `ComplexGateway '${id}' is unsupported in bounded soundness verifier (fail-closed; OMG BPMN 2.0.2 §10.5.5)`,
        });
      }
      const evDefs = getDirectChildren(el).filter((c) => c.namespaceUri === BPMN_NS && /EventDefinition$/.test(c.localName));
      if (tag === 'endEvent') {
        for (const evChild of evDefs) {
          if (!END_EVENT_ALLOWED_DEFS.has(evChild.localName)) {
            errors.push({
              code: 'BPMN_INVALID_EVENT_DEFINITION',
              file: fileLabel,
              detail: `EndEvent '${id}' declares illegal <${evChild.localName}> (OMG BPMN 2.0.2 Table 10.91)`,
            });
          }
        }
      } else if (tag === 'intermediateCatchEvent') {
        if (evDefs.length === 0) {
          errors.push({
            code: 'BPMN_INVALID_EVENT_DEFINITION',
            file: fileLabel,
            detail: `IntermediateCatchEvent '${id}' must declare at least one *EventDefinition (OMG BPMN 2.0.2 Table 10.91)`,
          });
        }
        for (const evChild of evDefs) {
          if (!INTERMEDIATE_CATCH_ALLOWED_DEFS.has(evChild.localName)) {
            errors.push({
              code: 'BPMN_INVALID_EVENT_DEFINITION',
              file: fileLabel,
              detail: `IntermediateCatchEvent '${id}' declares illegal <${evChild.localName}> (OMG BPMN 2.0.2 Table 10.91)`,
            });
          }
        }
      } else if (tag === 'intermediateThrowEvent') {
        for (const evChild of evDefs) {
          if (!INTERMEDIATE_THROW_ALLOWED_DEFS.has(evChild.localName)) {
            errors.push({
              code: 'BPMN_INVALID_EVENT_DEFINITION',
              file: fileLabel,
              detail: `IntermediateThrowEvent '${id}' declares illegal <${evChild.localName}> (OMG BPMN 2.0.2 Table 10.91)`,
            });
          }
        }
      }
      // Fail-closed scope cap on linkEventDefinition (OMG §10.4.5 Link Events outside bounded analytic subset)
      for (const ldef of getDirectChildren(el, 'linkEventDefinition', BPMN_NS)) {
        errors.push({
          code: 'BPMN_UNSUPPORTED_LINK_EVENT',
          file: fileLabel,
          detail: `Node '${id}' uses <linkEventDefinition> (${ldef.attrs?.name ?? 'unnamed'}), which is outside the supported bounded analytic subset`,
        });
      }
      // Validate multiInstanceLoopCharacteristics (§10.2.4 — restricted to tActivity)
      for (const mi of getDirectChildren(el, 'multiInstanceLoopCharacteristics', BPMN_NS)) {
        if (!ACTIVITY_TAGS.has(tag)) {
          errors.push({
            code: 'BPMN_LOOP_ON_NON_ACTIVITY',
            file: fileLabel,
            detail: `<${tag}> '${id}' cannot declare <multiInstanceLoopCharacteristics> (OMG BPMN 2.0.2 §10.2.4 restricts loopCharacteristics to Activities)`,
          });
        }
        if (Object.prototype.hasOwnProperty.call(mi.attrs ?? {}, 'isSequential')) {
          const isSeq = String(mi.attrs.isSequential ?? '').trim();
          if (isSeq !== 'true' && isSeq !== 'false') {
            errors.push({
              code: 'BPMN_INVALID_MULTI_INSTANCE',
              file: fileLabel,
              detail: `Activity '${id}' multiInstanceLoopCharacteristics isSequential='${isSeq}' must be boolean ('true' or 'false')`,
            });
          }
        }
        for (const lc of getDirectChildren(mi, 'loopCardinality', BPMN_NS)) {
          const txt = (lc.text ?? '').trim();
          const isPosInt = /^[1-9]\d*$/.test(txt);
          const isValidExpr = SIMPLE_INPUT_EXPR_RE.test(txt) && !FEEL_RESERVED_KEYWORD_RE.test(txt);
          if (!txt || (!isPosInt && !isValidExpr)) {
            errors.push({
              code: 'BPMN_INVALID_MULTI_INSTANCE',
              file: fileLabel,
              detail: `Activity '${id}' multiInstanceLoopCharacteristics <loopCardinality> '${txt}' must be a positive integer or valid expression (OMG §10.2.4)`,
            });
          }
        }
        for (const cc of getDirectChildren(mi, 'completionCondition', BPMN_NS)) {
          const expr = (cc.text ?? '').trim();
          if (!isValidBpmnFeelCondition(expr)) {
            errors.push({
              code: 'BPMN_CONDITION_SYNTAX_NON_FEEL',
              file: fileLabel,
              detail: `Activity '${id}' multiInstanceLoopCharacteristics <completionCondition> ('${expr}') is not a valid OMG FEEL 1.5 boolean predicate`,
            });
          }
        }
      }
      // Validate standardLoopCharacteristics (§10.2.4 — restricted to tActivity)
      for (const sl of getDirectChildren(el, 'standardLoopCharacteristics', BPMN_NS)) {
        if (!ACTIVITY_TAGS.has(tag)) {
          errors.push({
            code: 'BPMN_LOOP_ON_NON_ACTIVITY',
            file: fileLabel,
            detail: `<${tag}> '${id}' cannot declare <standardLoopCharacteristics> (OMG BPMN 2.0.2 §10.2.4 restricts loopCharacteristics to Activities)`,
          });
        }
        if (Object.prototype.hasOwnProperty.call(sl.attrs ?? {}, 'loopMaximum')) {
          const rawMax = String(sl.attrs.loopMaximum ?? '').trim();
          const asNum = Number(rawMax);
          if (!rawMax || !Number.isFinite(asNum) || !Number.isInteger(asNum) || asNum <= 0) {
            errors.push({
              code: 'BPMN_INVALID_STANDARD_LOOP',
              file: fileLabel,
              detail: `Activity '${id}' standardLoopCharacteristics loopMaximum='${rawMax}' must be a positive integer (OMG §10.2.4)`,
            });
          }
        }
        for (const lc of getDirectChildren(sl, 'loopCondition', BPMN_NS)) {
          const expr = (lc.text ?? '').trim();
          if (!isValidBpmnFeelCondition(expr)) {
            errors.push({
              code: 'BPMN_INVALID_STANDARD_LOOP',
              file: fileLabel,
              detail: `Activity '${id}' standardLoopCharacteristics <loopCondition> ('${expr}') is not a valid OMG FEEL 1.5 boolean predicate`,
            });
          }
        }
      }
      // Validate dataInputAssociation requires <targetRef> (OMG BPMN 2.0.2 Semantic.xsd tDataAssociation)
      for (const dia of getDirectChildren(el, 'dataInputAssociation', BPMN_NS)) {
        const tgt = getChildText(dia, 'targetRef', BPMN_NS);
        if (!tgt) {
          errors.push({
            code: 'BPMN_DATA_ASSOC_MISSING_TARGET',
            file: fileLabel,
            detail: `Activity '${id}' dataInputAssociation '${dia.attrs?.id ?? '?'}' must declare a non-empty <targetRef> (OMG BPMN 2.0.2 §10.3.1)`,
          });
        }
      }
      flowNodes.set(id, { tag, attrs: el.attrs });
      allFlowNodes.set(id, { tag, attrs: el.attrs, poolId });
      if (poolId) nodeToPool.set(id, poolId);
      requiredShapeIds.add(id);
      if (el.attrs.isForCompensation === 'true') {
        compTargets.add(id);
      }
    }

    // Map each direct child flowNode of a <subProcess> / <transaction> to its immediate parent
    const transactionChildIds = new Set();
    for (const txNode of findNodesByLocalName(proc, 'transaction', BPMN_NS)) {
      for (const ch of getDirectChildren(txNode, FLOW_NODE_TAGS, BPMN_NS)) {
        if (ch.attrs?.id) transactionChildIds.add(ch.attrs.id);
      }
    }
    for (const [id, info] of flowNodes.entries()) {
      if (info.tag !== 'endEvent') continue;
      const evAst = astNodesById.get(id);
      const hasCancel = Boolean(evAst && getDirectChildren(evAst, 'cancelEventDefinition', BPMN_NS).length > 0);
      if (hasCancel && !transactionChildIds.has(id)) {
        errors.push({
          code: 'BPMN_CANCEL_END_OUTSIDE_TRANSACTION',
          file: fileLabel,
          detail: `EndEvent '${id}' with <cancelEventDefinition> is only valid inside a <transaction> (OMG BPMN 2.0.2 §10.4.5)`,
        });
      }
    }
    for (const spNode of subProcessNodes) {
      const spId = spNode.attrs?.id;
      if (!spId) continue;
      for (const ch of getDirectChildren(spNode, FLOW_NODE_TAGS, BPMN_NS)) {
        if (ch.attrs?.id) nodeToSubProcess.set(ch.attrs.id, spId);
      }
    }

    for (const { laneId, refId } of laneRefsToValidate) {
      if (!flowNodes.has(refId)) {
        errors.push({
          code: 'BPMN_LANE_BROKEN_REF',
          file: fileLabel,
          detail: `Lane '${laneId}' references unknown flowNodeRef '${refId}' in '${procId}'`,
        });
      }
    }

    // Validate throwing compensateEventDefinition/@activityRef (strict QName + Activity target in same scope)
    for (const evTag of ['intermediateThrowEvent', 'endEvent']) {
      for (const evNode of findNodesByLocalName(proc, evTag, BPMN_NS)) {
        const evId = evNode.attrs?.id;
        const evScope = evId ? (nodeToSubProcess.get(evId) ?? null) : null;
        for (const compDef of getDirectChildren(evNode, 'compensateEventDefinition', BPMN_NS)) {
          const actRefRaw = compDef.attrs?.activityRef;
          if (!actRefRaw) continue;
          const q = resolveQName(compDef, actRefRaw, targetNs);
          if (!q.ok || !flowNodes.has(q.local)) {
            errors.push({
              code: 'BPMN_BROKEN_EVENT_REF',
              file: fileLabel,
              detail: `${evTag} '${evId ?? '?'}' compensateEventDefinition references unknown activityRef '${actRefRaw}'`,
            });
          } else {
            const tgtInfo = flowNodes.get(q.local);
            const tgtScope = nodeToSubProcess.get(q.local) ?? null;
            if (!ACTIVITY_TAGS.has(tgtInfo.tag)) {
              errors.push({
                code: 'BPMN_COMPENSATION_INVALID_ACTIVITY_REF',
                file: fileLabel,
                detail: `${evTag} '${evId ?? '?'}' compensateEventDefinition activityRef '${actRefRaw}' must reference an Activity, not <${tgtInfo.tag}> (OMG §13.3.1)`,
              });
            } else if (evScope !== tgtScope) {
              errors.push({
                code: 'BPMN_COMPENSATION_CROSS_SCOPE_REF',
                file: fileLabel,
                detail: `${evTag} '${evId ?? '?'}' compensateEventDefinition activityRef '${actRefRaw}' crosses subProcess scope (OMG §13.3.1)`,
              });
            }
          }
        }
      }
    }

    // Boundary events (strictly BPMN_NS, OMG §10.4.4 Table 10.87 & Table 10.91)
    for (const be of findNodesByLocalName(proc, 'boundaryEvent', BPMN_NS)) {
      const id = be.attrs?.id;
      if (!id) continue;
      allBoundaries.add(id);
      const cancelAct = be.attrs.cancelActivity !== 'false';
      const beChildren = getDirectChildren(be).filter((c) => c.namespaceUri === BPMN_NS);
      const eventDefs = beChildren.filter((c) => /EventDefinition$/.test(c.localName));
      const isError = eventDefs.some((c) => c.localName === 'errorEventDefinition');
      const compDefs = eventDefs.filter((c) => c.localName === 'compensateEventDefinition');
      const isComp = compDefs.length > 0;
      const hasAnyEventDef = eventDefs.length > 0;
      const attQ = resolveQName(be, be.attrs.attachedToRef, targetNs);
      const attachedLocal = attQ.ok ? attQ.local : '';
      boundaryInfo.set(id, { cancelAct, isError, isComp, attachedToRef: attachedLocal });

      if (!hasAnyEventDef) {
        errors.push({ code: 'BPMN_BOUNDARY_MISSING_EVENT_DEF', file: fileLabel, detail: `Boundary event ${id} must declare at least one *EventDefinition (OMG BPMN 2.0.2 §10.4.4)` });
      }
      for (const ed of eventDefs) {
        if (!BOUNDARY_ALLOWED_EVENT_DEFS.has(ed.localName)) {
          errors.push({
            code: 'BPMN_INVALID_EVENT_DEFINITION',
            file: fileLabel,
            detail: `Boundary event ${id} declares illegal <${ed.localName}> (OMG BPMN 2.0.2 Table 10.91)`,
          });
        }
      }
      if (isError && !cancelAct) {
        errors.push({ code: 'BPMN_ERROR_BOUNDARY_NON_INTERRUPTING', file: fileLabel, detail: `Error boundary ${id} must be interrupting` });
      }
      if (isComp && be.attrs.cancelActivity === 'false') {
        errors.push({
          code: 'BPMN_COMPENSATION_BOUNDARY_NON_INTERRUPTING',
          file: fileLabel,
          detail: `Compensation boundary ${id} must not set cancelActivity="false" (OMG BPMN 2.0.2 Table 10.91)`,
        });
      }
      if (isComp && compDefs.some((cd) => Object.prototype.hasOwnProperty.call(cd.attrs ?? {}, 'activityRef'))) {
        errors.push({
          code: 'BPMN_COMPENSATION_CATCH_ACTIVITY_REF',
          file: fileLabel,
          detail: `Catching compensation boundary ${id} must not specify activityRef (only valid on throw events per OMG BPMN 2.0.2 §10.4.5)`,
        });
      }
      const isCancel = eventDefs.some((c) => c.localName === 'cancelEventDefinition');
      if (isCancel && !cancelAct) {
        errors.push({
          code: 'BPMN_CANCEL_BOUNDARY_NON_INTERRUPTING',
          file: fileLabel,
          detail: `Cancel boundary ${id} must be interrupting (cancelActivity="true", OMG BPMN 2.0.2 §10.4.5)`,
        });
      }
      if (!attachedLocal || !flowNodes.has(attachedLocal)) {
        errors.push({ code: 'BPMN_BOUNDARY_ORPHAN', file: fileLabel, detail: `Boundary event ${id} missing valid attachedToRef` });
      } else if (!ACTIVITY_TAGS.has(flowNodes.get(attachedLocal).tag)) {
        errors.push({
          code: 'BPMN_BOUNDARY_NON_ACTIVITY',
          file: fileLabel,
          detail: `Boundary event ${id} attachedToRef '${attachedLocal}' targets <${flowNodes.get(attachedLocal).tag}> instead of an Activity (OMG BPMN 2.0.2 §10.4.4 Table 10.87)`,
        });
      } else if (flowNodes.get(attachedLocal).tag === 'subProcess' && flowNodes.get(attachedLocal).attrs?.triggeredByEvent === 'true') {
        errors.push({
          code: 'BPMN_BOUNDARY_ON_EVENT_SUBPROCESS',
          file: fileLabel,
          detail: `Boundary event ${id} cannot attach to Event Sub-Process '${attachedLocal}' (OMG BPMN 2.0.2 §10.2.5 / Table 10.87)`,
        });
      } else if ((nodeToSubProcess.get(id) ?? null) !== (nodeToSubProcess.get(attachedLocal) ?? null)) {
        errors.push({
          code: 'BPMN_BOUNDARY_CROSS_SCOPE',
          file: fileLabel,
          detail: `Boundary event ${id} attachedToRef '${attachedLocal}' crosses FlowElementsContainer scope boundary (OMG BPMN 2.0.2 §10.4.4)`,
        });
      } else if (isCancel && flowNodes.get(attachedLocal).tag !== 'transaction') {
        errors.push({
          code: 'BPMN_CANCEL_BOUNDARY_NON_TRANSACTION',
          file: fileLabel,
          detail: `Cancel boundary ${id} attachedToRef '${attachedLocal}' must attach to a <transaction>, not <${flowNodes.get(attachedLocal).tag}> (OMG BPMN 2.0.2 §10.4.5)`,
        });
      }
    }

    // Sequence flows + FEEL conditionExpression syntax check (strictly BPMN_NS)
    const seqFlows = findNodesByLocalName(proc, 'sequenceFlow', BPMN_NS);
    const outMap = new Map();
    const inMap = new Map();
    for (const id of flowNodes.keys()) {
      outMap.set(id, []);
      inMap.set(id, []);
    }

    for (const sf of seqFlows) {
      const { id, sourceRef, targetRef, name } = sf.attrs ?? {};
      if (id) {
        requiredEdgeIds.add(id);
        edgeEndpoints.set(id, { sourceRef, targetRef, kind: 'sequenceFlow' });
        if (name && name.trim().length > 0) {
          allNamedFlows.set(id, { tag: 'sequenceFlow', name });
        }
      }
      const conds = getDirectChildren(sf, 'conditionExpression', BPMN_NS);
      for (const cond of conds) {
        const expr = (cond.text ?? '').trim();
        if (!isValidBpmnFeelCondition(expr)) {
          errors.push({
            code: 'BPMN_CONDITION_SYNTAX_NON_FEEL',
            file: fileLabel,
            detail: `conditionExpression on '${id ?? '?'}' ('${expr}') is not a valid OMG FEEL 1.5 boolean predicate`,
          });
        }
      }
      if (!sourceRef || !targetRef || !flowNodes.has(sourceRef) || !flowNodes.has(targetRef)) {
        errors.push({ code: 'BPMN_SEQFLOW_BROKEN_REF', file: fileLabel, detail: `SequenceFlow ${id ?? '?'} references node outside process ${procId} (cross-pool or missing)` });
        continue;
      }
      const srcSp = nodeToSubProcess.get(sourceRef) ?? null;
      const tgtSp = nodeToSubProcess.get(targetRef) ?? null;
      if (srcSp !== tgtSp) {
        errors.push({
          code: 'BPMN_SEQFLOW_CROSSES_SUBPROCESS',
          file: fileLabel,
          detail: `SequenceFlow '${id ?? '?'}' crosses <subProcess> boundary (${sourceRef} in ${srcSp ?? 'process'} -> ${targetRef} in ${tgtSp ?? 'process'}; forbidden by OMG BPMN 2.0.2 §8.3.13 / §10.2.5)`,
        });
        continue;
      }
      outMap.get(sourceRef).push({ id, targetRef, hasCondition: conds.length > 0 });
      inMap.get(targetRef).push({ id, sourceRef });
    }

    // Associations (strictly BPMN_NS; strict QName resolution for compensation handlers & textAnnotations)
    const textAnnotationIds = new Set(findNodesByLocalName(proc, 'textAnnotation', BPMN_NS).map((t) => t.attrs?.id).filter(Boolean));
    const compAssociatedSources = new Set();
    for (const assoc of findNodesByLocalName(proc, 'association', BPMN_NS)) {
      const { id, sourceRef: rawSrc, targetRef: rawTgt } = assoc.attrs ?? {};
      const srcQ = resolveQName(assoc, rawSrc, targetNs);
      const tgtQ = resolveQName(assoc, rawTgt, targetNs);
      const sourceRef = srcQ.ok ? srcQ.local : '';
      const targetRef = tgtQ.ok ? tgtQ.local : '';
      if (id) {
        requiredEdgeIds.add(id);
        edgeEndpoints.set(id, { sourceRef, targetRef, kind: 'association' });
      }
      const validSrc = sourceRef && (flowNodes.has(sourceRef) || textAnnotationIds.has(sourceRef));
      const validTgt = targetRef && (flowNodes.has(targetRef) || textAnnotationIds.has(targetRef));
      if (!validSrc || !validTgt) {
        errors.push({ code: 'BPMN_ASSOC_BROKEN_REF', file: fileLabel, detail: `Association ${id ?? '?'} has invalid endpoint` });
      } else if (boundaryInfo.get(sourceRef)?.isComp) {
        compAssociatedSources.add(sourceRef);
        if (!compTargets.has(targetRef)) {
          errors.push({ code: 'BPMN_COMPENSATION_TARGET_INVALID', file: fileLabel, detail: `Association ${id ?? '?'} target ${targetRef} must set isForCompensation="true"` });
        }
      }
    }
    for (const compId of compTargets) {
      if ((inMap.get(compId) ?? []).length > 0 || (outMap.get(compId) ?? []).length > 0) {
        errors.push({
          code: 'BPMN_COMPENSATION_HANDLER_HAS_SEQFLOW',
          file: fileLabel,
          detail: `Compensation handler '${compId}' (isForCompensation="true") must not have incoming or outgoing sequenceFlow (OMG §10.2.1 / §13.3.1)`,
        });
      }
    }
    for (const [beId, be] of boundaryInfo.entries()) {
      if (be.isComp) {
        if (!compAssociatedSources.has(beId)) {
          errors.push({ code: 'BPMN_COMPENSATION_MISSING_ASSOC', file: fileLabel, detail: `Compensation boundary ${beId} lacks an <association> to a compensation handler` });
        }
        if ((outMap.get(beId) ?? []).length > 0) {
          errors.push({ code: 'BPMN_COMPENSATION_HAS_SEQFLOW', file: fileLabel, detail: `Compensation boundary ${beId} must not have outgoing sequenceFlow (OMG BPMN 2.0.2 §10.4.4)` });
        }
      }
    }

    // Gateway rules: XOR default & no condition on default, Event-Based Gateway targets (§10.5.5),
    // Start in==0, End out==0, Mixed gateways, and <incoming>/<outgoing> consistency
    const GATEWAY_TAGS = new Set([
      'exclusiveGateway',
      'parallelGateway',
      'inclusiveGateway',
      'eventBasedGateway',
      'complexGateway',
    ]);
    for (const [id, info] of flowNodes.entries()) {
      const ins = inMap.get(id) ?? [];
      const outs = outMap.get(id) ?? [];
      if (info.tag === 'startEvent' && ins.length > 0) {
        errors.push({
          code: 'BPMN_START_HAS_INCOMING',
          file: fileLabel,
          detail: `StartEvent '${id}' must not have incoming sequenceFlow (OMG BPMN 2.0.2 §10.4.2)`,
        });
      }
      if (info.tag === 'endEvent' && outs.length > 0) {
        errors.push({
          code: 'BPMN_END_HAS_OUTGOING',
          file: fileLabel,
          detail: `EndEvent '${id}' must not have outgoing sequenceFlow (OMG BPMN 2.0.2 §10.4.3)`,
        });
      }
      if (info.tag === 'boundaryEvent' && ins.length > 0) {
        errors.push({
          code: 'BPMN_BOUNDARY_HAS_INCOMING',
          file: fileLabel,
          detail: `BoundaryEvent '${id}' must not have incoming sequenceFlow (OMG BPMN 2.0.2 §10.4.4)`,
        });
      }
      if (GATEWAY_TAGS.has(info.tag) && ins.length >= 2 && outs.length >= 2) {
        errors.push({
          code: 'BPMN_MIXED_GATEWAY',
          file: fileLabel,
          detail: `Gateway '${id}' (${info.tag}) mixes convergence (in=${ins.length}) and divergence (out=${outs.length}); split into dedicated join and split gateways`,
        });
      }
      const astNode = astNodesById.get(id);
      if (astNode) {
        const declaredIn = [];
        for (const c of astNode.children) {
          if (c.namespaceUri === BPMN_NS && c.localName === 'incoming') {
            const q = resolveQName(c, c.text.trim(), targetNs);
            if (!q.ok) {
              errors.push({
                code: 'BPMN_INVALID_QNAME',
                file: fileLabel,
                detail: `FlowNode '${id}' <incoming> '${c.text.trim()}' is not a valid QName (${q.reason ?? 'invalid'})`,
              });
            } else {
              declaredIn.push(q.local);
            }
          }
        }
        const declaredOut = [];
        for (const c of astNode.children) {
          if (c.namespaceUri === BPMN_NS && c.localName === 'outgoing') {
            const q = resolveQName(c, c.text.trim(), targetNs);
            if (!q.ok) {
              errors.push({
                code: 'BPMN_INVALID_QNAME',
                file: fileLabel,
                detail: `FlowNode '${id}' <outgoing> '${c.text.trim()}' is not a valid QName (${q.reason ?? 'invalid'})`,
              });
            } else {
              declaredOut.push(q.local);
            }
          }
        }
        if (declaredIn.length > 0) {
          const actualIn = new Set(ins.map((e) => e.id).filter(Boolean));
          const declInSet = new Set(declaredIn);
          if (declaredIn.length !== declInSet.size || declInSet.size !== actualIn.size || [...declInSet].some((fid) => !actualIn.has(fid))) {
            errors.push({
              code: 'BPMN_INCOMING_OUTGOING_MISMATCH',
              file: fileLabel,
              detail: `FlowNode '${id}' <incoming> declarations [${declaredIn.join(', ')}] do not match sequenceFlow targets [${[...actualIn].join(', ')}]`,
            });
          }
        }
        if (declaredOut.length > 0) {
          const actualOut = new Set(outs.map((e) => e.id).filter(Boolean));
          const declOutSet = new Set(declaredOut);
          if (declaredOut.length !== declOutSet.size || declOutSet.size !== actualOut.size || [...declOutSet].some((fid) => !actualOut.has(fid))) {
            errors.push({
              code: 'BPMN_INCOMING_OUTGOING_MISMATCH',
              file: fileLabel,
              detail: `FlowNode '${id}' <outgoing> declarations [${declaredOut.join(', ')}] do not match sequenceFlow sources [${[...actualOut].join(', ')}]`,
            });
          }
        }
      }
      if (info.tag === 'exclusiveGateway' || info.tag === 'inclusiveGateway') {
        if (outs.length >= 2) {
          const defId = info.attrs.default;
          const defEdge = outs.find((o) => o.id === defId);
          if (!defId || !defEdge) {
            errors.push({ code: 'BPMN_XOR_MISSING_DEFAULT', file: fileLabel, detail: `${info.tag} ${id} splits into ${outs.length} paths without a valid default flow` });
          } else if (defEdge.hasCondition) {
            errors.push({ code: 'BPMN_DEFAULT_HAS_CONDITION', file: fileLabel, detail: `Default flow ${defId} on ${id} must not declare <conditionExpression> (OMG BPMN 2.0.2 §10.5.2)` });
          }
          for (const o of outs) {
            if (o.id !== defId && !o.hasCondition) {
              errors.push({ code: 'BPMN_NON_DEFAULT_MISSING_CONDITION', file: fileLabel, detail: `Non-default outgoing flow ${o.id} on ${info.tag} ${id} must declare <conditionExpression> (OMG BPMN 2.0.2 §10.5.2)` });
            }
          }
        }
      }
      if (info.tag === 'eventBasedGateway') {
        if (outs.length < 2) {
          errors.push({
            code: 'BPMN_EBG_INSUFFICIENT_OUTGOING',
            file: fileLabel,
            detail: `EventBasedGateway ${id} must have at least 2 outgoing sequenceFlows (OMG BPMN 2.0.2 §10.5.5)`,
          });
        }
        let hasReceiveTask = false;
        let hasMessageCatch = false;
        for (const o of outs) {
          const tgt = flowNodes.get(o.targetRef);
          if (o.hasCondition) {
            errors.push({ code: 'BPMN_EBG_CONDITION_FORBIDDEN', file: fileLabel, detail: `EventBasedGateway ${id} outgoing flow ${o.id} must not have <conditionExpression>` });
          }
          if (tgt && tgt.tag !== 'intermediateCatchEvent' && tgt.tag !== 'receiveTask') {
            errors.push({ code: 'BPMN_EBG_INVALID_TARGET', file: fileLabel, detail: `EventBasedGateway ${id} target ${o.targetRef} (${tgt.tag}) must be intermediateCatchEvent or receiveTask (§10.5.5)` });
          } else if (tgt) {
            if ((inMap.get(o.targetRef) ?? []).length > 1) {
              errors.push({ code: 'BPMN_EBG_TARGET_EXTRA_INCOMING', file: fileLabel, detail: `EventBasedGateway ${id} target ${o.targetRef} must not have additional incoming sequenceFlows (§10.5.5)` });
            }
            if (tgt.tag === 'receiveTask') {
              hasReceiveTask = true;
              const hasBoundary = [...boundaryInfo.values()].some((b) => b.attachedToRef === o.targetRef);
              if (hasBoundary) {
                errors.push({ code: 'BPMN_EBG_RECEIVE_TASK_BOUNDARY', file: fileLabel, detail: `EventBasedGateway ${id} target receiveTask ${o.targetRef} must not have attached boundaryEvents (§10.5.5)` });
              }
            } else if (tgt.tag === 'intermediateCatchEvent') {
              const tgtAst = astNodesById.get(o.targetRef);
              const tDefs = tgtAst
                ? getDirectChildren(tgtAst).filter((c) => c.namespaceUri === BPMN_NS && /EventDefinition$/.test(c.localName))
                : [];
              if (tDefs.some((d) => d.localName === 'messageEventDefinition')) hasMessageCatch = true;
              for (const d of tDefs) {
                if (!EBG_CATCH_ALLOWED_DEFS.has(d.localName)) {
                  errors.push({
                    code: 'BPMN_EBG_INVALID_TARGET',
                    file: fileLabel,
                    detail: `EventBasedGateway ${id} target intermediateCatchEvent ${o.targetRef} declares illegal <${d.localName}> (§10.5.5)`,
                  });
                }
              }
            }
          }
        }
        if (hasReceiveTask && hasMessageCatch) {
          errors.push({
            code: 'BPMN_EBG_MIXED_RECEIVE_AND_MESSAGE',
            file: fileLabel,
            detail: `EventBasedGateway ${id} must not mix receiveTask and message intermediateCatchEvent targets (§10.5.5)`,
          });
        }
      }
    }

    // Bounded Token-Marking Soundness Simulation (OMG BPMN 2.0.2 §13.2; MAX_STATES=2048, k-bound=2)
    // Runs per alternative startEvent and per subProcess WF-net to detect deadlocks and lack-of-synchronization.
    const runBoundedSoundness = (scopeLabel, scopeNodeIds, scopeStarts) => {
      const MAX_STATES = 2048;
      const scopeSet = new Set(scopeNodeIds);
      const scopeOut = new Map();
      const scopeIn = new Map();
      for (const id of scopeSet) {
        scopeOut.set(id, (outMap.get(id) ?? []).filter((e) => scopeSet.has(e.targetRef)));
        scopeIn.set(id, (inMap.get(id) ?? []).filter((e) => scopeSet.has(e.sourceRef)));
      }
      const attachedBoundaries = new Map();
      for (const [beId, be] of boundaryInfo.entries()) {
        if (!scopeSet.has(beId) || !scopeSet.has(be.attachedToRef) || be.isComp) continue;
        if (!attachedBoundaries.has(be.attachedToRef)) attachedBoundaries.set(be.attachedToRef, []);
        attachedBoundaries.get(be.attachedToRef).push({ id: beId, cancelAct: be.cancelAct });
      }
      const edgeIds = [];
      for (const [src, edges] of scopeOut.entries()) {
        for (const e of edges) {
          edgeIds.push(e.id || `${src}->${e.targetRef}`);
        }
      }
      const edgeKey = (src, e) => e.id || `${src}->${e.targetRef}`;
      const canReachNodeStatic = (fromId, targetId) => {
        const vis = new Set([fromId]);
        const qS = [fromId];
        while (qS.length > 0) {
          const cur = qS.shift();
          for (const e of scopeOut.get(cur) ?? []) {
            if (e.targetRef === targetId) return true;
            if (!vis.has(e.targetRef)) {
              vis.add(e.targetRef);
              qS.push(e.targetRef);
            }
          }
          for (const b of attachedBoundaries.get(cur) ?? []) {
            if (b.id === targetId) return true;
            if (!vis.has(b.id)) {
              vis.add(b.id);
              qS.push(b.id);
            }
          }
        }
        return false;
      };
      // Identify independent non-interrupting boundary branches (OMG §10.4.4: multiple concurrent firings allowed without lack-of-sync)
      const mainFlowNodes = new Set(scopeStarts);
      const qMain = [...scopeStarts];
      while (qMain.length > 0) {
        const cur = qMain.shift();
        for (const e of scopeOut.get(cur) ?? []) {
          if (!mainFlowNodes.has(e.targetRef)) {
            mainFlowNodes.add(e.targetRef);
            qMain.push(e.targetRef);
          }
        }
        for (const b of attachedBoundaries.get(cur) ?? []) {
          if (b.cancelAct && !mainFlowNodes.has(b.id)) {
            mainFlowNodes.add(b.id);
            qMain.push(b.id);
          }
        }
      }
      const nonIntBranchEdges = new Set();
      for (const bList of attachedBoundaries.values()) {
        for (const b of bList) {
          if (b.cancelAct) continue;
          const bVis = new Set([b.id]);
          const qB = [b.id];
          let reentersMain = false;
          const branchKeys = [];
          while (qB.length > 0) {
            const cur = qB.shift();
            for (const e of scopeOut.get(cur) ?? []) {
              branchKeys.push(edgeKey(cur, e));
              if (mainFlowNodes.has(e.targetRef)) {
                reentersMain = true;
              } else if (!bVis.has(e.targetRef)) {
                bVis.add(e.targetRef);
                qB.push(e.targetRef);
              }
            }
          }
          if (!reentersMain) {
            for (const bk of branchKeys) nonIntBranchEdges.add(bk);
          }
        }
      }
      const edgeTargetMap = new Map();
      for (const [src, edges] of scopeOut.entries()) {
        for (const e of edges) {
          edgeTargetMap.set(edgeKey(src, e), e.targetRef);
        }
      }
      // OMG BPMN 2.0.2 §13.2.2 (p. 436) / Völzer OR-Join activation check:
      // A token on edge ek (targeting tNode != gwId) blocks gwId iff a path avoiding gwId
      // reaches some missing incoming source AND does NOT reach any active incoming source.
      const orJoinShouldWait = (gwId, activeInEdges, missingIns, curMap) => {
        const missingSources = new Set(missingIns.map((e) => e.sourceRef));
        const activeSources = new Set(activeInEdges.map((e) => e.sourceRef));
        for (const [ek, cnt] of curMap.entries()) {
          if (cnt <= 0) continue;
          const tNode = edgeTargetMap.get(ek);
          if (!tNode || tNode === gwId) continue;
          const vis = new Set([tNode]);
          const qR = [tNode];
          let reachesMissing = false;
          let reachesActive = false;
          while (qR.length > 0) {
            const cur = qR.shift();
            if (missingSources.has(cur)) reachesMissing = true;
            if (activeSources.has(cur)) reachesActive = true;
            if (reachesActive) break;
            for (const e of scopeOut.get(cur) ?? []) {
              if (e.targetRef !== gwId && !vis.has(e.targetRef)) {
                vis.add(e.targetRef);
                qR.push(e.targetRef);
              }
            }
            for (const b of attachedBoundaries.get(cur) ?? []) {
              if (b.id !== gwId && !vis.has(b.id)) {
                vis.add(b.id);
                qR.push(b.id);
              }
            }
          }
          if (reachesMissing && !reachesActive) return true;
        }
        return false;
      };

      const serializeState = (tokMap) =>
        [...tokMap.entries()]
          .filter(([, v]) => v > 0)
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([k, v]) => `${k}:${v}`)
          .join('|');

      let reportedDeadlock = false;
      let reportedLackOfSync = false;

      const firedAcrossScope = new Set(scopeStarts);
      for (const startId of scopeStarts) {
        const initTokens = new Map();
        const startOuts = scopeOut.get(startId) ?? [];
        if (startOuts.length === 0) continue;
        for (const e of startOuts) {
          const k = edgeKey(startId, e);
          initTokens.set(k, (initTokens.get(k) ?? 0) + 1);
        }
        const initKey = serializeState(initTokens);
        const visited = new Map([[initKey, initTokens]]);
        const transitions = new Map();
        const reverseGraph = new Map();
        const queue = [initKey];
        let exceeded = false;

        while (queue.length > 0) {
          const curKey = queue.shift();
          const curMap = visited.get(curKey);
          if (curKey === '') {
            transitions.set(curKey, []);
            continue;
          }
          const nextStates = [];
          const enqueueNext = (nextMap, overflowNode = null) => {
            if (overflowNode && !reportedLackOfSync) {
              reportedLackOfSync = true;
              errors.push({
                code: 'BPMN_GATEWAY_LACK_OF_SYNC_AND_TO_XOR',
                file: fileLabel,
                detail: `Lack of synchronization: multiple concurrent tokens arrive at '${overflowNode}' in '${scopeLabel}'`,
              });
              return;
            }
            const nk = serializeState(nextMap);
            nextStates.push(nk);
            if (!reverseGraph.has(nk)) reverseGraph.set(nk, []);
            reverseGraph.get(nk).push(curKey);
            if (!visited.has(nk)) {
              if (visited.size >= MAX_STATES) {
                exceeded = true;
                return;
              }
              visited.set(nk, nextMap);
              queue.push(nk);
            }
          };

          for (const nodeId of scopeSet) {
            const info = flowNodes.get(nodeId);
            if (!info || info.tag === 'startEvent') continue;
            const ins = scopeIn.get(nodeId) ?? [];
            const outs = scopeOut.get(nodeId) ?? [];
            if (ins.length === 0) continue;
            const activeInEdges = ins.filter((e) => (curMap.get(edgeKey(e.sourceRef, e)) ?? 0) > 0);
            if (activeInEdges.length === 0) continue;

            const addOutTokens = (baseMap, chosenOuts) => {
              const nm = new Map(baseMap);
              let overflow = null;
              for (const oe of chosenOuts) {
                const ok = edgeKey(nodeId, oe);
                if (nonIntBranchEdges.has(ok)) {
                  nm.set(ok, 1);
                } else {
                  const nv = (nm.get(ok) ?? 0) + 1;
                  if (nv >= 2) overflow = oe.targetRef;
                  nm.set(ok, Math.min(nv, 2));
                }
              }
              return { nm, overflow };
            };

            if (info.tag === 'parallelGateway') {
              if (activeInEdges.length === ins.length) {
                firedAcrossScope.add(nodeId);
                const base = new Map(curMap);
                for (const ie of ins) {
                  const ik = edgeKey(ie.sourceRef, ie);
                  base.set(ik, base.get(ik) - 1);
                }
                const { nm, overflow } = addOutTokens(base, outs);
                enqueueNext(nm, overflow);
              }
            } else if (info.tag === 'inclusiveGateway') {
              // OMG BPMN 2.0.2 §13.2.2 (p. 436) exact OR-Join activation semantics
              const missingIns = ins.filter((e) => (curMap.get(edgeKey(e.sourceRef, e)) ?? 0) === 0);
              const waiting = missingIns.length > 0 && orJoinShouldWait(nodeId, activeInEdges, missingIns, curMap);
              if (!waiting) {
                firedAcrossScope.add(nodeId);
                const base = new Map(curMap);
                for (const ie of activeInEdges) {
                  const ik = edgeKey(ie.sourceRef, ie);
                  base.set(ik, base.get(ik) - 1);
                }
                if (outs.length === 0) {
                  enqueueNext(base);
                } else {
                  const maxSub = outs.length <= 4 ? 1 << outs.length : outs.length + 1;
                  if (outs.length <= 4) {
                    for (let mask = 1; mask < maxSub; mask += 1) {
                      const chosen = outs.filter((_, idx) => (mask & (1 << idx)) !== 0);
                      const { nm, overflow } = addOutTokens(base, chosen);
                      enqueueNext(nm, overflow);
                    }
                  } else {
                    for (const oe of outs) {
                      const { nm, overflow } = addOutTokens(base, [oe]);
                      enqueueNext(nm, overflow);
                    }
                    const { nm, overflow } = addOutTokens(base, outs);
                    enqueueNext(nm, overflow);
                  }
                }
              }
            } else if (info.tag === 'exclusiveGateway' || info.tag === 'eventBasedGateway') {
              firedAcrossScope.add(nodeId);
              // Lack-of-sync: >= 2 concurrent tokens waiting at an XOR/EBG join
              if (activeInEdges.length >= 2) {
                enqueueNext(curMap, nodeId);
              }
              for (const ie of activeInEdges) {
                const base = new Map(curMap);
                const ik = edgeKey(ie.sourceRef, ie);
                base.set(ik, base.get(ik) - 1);
                for (const oe of outs) {
                  const { nm, overflow } = addOutTokens(base, [oe]);
                  enqueueNext(nm, overflow);
                }
              }
            } else if (info.tag === 'endEvent') {
              firedAcrossScope.add(nodeId);
              const endAst = astNodesById.get(nodeId);
              const isTerminate = Boolean(endAst && getDirectChildren(endAst, 'terminateEventDefinition', BPMN_NS).length > 0);
              if (isTerminate) {
                enqueueNext(new Map());
              } else {
                // Proper Completion / lack-of-sync: >= 2 concurrent tokens arriving at the same EndEvent
                if (activeInEdges.length >= 2) {
                  enqueueNext(curMap, nodeId);
                }
                for (const ie of activeInEdges) {
                  const base = new Map(curMap);
                  const ik = edgeKey(ie.sourceRef, ie);
                  base.set(ik, base.get(ik) - 1);
                  enqueueNext(base);
                }
              }
            } else {
              firedAcrossScope.add(nodeId);
              // Activity / intermediateEvent: implicit XOR join + implicit AND split (BPMN §10.2.1)
              if (activeInEdges.length >= 2) {
                enqueueNext(curMap, nodeId);
              }
              for (const ie of activeInEdges) {
                const base = new Map(curMap);
                const ik = edgeKey(ie.sourceRef, ie);
                base.set(ik, base.get(ik) - 1);
                // Normal completion
                const { nm, overflow } = addOutTokens(base, outs);
                enqueueNext(nm, overflow);
                // Attached boundary events (OMG §10.4.4: interrupting, non-interrupting+normal, and non-interrupting+interrupting)
                const allBounds = (attachedBoundaries.get(nodeId) ?? []).filter((b) => (scopeOut.get(b.id) ?? []).length > 0);
                const intBounds = allBounds.filter((b) => b.cancelAct);
                const nonIntBounds = allBounds.filter((b) => !b.cancelAct);
                for (const b of intBounds) {
                  const bOuts = scopeOut.get(b.id) ?? [];
                  const bMap = new Map(base);
                  let bOverflow = null;
                  for (const bo of bOuts) {
                    const bk = edgeKey(b.id, bo);
                    const nv = (bMap.get(bk) ?? 0) + 1;
                    if (nv >= 2) bOverflow = bo.targetRef;
                    bMap.set(bk, Math.min(nv, 2));
                  }
                  enqueueNext(bMap, bOverflow);
                }
                for (const b of nonIntBounds) {
                  const bOuts = scopeOut.get(b.id) ?? [];
                  // Non-interrupting boundary: fires concurrently while activity completes normally
                  const bMap = new Map(nm);
                  let bOverflow = overflow;
                  for (const bo of bOuts) {
                    const bk = edgeKey(b.id, bo);
                    if (nonIntBranchEdges.has(bk)) {
                      bMap.set(bk, 1);
                    } else {
                      const nv = (bMap.get(bk) ?? 0) + 1;
                      if (nv >= 2) bOverflow = bo.targetRef;
                      bMap.set(bk, Math.min(nv, 2));
                    }
                  }
                  enqueueNext(bMap, bOverflow);
                  // Non-interrupting boundary fires BEFORE interrupting boundary cancels the activity
                  for (const bi of intBounds) {
                    const biOuts = scopeOut.get(bi.id) ?? [];
                    const cMap = new Map(base);
                    let cOverflow = null;
                    for (const bo of bOuts) {
                      const bk = edgeKey(b.id, bo);
                      if (nonIntBranchEdges.has(bk)) {
                        cMap.set(bk, 1);
                      } else {
                        const nv = (cMap.get(bk) ?? 0) + 1;
                        if (nv >= 2) cOverflow = bo.targetRef;
                        cMap.set(bk, Math.min(nv, 2));
                      }
                    }
                    for (const bo of biOuts) {
                      const bk = edgeKey(bi.id, bo);
                      const nv = (cMap.get(bk) ?? 0) + 1;
                      if (nv >= 2) cOverflow = bo.targetRef;
                      cMap.set(bk, Math.min(nv, 2));
                    }
                    enqueueNext(cMap, cOverflow);
                  }
                }
              }
            }
          }
          transitions.set(curKey, nextStates);
          if (exceeded) break;
        }

        if (exceeded) {
          errors.push({
            code: 'BPMN_SOUNDNESS_STATE_CAP_EXCEEDED',
            file: fileLabel,
            detail: `Bounded soundness simulation exceeded MAX_STATES=${MAX_STATES} in '${scopeLabel}' from start '${startId}' (fail-closed)`,
          });
        } else if (!reportedDeadlock) {
          // Check option-to-complete: every reachable state must be able to reach empty marking ''
          const canComplete = new Set(visited.has('') ? [''] : []);
          const rqComp = [...canComplete];
          while (rqComp.length > 0) {
            const st = rqComp.shift();
            for (const prev of reverseGraph.get(st) ?? []) {
              if (!canComplete.has(prev)) {
                canComplete.add(prev);
                rqComp.push(prev);
              }
            }
          }
          for (const st of visited.keys()) {
            if (!canComplete.has(st)) {
              reportedDeadlock = true;
              errors.push({
                code: 'BPMN_GATEWAY_DEADLOCK_XOR_TO_AND',
                file: fileLabel,
                detail: `Structural deadlock in '${scopeLabel}' from start '${startId}': reachable marking [${st}] cannot complete cleanly`,
              });
              break;
            }
          }
        }
      }
      // Dead-transition check (WF-net soundness): statically reachable nodes in scope that never fire (e.g., masked by terminateEndEvent)
      if (!reportedDeadlock) {
        const staticReach = new Set(scopeStarts);
        const sq = [...scopeStarts];
        while (sq.length > 0) {
          const cur = sq.shift();
          for (const e of scopeOut.get(cur) ?? []) {
            if (!staticReach.has(e.targetRef)) {
              staticReach.add(e.targetRef);
              sq.push(e.targetRef);
            }
          }
          for (const b of attachedBoundaries.get(cur) ?? []) {
            if (!staticReach.has(b.id)) {
              staticReach.add(b.id);
              sq.push(b.id);
            }
          }
        }
        for (const nid of staticReach) {
          const nInfo = flowNodes.get(nid);
          if (!nInfo || nInfo.tag === 'boundaryEvent' || compTargets.has(nid)) continue;
          if (!firedAcrossScope.has(nid)) {
            errors.push({
              code: 'BPMN_DEAD_TRANSITION',
              file: fileLabel,
              detail: `Dead transition in '${scopeLabel}': reachable node '${nid}' (${nInfo.tag}) can never fire in any execution`,
            });
            break;
          }
        }
      }
    };

    const topFlowNodes = getDirectChildren(proc, FLOW_NODE_TAGS, BPMN_NS).filter((n) => n.attrs?.id && flowNodes.has(n.attrs.id));
    const topNodes = topFlowNodes.map((n) => [n.attrs.id, flowNodes.get(n.attrs.id)]);
    const starts = topNodes.filter(([, info]) => info.tag === 'startEvent').map(([id]) => id);
    const ends = topNodes.filter(([, info]) => info.tag === 'endEvent').map(([id]) => id);

    // OMG BPMN 2.0.2 Table 10.91: validate allowed EventDefinitions on top-level startEvents
    for (const sId of starts) {
      const sAst = astNodesById.get(sId);
      if (!sAst) continue;
      for (const evChild of getDirectChildren(sAst).filter((c) => c.namespaceUri === BPMN_NS && /EventDefinition$/.test(c.localName))) {
        if (!TOP_START_EVENT_ALLOWED_DEFS.has(evChild.localName)) {
          errors.push({
            code: 'BPMN_INVALID_EVENT_DEFINITION',
            file: fileLabel,
            detail: `Top-level StartEvent '${sId}' declares illegal <${evChild.localName}> (OMG BPMN 2.0.2 Table 10.91)`,
          });
        }
      }
    }

    if (starts.length === 0) {
      errors.push({ code: 'BPMN_NO_START_EVENT', file: fileLabel, detail: `Process ${procId} has no StartEvent` });
    }
    if (ends.length === 0) {
      errors.push({ code: 'BPMN_NO_END_EVENT', file: fileLabel, detail: `Process ${procId} has no EndEvent` });
    }

    const reachable = new Set(starts);
    const q = [...starts];
    while (q.length > 0) {
      const cur = q.shift();
      for (const edge of outMap.get(cur) ?? []) {
        if (!reachable.has(edge.targetRef)) {
          reachable.add(edge.targetRef);
          q.push(edge.targetRef);
        }
      }
      for (const [beId, be] of boundaryInfo.entries()) {
        if (be.attachedToRef === cur && !reachable.has(beId)) {
          reachable.add(beId);
          q.push(beId);
        }
      }
    }

    for (const [id, info] of topNodes) {
      const isEventSubProcess = info.tag === 'subProcess' && info.attrs?.triggeredByEvent === 'true';
      if (isEventSubProcess) {
        if ((inMap.get(id) ?? []).length > 0 || (outMap.get(id) ?? []).length > 0) {
          errors.push({
            code: 'BPMN_EVENT_SUBPROCESS_SEQFLOW',
            file: fileLabel,
            detail: `Event Sub-Process '${id}' must not have incoming or outgoing sequenceFlow (OMG BPMN 2.0.2 §10.2.5)`,
          });
        }
        continue;
      }
      if (!reachable.has(id) && !compTargets.has(id)) {
        errors.push({ code: 'BPMN_UNREACHABLE_NODE', file: fileLabel, detail: `Node ${id} in ${procId} is unreachable from StartEvent` });
      }
    }

    const canEnd = new Set(ends);
    const rq = [...ends];
    while (rq.length > 0) {
      const cur = rq.shift();
      for (const edge of inMap.get(cur) ?? []) {
        if (!canEnd.has(edge.sourceRef)) {
          canEnd.add(edge.sourceRef);
          rq.push(edge.sourceRef);
        }
      }
    }

    for (const [id, info] of topNodes) {
      const be = boundaryInfo.get(id);
      const isEventSubProcess = info.tag === 'subProcess' && info.attrs?.triggeredByEvent === 'true';
      if (be?.isComp || compTargets.has(id) || isEventSubProcess) continue;
      if (!canEnd.has(id)) {
        errors.push({ code: 'BPMN_SINK_NODE', file: fileLabel, detail: `Node ${id} in ${procId} cannot reach any EndEvent (potential deadlock)` });
      }
    }

    if (starts.length > 0 && ends.length > 0) {
      runBoundedSoundness(procId, topNodes.map(([id]) => id), starts);
    }
    const scopeStarts = new Map([[null, starts]]);
    processGraphs.set(procId, { starts, ends, outMap, inMap, topNodeIds: new Set(topNodes.map(([id]) => id)), nodeToSubProcess, scopeStarts });

    // SubProcess & Transaction internal soundness BFS + bounded token simulation + Semantic.xsd order
    for (const spNode of subProcessNodes) {
      const spId = spNode.attrs?.id;
      if (!spId) continue;
      // OMG Semantic.xsd tSubProcess/tTransaction element order
      let spOrderStage = 0;
      for (const child of getDirectChildren(spNode).filter((c) => c.namespaceUri === BPMN_NS)) {
        const tag = child.localName;
        let stage = -1;
        if (tag === 'documentation') stage = 0;
        else if (tag === 'extensionElements') stage = 1;
        else if (tag === 'auditing') stage = 2;
        else if (tag === 'monitoring') stage = 3;
        else if (tag === 'categoryValueRef') stage = 4;
        else if (tag === 'incoming') stage = 5;
        else if (tag === 'outgoing') stage = 6;
        else if (tag === 'ioSpecification') stage = 7;
        else if (tag === 'property') stage = 8;
        else if (tag === 'dataInputAssociation') stage = 9;
        else if (tag === 'dataOutputAssociation') stage = 10;
        else if (tag === 'resourceRole' || tag === 'performer' || tag === 'humanPerformer' || tag === 'potentialOwner') stage = 11;
        else if (tag === 'multiInstanceLoopCharacteristics' || tag === 'standardLoopCharacteristics') stage = 12;
        else if (tag === 'laneSet') stage = 13;
        else if (tag === 'sequenceFlow' || FLOW_NODE_TAGS.has(tag) || DATA_FLOW_ELEMENTS.has(tag)) stage = 14;
        else if (ARTIFACT_TAGS.has(tag)) stage = 15;
        if (stage !== -1) {
          if (stage < spOrderStage) {
            errors.push({
              code: 'BPMN_XSD_ELEMENT_ORDER',
              file: fileLabel,
              detail: `<${tag}> violates OMG Semantic.xsd tSubProcess element order in '${spId}'`,
            });
          } else {
            spOrderStage = stage;
          }
        }
      }
      const spNodes = new Map();
      for (const el of getDirectChildren(spNode, FLOW_NODE_TAGS, BPMN_NS)) {
        if (el.attrs?.id) spNodes.set(el.attrs.id, el.localName);
      }
      const spStarts = [...spNodes.entries()].filter(([, t]) => t === 'startEvent').map(([id]) => id);
      const spEnds = [...spNodes.entries()].filter(([, t]) => t === 'endEvent').map(([id]) => id);
      const isEventSubProcess = spNode.attrs?.triggeredByEvent === 'true';
      if (spStarts.length === 0) {
        errors.push({ code: 'BPMN_SUBPROCESS_NO_START', file: fileLabel, detail: `SubProcess ${spId} lacks a StartEvent` });
      }
      if (isEventSubProcess && spStarts.length !== 1) {
        errors.push({
          code: 'BPMN_EVENT_SUBPROCESS_START_INVALID',
          file: fileLabel,
          detail: `Event SubProcess ${spId} (triggeredByEvent="true") must have exactly 1 typed StartEvent (OMG BPMN 2.0.2 §10.2.5)`,
        });
      }
      for (const spStartId of spStarts) {
        const spStartAst = astNodesById.get(spStartId);
        const startDefs = spStartAst
          ? getDirectChildren(spStartAst).filter((c) => c.namespaceUri === BPMN_NS && /EventDefinition$/.test(c.localName))
          : [];
        if (!isEventSubProcess && startDefs.length > 0) {
          errors.push({
            code: 'BPMN_SUBPROCESS_TYPED_START',
            file: fileLabel,
            detail: `Embedded SubProcess ${spId} StartEvent '${spStartId}' must be a None Start Event (OMG BPMN 2.0.2 §10.2.5)`,
          });
        } else if (isEventSubProcess && startDefs.length === 0) {
          errors.push({
            code: 'BPMN_EVENT_SUBPROCESS_START_INVALID',
            file: fileLabel,
            detail: `Event SubProcess ${spId} StartEvent '${spStartId}' must declare a typed *EventDefinition (OMG BPMN 2.0.2 §10.2.5)`,
          });
        } else if (isEventSubProcess && startDefs.length > 0) {
          const isInt = spStartAst?.attrs?.isInterrupting !== 'false';
          for (const sd of startDefs) {
            if (!EVENT_SUBPROCESS_START_ALLOWED_DEFS.has(sd.localName)) {
              errors.push({
                code: 'BPMN_INVALID_EVENT_DEFINITION',
                file: fileLabel,
                detail: `Event SubProcess ${spId} StartEvent '${spStartId}' declares illegal <${sd.localName}> (OMG BPMN 2.0.2 Table 10.91)`,
              });
            }
            if (!isInt && (sd.localName === 'errorEventDefinition' || sd.localName === 'compensateEventDefinition')) {
              errors.push({
                code: 'BPMN_INVALID_EVENT_DEFINITION',
                file: fileLabel,
                detail: `Event SubProcess ${spId} StartEvent '${spStartId}' with <${sd.localName}> must be interrupting (OMG BPMN 2.0.2 Table 10.91)`,
              });
            }
          }
        }
      }
      if (spEnds.length === 0) {
        errors.push({ code: 'BPMN_SUBPROCESS_NO_END', file: fileLabel, detail: `SubProcess ${spId} lacks an EndEvent` });
      }
      const spReach = new Set(spStarts);
      const spQ = [...spStarts];
      while (spQ.length > 0) {
        const cur = spQ.shift();
        for (const edge of outMap.get(cur) ?? []) {
          if (spNodes.has(edge.targetRef) && !spReach.has(edge.targetRef)) {
            spReach.add(edge.targetRef);
            spQ.push(edge.targetRef);
          }
        }
        for (const [beId, be] of boundaryInfo.entries()) {
          if (spNodes.has(beId) && be.attachedToRef === cur && !spReach.has(beId)) {
            spReach.add(beId);
            spQ.push(beId);
          }
        }
      }
      for (const id of spNodes.keys()) {
        const info = flowNodes.get(id);
        const isNestedEventSp = info?.tag === 'subProcess' && info?.attrs?.triggeredByEvent === 'true';
        if (isNestedEventSp) {
          if ((inMap.get(id)?.length ?? 0) > 0 || (outMap.get(id)?.length ?? 0) > 0) {
            errors.push({
              code: 'BPMN_EVENT_SUBPROCESS_SEQFLOW',
              file: fileLabel,
              detail: `Nested Event Sub-Process '${id}' in SubProcess '${spId}' cannot have incoming or outgoing sequenceFlows (OMG BPMN 2.0.2 §10.2.5)`,
            });
          }
          continue;
        }
        if (compTargets.has(id)) continue;
        if (!spReach.has(id)) {
          errors.push({ code: 'BPMN_SUBPROCESS_UNREACHABLE', file: fileLabel, detail: `Node ${id} in SubProcess ${spId} is unreachable` });
        }
      }
      const spCanEnd = new Set(spEnds);
      const spRq = [...spEnds];
      while (spRq.length > 0) {
        const cur = spRq.shift();
        for (const edge of inMap.get(cur) ?? []) {
          if (spNodes.has(edge.sourceRef) && !spCanEnd.has(edge.sourceRef)) {
            spCanEnd.add(edge.sourceRef);
            spRq.push(edge.sourceRef);
          }
        }
      }
      for (const id of spNodes.keys()) {
        const be = boundaryInfo.get(id);
        const info = flowNodes.get(id);
        const isNestedEventSp = info?.tag === 'subProcess' && info?.attrs?.triggeredByEvent === 'true';
        if (be?.isComp || compTargets.has(id) || isNestedEventSp) continue;
        if (!spCanEnd.has(id)) {
          errors.push({ code: 'BPMN_SUBPROCESS_SINK_NODE', file: fileLabel, detail: `Node ${id} in SubProcess ${spId} cannot reach any EndEvent (sink)` });
        }
      }
      if (!isEventSubProcess && spStarts.length > 0) {
        scopeStarts.set(spId, spStarts);
      }
      if (spStarts.length > 0 && spEnds.length > 0) {
        runBoundedSoundness(spId, [...spNodes.keys()], spStarts);
      }
    }
  }

  // Message flows: must cross pools and obey OMG BPMN 2.0.2 Table 9.1 endpoint rules
  const FORBIDDEN_MSG_SOURCES = new Set([
    'startEvent',
    'boundaryEvent',
    'exclusiveGateway',
    'parallelGateway',
    'inclusiveGateway',
    'eventBasedGateway',
    'complexGateway',
    'intermediateCatchEvent',
    'receiveTask',
  ]);
  const FORBIDDEN_MSG_TARGETS = new Set([
    'endEvent',
    'intermediateThrowEvent',
    'exclusiveGateway',
    'parallelGateway',
    'inclusiveGateway',
    'eventBasedGateway',
    'complexGateway',
    'sendTask',
  ]);
  const parsedMessageFlows = [];
  for (const mf of findNodesByLocalName(astRoot, 'messageFlow', BPMN_NS)) {
    const id = mf.attrs?.id;
    const srcQ = resolveQName(mf, mf.attrs?.sourceRef, targetNs);
    const tgtQ = resolveQName(mf, mf.attrs?.targetRef, targetNs);
    const sourceRef = srcQ.ok ? srcQ.local : '';
    const targetRef = tgtQ.ok ? tgtQ.local : '';
    const msgRefQ = mf.attrs?.messageRef ? resolveQName(mf, mf.attrs.messageRef, targetNs) : { ok: true, local: '' };
    const mfMsgRef = msgRefQ.ok ? msgRefQ.local : '';
    const name = mf.attrs?.name;
    if (id) {
      requiredEdgeIds.add(id);
      edgeEndpoints.set(id, { sourceRef, targetRef, kind: 'messageFlow' });
      if (name && name.trim().length > 0) {
        allNamedFlows.set(id, { tag: 'messageFlow', name });
      }
    }
    const srcPool = poolIds.has(sourceRef) ? sourceRef : nodeToPool.get(sourceRef);
    const tgtPool = poolIds.has(targetRef) ? targetRef : nodeToPool.get(targetRef);
    if (!srcPool || !tgtPool) {
      errors.push({ code: 'BPMN_MSGFLOW_BROKEN_REF', file: fileLabel, detail: `MessageFlow ${id ?? '?'} references unknown endpoint or non-participant process` });
    } else if (srcPool === tgtPool) {
      errors.push({ code: 'BPMN_MSGFLOW_SAME_POOL', file: fileLabel, detail: `MessageFlow ${id ?? '?'} connects nodes within the same Pool (${srcPool})` });
    }
    const srcNode = allFlowNodes.get(sourceRef);
    const tgtNode = allFlowNodes.get(targetRef);
    if (srcNode && (FORBIDDEN_MSG_SOURCES.has(srcNode.tag) || (srcNode.tag === 'subProcess' && srcNode.attrs?.triggeredByEvent === 'true'))) {
      errors.push({
        code: 'BPMN_MSGFLOW_INVALID_SOURCE',
        file: fileLabel,
        detail: `MessageFlow ${id ?? '?'} cannot originate from <${srcNode.tag}> '${sourceRef}' (OMG BPMN 2.0.2 Table 9.1)`,
      });
    }
    if (tgtNode && (FORBIDDEN_MSG_TARGETS.has(tgtNode.tag) || (tgtNode.tag === 'subProcess' && tgtNode.attrs?.triggeredByEvent === 'true'))) {
      errors.push({
        code: 'BPMN_MSGFLOW_INVALID_TARGET',
        file: fileLabel,
        detail: `MessageFlow ${id ?? '?'} cannot target <${tgtNode.tag}> '${targetRef}' (OMG BPMN 2.0.2 Table 9.1)`,
      });
    }
    const srcAst = astNodesById.get(sourceRef);
    const tgtAst = astNodesById.get(targetRef);
    const srcMsgDef = (srcAst?.children ?? []).find((c) => c.namespaceUri === BPMN_NS && c.localName === 'messageEventDefinition');
    const tgtMsgDef = (tgtAst?.children ?? []).find((c) => c.namespaceUri === BPMN_NS && c.localName === 'messageEventDefinition');
    if (
      srcNode &&
      (srcNode.tag === 'endEvent' || srcNode.tag === 'intermediateThrowEvent') &&
      !srcMsgDef
    ) {
      errors.push({
        code: 'BPMN_MESSAGE_FLOW_EVENT_DEF',
        file: fileLabel,
        detail: `MessageFlow ${id ?? '?'} source <${srcNode.tag}> '${sourceRef}' must declare <messageEventDefinition> (OMG BPMN 2.0.2 Table 9.1)`,
      });
    }
    if (
      tgtNode &&
      (tgtNode.tag === 'startEvent' || tgtNode.tag === 'intermediateCatchEvent' || tgtNode.tag === 'boundaryEvent') &&
      !tgtMsgDef
    ) {
      errors.push({
        code: 'BPMN_MESSAGE_FLOW_EVENT_DEF',
        file: fileLabel,
        detail: `MessageFlow ${id ?? '?'} target <${tgtNode.tag}> '${targetRef}' must declare <messageEventDefinition> (OMG BPMN 2.0.2 Table 9.1)`,
      });
    }
    // Check messageRef consistency between messageFlow and endpoints
    if (mfMsgRef) {
      const srcEpMsgRaw = srcNode?.attrs?.messageRef ?? srcMsgDef?.attrs?.messageRef;
      if (srcEpMsgRaw) {
        const sq = resolveQName(srcMsgDef ?? srcAst, srcEpMsgRaw, targetNs);
        if (sq.ok && sq.local && sq.local !== mfMsgRef) {
          errors.push({
            code: 'BPMN_MSGFLOW_MESSAGE_REF_MISMATCH',
            file: fileLabel,
            detail: `MessageFlow '${id ?? '?'}' messageRef '${mfMsgRef}' disagrees with source '${sourceRef}' messageRef '${sq.local}'`,
          });
        }
      }
      const tgtEpMsgRaw = tgtNode?.attrs?.messageRef ?? tgtMsgDef?.attrs?.messageRef;
      if (tgtEpMsgRaw) {
        const tq = resolveQName(tgtMsgDef ?? tgtAst, tgtEpMsgRaw, targetNs);
        if (tq.ok && tq.local && tq.local !== mfMsgRef) {
          errors.push({
            code: 'BPMN_MSGFLOW_MESSAGE_REF_MISMATCH',
            file: fileLabel,
            detail: `MessageFlow '${id ?? '?'}' messageRef '${mfMsgRef}' disagrees with target '${targetRef}' messageRef '${tq.local}'`,
          });
        }
      }
    }
    if (srcPool && tgtPool && srcPool !== tgtPool) {
      const mfKey = id || `__mf_${parsedMessageFlows.length}`;
      parsedMessageFlows.push({ id: mfKey, sourceRef, targetRef, srcPool, tgtPool });
    }
  }

  // Static inter-pool wait-for deadlock check (OMG BPMN 2.0.2 §13.2 Collaboration Soundness):
  // If Pool P must pass through blocking catch node (target of mfIn) on ALL paths from start to send node (source of mfOut),
  // add wait-for edge mfOut -> mfIn. A cycle in wait-for edges proves an inter-pool collaboration deadlock.
  if (parsedMessageFlows.length >= 2) {
    const poolToProc = new Map();
    for (const [procId, pId] of processToPool.entries()) {
      poolToProc.set(pId, procId);
    }
    const dominatesFromStart = (procId, blockerId, targetId) => {
      if (blockerId === targetId) return false;
      const g = processGraphs.get(procId);
      if (!g || g.starts.length === 0) return false;
      // Find lowest common container scope (null = process top-level, or shared subProcess/transaction ID)
      const chainOf = (nid) => {
        const ch = [nid];
        let cur = nid;
        while (g.nodeToSubProcess?.has(cur)) {
          cur = g.nodeToSubProcess.get(cur);
          ch.push(cur);
        }
        ch.push(null);
        return ch; // [nid, parentSp, ..., null]
      };
      const chB = chainOf(blockerId);
      const chT = chainOf(targetId);
      const setT = new Set(chT);
      let lcaScope = null;
      let effBlocker = blockerId;
      for (let i = 0; i < chB.length - 1; i += 1) {
        if (setT.has(chB[i + 1])) {
          effBlocker = chB[i];
          lcaScope = chB[i + 1];
          break;
        }
      }
      const idxLcaT = chT.indexOf(lcaScope);
      if (idxLcaT <= 0) return false;
      const effTarget = chT[idxLcaT - 1];
      if (effBlocker === effTarget) return false;
      const scopeStartsList = g.scopeStarts?.get(lcaScope) ?? [];
      if (scopeStartsList.length === 0) return false;
      // Can effTarget be reached from any startEvent in lcaScope WITHOUT visiting effBlocker?
      const vis = new Set();
      const qD = [];
      for (const s of scopeStartsList) {
        if (s === effBlocker) continue;
        vis.add(s);
        qD.push(s);
      }
      while (qD.length > 0) {
        const cur = qD.shift();
        if (cur === effTarget) return false;
        for (const e of g.outMap.get(cur) ?? []) {
          if (e.targetRef !== effBlocker && !vis.has(e.targetRef)) {
            vis.add(e.targetRef);
            qD.push(e.targetRef);
          }
        }
      }
      return true;
    };
    const waitGraph = new Map();
    const incomingMfByTarget = new Map();
    for (const mfIn of parsedMessageFlows) {
      if (!incomingMfByTarget.has(mfIn.targetRef)) incomingMfByTarget.set(mfIn.targetRef, []);
      incomingMfByTarget.get(mfIn.targetRef).push(mfIn);
    }
    for (const mfOut of parsedMessageFlows) {
      const procId = poolToProc.get(mfOut.srcPool);
      if (!procId) continue;
      for (const mfIn of parsedMessageFlows) {
        if (mfIn.tgtPool !== mfOut.srcPool || mfIn.id === mfOut.id) continue;
        const tgtInfo = allFlowNodes.get(mfIn.targetRef);
        const tgtAst = astNodesById.get(mfIn.targetRef);
        const isMsgStart =
          tgtInfo?.tag === 'startEvent' &&
          Boolean((tgtAst?.children ?? []).some((c) => c.namespaceUri === BPMN_NS && c.localName === 'messageEventDefinition'));
        if (!tgtInfo || (!isMsgStart && tgtInfo.tag !== 'intermediateCatchEvent' && tgtInfo.tag !== 'receiveTask')) continue;
        if (dominatesFromStart(procId, mfIn.targetRef, mfOut.sourceRef)) {
          if (!waitGraph.has(mfOut.id)) waitGraph.set(mfOut.id, []);
          waitGraph.get(mfOut.id).push(mfIn.id);
        }
      }
      // Event-Based Gateway cut-set dominance: if an EBG dominates mfOut.sourceRef and ALL its outgoing
      // targets are messageCatch/receiveTask receiving from remote pools (no timer/escape), mfOut waits on those messages.
      const pGraph = processGraphs.get(procId);
      if (pGraph) {
        for (const [nodeId, nInfo] of allFlowNodes.entries()) {
          if (nInfo.tag !== 'eventBasedGateway' || !pGraph.outMap.has(nodeId)) continue;
          const ebgOuts = pGraph.outMap.get(nodeId) ?? [];
          if (ebgOuts.length === 0) continue;
          const allMsgBlocked = ebgOuts.every((edge) => {
            const tInfo = allFlowNodes.get(edge.targetRef);
            if (!tInfo || (tInfo.tag !== 'intermediateCatchEvent' && tInfo.tag !== 'receiveTask')) return false;
            const mfs = incomingMfByTarget.get(edge.targetRef) ?? [];
            return mfs.some((m) => m.tgtPool === mfOut.srcPool && m.id !== mfOut.id);
          });
          if (allMsgBlocked && dominatesFromStart(procId, nodeId, mfOut.sourceRef)) {
            if (!waitGraph.has(mfOut.id)) waitGraph.set(mfOut.id, []);
            for (const edge of ebgOuts) {
              for (const m of incomingMfByTarget.get(edge.targetRef) ?? []) {
                if (m.tgtPool === mfOut.srcPool && m.id !== mfOut.id) {
                  waitGraph.get(mfOut.id).push(m.id);
                }
              }
            }
          }
        }
      }
    }
    const color = new Map();
    let collabDeadlock = false;
    const dfsWait = (u) => {
      color.set(u, 1);
      for (const v of waitGraph.get(u) ?? []) {
        if (color.get(v) === 1) {
          collabDeadlock = true;
          return;
        }
        if (!color.has(v)) dfsWait(v);
        if (collabDeadlock) return;
      }
      color.set(u, 2);
    };
    for (const mfId of waitGraph.keys()) {
      if (!color.has(mfId)) dfsWait(mfId);
      if (collabDeadlock) break;
    }
    if (collabDeadlock) {
      errors.push({
        code: 'BPMN_COLLAB_INTERPOOL_DEADLOCK',
        file: fileLabel,
        detail: 'Inter-pool collaboration deadlock: cyclic message wait-for dependency between pools (OMG BPMN 2.0.2 §13.2)',
      });
    }
  }

  // BPMN DI coverage, plane target, geometry, z-order, containment, anchoring, Liang-Barsky crossings & BPMNLabel (strictly BPMNDI/DC/DI NS)
  const planes = findNodesByLocalName(astRoot, 'BPMNPlane', BPMNDI_NS);
  if (planes.length === 0) {
    errors.push({
      code: 'BPMN_DI_MISSING_PLANE',
      file: fileLabel,
      detail: 'Missing <bpmndi:BPMNPlane> in OMG BPMNDI namespace (OMG BPMN 2.0.2 §12.2)',
    });
  }
  for (const pl of planes) {
    const planeQ = resolveQName(pl, pl.attrs?.bpmnElement, targetNs);
    const planeTarget = planeQ.ok ? planeQ.local : '';
    if (!planeTarget || !validPlaneTargets.has(planeTarget)) {
      errors.push({
        code: 'BPMN_DI_INVALID_PLANE',
        file: fileLabel,
        detail: `BPMNPlane '${pl.attrs?.id ?? '?'}' references unknown bpmnElement '${pl.attrs?.bpmnElement ?? ''}'`,
      });
    }
  }
  const shapeInfo = new Map();
  let shapeOrder = 0;
  for (const sh of findNodesByLocalName(astRoot, 'BPMNShape', BPMNDI_NS)) {
    const rawElId = sh.attrs?.bpmnElement;
    if (!rawElId) continue;
    const shQ = resolveQName(sh, rawElId, targetNs);
    const elId = shQ.ok ? shQ.local : '';
    if (!elId) {
      errors.push({
        code: 'BPMN_DI_ORPHAN_ELEMENT',
        file: fileLabel,
        detail: `BPMNShape '${sh.attrs?.id ?? '?'}' references invalid QName bpmnElement '${rawElId}'`,
      });
      continue;
    }
    if (shapeInfo.has(elId)) {
      errors.push({
        code: 'BPMN_DI_DUPLICATE_SHAPE',
        file: fileLabel,
        detail: `Duplicate <bpmndi:BPMNShape> for bpmnElement '${elId}' (OMG BPMN 2.0.2 §12.2)`,
      });
    }
    if (!seenXmlIds.has(elId)) {
      errors.push({
        code: 'BPMN_DI_ORPHAN_ELEMENT',
        file: fileLabel,
        detail: `BPMNShape '${sh.attrs?.id ?? '?'}' references non-existent bpmnElement '${elId}'`,
      });
    }
    const b = getDirectChildren(sh, 'Bounds', BPMN_DC_NS)[0]?.attrs;
    const bounds = b
      ? { x: Number(b.x), y: Number(b.y), w: Number(b.width), h: Number(b.height) }
      : null;
    if (!bounds || !Number.isFinite(bounds.x) || !Number.isFinite(bounds.y) || !Number.isFinite(bounds.w) || !Number.isFinite(bounds.h) || bounds.w <= 0 || bounds.h <= 0) {
      errors.push({
        code: 'BPMN_DI_INVALID_BOUNDS',
        file: fileLabel,
        detail: `BPMNShape '${elId}' missing valid positive dc:Bounds`,
      });
    }
    const lblNode = getDirectChildren(sh, 'BPMNLabel', BPMNDI_NS)[0];
    const lb = lblNode ? getDirectChildren(lblNode, 'Bounds', BPMN_DC_NS)[0]?.attrs : null;
    const hasLabel = Boolean(lb);
    const labelBounds = lb ? { x: Number(lb.x), y: Number(lb.y), w: Number(lb.width), h: Number(lb.height) } : null;
    if (labelBounds && (!Number.isFinite(labelBounds.x) || !Number.isFinite(labelBounds.y) || !Number.isFinite(labelBounds.w) || !Number.isFinite(labelBounds.h) || labelBounds.w <= 0 || labelBounds.h <= 0)) {
      errors.push({
        code: 'BPMN_DI_INVALID_BOUNDS',
        file: fileLabel,
        detail: `BPMNShape '${elId}' BPMNLabel has non-finite or non-positive dc:Bounds`,
      });
    }
    shapeInfo.set(elId, { bounds, hasLabel, labelBounds, order: shapeOrder });
    shapeOrder += 1;
  }

  for (const id of requiredShapeIds) {
    if (!shapeInfo.has(id)) {
      errors.push({ code: 'BPMN_DI_MISSING_SHAPE', file: fileLabel, detail: `Missing <bpmndi:BPMNShape> for element ${id}` });
    }
  }

  // Z-order, Pool/Lane/SubProcess containment, and BPMNLabel on named events/gateways
  for (const [nodeId, info] of allFlowNodes.entries()) {
    const sh = shapeInfo.get(nodeId);
    if (!sh) continue;

    if (LABEL_REQUIRED_NODE_TAGS.has(info.tag) && info.attrs.name && info.attrs.name.trim().length > 0 && !sh.hasLabel) {
      errors.push({
        code: 'BPMN_DI_MISSING_LABEL',
        file: fileLabel,
        detail: `Named <${info.tag}> '${nodeId}' missing <bpmndi:BPMNLabel><dc:Bounds .../></bpmndi:BPMNLabel>`,
      });
    }

    if (!sh.bounds) continue;
    const laneId = nodeToLane.get(nodeId);
    if (laneId && shapeInfo.has(laneId)) {
      const laneSh = shapeInfo.get(laneId);
      if (laneSh.order > sh.order) {
        errors.push({
          code: 'BPMN_DI_ZORDER_LANE',
          file: fileLabel,
          detail: `Lane '${laneId}' appears after child node '${nodeId}' in BPMNPlane (inverted z-order)`,
        });
      }
      if (laneSh.bounds && !allBoundaries.has(nodeId) && !boxContainedIn(sh.bounds, laneSh.bounds, 4)) {
        errors.push({
          code: 'BPMN_DI_CONTAINMENT',
          file: fileLabel,
          detail: `Node '${nodeId}' bounds fall outside its Lane '${laneId}'`,
        });
      }
    }

    const spId = nodeToSubProcess.get(nodeId);
    if (spId && shapeInfo.has(spId)) {
      const spSh = shapeInfo.get(spId);
      if (spSh.order > sh.order) {
        errors.push({
          code: 'BPMN_DI_ZORDER_SUBPROCESS',
          file: fileLabel,
          detail: `SubProcess '${spId}' appears after child node '${nodeId}' in BPMNPlane (inverted z-order)`,
        });
      }
      if (spSh.bounds && !boxContainedIn(sh.bounds, spSh.bounds, 4)) {
        errors.push({
          code: 'BPMN_DI_CONTAINMENT',
          file: fileLabel,
          detail: `Node '${nodeId}' bounds fall outside its SubProcess '${spId}'`,
        });
      }
    }
  }

  // BPMNEdge checks: waypoints >= 2, border anchoring, Liang-Barsky crossings, and BPMNLabel on named flows
  const edgesMap = new Map();
  for (const edge of findNodesByLocalName(astRoot, 'BPMNEdge', BPMNDI_NS)) {
    const rawElId = edge.attrs?.bpmnElement;
    if (!rawElId) continue;
    const edQ = resolveQName(edge, rawElId, targetNs);
    const elId = edQ.ok ? edQ.local : '';
    if (!elId) {
      errors.push({
        code: 'BPMN_DI_ORPHAN_ELEMENT',
        file: fileLabel,
        detail: `BPMNEdge '${edge.attrs?.id ?? '?'}' references invalid QName bpmnElement '${rawElId}'`,
      });
      continue;
    }
    if (edgesMap.has(elId)) {
      errors.push({
        code: 'BPMN_DI_DUPLICATE_EDGE',
        file: fileLabel,
        detail: `Duplicate <bpmndi:BPMNEdge> for bpmnElement '${elId}' (OMG BPMN 2.0.2 §12.2)`,
      });
    }
    if (!seenXmlIds.has(elId)) {
      errors.push({
        code: 'BPMN_DI_ORPHAN_ELEMENT',
        file: fileLabel,
        detail: `BPMNEdge '${edge.attrs?.id ?? '?'}' references non-existent bpmnElement '${elId}'`,
      });
    }
    const waypoints = getDirectChildren(edge, 'waypoint', BPMN_DI_NS).map((wp) => ({
      x: Number(wp.attrs?.x),
      y: Number(wp.attrs?.y),
    }));
    const lblNode = getDirectChildren(edge, 'BPMNLabel', BPMNDI_NS)[0];
    const lb = lblNode ? getDirectChildren(lblNode, 'Bounds', BPMN_DC_NS)[0]?.attrs : null;
    const hasLabel = Boolean(lb);
    const labelBounds = lb ? { x: Number(lb.x), y: Number(lb.y), w: Number(lb.width), h: Number(lb.height) } : null;
    edgesMap.set(elId, { waypoints, hasLabel, labelBounds });
  }

  for (const id of requiredEdgeIds) {
    if (!edgesMap.has(id)) {
      errors.push({ code: 'BPMN_DI_MISSING_EDGE', file: fileLabel, detail: `Missing <bpmndi:BPMNEdge> for flow ${id}` });
      continue;
    }
    const { waypoints, hasLabel } = edgesMap.get(id);
    if (waypoints.length < 2 || waypoints.some((p) => !Number.isFinite(p.x) || !Number.isFinite(p.y))) {
      errors.push({ code: 'BPMN_DI_INSUFFICIENT_WAYPOINTS', file: fileLabel, detail: `BPMNEdge for ${id} requires >= 2 numeric waypoints` });
      continue;
    }

    if (allNamedFlows.has(id) && !hasLabel) {
      const { tag } = allNamedFlows.get(id);
      errors.push({
        code: 'BPMN_DI_MISSING_LABEL',
        file: fileLabel,
        detail: `Named <${tag}> '${id}' missing <bpmndi:BPMNLabel><dc:Bounds .../></bpmndi:BPMNLabel>`,
      });
    }

    const ep = edgeEndpoints.get(id);
    if (!ep) continue;
    const srcSh = shapeInfo.get(ep.sourceRef);
    const tgtSh = shapeInfo.get(ep.targetRef);

    if (srcSh?.bounds && !pointOnBoxBorder(waypoints[0], srcSh.bounds, 4)) {
      errors.push({
        code: 'BPMN_DI_WAYPOINT_ANCHOR',
        file: fileLabel,
        detail: `BPMNEdge '${id}' start waypoint (${waypoints[0].x},${waypoints[0].y}) is not anchored to source '${ep.sourceRef}' border`,
      });
    }
    const lastWp = waypoints[waypoints.length - 1];
    if (tgtSh?.bounds && !pointOnBoxBorder(lastWp, tgtSh.bounds, 4)) {
      errors.push({
        code: 'BPMN_DI_WAYPOINT_ANCHOR',
        file: fileLabel,
        detail: `BPMNEdge '${id}' end waypoint (${lastWp.x},${lastWp.y}) is not anchored to target '${ep.targetRef}' border`,
      });
    }

    // Liang-Barsky intersection check against non-endpoint, non-subProcess flow nodes (bounded CWE-400)
    let edgeNodeChecks = 0;
    let edgeCapHit = false;
    for (let i = 0; i < waypoints.length - 1 && !edgeCapHit; i += 1) {
      const p1 = waypoints[i];
      const p2 = waypoints[i + 1];
      for (const [nodeId, nodeMeta] of allFlowNodes.entries()) {
        if (++edgeNodeChecks > MAX_DI_EDGE_NODE_CHECKS || errors.length >= MAX_ERRORS) {
          edgeCapHit = true;
          errors.push({
            code: 'BPMN_DI_COMPLEXITY_CAP_EXCEEDED',
            file: fileLabel,
            detail: `BPMNDI edge-crossing check exceeded complexity/error cap (${MAX_DI_EDGE_NODE_CHECKS} checks / ${MAX_ERRORS} errors)`,
          });
          break;
        }
        if (nodeId === ep.sourceRef || nodeId === ep.targetRef) continue;
        if (SUBPROCESS_CONTAINER_TAGS.has(nodeMeta.tag)) continue;
        if (allBoundaries.has(nodeId)) continue;
        const nSh = shapeInfo.get(nodeId);
        if (!nSh?.bounds) continue;
        if (segmentIntersectsBoxInterior(p1, p2, nSh.bounds, 2)) {
          errors.push({
            code: 'BPMN_DI_EDGE_CROSSING',
            file: fileLabel,
            detail: `BPMNEdge '${id}' segment (${p1.x},${p1.y})->(${p2.x},${p2.y}) crosses through node '${nodeId}'`,
          });
        }
      }
    }
  }

  // BPMN_DI_SHAPE_OVERLAP & BPMN_DI_LABEL_OVERLAP (strict visual collision checks, bounded CWE-400)
  const boxesOverlap = (a, b, tol = 0) =>
    a.x + tol < b.x + b.w && a.x + a.w > b.x + tol && a.y + tol < b.y + b.h && a.y + a.h > b.y + tol;

  const leafShapes = [];
  for (const [nodeId, meta] of allFlowNodes.entries()) {
    if (SUBPROCESS_CONTAINER_TAGS.has(meta.tag) || allBoundaries.has(nodeId)) continue;
    const sh = shapeInfo.get(nodeId);
    if (sh?.bounds) leafShapes.push({ id: nodeId, bounds: sh.bounds });
  }
  let shapePairsChecked = 0;
  let shapeCapHit = false;
  for (let i = 0; i < leafShapes.length && !shapeCapHit; i += 1) {
    for (let j = i + 1; j < leafShapes.length; j += 1) {
      if (++shapePairsChecked > MAX_DI_SHAPE_PAIRS || errors.length >= MAX_ERRORS) {
        shapeCapHit = true;
        errors.push({
          code: 'BPMN_DI_COMPLEXITY_CAP_EXCEEDED',
          file: fileLabel,
          detail: `BPMNDI shape-overlap check exceeded complexity/error cap (${MAX_DI_SHAPE_PAIRS} pairs / ${MAX_ERRORS} errors)`,
        });
        break;
      }
      if (boxesOverlap(leafShapes[i].bounds, leafShapes[j].bounds, 2)) {
        errors.push({
          code: 'BPMN_DI_SHAPE_OVERLAP',
          file: fileLabel,
          detail: `Shapes '${leafShapes[i].id}' and '${leafShapes[j].id}' overlap in BPMNDI`,
        });
      }
    }
  }
  let labelCapHit = false;
  for (const [edgeId, edgeData] of edgesMap.entries()) {
    if (labelCapHit) break;
    if (!edgeData.labelBounds) continue;
    for (const leaf of leafShapes) {
      if (errors.length >= MAX_ERRORS) {
        labelCapHit = true;
        errors.push({
          code: 'BPMN_DI_COMPLEXITY_CAP_EXCEEDED',
          file: fileLabel,
          detail: `BPMNDI label-overlap check exceeded error cap (${MAX_ERRORS})`,
        });
        break;
      }
      if (boxesOverlap(edgeData.labelBounds, leaf.bounds, 1)) {
        errors.push({
          code: 'BPMN_DI_LABEL_OVERLAP',
          file: fileLabel,
          detail: `BPMNEdge '${edgeId}' label overlaps shape '${leaf.id}' in BPMNDI`,
        });
      }
    }
  }

  return errors;
}

/**
 * Validate a single DMN 1.5 XML string (DMNDI, FEEL 1.5 syntax, fail-closed defaults,
 * unreachable defaults, and DMN 1.5 §8.2.11 numeric range overlap).
 */
export function validateDmnXml(rawXml, fileLabel = '<memory.dmn>') {
  const errors = [];
  const astRoot = checkAntiXxeAndWellFormed(rawXml, fileLabel, errors);
  if (!astRoot) {
    return errors;
  }

  if (!validateRootNamespace(astRoot, DMN15_NS)) {
    errors.push({ code: 'DMN_MISSING_15_NS', file: fileLabel, detail: `Missing OMG DMN 1.5 namespace (${DMN15_NS}) on <definitions>` });
  }
  if (!astRoot.attrs?.namespace || astRoot.attrs.namespace.trim().length === 0) {
    errors.push({ code: 'DMN_MISSING_NAMESPACE', file: fileLabel, detail: 'Missing required namespace attribute on DMN <definitions> (OMG DMN 1.5 §6.3.2 Table 8)' });
  }
  if (!astRoot.attrs?.name || astRoot.attrs.name.trim().length === 0) {
    errors.push({ code: 'DMN_MISSING_NAME', file: fileLabel, detail: 'Missing required name attribute on DMN <definitions> (OMG DMN 1.5 §6.3.2 Table 8)' });
  }

  // Global xsd:ID uniqueness across the DMN document (OMG DMN 1.5 §6.3.1)
  const seenDmnXmlIds = new Set();
  walkAst(astRoot, (node) => {
    const id = node.attrs?.id;
    if (!id) return;
    if (seenDmnXmlIds.has(id)) {
      errors.push({
        code: 'DMN_DUPLICATE_ID',
        file: fileLabel,
        detail: `Duplicate xsd:ID '${id}' on <${node.name}> (OMG DMN 1.5 §6.3.1)`,
      });
    } else {
      seenDmnXmlIds.add(id);
    }
  });

  // Collect typed DRD IDs & requirements for href, cycle, and DMNDI integrity (OMG DMN 1.5 §6.3.6 Table 10)
  const definedIds = new Set();
  const inputDataIds = new Set();
  const decisionIds = new Set();
  const knowledgeSourceIds = new Set();
  const bkmIds = new Set();
  for (const el of findNodesByLocalName(astRoot, new Set(['inputData', 'decision', 'knowledgeSource', 'businessKnowledgeModel']), DMN15_NS)) {
    const id = el.attrs?.id;
    if (!id) continue;
    definedIds.add(id);
    if (el.localName === 'inputData') inputDataIds.add(id);
    else if (el.localName === 'decision') decisionIds.add(id);
    else if (el.localName === 'knowledgeSource') knowledgeSourceIds.add(id);
    else if (el.localName === 'businessKnowledgeModel') bkmIds.add(id);
  }
  const requiredReqIds = new Set();
  for (const el of findNodesByLocalName(astRoot, new Set(['informationRequirement', 'authorityRequirement', 'knowledgeRequirement']), DMN15_NS)) {
    if (el.attrs?.id) requiredReqIds.add(el.attrs.id);
  }
  for (const el of findNodesByLocalName(astRoot, new Set(['requiredInput', 'requiredDecision', 'requiredAuthority', 'requiredKnowledge']), DMN15_NS)) {
    const href = el.attrs?.href ?? '';
    const targetId = href.startsWith('#') ? href.slice(1) : '';
    let validTarget = false;
    if (targetId) {
      if (el.localName === 'requiredInput') validTarget = inputDataIds.has(targetId);
      else if (el.localName === 'requiredDecision') validTarget = decisionIds.has(targetId);
      else if (el.localName === 'requiredAuthority') validTarget = knowledgeSourceIds.has(targetId) || decisionIds.has(targetId);
      else if (el.localName === 'requiredKnowledge') validTarget = bkmIds.has(targetId);
    }
    if (!validTarget) {
      errors.push({ code: 'DMN_DRD_BROKEN_HREF', file: fileLabel, detail: `${el.localName} href="${href}" target not found or wrong DRD element type (OMG DMN 1.5 §6.3.6)` });
    }
  }
  // DRD cycle detection on <decision>/<informationRequirement>/<requiredDecision>
  const drdDeps = new Map();
  const decisions = findNodesByLocalName(astRoot, 'decision', DMN15_NS);
  for (const dec of decisions) {
    const decId = dec.attrs?.id;
    if (!decId) continue;
    const deps = findNodesByLocalName(dec, 'requiredDecision', DMN15_NS)
      .map((r) => (r.attrs?.href ?? '').replace(/^#/, ''))
      .filter(Boolean);
    drdDeps.set(decId, deps);
  }
  const drdColor = new Map();
  const hasDrdCycle = (nodeId) => {
    const state = drdColor.get(nodeId) ?? 0;
    if (state === 1) return true;
    if (state === 2) return false;
    drdColor.set(nodeId, 1);
    for (const dep of drdDeps.get(nodeId) ?? []) {
      if (hasDrdCycle(dep)) return true;
    }
    drdColor.set(nodeId, 2);
    return false;
  };
  for (const decId of drdDeps.keys()) {
    if (hasDrdCycle(decId)) {
      errors.push({ code: 'DMN_DRD_CYCLE', file: fileLabel, detail: `Cyclic <requiredDecision> dependency involving '${decId}'` });
      break;
    }
  }

  // DMNDI visual interchange check (strictly DMNDI_NS / DMN_DC_NS / DMN_DI_NS, unified QName resolution)
  const dmnTargetNs = astRoot.attrs?.namespace ?? '';
  const dmndiBlocks = findNodesByLocalName(astRoot, 'DMNDI', DMNDI_NS);
  if (dmndiBlocks.length === 0) {
    errors.push({ code: 'DMN_MISSING_DMNDI', file: fileLabel, detail: 'Missing <dmndi:DMNDI> DRD visual interchange block' });
  } else {
    const dmndiNode = dmndiBlocks[0];
    const dmnShapeTags = findNodesByLocalName(dmndiNode, 'DMNShape', DMNDI_NS);
    const dmnShapes = new Set();
    for (const s of dmnShapeTags) {
      const rawRef = s.attrs?.dmnElementRef;
      if (!rawRef) continue;
      const qRes = resolveXmlQName(s, rawRef, { expectedTargetNs: dmnTargetNs, allowModelNsForUnprefixed: DMN15_NS });
      if (!qRes.ok) {
        errors.push({ code: 'DMN_DMNDI_ORPHAN_ELEMENT', file: fileLabel, detail: `DMNShape invalid dmnElementRef '${rawRef}' (${qRes.reason})` });
        continue;
      }
      const ref = qRes.local;
      if (dmnShapes.has(ref)) {
        errors.push({ code: 'DMN_DMNDI_DUPLICATE_SHAPE', file: fileLabel, detail: `Duplicate <dmndi:DMNShape> for '${ref}'` });
      }
      if (!definedIds.has(ref) && !seenDmnXmlIds.has(ref)) {
        errors.push({ code: 'DMN_DMNDI_ORPHAN_ELEMENT', file: fileLabel, detail: `DMNShape references non-existent dmnElementRef '${rawRef}'` });
      }
      dmnShapes.add(ref);
      const b = getDirectChildren(s, 'Bounds', DMN_DC_NS)[0]?.attrs;
      const w = b ? Number(b.width) : NaN;
      const h = b ? Number(b.height) : NaN;
      if (!b || !Number.isFinite(Number(b.x)) || !Number.isFinite(Number(b.y)) || !Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) {
        errors.push({ code: 'DMN_DMNDI_MISSING_BOUNDS', file: fileLabel, detail: `DMNShape for '${ref}' missing valid positive <dc:Bounds>` });
      }
    }
    for (const id of definedIds) {
      if (!dmnShapes.has(id)) {
        errors.push({ code: 'DMN_DMNDI_MISSING_SHAPE', file: fileLabel, detail: `Missing <dmndi:DMNShape> for DRD element '${id}'` });
      }
    }
    const dmnEdgeTags = findNodesByLocalName(dmndiNode, 'DMNEdge', DMNDI_NS);
    const dmnEdges = new Set();
    for (const e of dmnEdgeTags) {
      const rawRef = e.attrs?.dmnElementRef;
      if (!rawRef) continue;
      const qRes = resolveXmlQName(e, rawRef, { expectedTargetNs: dmnTargetNs, allowModelNsForUnprefixed: DMN15_NS });
      if (!qRes.ok) {
        errors.push({ code: 'DMN_DMNDI_ORPHAN_ELEMENT', file: fileLabel, detail: `DMNEdge invalid dmnElementRef '${rawRef}' (${qRes.reason})` });
        continue;
      }
      const ref = qRes.local;
      if (dmnEdges.has(ref)) {
        errors.push({ code: 'DMN_DMNDI_DUPLICATE_EDGE', file: fileLabel, detail: `Duplicate <dmndi:DMNEdge> for '${ref}'` });
      }
      if (!requiredReqIds.has(ref) && !seenDmnXmlIds.has(ref)) {
        errors.push({ code: 'DMN_DMNDI_ORPHAN_ELEMENT', file: fileLabel, detail: `DMNEdge references non-existent dmnElementRef '${rawRef}'` });
      }
      dmnEdges.add(ref);
      const wps = getDirectChildren(e, 'waypoint', DMN_DI_NS);
      if (wps.length < 2 || wps.some((wp) => !Number.isFinite(Number(wp.attrs?.x)) || !Number.isFinite(Number(wp.attrs?.y)))) {
        errors.push({ code: 'DMN_DMNDI_INSUFFICIENT_WAYPOINTS', file: fileLabel, detail: `DMNEdge for '${ref}' requires >= 2 numeric <di:waypoint> elements` });
      }
    }
    for (const reqId of requiredReqIds) {
      if (!dmnEdges.has(reqId)) {
        errors.push({ code: 'DMN_DMNDI_MISSING_EDGE', file: fileLabel, detail: `Missing <dmndi:DMNEdge> for requirement '${reqId}'` });
      }
    }
  }

  const DMN_PRIMITIVE_TYPES = new Set([
    'string',
    'number',
    'boolean',
    'date',
    'time',
    'date and time',
    'days and time duration',
    'years and months duration',
    'Any',
  ]);
  const itemDefAllowedValues = new Map();
  const itemDefBaseType = new Map();
  const itemDefIsCollection = new Map();
  const itemDefHasComponents = new Map();
  const itemDefNodes = new Map();
  for (const idef of findNodesByLocalName(astRoot, 'itemDefinition', DMN15_NS)) {
    const idefName = idef.attrs?.name;
    if (!idefName) continue;
    itemDefNodes.set(idefName, idef);
    const tr = getDirectChildren(idef, 'typeRef', DMN15_NS)[0];
    if (tr && (tr.text ?? '').trim()) itemDefBaseType.set(idefName, (tr.text ?? '').trim());
    if (idef.attrs?.isCollection === 'true') itemDefIsCollection.set(idefName, true);
    if (getDirectChildren(idef, 'itemComponent', DMN15_NS).length > 0) itemDefHasComponents.set(idefName, true);
    const avNode = getDirectChildren(idef, 'allowedValues', DMN15_NS)[0];
    if (avNode) {
      const avText = getChildText(avNode, 'text', DMN15_NS);
      if (avText) {
        if (!isValidFeelUnaryTest(avText)) {
          errors.push({
            code: 'DMN_FEEL_SYNTAX_ERROR',
            file: fileLabel,
            detail: `itemDefinition '${idefName}' <allowedValues> '${avText}' is not valid FEEL 1.5 unary test syntax`,
          });
        } else {
          itemDefAllowedValues.set(idefName, avText);
        }
      }
    }
  }
  // Transitive OMG DMN 1.5 §7.3.2 itemDefinition resolution with cycle detection & allowedValues intersection
  const resolveItemDef = (typeRef) => {
    if (!typeRef) return { baseType: '', allowedExpr: null, allowedExprs: [], isCollection: false, hasComponents: false, cycle: false, unresolved: false };
    let cur = typeRef;
    const allowedExprs = [];
    let isCollection = false;
    let hasComponents = false;
    const seen = new Set();
    while (itemDefBaseType.has(cur) || itemDefAllowedValues.has(cur) || itemDefHasComponents.has(cur) || itemDefIsCollection.has(cur)) {
      if (seen.has(cur)) {
        return { baseType: cur, allowedExpr: allowedExprs[0] ?? null, allowedExprs, isCollection, hasComponents, cycle: true, unresolved: false };
      }
      seen.add(cur);
      if (itemDefIsCollection.get(cur)) isCollection = true;
      if (itemDefHasComponents.get(cur)) hasComponents = true;
      if (itemDefAllowedValues.has(cur)) {
        allowedExprs.push(itemDefAllowedValues.get(cur));
      }
      if (itemDefBaseType.has(cur)) {
        cur = itemDefBaseType.get(cur);
      } else {
        break;
      }
    }
    const unresolved = Boolean(cur) && !DMN_PRIMITIVE_TYPES.has(cur) && !hasComponents;
    return { baseType: cur, allowedExpr: allowedExprs[0] ?? null, allowedExprs, isCollection, hasComponents, cycle: false, unresolved };
  };

  // Validate cycles across ALL declared itemDefinitions, nested itemComponents, and <variable/@typeRef>
  const reportedItemDefCycles = new Set();
  const verifiedAcyclic = new Set();
  const checkItemComponentCycles = (node, ancestors) => {
    let hasCycle = false;
    for (const c of getDirectChildren(node, 'itemComponent', DMN15_NS)) {
      const tr = getDirectChildren(c, 'typeRef', DMN15_NS)[0]?.text?.trim();
      if (tr && itemDefNodes.has(tr)) {
        if (ancestors.has(tr)) {
          hasCycle = true;
          if (!reportedItemDefCycles.has(tr)) {
            reportedItemDefCycles.add(tr);
            errors.push({ code: 'DMN_ITEMDEF_CYCLE', file: fileLabel, detail: `Cyclic <itemComponent> reference involving '${tr}'` });
          }
        } else if (!verifiedAcyclic.has(tr)) {
          ancestors.add(tr);
          const subCycle = checkItemComponentCycles(itemDefNodes.get(tr), ancestors);
          ancestors.delete(tr);
          if (subCycle) {
            hasCycle = true;
          } else {
            verifiedAcyclic.add(tr);
          }
        }
      }
      if (checkItemComponentCycles(c, ancestors)) {
        hasCycle = true;
      }
    }
    return hasCycle;
  };
  for (const [idefName, idefNode] of itemDefNodes.entries()) {
    const r = resolveItemDef(idefName);
    if (r.cycle && !reportedItemDefCycles.has(idefName)) {
      reportedItemDefCycles.add(idefName);
      errors.push({ code: 'DMN_ITEMDEF_CYCLE', file: fileLabel, detail: `itemDefinition '${idefName}' contains cyclic reference` });
    }
    if (!verifiedAcyclic.has(idefName)) {
      const hasCycle = checkItemComponentCycles(idefNode, new Set([idefName]));
      if (!hasCycle) {
        verifiedAcyclic.add(idefName);
      }
    }
  }
  for (const varNode of findNodesByLocalName(astRoot, 'variable', DMN15_NS)) {
    const vTypeRef = (varNode.attrs?.typeRef ?? '').trim();
    if (vTypeRef) {
      const r = resolveItemDef(vTypeRef);
      if (r.cycle && !reportedItemDefCycles.has(vTypeRef)) {
        reportedItemDefCycles.add(vTypeRef);
        errors.push({ code: 'DMN_ITEMDEF_CYCLE', file: fileLabel, detail: `Variable '${varNode.attrs?.name ?? '?'}' typeRef '${vTypeRef}' contains cyclic <itemDefinition> reference` });
      }
    }
  }

  // Flag foreign-namespace <decisionTable> (CWE-436) and unsupported boxed expressions (parity with parseDmnModel)
  const UNSUPPORTED_BOXED_EXPRS = new Set(['literalExpression', 'context', 'invocation', 'relation', 'list', 'functionDefinition']);
  for (const dec of decisions) {
    const foreignTables = getDirectChildren(dec, 'decisionTable').filter((c) => c.namespaceUri !== DMN15_NS);
    for (const ft of foreignTables) {
      errors.push({
        code: 'DMN_FOREIGN_ELEMENT',
        file: fileLabel,
        detail: `Decision '${dec.attrs?.id ?? '?'}' contains foreign-namespace <${ft.name}> (ns='${ft.namespaceUri ?? ''}')`,
      });
    }
    const hasTable = getDirectChildren(dec, 'decisionTable', DMN15_NS).length > 0;
    const unsupportedExprs = getDirectChildren(dec).filter(
      (c) => c.namespaceUri === DMN15_NS && UNSUPPORTED_BOXED_EXPRS.has(c.localName),
    );
    if (!hasTable && unsupportedExprs.length > 0) {
      for (const ue of unsupportedExprs) {
        errors.push({
          code: 'DMN_UNSUPPORTED_EXPRESSION',
          file: fileLabel,
          detail: `Decision '${dec.attrs?.id ?? '?'}' uses <${ue.localName}>, which is outside the supported S-FEEL decisionTable subset`,
        });
      }
    } else if (!hasTable) {
      errors.push({
        code: 'DMN_NO_DECISION_TABLE',
        file: fileLabel,
        detail: `Decision '${dec.attrs?.id ?? '?'}' has no <decisionTable> or supported expression`,
      });
    }
  }

  const declaredDmnNames = new Set();
  for (const el of findNodesByLocalName(astRoot, new Set(['inputData', 'decision', 'variable', 'itemComponent']), DMN15_NS)) {
    const nm = (el.attrs?.name ?? '').trim();
    if (nm) declaredDmnNames.add(nm);
  }

  const tables = findNodesByLocalName(astRoot, 'decisionTable', DMN15_NS);
  if (tables.length === 0) {
    errors.push({ code: 'DMN_NO_DECISION_TABLE', file: fileLabel, detail: 'No <decisionTable> found' });
    return errors;
  }

  for (const tbl of tables) {
    const tblId = tbl.attrs?.id ?? '<unnamed>';
    const hp = (tbl.attrs?.hitPolicy ?? 'UNIQUE').toUpperCase();
    if (!VALID_DMN_HIT_POLICIES.has(hp)) {
      errors.push({ code: 'DMN_INVALID_HIT_POLICY', file: fileLabel, detail: `Table ${tblId} uses unsupported hitPolicy="${hp}"` });
    }

    // Reject foreign-namespace <*:rule> elements inside <decisionTable> (CWE-436 Namespace Confusion)
    const foreignRules = getDirectChildren(tbl, 'rule').filter((r) => r.namespaceUri !== DMN15_NS);
    for (const fr of foreignRules) {
      errors.push({
        code: 'DMN_FOREIGN_RULE_ELEMENT',
        file: fileLabel,
        detail: `Table ${tblId} contains foreign-namespace <${fr.name}> (ns='${fr.namespaceUri ?? ''}')`,
      });
    }

    const inputs = getDirectChildren(tbl, 'input', DMN15_NS);
    const outputs = getDirectChildren(tbl, 'output', DMN15_NS);
    const rules = getDirectChildren(tbl, 'rule', DMN15_NS);
    const aggregation = (tbl.attrs?.aggregation ?? '').trim().toUpperCase();

    if (aggregation && (hp !== 'COLLECT' || !VALID_DMN_AGGREGATIONS.has(aggregation))) {
      errors.push({
        code: 'DMN_INVALID_AGGREGATION',
        file: fileLabel,
        detail: `Table ${tblId} declares invalid aggregation='${aggregation}' for hitPolicy='${hp}' (OMG DMN 1.5 §8.2.11 Table 36)`,
      });
    }

    if (hp === 'COLLECT' && aggregation && outputs.length > 1) {
      errors.push({
        code: 'DMN_COLLECT_MULTI_OUTPUT',
        file: fileLabel,
        detail: `COLLECT decisionTable '${tblId}' with aggregation '${aggregation}' is forbidden when outputs.length > 1 (OMG DMN 1.5 §8.2.11)`,
      });
    }

    if (outputs.length === 0) {
      errors.push({ code: 'DMN_NO_OUTPUTS', file: fileLabel, detail: `Table ${tblId} has no <output> columns` });
    }
    if (rules.length === 0) {
      errors.push({ code: 'DMN_NO_RULES', file: fileLabel, detail: `Table ${tblId} has no <rule> rows` });
    }

    const parsedRules = rules.map((rule) => {
      const ruleId = rule.attrs?.id ?? '<unnamed>';
      const inEntries = getDirectChildren(rule, 'inputEntry', DMN15_NS).map((ie) => getChildText(ie, 'text', DMN15_NS));
      const outEntries = getDirectChildren(rule, 'outputEntry', DMN15_NS).map((oe) => getChildText(oe, 'text', DMN15_NS));
      const isCatchAll = inEntries.length > 0 && inEntries.every((e) => e === '-' || e === '');
      return { id: ruleId, inEntries, outEntries, isCatchAll };
    });

    const hasCatchAllRule = parsedRules.some((r) => r.isCatchAll);
    const outputHasDefault = (o) => getDirectChildren(o, 'defaultOutputEntry', DMN15_NS).length > 0;
    const hasAnyDefaultOutput = outputs.some(outputHasDefault);

    if ((hp === 'FIRST' || hp === 'UNIQUE') && hasCatchAllRule && hasAnyDefaultOutput) {
      errors.push({
        code: 'DMN_UNREACHABLE_DEFAULT_OUTPUT',
        file: fileLabel,
        detail: `${hp} decisionTable '${tblId}' declares <defaultOutputEntry> alongside an all-'-' catch-all rule (unreachable dead default)`,
      });
    }

    const matchesDmnBaseType = (val, baseType, isCollection = false) => {
      if (val === null) return true; // FEEL null is assignable to any DMN type
      if (isCollection) {
        return Array.isArray(val) && val.every((elem) => matchesDmnBaseType(elem, baseType, false));
      }
      if (!baseType || baseType === 'Any') return true;
      if (baseType === 'string') return typeof val === 'string';
      if (baseType === 'number') return typeof val === 'number' && Number.isFinite(val);
      if (baseType === 'boolean') return typeof val === 'boolean';
      return true;
    };

    const valueMatchesAllowedChain = (val, chain, isCollection = false) => {
      if (chain.length === 0 || val === null) return true;
      if (isCollection && Array.isArray(val)) {
        return val.every((elem) => chain.every((expr) => evalFeelUnaryTest(expr, elem) === true));
      }
      return chain.every((expr) => evalFeelUnaryTest(expr, val) === true);
    };

    // Validate <input> typeRefs, <inputExpression>, and <inputValues> (static-vs-runtime SSOT parity)
    for (const inp of inputs) {
      const inpId = inp.attrs?.id ?? '<unnamed>';
      const exprNode = getDirectChildren(inp, 'inputExpression', DMN15_NS)[0];
      const exprText = exprNode ? getChildText(exprNode, 'text', DMN15_NS) : '';
      if (!isValidDmnInputExpression(exprText, declaredDmnNames)) {
        errors.push({
          code: 'DMN_UNSUPPORTED_INPUT_EXPRESSION',
          file: fileLabel,
          detail: `Input ${inpId} <inputExpression> '${exprText}' is empty or outside the supported S-FEEL identifier subset`,
        });
      }
      const ivNode = getDirectChildren(inp, 'inputValues', DMN15_NS)[0];
      if (ivNode) {
        const ivText = getChildText(ivNode, 'text', DMN15_NS);
        if (ivText && !isValidFeelUnaryTest(ivText)) {
          errors.push({
            code: 'DMN_FEEL_SYNTAX_ERROR',
            file: fileLabel,
            detail: `Input ${inpId} <inputValues> '${ivText}' is not valid FEEL 1.5 unary test syntax`,
          });
        }
      }
      const inpTypeRef = exprNode?.attrs?.typeRef ?? '';
      if (inpTypeRef) {
        const resolvedInp = resolveItemDef(inpTypeRef);
        if (resolvedInp.cycle) {
          errors.push({ code: 'DMN_ITEMDEF_CYCLE', file: fileLabel, detail: `Input ${inpId} typeRef '${inpTypeRef}' contains cyclic <itemDefinition> reference` });
        } else if (resolvedInp.unresolved) {
          errors.push({ code: 'DMN_UNKNOWN_TYPE_REF', file: fileLabel, detail: `Input ${inpId} typeRef '${inpTypeRef}' does not resolve to a DMN 1.5 primitive type` });
        }
      }
    }

    const FORBIDDEN_OUTPUT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
    const outputAllowedExprChains = [];
    const outputBaseTypes = [];
    const outputIsCollections = [];
    for (const out of outputs) {
      const outId = out.attrs?.id ?? '<unnamed>';
      const outName = out.attrs?.name ?? out.attrs?.label ?? outId;
      if (FORBIDDEN_OUTPUT_KEYS.has(outName)) {
        errors.push({ code: 'DMN_FORBIDDEN_OUTPUT_NAME', file: fileLabel, detail: `Output ${outId} uses forbidden prototype-pollution name '${outName}'` });
      }
      const hasDef = outputHasDefault(out);
      if (!hasDef && !hasCatchAllRule) {
        errors.push({ code: 'DMN_MISSING_DEFAULT_OUTPUT', file: fileLabel, detail: `Output ${outId} in ${tblId} lacks fail-closed <defaultOutputEntry> or catch-all rule` });
      }
      const ovNode = getDirectChildren(out, 'outputValues', DMN15_NS)[0];
      const outTypeRef = out.attrs?.typeRef ?? '';
      const resolvedOut = resolveItemDef(outTypeRef);
      if (resolvedOut.cycle) {
        errors.push({ code: 'DMN_ITEMDEF_CYCLE', file: fileLabel, detail: `Output ${outId} typeRef '${outTypeRef}' contains cyclic <itemDefinition> reference` });
      } else if (resolvedOut.unresolved) {
        errors.push({ code: 'DMN_UNKNOWN_TYPE_REF', file: fileLabel, detail: `Output ${outId} typeRef '${outTypeRef}' does not resolve to a DMN 1.5 primitive type` });
      }
      const outBaseType = resolvedOut.baseType;
      outputBaseTypes.push(outBaseType);
      outputIsCollections.push(resolvedOut.isCollection);
      const localOvExpr = ovNode ? getChildText(ovNode, 'text', DMN15_NS) : null;
      const allowedExprChain = [...(localOvExpr ? [localOvExpr] : []), ...resolvedOut.allowedExprs];
      const allowedExpr = allowedExprChain[0] ?? null;
      if ((hp === 'PRIORITY' || hp === 'OUTPUT ORDER') && (!allowedExpr || allowedExpr.trim().length === 0)) {
        errors.push({ code: 'DMN_PRIORITY_MISSING_OUTPUT_VALUES', file: fileLabel, detail: `Output ${outId} in ${hp} table ${tblId} requires non-empty <outputValues> or <itemDefinition>/<allowedValues>` });
      }
      if ((hp === 'PRIORITY' || hp === 'OUTPUT ORDER') && allowedExpr && extractTopLevelNot(allowedExpr) !== null) {
        errors.push({
          code: 'DMN_PRIORITY_MISSING_OUTPUT_VALUES',
          file: fileLabel,
          detail: `Output ${outId} in ${hp} table ${tblId} cannot use not(...) in <outputValues> (requires ordered value list per DMN 1.5 §8.2.11)`,
        });
      }
      const validChain = [];
      for (const expr of allowedExprChain) {
        if (!isValidFeelUnaryTest(expr)) {
          errors.push({
            code: 'DMN_FEEL_SYNTAX_ERROR',
            file: fileLabel,
            detail: `Output ${outId} <outputValues>/<allowedValues> '${expr}' is not valid FEEL 1.5 unary test syntax`,
          });
        } else {
          validChain.push(expr);
        }
      }
      outputAllowedExprChains.push(validChain);

      const defNode = getDirectChildren(out, 'defaultOutputEntry', DMN15_NS)[0];
      if (defNode) {
        const defText = getChildText(defNode, 'text', DMN15_NS);
        if (!isValidFeelOutputExpr(defText)) {
          errors.push({
            code: 'DMN_DEFAULT_OUTPUT_FEEL_ERROR',
            file: fileLabel,
            detail: `Output ${outId} <defaultOutputEntry> '${defText}' is not a valid FEEL 1.5 output expression`,
          });
        } else {
          const defVal = parseFeelLiteral(defText);
          if (!matchesDmnBaseType(defVal, outBaseType, resolvedOut.isCollection)) {
            errors.push({
              code: 'DMN_OUTPUT_TYPE_MISMATCH',
              file: fileLabel,
              detail: `Output ${outId} <defaultOutputEntry> '${defText}' does not match typeRef '${outBaseType}'`,
            });
          } else if (!valueMatchesAllowedChain(defVal, validChain, resolvedOut.isCollection)) {
            errors.push({
              code: 'DMN_DEFAULT_OUTPUT_NOT_ALLOWED',
              file: fileLabel,
              detail: `Output ${outId} <defaultOutputEntry> '${defText}' violates <outputValues>/<allowedValues> domain`,
            });
          }
          if (hp === 'COLLECT' && aggregation === 'COUNT' && outputs.length === 1 && typeof defVal === 'number' && (!Number.isInteger(defVal) || defVal < 0)) {
            errors.push({
              code: 'DMN_COLLECT_INVALID_COUNT_DEFAULT',
              file: fileLabel,
              detail: `COLLECT COUNT numeric defaultOutputEntry '${defText}' must be a non-negative integer in '${tblId}'`,
            });
          }
          if (hp === 'COLLECT' && aggregation === 'SUM' && outputs.length === 1 && (typeof defVal !== 'number' || !Number.isFinite(defVal))) {
            errors.push({
              code: 'DMN_COLLECT_NON_NUMERIC',
              file: fileLabel,
              detail: `COLLECT SUM defaultOutputEntry '${defText}' must be a finite number in '${tblId}'`,
            });
          }
          if (
            hp === 'COLLECT' &&
            (aggregation === 'MIN' || aggregation === 'MAX') &&
            outputs.length === 1 &&
            !((typeof defVal === 'number' && Number.isFinite(defVal)) || typeof defVal === 'string')
          ) {
            errors.push({
              code: 'DMN_COLLECT_NON_NUMERIC',
              file: fileLabel,
              detail: `COLLECT ${aggregation} defaultOutputEntry '${defText}' must be a finite number or string in '${tblId}'`,
            });
          }
        }
      }
    }

    if (
      hp === 'COLLECT' &&
      aggregation === 'SUM' &&
      outputBaseTypes.length === 1 &&
      (outputIsCollections[0] || (outputBaseTypes[0] && outputBaseTypes[0] !== 'number' && outputBaseTypes[0] !== 'Any'))
    ) {
      errors.push({
        code: 'DMN_COLLECT_NON_NUMERIC',
        file: fileLabel,
        detail: `COLLECT SUM table '${tblId}' requires scalar numeric output typeRef, got '${outputBaseTypes[0] || 'collection'}'`,
      });
    }
    if (
      hp === 'COLLECT' &&
      (aggregation === 'MIN' || aggregation === 'MAX') &&
      outputBaseTypes.length === 1 &&
      (outputIsCollections[0] || (outputBaseTypes[0] && outputBaseTypes[0] !== 'number' && outputBaseTypes[0] !== 'string' && outputBaseTypes[0] !== 'Any'))
    ) {
      errors.push({
        code: 'DMN_COLLECT_NON_NUMERIC',
        file: fileLabel,
        detail: `COLLECT ${aggregation} table '${tblId}' requires scalar number or string output typeRef, got '${outputBaseTypes[0] || 'collection'}'`,
      });
    }

    // Track observed scalar output types for COLLECT MIN/MAX homogeneity parity (static == runtime)
    const collectMinMaxKinds = new Set();
    if (hp === 'COLLECT' && (aggregation === 'MIN' || aggregation === 'MAX') && outputs.length === 1) {
      const defNode0 = getDirectChildren(outputs[0], 'defaultOutputEntry', DMN15_NS)[0];
      if (defNode0) {
        const defText0 = getChildText(defNode0, 'text', DMN15_NS);
        if (isValidFeelOutputExpr(defText0)) {
          const dv0 = parseFeelLiteral(defText0);
          if (typeof dv0 === 'number' && Number.isFinite(dv0)) collectMinMaxKinds.add('number');
          else if (typeof dv0 === 'string') collectMinMaxKinds.add('string');
        }
      }
    }

    // Rule arity, FEEL 1.5 syntax, typeRef compatibility, and outputValues membership
    for (const rule of parsedRules) {
      if (rule.inEntries.length !== inputs.length) {
        errors.push({ code: 'DMN_RULE_INPUT_ARITY', file: fileLabel, detail: `Rule ${rule.id} has ${rule.inEntries.length} inputEntries, expected ${inputs.length}` });
      }
      if (rule.outEntries.length !== outputs.length) {
        errors.push({ code: 'DMN_RULE_OUTPUT_ARITY', file: fileLabel, detail: `Rule ${rule.id} has ${rule.outEntries.length} outputEntries, expected ${outputs.length}` });
      }
      for (let i = 0; i < rule.inEntries.length; i += 1) {
        if (!isValidFeelUnaryTest(rule.inEntries[i])) {
          errors.push({
            code: 'DMN_FEEL_SYNTAX_ERROR',
            file: fileLabel,
            detail: `Rule ${rule.id} inputEntry[${i}] '${rule.inEntries[i]}' is not valid FEEL 1.5 unary test syntax`,
          });
        }
      }
      for (let j = 0; j < rule.outEntries.length; j += 1) {
        if (!isValidFeelOutputExpr(rule.outEntries[j])) {
          errors.push({
            code: 'DMN_FEEL_SYNTAX_ERROR',
            file: fileLabel,
            detail: `Rule ${rule.id} outputEntry[${j}] '${rule.outEntries[j]}' is not valid FEEL 1.5 output expression`,
          });
        } else {
          const parsedOutVal = parseFeelLiteral(rule.outEntries[j]);
          if (!matchesDmnBaseType(parsedOutVal, outputBaseTypes[j], outputIsCollections[j])) {
            errors.push({
              code: 'DMN_OUTPUT_TYPE_MISMATCH',
              file: fileLabel,
              detail: `Rule ${rule.id} outputEntry[${j}] '${rule.outEntries[j]}' does not match typeRef '${outputBaseTypes[j]}'`,
            });
          }
          const chain = outputAllowedExprChains[j] ?? [];
          if (!valueMatchesAllowedChain(parsedOutVal, chain, outputIsCollections[j])) {
            errors.push({
              code: 'DMN_OUTPUT_VALUE_NOT_ALLOWED',
              file: fileLabel,
              detail: `Rule ${rule.id} outputEntry[${j}] '${rule.outEntries[j]}' violates <outputValues>/<allowedValues> domain`,
            });
          }
          if (hp === 'COLLECT' && aggregation === 'SUM' && outputs.length === 1 && (typeof parsedOutVal !== 'number' || !Number.isFinite(parsedOutVal))) {
            errors.push({
              code: 'DMN_COLLECT_NON_NUMERIC',
              file: fileLabel,
              detail: `COLLECT SUM rule ${rule.id} outputEntry '${rule.outEntries[j]}' must be a finite number in '${tblId}'`,
            });
          }
          if (
            hp === 'COLLECT' &&
            (aggregation === 'MIN' || aggregation === 'MAX') &&
            outputs.length === 1
          ) {
            if (!((typeof parsedOutVal === 'number' && Number.isFinite(parsedOutVal)) || typeof parsedOutVal === 'string')) {
              errors.push({
                code: 'DMN_COLLECT_NON_NUMERIC',
                file: fileLabel,
                detail: `COLLECT ${aggregation} rule ${rule.id} outputEntry '${rule.outEntries[j]}' must be a finite number or string in '${tblId}'`,
              });
            } else {
              collectMinMaxKinds.add(typeof parsedOutVal);
            }
          }
        }
      }
    }

    if (hp === 'COLLECT' && (aggregation === 'MIN' || aggregation === 'MAX') && collectMinMaxKinds.size > 1) {
      errors.push({
        code: 'DMN_COLLECT_NON_NUMERIC',
        file: fileLabel,
        detail: `COLLECT ${aggregation} table '${tblId}' mixes incompatible output types (${[...collectMinMaxKinds].join(', ')})`,
      });
    }

    // DMN 1.5 §8.2.11 rule overlap check for UNIQUE and ANY tables using algebraic domain partitioning
    if (hp === 'UNIQUE' || hp === 'ANY') {
      const colMeta = inputs.map((inp) => {
        const expr = getDirectChildren(inp, 'inputExpression', DMN15_NS)[0];
        const declared = expr?.attrs?.typeRef;
        if (declared) {
          const r = resolveItemDef(declared);
          return { baseType: r.baseType || declared, isCollection: r.isCollection };
        }
        return { baseType: 'Any', isCollection: false };
      });
      const colTypes = colMeta.map((m) => m.baseType);

      const ruleDomains = parsedRules.map((r) =>
        inputs.map((_, k) => parseFeelCellDomain(r.inEntries[k], colMeta[k].baseType, colMeta[k].isCollection)),
      );

      let dmnPairsChecked = 0;
      let dmnCapHit = false;
      for (let a = 0; a < parsedRules.length && !dmnCapHit; a += 1) {
        for (let b = a + 1; b < parsedRules.length; b += 1) {
          if (++dmnPairsChecked > MAX_DMN_RULE_PAIRS || errors.length >= MAX_ERRORS) {
            dmnCapHit = true;
            errors.push({
              code: 'DMN_RULE_PAIR_CAP_EXCEEDED',
              file: fileLabel,
              detail: `${hp} table '${tblId}' overlap check exceeded complexity/error cap (${MAX_DMN_RULE_PAIRS} pairs / ${MAX_ERRORS} errors)`,
            });
            break;
          }
          const rA = parsedRules[a];
          const rB = parsedRules[b];
          let allColsOverlap = true;
          let hasNumericOverlap = false;
          for (let k = 0; k < inputs.length; k += 1) {
            const domA = ruleDomains[a][k];
            const domB = ruleDomains[b][k];
            if (!domainsCanOverlap(domA, domB)) {
              allColsOverlap = false;
              break;
            }
            if ((colTypes[k] === 'number' || colTypes[k] === 'Any') && domA.numericIntervals.length > 0 && domB.numericIntervals.length > 0) {
              hasNumericOverlap = true;
            }
          }
          if (allColsOverlap) {
            if (hp === 'UNIQUE') {
              errors.push({
                code: hasNumericOverlap ? 'DMN_NUMERIC_RANGE_OVERLAP' : 'DMN_UNIQUE_RULE_OVERLAP',
                file: fileLabel,
                detail: `UNIQUE table '${tblId}' rules '${rA.id}' and '${rB.id}' can match simultaneously`,
              });
            } else {
              // ANY: overlapping rules are only legal if all outputEntries evaluate to equal values
              const sameOutputs =
                rA.outEntries.length === rB.outEntries.length &&
                rA.outEntries.every((oa, idx) => {
                  try {
                    return JSON.stringify(parseFeelLiteral(oa)) === JSON.stringify(parseFeelLiteral(rB.outEntries[idx]));
                  } catch {
                    return oa.trim() === (rB.outEntries[idx] ?? '').trim();
                  }
                });
              if (!sameOutputs) {
                errors.push({
                  code: 'DMN_ANY_CONFLICTING_OVERLAP',
                  file: fileLabel,
                  detail: `ANY table '${tblId}' rules '${rA.id}' and '${rB.id}' can match simultaneously with conflicting outputs`,
                });
              }
            }
          }
        }
      }
    }
  }

  return errors;
}

function listFilesSafe(dirPath, ext) {
  const resolvedDir = path.resolve(dirPath);
  let dirStat;
  try {
    dirStat = fs.lstatSync(resolvedDir);
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw err;
  }
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory() || fs.realpathSync(resolvedDir) !== resolvedDir) {
    throw new Error(`Symlink rejected as models directory: ${dirPath}`);
  }
  const entries = fs.readdirSync(resolvedDir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new Error(`Symlink rejected in models directory: ${entry.name}`);
    }
    if (entry.isFile() && entry.name.endsWith(ext)) {
      const full = path.join(resolvedDir, entry.name);
      if (fs.lstatSync(full).size > MAX_XML_BYTES) {
        throw new Error(`XML file exceeds ${MAX_XML_BYTES} byte cap: ${entry.name}`);
      }
      files.push(full);
    }
  }
  return files.sort();
}

export function validateModelDirectories({ bpmnDir, dmnDir, rcmPath = null }) {
  const bpmnFiles = listFilesSafe(bpmnDir, '.bpmn');
  const dmnFiles = listFilesSafe(dmnDir, '.dmn');
  const errors = [];
  const warnings = [];
  const allXmlIds = new Set();
  const modelIdsByKey = new Map();
  const modelKeyFromFile = (label) => {
    const m = /^([A-Z]+-\d+)\b/.exec(label);
    return m ? m[1] : label;
  };

  const bpmnDocs = [];
  for (const file of bpmnFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    const label = path.basename(file);
    const mKey = modelKeyFromFile(label);
    if (!modelIdsByKey.has(mKey)) modelIdsByKey.set(mKey, new Set());
    errors.push(...validateBpmnXml(raw, label));
    let ast = null;
    try {
      ast = parseXmlStrict(raw, label);
      walkAst(ast, (node) => {
        if (node.attrs?.id) {
          allXmlIds.add(node.attrs.id);
          modelIdsByKey.get(mKey).add(node.attrs.id);
        }
      });
    } catch {
      // Already reported by validateBpmnXml
    }
    bpmnDocs.push({ label, ast });
  }

  // Cross-file CallActivity contract check (OMG BPMN 2.0.2 §10.2.5):
  // requires <bpmn:import>, namespace-qualified QName, and a None Start Event in target process.
  const processIndex = new Map();
  for (const doc of bpmnDocs) {
    if (!doc.ast) continue;
    const tns = doc.ast.attrs?.targetNamespace ?? '';
    for (const proc of getDirectChildren(doc.ast, 'process', BPMN_NS)) {
      const pid = proc.attrs?.id;
      if (!pid) continue;
      // Only inspect direct child <startEvent>s of <process> via AST (safe against nested & self-closing <subProcess/>)
      const hasNoneStart = getDirectChildren(proc, 'startEvent', BPMN_NS).some(
        (se) => !se.children.some((evDef) => evDef.namespaceUri === BPMN_NS && /EventDefinition$/.test(evDef.localName)),
      );
      processIndex.set(`${tns}#${pid}`, { label: doc.label, pid, hasNoneStart });
      processIndex.set(pid, { label: doc.label, pid, hasNoneStart, tns });
    }
  }
  for (const doc of bpmnDocs) {
    if (!doc.ast) continue;
    const imports = getDirectChildren(doc.ast, 'import', BPMN_NS).map((im) => im.attrs ?? {});
    for (const im of imports) {
      if (im.location && bpmnDir) {
        const baseDir = path.resolve(bpmnDir);
        const resolvedLoc = path.resolve(baseDir, im.location);
        let locStat = null;
        try {
          locStat = fs.lstatSync(resolvedLoc);
        } catch (err) {
          if (err?.code !== 'ENOENT') {
            throw err;
          }
          locStat = null;
        }
        const isSymlink = Boolean(locStat && (locStat.isSymbolicLink() || fs.realpathSync(resolvedLoc) !== resolvedLoc));
        if (!resolvedLoc.startsWith(`${baseDir}${path.sep}`) || !locStat || !locStat.isFile() || isSymlink) {
          errors.push({
            code: 'BPMN_IMPORT_MISSING_FILE',
            file: doc.label,
            detail: `<bpmn:import location="${im.location}"> escapes, is a symlink, or does not exist in BPMN directory`,
          });
        }
      }
    }
    for (const ca of findNodesByLocalName(doc.ast, 'callActivity', BPMN_NS)) {
      const ce = ca.attrs?.calledElement;
      if (!ce) continue;
      if (ce.includes(':')) {
        const [prefix, localPid] = ce.split(':', 2);
        const ns = ca.inScopeNs?.[prefix];
        const hasImport = ns && imports.some((im) => im.namespace === ns);
        if (!hasImport) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_MISSING_IMPORT',
            file: doc.label,
            detail: `CallActivity '${ca.attrs?.id}' references '${ce}' without matching <bpmn:import> for namespace '${ns ?? '?'}'`,
          });
        }
        const target = processIndex.get(`${ns ?? ''}#${localPid}`);
        if (!target) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_UNRESOLVED_TARGET',
            file: doc.label,
            detail: `CallActivity '${ca.attrs?.id}' target '${ce}' not found in BPMN directory`,
          });
        } else if (!target.hasNoneStart) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_NO_NONE_START',
            file: doc.label,
            detail: `CallActivity '${ca.attrs?.id}' targets '${localPid}' in '${target.label}' which lacks a None Start Event (OMG §10.2.5)`,
          });
        }
      } else {
        const localProc = getDirectChildren(doc.ast, 'process', BPMN_NS).some((p) => p.attrs?.id === ce);
        if (!localProc) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_MISSING_IMPORT',
            file: doc.label,
            detail: `CallActivity '${ca.attrs?.id}' references cross-file '${ce}' without namespace QName and <bpmn:import>`,
          });
        }
      }
    }
  }
  for (const file of dmnFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    const label = path.basename(file);
    const mKey = modelKeyFromFile(label);
    if (!modelIdsByKey.has(mKey)) modelIdsByKey.set(mKey, new Set());
    try {
      const ast = parseXmlStrict(raw, label);
      walkAst(ast, (node) => {
        if (node.attrs?.id) {
          allXmlIds.add(node.attrs.id);
          modelIdsByKey.get(mKey).add(node.attrs.id);
        }
      });
    } catch {
      // Already reported by validateDmnXml
    }
    errors.push(...validateDmnXml(raw, label));
  }

  let rcmAnchorsChecked = 0;
  if (rcmPath) {
    const resolvedRcm = path.resolve(rcmPath);
    let rcmStat;
    try {
      rcmStat = fs.lstatSync(resolvedRcm);
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
      throw new Error(`RCM file not found: ${rcmPath}`);
    }
    if (rcmStat.isSymbolicLink() || !rcmStat.isFile() || fs.realpathSync(resolvedRcm) !== resolvedRcm) {
      throw new Error(`Unsafe or symlinked RCM file rejected: ${rcmPath}`);
    }
    if (rcmStat.size > MAX_XML_BYTES) {
      throw new Error(`RCM file exceeds ${MAX_XML_BYTES} byte cap: ${rcmPath}`);
    }
    const expandRcmAnchorToken = (tok) => {
      const rangeMatch = /^([A-Za-z]+_R)(\d+)\.\.R?(\d+)$/.exec(tok);
      if (rangeMatch) {
        const [, prefix, startRaw, endRaw] = rangeMatch;
        const start = Number(startRaw);
        const end = Number(endRaw);
        if (Number.isInteger(start) && Number.isInteger(end) && end >= start && end - start <= 100) {
          const expanded = [];
          for (let n = start; n <= end; n += 1) {
            expanded.push(`${prefix}${n}`);
          }
          return expanded;
        }
      }
      return [tok];
    };
    const rcmText = fs.readFileSync(resolvedRcm, 'utf8');
    let anchorColIdx = 9;
    for (const line of rcmText.split('\n')) {
      if (line.startsWith('|') && /BPMN\s*\/\s*DMN\s+Anchor/i.test(line)) {
        const hdrCols = line.split('|').map((c) => c.trim());
        const foundIdx = hdrCols.findIndex((c) => /BPMN\s*\/\s*DMN\s+Anchor/i.test(c));
        if (foundIdx >= 0) anchorColIdx = foundIdx;
        continue;
      }
      const rowMatch = /^\|\s*\*\*`(RCM-\d+)`\*\*/.exec(line);
      if (!rowMatch) continue;
      const rcmId = rowMatch[1];
      const cols = line.split('|').map((c) => c.trim());
      const anchorCol = cols[anchorColIdx] ?? '';
      let rowVerifiedCount = 0;
      let currentModelKey = null;
      const tokenRe = /`([A-Za-z][A-Za-z0-9_.-]+)`/g;
      let m;
      while ((m = tokenRe.exec(anchorCol)) !== null) {
        const rawTok = m[1];
        if (/^(?:CHG|INC|DMN)-\d+$/.test(rawTok)) {
          currentModelKey = rawTok;
          rcmAnchorsChecked += 1;
          if (!modelIdsByKey.has(rawTok)) {
            errors.push({
              code: 'RCM_ANCHOR_MISSING',
              file: path.basename(resolvedRcm),
              detail: `${rcmId}: model anchor '${rawTok}' not found in canonical BPMN/DMN directories`,
            });
          } else {
            rowVerifiedCount += 1;
          }
          continue;
        }
        const expandedTokens = expandRcmAnchorToken(rawTok);
        for (const anchorId of expandedTokens) {
          // Strict XML anchor check: verify any XML-identifier token containing '_' (excluding prose/tags)
          if (!/^[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+$/.test(anchorId)) continue;
          rcmAnchorsChecked += 1;
          const targetSet = currentModelKey && modelIdsByKey.has(currentModelKey)
            ? modelIdsByKey.get(currentModelKey)
            : allXmlIds;
          if (!targetSet.has(anchorId)) {
            errors.push({
              code: 'RCM_ANCHOR_MISSING',
              file: path.basename(resolvedRcm),
              detail: `${rcmId}: RCM anchor '${anchorId}' not found in ${currentModelKey ?? 'canonical BPMN/DMN XML models'}`,
            });
          } else {
            rowVerifiedCount += 1;
          }
        }
      }
      if (rowVerifiedCount === 0) {
        errors.push({
          code: 'RCM_ROW_NO_ANCHORS',
          file: path.basename(resolvedRcm),
          detail: `${rcmId}: RCM row has zero verified BPMN/DMN anchors`,
        });
      }
    }
  }

  return {
    tool: 'validate-models',
    version: '2.1.0',
    bpmn_scanned: bpmnFiles.length,
    dmn_scanned: dmnFiles.length,
    rcm_anchors_checked: rcmAnchorsChecked,
    errors_count: errors.length,
    warnings_count: warnings.length,
    errors,
    warnings,
    status: errors.length === 0 && warnings.length === 0 && bpmnFiles.length > 0 && dmnFiles.length > 0 ? 'PASS' : 'FAIL',
  };
}

function parseCliArgs(argv) {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const defaultRcm = path.join(repoRoot, 'governance', 'RCM_Control_Matrix.md');
  const args = {
    bpmnDir: path.join(repoRoot, 'models', 'bpmn'),
    dmnDir: path.join(repoRoot, 'models', 'dmn'),
    rcmPath: fs.existsSync(defaultRcm) ? defaultRcm : null,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--bpmn-dir' && argv[i + 1]) {
      args.bpmnDir = path.resolve(argv[++i]);
    } else if (token === '--dmn-dir' && argv[i + 1]) {
      args.dmnDir = path.resolve(argv[++i]);
    } else if (token === '--rcm') {
      const next = argv[++i];
      if (!next || next.startsWith('--')) {
        throw new Error('--rcm requires a file path');
      }
      args.rcmPath = path.resolve(next);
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
      console.log('Usage: node tools/validate-models.mjs [--bpmn-dir <dir>] [--dmn-dir <dir>] [--rcm <file>] [--json]');
      process.exit(0);
    }
    const report = validateModelDirectories({ bpmnDir: cli.bpmnDir, dmnDir: cli.dmnDir, rcmPath: cli.rcmPath });
    if (cli.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`[${report.status}] bpmn=${report.bpmn_scanned} dmn=${report.dmn_scanned} errors=${report.errors_count} warnings=${report.warnings_count}`);
    }
    process.exit(report.status === 'PASS' ? 0 : 1);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

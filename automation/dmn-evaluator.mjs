// SPDX-License-Identifier: MIT
// Zero-Dependency OMG DMN 1.5 / S-FEEL 1.5 XML Decision Table & DRD Evaluator
// Enforces stack-based XML parsing (no regex tag extraction), anti-XXE, 1 MiB cap,
// anti-symlink (lstatSync), trivalent FEEL 1.5 logic, ISO-31-11 intervals,
// single-output scalar returns (DMN 1.5 §8.3.2), DRD requiredDecision composition,
// and all 7 OMG DMN 1.5 hit policies.

import fs from 'node:fs';
import path from 'node:path';

import { resolveXmlQName } from './xml-ast.mjs';

export { resolveXmlQName };

const MAX_XML_BYTES = 1_048_576; // 1 MiB cap
const MAX_XML_DEPTH = 64;
const MAX_FEEL_DEPTH = 32;
export const MAX_XML_ELEMENTS = 10_000;
const ALLOWED_DMN_NAMESPACES = new Set(['https://www.omg.org/spec/DMN/20230324/MODEL/']);
const VALID_DMN_AGGREGATIONS = new Set(['SUM', 'COUNT', 'MIN', 'MAX']);
const XML_QNAME_RE = /^[A-Za-z_][\w.-]*(?::[A-Za-z_][\w.-]*)?$/;
const XML_ENTITY_SCAN_RE = /&([^;\s<]*)(;?)/g;
const ISO_INTERVAL_AT_RE = /^[\[\(\]]\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*\.\.\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*[\]\)\[]/;
const ISO_INTERVAL_STICKY_RE = /[\[\(\]]\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*\.\.\s*-?(?:\d+(?:\.\d+)?|\.\d+)\s*[\]\)\[]/y;
const ISO_INTERVAL_FULL_RE = /^([\[\(\]])\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*\.\.\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*([\]\)\[])$/;
const FEEL_STRING_RE = /^"(?:[^"\\]|\\.)*"$/;
const FEEL_CMP_RE = /^(<=|>=|<|>|=(?!=))\s*(.+)$/;
export const SIMPLE_INPUT_EXPR_RE = /^[A-Za-z_][A-Za-z0-9_ ]*(?:\.[A-Za-z_][A-Za-z0-9_ ]*)*$/;

const XML10_FORBIDDEN_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]/;
const UNPAIRED_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const XML_S_ONLY_RE = /^[ \t\r\n]*$/;
const XML_ATTR_NORM_RE = /[\t\r\n]/g;

function isValidXml10CodePoint(cp) {
  return (
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    (cp >= 0x20 && cp <= 0xd7ff) ||
    (cp >= 0xe000 && cp <= 0xfffd) ||
    (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

export function unescapeXml(str, fileLabel = '<memory.dmn>') {
  return String(str ?? '').replace(XML_ENTITY_SCAN_RE, (match, body, semi) => {
    if (semi !== ';') {
      throw new Error(`Invalid or unterminated XML entity reference '${match}' in ${fileLabel}`);
    }
    if (body.startsWith('#x')) {
      const hex = body.slice(2);
      if (!/^[0-9a-fA-F]+$/.test(hex)) {
        throw new Error(`Invalid XML numeric character reference '${match}' in ${fileLabel}`);
      }
      const cp = Number.parseInt(hex, 16);
      if (!Number.isInteger(cp) || !isValidXml10CodePoint(cp)) {
        throw new Error(`Invalid XML numeric character reference '${match}' in ${fileLabel}`);
      }
      return String.fromCodePoint(cp);
    }
    if (body.startsWith('#')) {
      const dec = body.slice(1);
      if (!/^\d+$/.test(dec)) {
        throw new Error(`Invalid XML numeric character reference '${match}' in ${fileLabel}`);
      }
      const cp = Number.parseInt(dec, 10);
      if (!Number.isInteger(cp) || !isValidXml10CodePoint(cp)) {
        throw new Error(`Invalid XML numeric character reference '${match}' in ${fileLabel}`);
      }
      return String.fromCodePoint(cp);
    }
    if (body === 'lt') return '<';
    if (body === 'gt') return '>';
    if (body === 'quot') return '"';
    if (body === 'apos') return "'";
    if (body === 'amp') return '&';
    throw new Error(`Unknown XML entity reference '${match}' in ${fileLabel}`);
  });
}

function localNameOf(qname) {
  const idx = qname.indexOf(':');
  return idx === -1 ? qname : qname.slice(idx + 1);
}

function prefixOf(qname) {
  const idx = qname.indexOf(':');
  return idx === -1 ? '' : qname.slice(0, idx);
}

function parseTagAttrs(raw, fileLabel = '<memory.dmn>') {
  const attrs = Object.create(null);
  const re = /([A-Za-z_][\w:.-]*)[ \t\r\n]*=[ \t\r\n]*(?:"([^"]*)"|'([^']*)')/g;
  let lastIndex = 0;
  let m;
  while ((m = re.exec(raw)) !== null) {
    const gap = raw.slice(lastIndex, m.index);
    if (!XML_S_ONLY_RE.test(gap)) {
      throw new Error(`Malformed XML attribute syntax in ${fileLabel}`);
    }
    if (lastIndex > 0 && gap.length === 0) {
      throw new Error(`Missing whitespace between XML attributes near '${m[1]}' in ${fileLabel}`);
    }
    if (!XML_QNAME_RE.test(m[1])) {
      throw new Error(`Invalid XML attribute name '${m[1]}' in ${fileLabel}`);
    }
    if (Object.prototype.hasOwnProperty.call(attrs, m[1])) {
      throw new Error(`Duplicate XML attribute '${m[1]}' in ${fileLabel}`);
    }
    // XML 1.0 §3.3.3: normalize literal whitespace (#x9, #xA, #xD) to #x20 BEFORE expanding character references
    const rawVal = m[2] !== undefined ? m[2] : m[3];
    const normalizedVal = rawVal.replace(XML_ATTR_NORM_RE, ' ');
    attrs[m[1]] = unescapeXml(normalizedVal, fileLabel);
    lastIndex = re.lastIndex;
  }
  if (!XML_S_ONLY_RE.test(raw.slice(lastIndex))) {
    throw new Error(`Malformed XML attribute syntax in ${fileLabel}`);
  }
  return attrs;
}

/**
 * Deterministic zero-dependency stack-based XML parser (anti-XXE, 1 MiB cap, depth & element caps, BOM support, XML 1.0 + NS resolution).
 */
export function parseXmlStrict(rawXml, fileLabel = '<memory.dmn>') {
  if (typeof rawXml !== 'string') {
    throw new TypeError(`DMN XML must be a string (${fileLabel})`);
  }
  if (Buffer.byteLength(rawXml, 'utf8') > MAX_XML_BYTES) {
    throw new Error(`DMN XML exceeds ${MAX_XML_BYTES} byte cap (${fileLabel})`);
  }

  // XML 1.0 §2.11: normalize CRLF and standalone CR to LF before parsing
  const xml = (rawXml.startsWith('\uFEFF') ? rawXml.slice(1) : rawXml).replace(/\r\n?/g, '\n');
  if (XML10_FORBIDDEN_CHAR_RE.test(xml)) {
    throw new Error(`Forbidden XML 1.0 control character in ${fileLabel}`);
  }
  if (UNPAIRED_SURROGATE_RE.test(xml)) {
    throw new Error(`Invalid unpaired UTF-16 surrogate in ${fileLabel}`);
  }
  const stack = [];
  const nsStack = [
    Object.assign(Object.create(null), {
      '': '',
      xml: 'http://www.w3.org/XML/1998/namespace',
    }),
  ];
  let root = null;
  let elementCount = 0;
  let i = 0;
  const n = xml.length;

  while (i < n) {
    const lt = xml.indexOf('<', i);
    if (lt === -1) {
      const tail = xml.slice(i);
      if (tail.includes(']]>')) {
        throw new Error(`Forbidden ']]>' sequence in XML text in ${fileLabel}`);
      }
      if (stack.length > 0) {
        stack[stack.length - 1].text += unescapeXml(tail, fileLabel);
      } else if (!XML_S_ONLY_RE.test(tail)) {
        throw new Error(`Unexpected text outside root element in ${fileLabel}`);
      }
      break;
    }
    if (lt > i) {
      const txt = xml.slice(i, lt);
      if (txt.includes(']]>')) {
        throw new Error(`Forbidden ']]>' sequence in XML text in ${fileLabel}`);
      }
      if (stack.length > 0) {
        stack[stack.length - 1].text += unescapeXml(txt, fileLabel);
      } else if (!XML_S_ONLY_RE.test(txt)) {
        throw new Error(`Unexpected text outside root element in ${fileLabel}`);
      }
    }

    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      if (end === -1) throw new Error(`Unterminated XML comment in ${fileLabel}`);
      const commentBody = xml.slice(lt + 4, end);
      if (commentBody.includes('--') || commentBody.endsWith('-')) {
        throw new Error(`Invalid '--' inside XML comment in ${fileLabel}`);
      }
      i = end + 3;
      continue;
    }
    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      if (end === -1) throw new Error(`Unterminated CDATA section in ${fileLabel}`);
      if (stack.length === 0) {
        throw new Error(`CDATA section outside root element in ${fileLabel}`);
      }
      stack[stack.length - 1].text += xml.slice(lt + 9, end);
      i = end + 3;
      continue;
    }
    if (xml.startsWith('<!', lt)) {
      if (/^<!(?:DOCTYPE|ENTITY|NOTATION)\b/i.test(xml.slice(lt, lt + 16))) {
        throw new Error(`Forbidden XXE declaration in DMN XML (${fileLabel})`);
      }
      throw new Error(`Unsupported XML declaration in ${fileLabel}`);
    }
    if (xml.startsWith('<?', lt)) {
      const end = xml.indexOf('?>', lt + 2);
      if (end === -1) throw new Error(`Unterminated XML processing instruction in ${fileLabel}`);
      const piBody = xml.slice(lt + 2, end);
      // XML Namespaces 1.0 §6: PI target must be an NCName (no ':') followed by XML 1.0 S whitespace or end-of-PI
      const piTargetMatch = /^([A-Za-z_][A-Za-z0-9_.-]*)(?:([ \t\r\n][\s\S]*)|$)/.exec(piBody);
      if (!piTargetMatch) {
        throw new Error(`Malformed XML processing instruction in ${fileLabel}`);
      }
      const piTarget = piTargetMatch[1];
      const piRest = piTargetMatch[2] ?? '';
      if (piTarget.toLowerCase() === 'xml') {
        if (lt !== 0 || piTarget !== 'xml') {
          throw new Error(`Misplaced or invalid XML declaration '<?${piTarget}...' in ${fileLabel}`);
        }
        // XML 1.0 §2.8 XMLDecl: version="1.0" required, optional encoding & standalone
        const xmlDeclRe =
          /^[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*(?:"1\.0"|'1\.0')(?:[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(?:"[A-Za-z][A-Za-z0-9._-]*"|'[A-Za-z][A-Za-z0-9._-]*'))?(?:[ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*(?:"(?:yes|no)"|'(?:yes|no)'))?[ \t\r\n]*$/;
        if (!xmlDeclRe.test(piRest)) {
          throw new Error(`Invalid XML declaration '<?xml${piRest}?>' in ${fileLabel}`);
        }
      }
      i = end + 2;
      continue;
    }

    // Find tag closing '>' respecting quoted attribute values (XML 1.0 §3.1 forbids '<' inside attributes)
    let gt = -1;
    let quote = null;
    for (let j = lt + 1; j < n; j += 1) {
      const ch = xml[j];
      if (quote) {
        if (ch === '<') {
          throw new Error(`Forbidden '<' inside XML attribute value in ${fileLabel}`);
        }
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        gt = j;
        break;
      }
    }
    if (gt === -1) throw new Error(`Unterminated XML tag in ${fileLabel}`);

    const rawTagUntrimmed = xml.slice(lt + 1, gt);
    if (/^[ \t\r\n]/.test(rawTagUntrimmed)) {
      throw new Error(`Invalid whitespace after '<' in ${fileLabel}`);
    }
    const rawTag = rawTagUntrimmed.replace(/[ \t\r\n]+$/, '');
    i = gt + 1;

    if (rawTag.startsWith('/')) {
      if (/^\/[ \t\r\n]/.test(rawTag)) {
        throw new Error(`Invalid whitespace after '</' in ${fileLabel}`);
      }
      const closeName = rawTag.slice(1);
      if (!XML_QNAME_RE.test(closeName)) {
        throw new Error(`Invalid XML closing tag name '</${closeName}>' in ${fileLabel}`);
      }
      if (stack.length === 0) {
        throw new Error(`Unexpected closing tag </${closeName}> in ${fileLabel}`);
      }
      const top = stack.pop();
      nsStack.pop();
      if (top.name !== closeName) {
        throw new Error(`Mismatched closing tag </${closeName}> (expected </${top.name}>) in ${fileLabel}`);
      }
      continue;
    }

    const selfClosing = rawTag.endsWith('/');
    if (selfClosing && /\/[ \t\r\n]+$/.test(rawTagUntrimmed)) {
      throw new Error(`Invalid whitespace inside self-closing tag '/>' in ${fileLabel}`);
    }
    const header = selfClosing ? rawTag.slice(0, -1).replace(/[ \t\r\n]+$/, '') : rawTag;
    const spaceIdx = header.search(/[ \t\r\n]/);
    const tagName = spaceIdx === -1 ? header : header.slice(0, spaceIdx);
    const attrStr = spaceIdx === -1 ? '' : header.slice(spaceIdx + 1);
    if (!XML_QNAME_RE.test(tagName)) {
      throw new Error(`Invalid XML tag name '${tagName}' in ${fileLabel}`);
    }

    elementCount += 1;
    if (elementCount > MAX_XML_ELEMENTS) {
      throw new Error(`XML element count exceeds ${MAX_XML_ELEMENTS} in ${fileLabel}`);
    }

    const attrs = parseTagAttrs(attrStr, fileLabel);
    const parentNs = nsStack[nsStack.length - 1];
    let curNs = parentNs;
    let nsCloned = false;
    const ensureNsCloned = () => {
      if (!nsCloned) {
        curNs = Object.assign(Object.create(null), parentNs);
        nsCloned = true;
      }
    };
    for (const k of Object.keys(attrs)) {
      if (k === 'xmlns') {
        if (
          attrs[k] === 'http://www.w3.org/2000/xmlns/' ||
          attrs[k] === 'http://www.w3.org/XML/1998/namespace'
        ) {
          throw new Error(`Reserved namespace URI '${attrs[k]}' in default xmlns in ${fileLabel}`);
        }
        ensureNsCloned();
        curNs[''] = attrs[k];
      } else if (k.startsWith('xmlns:')) {
        const pfx = k.slice(6);
        if (!pfx || pfx === 'xmlns' || pfx.includes(':')) {
          throw new Error(`Invalid namespace prefix declaration '${k}' in ${fileLabel}`);
        }
        // XML Namespaces 1.0 §3: xmlns:xml may ONLY be bound to http://www.w3.org/XML/1998/namespace
        if (pfx === 'xml') {
          if (attrs[k] !== 'http://www.w3.org/XML/1998/namespace') {
            throw new Error(`Invalid namespace prefix declaration '${k}' in ${fileLabel}`);
          }
          ensureNsCloned();
          curNs.xml = 'http://www.w3.org/XML/1998/namespace';
          continue;
        }
        // XML Namespaces 1.0 §3: prefix unbinding (xmlns:p="") and reserved URI bindings are forbidden
        if (!attrs[k]) {
          throw new Error(`Empty namespace URI for prefix declaration '${k}' in ${fileLabel}`);
        }
        if (
          attrs[k] === 'http://www.w3.org/2000/xmlns/' ||
          attrs[k] === 'http://www.w3.org/XML/1998/namespace'
        ) {
          throw new Error(`Reserved namespace URI '${attrs[k]}' bound to '${k}' in ${fileLabel}`);
        }
        ensureNsCloned();
        curNs[pfx] = attrs[k];
      }
    }

    const tagPrefix = prefixOf(tagName);
    if (tagPrefix === 'xmlns') {
      throw new Error(`Reserved XML namespace prefix 'xmlns' is forbidden on element <${tagName}> in ${fileLabel}`);
    }
    if (tagPrefix && !curNs[tagPrefix]) {
      throw new Error(`Undeclared XML namespace prefix '${tagPrefix}' on <${tagName}> in ${fileLabel}`);
    }
    // XML Namespaces 1.0 §6.3: uniqueness of expanded (namespaceUri, localName) attribute names
    const seenExpandedAttrs = new Set();
    for (const k of Object.keys(attrs)) {
      if (k === 'xmlns' || k.startsWith('xmlns:')) continue;
      const attrPrefix = prefixOf(k);
      if (attrPrefix && !curNs[attrPrefix]) {
        throw new Error(`Undeclared XML namespace prefix '${attrPrefix}' on attribute '${k}' in ${fileLabel}`);
      }
      const attrNs = attrPrefix ? curNs[attrPrefix] : '';
      const expandedKey = `${attrNs}\u0000${localNameOf(k)}`;
      if (seenExpandedAttrs.has(expandedKey)) {
        throw new Error(
          `Duplicate expanded XML attribute '{${attrNs}}${localNameOf(k)}' (via '${k}') in ${fileLabel}`,
        );
      }
      seenExpandedAttrs.add(expandedKey);
    }

    const node = {
      name: tagName,
      localName: localNameOf(tagName),
      namespaceUri: tagPrefix ? curNs[tagPrefix] : curNs[''],
      inScopeNs: curNs,
      attrs,
      children: [],
      text: '',
    };

    if (stack.length === 0) {
      if (root !== null) {
        throw new Error(`Multiple root XML elements in ${fileLabel}`);
      }
      root = node;
    } else {
      stack[stack.length - 1].children.push(node);
    }

    if (!selfClosing) {
      if (stack.length >= MAX_XML_DEPTH) {
        throw new Error(`XML nesting depth exceeds ${MAX_XML_DEPTH} in ${fileLabel}`);
      }
      stack.push(node);
      nsStack.push(curNs);
    }
  }

  if (stack.length > 0) {
    throw new Error(`Unclosed XML tag <${stack[stack.length - 1].name}> in ${fileLabel}`);
  }
  if (!root) {
    throw new Error(`Empty XML document in ${fileLabel}`);
  }
  return root;
}

function childText(node, childLocalName, requiredNs = null) {
  const ch = node.children.find(
    (c) => c.localName === childLocalName && (requiredNs === null || c.namespaceUri === requiredNs),
  );
  return ch ? ch.text.trim() : '';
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
  let sawComma = false;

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

    if (parenDepth === 0 && bracketDepth === 0 && (ch === '[' || ch === ']' || ch === '(')) {
      ISO_INTERVAL_STICKY_RE.lastIndex = i;
      const intervalMatch = ISO_INTERVAL_STICKY_RE.exec(expr);
      if (intervalMatch) {
        current += intervalMatch[0];
        i += intervalMatch[0].length - 1;
        continue;
      }
    }

    if (ch === '(') {
      parenDepth += 1;
      current += ch;
    } else if (ch === ')') {
      if (parenDepth === 0) throw new Error(`Unbalanced ')' in FEEL list expression: ${expr}`);
      parenDepth -= 1;
      current += ch;
    } else if (ch === '[') {
      bracketDepth += 1;
      current += ch;
    } else if (ch === ']') {
      if (bracketDepth === 0) throw new Error(`Unbalanced ']' in FEEL list expression: ${expr}`);
      bracketDepth -= 1;
      current += ch;
    } else if (parenDepth === 0 && bracketDepth === 0 && ch === ',') {
      const trimmedItem = current.trim();
      if (trimmedItem.length === 0) {
        throw new Error(`Empty item in FEEL list expression: ${expr}`);
      }
      items.push(trimmedItem);
      current = '';
      sawComma = true;
    } else {
      current += ch;
    }
  }
  if (inString || parenDepth !== 0 || bracketDepth !== 0) {
    throw new Error(`Malformed FEEL list expression: ${expr}`);
  }
  const finalItem = current.trim();
  if (sawComma && finalItem.length === 0) {
    throw new Error(`Trailing comma / empty item in FEEL list expression: ${expr}`);
  }
  if (finalItem.length > 0) {
    items.push(finalItem);
  }
  return items;
}

function decodeFeelString(raw) {
  const inner = raw.slice(1, -1);
  return inner.replace(/\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{6})|(.))/g, (match, u4, u6, ch) => {
    if (u4 !== undefined || u6 !== undefined) {
      const cp = Number.parseInt(u4 ?? u6, 16);
      if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new Error(`Invalid FEEL Unicode escape '${match}'`);
      }
      return String.fromCodePoint(cp);
    }
    if (ch === 'n') return '\n';
    if (ch === 'r') return '\r';
    if (ch === 't') return '\t';
    if (ch === 'b') return '\b';
    if (ch === 'f') return '\f';
    if (ch === '\\' || ch === '"' || ch === "'") return ch;
    return ch;
  });
}

/**
 * Parse a FEEL scalar or list literal (string, boolean, number, null, list).
 * Throws explicitly on unsupported FEEL literals or excessive nesting depth.
 */
export function parseFeelLiteral(raw, depth = 0) {
  if (depth > MAX_FEEL_DEPTH) {
    throw new Error(`FEEL_MAX_DEPTH_EXCEEDED: FEEL literal nesting exceeds ${MAX_FEEL_DEPTH}`);
  }
  const trimmed = String(raw ?? '').trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null') return null;
  if (FEEL_STRING_RE.test(trimmed)) {
    return decodeFeelString(trimmed);
  }
  if (/^-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(trimmed)) {
    const num = Number(trimmed);
    if (!Number.isFinite(num)) {
      throw new Error(`Numeric overflow in FEEL literal: '${trimmed}'`);
    }
    return num;
  }
  if (trimmed.startsWith('[') && trimmed.endsWith(']') && !ISO_INTERVAL_FULL_RE.test(trimmed)) {
    const inner = trimmed.slice(1, -1).trim();
    if (inner === '') return [];
    return splitFeelList(inner).map((item) => parseFeelLiteral(item, depth + 1));
  }
  throw new Error(`Unsupported FEEL literal: '${trimmed}'`);
}

function feelTypeOf(v) {
  if (v === null || v === undefined) return 'null';
  if (Array.isArray(v)) return 'list';
  return typeof v;
}

function feelDeepEqual(a, b, depth = 0) {
  if (depth > MAX_FEEL_DEPTH) {
    throw new Error(`FEEL_MAX_DEPTH_EXCEEDED: feelDeepEqual nesting exceeds ${MAX_FEEL_DEPTH}`);
  }
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, idx) => feelDeepEqual(v, b[idx], depth + 1));
  }
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    return keysA.every((k) => Object.prototype.hasOwnProperty.call(b, k) && feelDeepEqual(a[k], b[k], depth + 1));
  }
  return false;
}

export function extractTopLevelNot(expr) {
  const m = /^not\s*\(/.exec(expr);
  if (!m || !expr.endsWith(')')) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  const openIdx = m[0].length - 1;
  for (let i = openIdx; i < expr.length; i += 1) {
    const ch = expr[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (i > openIdx && (ch === '[' || ch === '(' || ch === ']')) {
      ISO_INTERVAL_STICKY_RE.lastIndex = i;
      const ivMatch = ISO_INTERVAL_STICKY_RE.exec(expr);
      if (ivMatch) {
        i += ivMatch[0].length - 1;
        continue;
      }
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        return i === expr.length - 1 ? expr.slice(openIdx + 1, i) : null;
      }
    }
  }
  return null;
}

/**
 * Evaluate a single S-FEEL 1.5 unary test atom using three-valued logic (true | false | null).
 * Per OMG DMN 1.5 §10.3.2.15, ordering (<, <=, >, >=) is only defined on ordered types
 * (number, string) — never boolean — and comparisons against null or NaN yield null.
 */
function evalSingleFeelAtom(testExpr, value, depth = 0) {
  if (depth > MAX_FEEL_DEPTH) {
    throw new Error(`FEEL_MAX_DEPTH_EXCEEDED: FEEL unary test nesting exceeds ${MAX_FEEL_DEPTH}`);
  }
  const t = testExpr.trim();
  if (t === '-' || t === '') {
    throw new Error(`Invalid FEEL unary test atom '${t}': wildcard '-' is only permitted as the sole top-level cell expression`);
  }

  // Per OMG DMN 1.5 §10.3.1.2 rule 15, not(...) is only permitted at top-level unary tests
  if (extractTopLevelNot(t) !== null) {
    throw new Error(`Invalid FEEL unary test: nested or list-item not(...) is forbidden per DMN 1.5 §10.3.1.2 ('${t}')`);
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

  // Standard S-FEEL comparison: <=, >=, <, >, = (no non-standard !=; booleans are NOT orderable)
  const cmpMatch = FEEL_CMP_RE.exec(t);
  if (cmpMatch) {
    const op = cmpMatch[1];
    const rhs = parseFeelLiteral(cmpMatch[2], depth + 1);
    if (op === '=') {
      if (rhs === null) return value === null || value === undefined;
      if (value === null || value === undefined) return false;
      if (typeof value === 'number' && !Number.isFinite(value)) return null;
      if (feelTypeOf(value) !== feelTypeOf(rhs)) return null;
      return feelDeepEqual(value, rhs);
    }
    if (
      value === null ||
      value === undefined ||
      typeof value !== typeof rhs ||
      (typeof value !== 'number' && typeof value !== 'string') ||
      (typeof value === 'number' && !Number.isFinite(value)) ||
      (typeof rhs === 'number' && !Number.isFinite(rhs))
    ) {
      return null;
    }
    if (op === '<=') return value <= rhs;
    if (op === '>=') return value >= rhs;
    if (op === '<') return value < rhs;
    if (op === '>') return value > rhs;
  }

  // Literal equality (string, boolean, number, null, list)
  // OMG DMN 1.5 §10.3.2.15 Table 68: equality across incompatible FEEL types yields null
  const lit = parseFeelLiteral(t, depth + 1);
  if (lit === null) return value === null || value === undefined;
  if (value === null || value === undefined) return false;
  if (typeof value === 'number' && !Number.isFinite(value)) return null;
  if (feelTypeOf(value) !== feelTypeOf(lit)) return null;
  return feelDeepEqual(value, lit);
}

/**
 * Evaluate a FEEL 1.5 unary test expression using three-valued logic (returns true | false | null).
 */
export function evalFeelUnaryTest(expr, value, depth = 0) {
  if (depth > MAX_FEEL_DEPTH) {
    throw new Error(`FEEL_MAX_DEPTH_EXCEEDED: FEEL unary test nesting exceeds ${MAX_FEEL_DEPTH}`);
  }
  const trimmed = String(expr ?? '').trim();
  if (trimmed === '-' || trimmed === '') return true;

  const notInner = extractTopLevelNot(trimmed);
  if (notInner !== null) {
    const innerTrimmed = notInner.trim();
    if (innerTrimmed === '' || innerTrimmed === '-') {
      throw new Error(`Invalid FEEL not() expression: '${trimmed}' requires a non-empty unary test`);
    }
    if (extractTopLevelNot(innerTrimmed) !== null) {
      throw new Error(`Invalid FEEL not() expression: nested not(...) is forbidden per DMN 1.5 §10.3.1.2 ('${trimmed}')`);
    }
    const innerParts = splitFeelList(innerTrimmed);
    if (innerParts.length === 0) {
      throw new Error(`Invalid FEEL not() expression: '${trimmed}' requires a non-empty unary test`);
    }
    let sawNull = false;
    for (const part of innerParts) {
      const p = part.trim();
      if (p === '' || p === '-') {
        throw new Error(`Invalid FEEL not() expression: '${trimmed}' cannot contain '-'`);
      }
      const res = evalSingleFeelAtom(p, value, depth + 1);
      if (res === true) return false;
      if (res === null) sawNull = true;
    }
    return sawNull ? null : true;
  }

  const parts = splitFeelList(trimmed);
  let sawNull = false;
  for (const part of parts) {
    const res = evalSingleFeelAtom(part, value, depth + 1);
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
 * Parse a DMN 1.5 XML string into a full DRD model containing all <decision> elements
 * and their <requiredDecision> dependencies (stack-based XML parser, anti-XXE, 1 MiB cap).
 */
export function parseDmnModel(rawXml, fileLabel = '<memory.dmn>') {
  const root = parseXmlStrict(rawXml, fileLabel);
  if (root.localName !== 'definitions') {
    throw new Error(`Expected <definitions> root in ${fileLabel}, got <${root.name}>`);
  }
  const rootNs = root.namespaceUri;
  if (!ALLOWED_DMN_NAMESPACES.has(rootNs)) {
    throw new Error(`Invalid or missing OMG DMN 1.5 namespace '${rootNs ?? ''}' in ${fileLabel}`);
  }
  const isDmn = (node, localName) => node.localName === localName && node.namespaceUri === rootNs;

  // Collect declared DRD names (inputData, decision, variable, and nested itemComponent) for FEEL 1.5 multi-word name recognition
  const declaredNames = new Set();
  const collectItemComponents = (node) => {
    for (const c of node.children ?? []) {
      if (isDmn(c, 'itemComponent')) {
        if (c.attrs?.name) declaredNames.add(c.attrs.name.trim());
        collectItemComponents(c);
      }
    }
  };
  for (const ch of root.children) {
    if (isDmn(ch, 'inputData')) {
      if (ch.attrs?.name) declaredNames.add(ch.attrs.name.trim());
      const vn = ch.children.find((c) => isDmn(c, 'variable'));
      if (vn?.attrs?.name) declaredNames.add(vn.attrs.name.trim());
    }
    if (isDmn(ch, 'decision')) {
      if (ch.attrs?.name) declaredNames.add(ch.attrs.name.trim());
      const vn = ch.children.find((c) => isDmn(c, 'variable'));
      if (vn?.attrs?.name) declaredNames.add(vn.attrs.name.trim());
    }
    if (isDmn(ch, 'itemDefinition')) {
      collectItemComponents(ch);
    }
  }

  // Collect itemDefinitions for transitive domain & collection resolution (DMN namespace only)
  const itemDefs = new Map();
  for (const ch of root.children) {
    if (!isDmn(ch, 'itemDefinition')) continue;
    const name = ch.attrs.name;
    if (!name) continue;
    const typeRefNode = ch.children.find((c) => isDmn(c, 'typeRef'));
    const avNode = ch.children.find((c) => isDmn(c, 'allowedValues'));
    const hasComponents = ch.children.some((c) => isDmn(c, 'itemComponent'));
    const isCollection = ch.attrs.isCollection === 'true';
    const allowedValuesExpr = avNode ? childText(avNode, 'text', rootNs) : null;
    const allowedValues = allowedValuesExpr
      ? splitFeelList(allowedValuesExpr).map((item) =>
          ISO_INTERVAL_FULL_RE.test(item) || FEEL_CMP_RE.test(item) || extractTopLevelNot(item) !== null
            ? item
            : parseFeelLiteral(item),
        )
      : null;
    itemDefs.set(name, {
      baseType: typeRefNode ? typeRefNode.text.trim() : null,
      isCollection,
      hasComponents,
      allowedValues,
      allowedValuesExpr,
      node: ch,
    });
  }

  const resolveItemDef = (typeRef) => {
    const visited = new Set();
    let curName = typeRef;
    let baseType = typeRef;
    let isCollection = false;
    let hasComponents = false;
    let allowedValues = null;
    const allowedValuesExprs = [];
    while (curName && itemDefs.has(curName)) {
      if (visited.has(curName)) {
        throw new Error(`DMN_ITEMDEF_CYCLE: cyclic <itemDefinition> reference involving '${curName}' in ${fileLabel}`);
      }
      visited.add(curName);
      const def = itemDefs.get(curName);
      if (def.isCollection) isCollection = true;
      if (def.hasComponents) hasComponents = true;
      if (def.allowedValuesExpr !== null) {
        allowedValuesExprs.push(def.allowedValuesExpr);
      }
      if (allowedValues === null && def.allowedValues !== null) {
        allowedValues = def.allowedValues;
      }
      if (!def.baseType) break;
      baseType = def.baseType;
      curName = def.baseType;
    }
    return {
      baseType,
      isCollection,
      hasComponents,
      allowedValues,
      allowedValuesExpr: allowedValuesExprs[0] ?? null,
      allowedValuesExprs,
    };
  };

  // Validate all declared itemDefinitions (including nested itemComponents and <variable/@typeRef>) for cycles
  const checkItemComponentCycles = (node, ancestors) => {
    for (const c of node.children ?? []) {
      if (!isDmn(c, 'itemComponent')) continue;
      const tr = c.children.find((gc) => isDmn(gc, 'typeRef'))?.text?.trim();
      if (tr && itemDefs.has(tr)) {
        if (ancestors.has(tr)) {
          throw new Error(`DMN_ITEMDEF_CYCLE: cyclic <itemComponent> reference involving '${tr}' in ${fileLabel}`);
        }
        resolveItemDef(tr);
        const nextAnc = new Set(ancestors);
        nextAnc.add(tr);
        checkItemComponentCycles(itemDefs.get(tr).node, nextAnc);
      }
      checkItemComponentCycles(c, ancestors);
    }
  };
  for (const [defName, def] of itemDefs.entries()) {
    resolveItemDef(defName);
    checkItemComponentCycles(def.node, new Set([defName]));
  }
  for (const ch of root.children) {
    if (isDmn(ch, 'inputData') || isDmn(ch, 'decision')) {
      const vn = ch.children.find((c) => isDmn(c, 'variable'));
      if (vn?.attrs?.typeRef && itemDefs.has(vn.attrs.typeRef.trim())) {
        resolveItemDef(vn.attrs.typeRef.trim());
      }
    }
  }

  const UNSUPPORTED_BOXED_TAGS = new Set(['context', 'invocation', 'relation', 'list', 'functionDefinition']);
  const decisions = new Map();
  for (const decNode of root.children) {
    if (!isDmn(decNode, 'decision')) continue;
    const decId = decNode.attrs.id || '';
    const tbl = decNode.children.find((c) => isDmn(c, 'decisionTable'));
    if (!tbl) {
      const litExpr = decNode.children.find((c) => isDmn(c, 'literalExpression'));
      if (litExpr) {
        throw new Error(`DMN_UNSUPPORTED_LITERAL_EXPRESSION: decision '${decId || decNode.attrs.name || 'unknown'}' uses <literalExpression>, which is outside the supported S-FEEL decisionTable subset`);
      }
      const boxedExpr = decNode.children.find((c) => c.namespaceUri === rootNs && UNSUPPORTED_BOXED_TAGS.has(c.localName));
      if (boxedExpr) {
        throw new Error(`DMN_UNSUPPORTED_EXPRESSION: decision '${decId || decNode.attrs.name || 'unknown'}' uses <${boxedExpr.localName}>, which is outside the supported S-FEEL decisionTable subset`);
      }
      throw new Error(`DMN_EMPTY_DECISION: decision '${decId || decNode.attrs.name || 'unknown'}' has no <decisionTable> or supported expression`);
    }
    if (!decId) continue;

    const varNode = decNode.children.find((c) => isDmn(c, 'variable'));
    const decName = (decNode.attrs.name || decId).trim();
    const varName = (varNode?.attrs?.name || decName).trim();

    const requiredDecisions = [];
    for (const ir of decNode.children) {
      if (!isDmn(ir, 'informationRequirement')) continue;
      for (const req of ir.children) {
        if (isDmn(req, 'requiredDecision') && req.attrs.href) {
          requiredDecisions.push(req.attrs.href.replace(/^#/, ''));
        }
      }
    }

    const hitPolicy = (tbl.attrs.hitPolicy ?? 'UNIQUE').trim().toUpperCase();
    const aggregation = tbl.attrs.aggregation ? tbl.attrs.aggregation.trim().toUpperCase() : null;
    if (aggregation !== null && (hitPolicy !== 'COLLECT' || !VALID_DMN_AGGREGATIONS.has(aggregation))) {
      throw new Error(`DMN_INVALID_AGGREGATION: aggregation '${aggregation}' is invalid for hitPolicy '${hitPolicy}' in '${decId}'`);
    }

    const inputs = tbl.children
      .filter((c) => isDmn(c, 'input'))
      .map((inp) => {
        const exprNode = inp.children.find((c) => isDmn(c, 'inputExpression'));
        const exprName = exprNode ? childText(exprNode, 'text', rootNs) : (inp.attrs.label ?? inp.attrs.id ?? '');
        const declaredType = exprNode?.attrs?.typeRef ?? 'Any';
        const resolved = resolveItemDef(declaredType);
        const baseType = resolved.baseType ?? declaredType;
        const ivNode = inp.children.find((c) => isDmn(c, 'inputValues'));
        const ivText = ivNode ? childText(ivNode, 'text', rootNs) : null;
        const allowedValuesExprs = [
          ...(ivText ? [ivText] : []),
          ...resolved.allowedValuesExprs,
        ];
        const allowedValuesExpr = allowedValuesExprs[0] ?? null;
        const allowedValues = ivText
          ? splitFeelList(ivText).map((item) =>
              ISO_INTERVAL_FULL_RE.test(item) || FEEL_CMP_RE.test(item) || extractTopLevelNot(item) !== null
                ? item
                : parseFeelLiteral(item),
            )
          : (resolved.allowedValues ?? null);
        return {
          id: inp.attrs.id ?? '',
          label: inp.attrs.label ?? '',
          name: exprName,
          typeRef: baseType,
          isCollection: resolved.isCollection,
          allowedValues,
          allowedValuesExpr,
          allowedValuesExprs,
        };
      });

    const FORBIDDEN_OUTPUT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
    const outputs = tbl.children
      .filter((c) => isDmn(c, 'output'))
      .map((out) => {
        const ovNode = out.children.find((c) => isDmn(c, 'outputValues'));
        const defNode = out.children.find((c) => isDmn(c, 'defaultOutputEntry'));
        const rawOv = ovNode ? splitFeelList(childText(ovNode, 'text', rootNs)) : null;
        const outName = out.attrs.name ?? out.attrs.label ?? out.attrs.id ?? '';
        if (FORBIDDEN_OUTPUT_KEYS.has(outName)) {
          throw new Error(`DMN_FORBIDDEN_OUTPUT_NAME: forbidden output name '${outName}'`);
        }
        const outTypeRef = out.attrs.typeRef ?? 'string';
        const outDef = resolveItemDef(outTypeRef);
        const inheritedOvRaw = !rawOv && outDef.allowedValuesExpr ? splitFeelList(outDef.allowedValuesExpr) : null;
        const effectiveOvRaw = rawOv ?? inheritedOvRaw;
        const resolvedOutputValues = rawOv
          ? rawOv.map((v) =>
              ISO_INTERVAL_FULL_RE.test(v) || FEEL_CMP_RE.test(v) || extractTopLevelNot(v) !== null
                ? v
                : parseFeelLiteral(v),
            )
          : (outDef.allowedValues ?? null);
        return {
          id: out.attrs.id ?? '',
          name: outName,
          typeRef: outDef.baseType ?? outTypeRef,
          outputValues: resolvedOutputValues,
          outputValuesRaw: effectiveOvRaw,
          hasDefault: Boolean(defNode),
          defaultValue: defNode ? parseFeelLiteral(childText(defNode, 'text', rootNs)) : undefined,
        };
      });

    const rules = tbl.children
      .filter((c) => isDmn(c, 'rule'))
      .map((r) => {
        const inputEntries = r.children
          .filter((c) => isDmn(c, 'inputEntry'))
          .map((ie) => childText(ie, 'text', rootNs));
        const outputEntries = r.children
          .filter((c) => isDmn(c, 'outputEntry'))
          .map((oe) => parseFeelLiteral(childText(oe, 'text', rootNs)));
        const isCatchAll = inputEntries.length > 0 && inputEntries.every((e) => e === '-' || e === '');
        return {
          id: r.attrs.id ?? '',
          inputEntries,
          outputEntries,
          isCatchAll,
        };
      });

    decisions.set(decId, {
      id: tbl.attrs.id ?? decId,
      decisionId: decId,
      name: decName,
      varName,
      declaredNames,
      requiredDecisions,
      hitPolicy,
      aggregation,
      inputs,
      outputs,
      rules,
    });
  }

  if (decisions.size === 0) {
    throw new Error(`No <decisionTable> found in ${fileLabel}`);
  }
  return { decisions };
}

/**
 * Parse a DMN 1.5 XML string and return the first executable decision table (backwards-compatible).
 */
export function parseDmnDecisionTable(rawXml, fileLabel = '<memory.dmn>') {
  const model = parseDmnModel(rawXml, fileLabel);
  return model.decisions.values().next().value;
}

function readDmnFileSafe(filePath) {
  const resolved = path.resolve(filePath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Symlink rejected for DMN model: ${filePath}`);
  }
  if (fs.realpathSync(resolved) !== resolved) {
    throw new Error(`Symlinked ancestor directory rejected for DMN model: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`DMN model path is not a regular file: ${filePath}`);
  }
  if (stat.size > MAX_XML_BYTES) {
    throw new Error(`DMN file exceeds ${MAX_XML_BYTES} byte cap: ${filePath}`);
  }
  return fs.readFileSync(resolved, 'utf8');
}

/**
 * Safely load and parse a DMN XML DRD model from disk (rejects symlinks and oversized files).
 */
export function loadDmnModelFromFile(filePath) {
  return parseDmnModel(readDmnFileSafe(filePath), filePath);
}

/**
 * Safely load and parse a single DMN XML decision table from disk (rejects symlinks and oversized files).
 */
export function loadDmnTableFromFile(filePath) {
  return parseDmnDecisionTable(readDmnFileSafe(filePath), filePath);
}

export const FEEL_RESERVED_KEYWORD_RE =
  /\b(?:and|or|not|if|then|else|in|between|for|some|every|return|instance|true|false|null|function|external|of|satisfies)\b/;

export function isValidDmnInputExpression(expr, declaredNames = null) {
  const s = String(expr ?? '').trim();
  if (!s || !SIMPLE_INPUT_EXPR_RE.test(s)) return false;
  if (declaredNames && declaredNames.has(s)) return true;
  if (s.includes('.')) {
    const parts = s.split('.').map((p) => p.trim());
    if (parts.some((p) => !p)) return false;
    return parts.every((p) => (declaredNames && declaredNames.has(p)) || !FEEL_RESERVED_KEYWORD_RE.test(p));
  }
  return !FEEL_RESERVED_KEYWORD_RE.test(s);
}

function resolveInputValue(input, expr, declaredNames = null) {
  const s = String(expr ?? '').trim();
  if (!isValidDmnInputExpression(s, declaredNames)) {
    throw new Error(`Unsupported FEEL inputExpression '${expr ?? ''}'`);
  }
  if (Object.prototype.hasOwnProperty.call(input, s)) {
    return input[s];
  }
  if (s.includes('.')) {
    const parts = s.split('.').map((p) => p.trim());
    if (Object.prototype.hasOwnProperty.call(input, parts[0])) {
      let cur = input[parts[0]];
      for (let i = 1; i < parts.length; i += 1) {
        if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, parts[i])) {
          cur = cur[parts[i]];
        } else {
          return undefined;
        }
      }
      return cur;
    }
  }
  return undefined;
}

function isValidScalarInputValue(inp, value) {
  if (inp.typeRef === 'boolean') {
    if (typeof value !== 'boolean') return false;
  } else if (inp.typeRef === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value)) return false;
  } else if (inp.typeRef === 'string') {
    if (typeof value !== 'string') return false;
  } else if (value === undefined || value === null) {
    return false;
  }
  if (inp.allowedValuesExprs && inp.allowedValuesExprs.length > 0) {
    return inp.allowedValuesExprs.every((expr) => evalFeelUnaryTest(expr, value) === true);
  }
  if (inp.allowedValuesExpr) {
    return evalFeelUnaryTest(inp.allowedValuesExpr, value) === true;
  }
  if (inp.allowedValues && !inp.allowedValues.includes(value)) {
    return false;
  }
  return true;
}

function isValidInputValue(inp, value) {
  if (inp.isCollection) {
    if (!Array.isArray(value)) return false;
    return value.every((elem) => isValidScalarInputValue(inp, elem));
  }
  return isValidScalarInputValue(inp, value);
}

function buildRuleOutputObj(table, rule) {
  // OMG DMN 1.5 §8.3.2: single-output decision tables return the scalar value directly
  if (table.outputs.length === 1) {
    return rule.outputEntries[0];
  }
  const out = {};
  for (let i = 0; i < table.outputs.length; i += 1) {
    Object.defineProperty(out, table.outputs[i].name, {
      value: rule.outputEntries[i],
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

function buildRuleOutput(table, rule) {
  return { ruleId: rule.id, matched: true, output: buildRuleOutputObj(table, rule) };
}

function buildDefaultOutput(table) {
  const hasAnyDefault = table.outputs.some((col) => col.hasDefault);
  const buildDefaultScalarOrObj = () => {
    if (table.outputs.length === 1) {
      return table.outputs[0].hasDefault ? table.outputs[0].defaultValue : null;
    }
    const out = {};
    for (const col of table.outputs) {
      Object.defineProperty(out, col.name, {
        value: col.hasDefault ? col.defaultValue : null,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  };

  // OMG DMN 1.5 §8.3.2: if any output defines <defaultOutputEntry>, honor it even on multi-hit tables
  if (table.hitPolicy === 'RULE ORDER' || table.hitPolicy === 'OUTPUT ORDER') {
    return { ruleId: null, matched: false, output: hasAnyDefault ? [buildDefaultScalarOrObj()] : [] };
  }
  if (table.hitPolicy === 'COLLECT') {
    if (table.aggregation) {
      if (hasAnyDefault && table.outputs.length === 1) {
        const defVal = table.outputs[0].defaultValue;
        // OMG DMN 1.5 §8.3.2: non-negative integer defaultOutputEntry is returned directly on COUNT (e.g. 0); non-numeric counts as 1
        if (table.aggregation === 'COUNT') {
          if (typeof defVal === 'number') {
            if (!Number.isInteger(defVal) || defVal < 0) {
              throw new Error(`DMN_COLLECT_INVALID_COUNT_DEFAULT: COLLECT COUNT numeric defaultOutputEntry must be a non-negative integer in '${table.id}'`);
            }
            return { ruleId: null, matched: false, output: defVal };
          }
          return { ruleId: null, matched: false, output: 1 };
        }
        if (table.aggregation === 'SUM') {
          if (typeof defVal !== 'number' || !Number.isFinite(defVal)) {
            throw new Error(`DMN_COLLECT_NON_NUMERIC: COLLECT SUM defaultOutputEntry must be a finite number in '${table.id}'`);
          }
          return { ruleId: null, matched: false, output: defVal };
        }
        if (table.aggregation === 'MIN' || table.aggregation === 'MAX') {
          if (!((typeof defVal === 'number' && Number.isFinite(defVal)) || typeof defVal === 'string')) {
            throw new Error(`DMN_COLLECT_NON_NUMERIC: COLLECT ${table.aggregation} defaultOutputEntry must be a finite number or string in '${table.id}'`);
          }
          return { ruleId: null, matched: false, output: defVal };
        }
      }
      if (table.aggregation === 'COUNT') {
        return { ruleId: null, matched: false, output: 0 };
      }
      return { ruleId: null, matched: false, output: null };
    }
    return { ruleId: null, matched: false, output: hasAnyDefault ? [buildDefaultScalarOrObj()] : [] };
  }

  if (table.outputs.length === 1) {
    const col = table.outputs[0];
    return { ruleId: null, matched: false, output: col.hasDefault ? col.defaultValue : null };
  }
  // OMG DMN 1.5 §8.3.2: if no rule matches and NO output defines a defaultOutputEntry, return null
  if (!hasAnyDefault) {
    return { ruleId: null, matched: false, output: null };
  }
  return { ruleId: null, matched: false, output: buildDefaultScalarOrObj() };
}

function compareByPriority(table, a, b) {
  for (let i = 0; i < table.outputs.length; i += 1) {
    const ovRaw = table.outputs[i].outputValuesRaw;
    const ov = table.outputs[i].outputValues;
    if (!ovRaw && !ov) continue;
    const valA = a.outputEntries[i];
    const valB = b.outputEntries[i];
    const ra = ovRaw
      ? ovRaw.findIndex((expr) => evalFeelUnaryTest(expr, valA) === true)
      : ov.findIndex((v) => feelDeepEqual(v, valA));
    const rb = ovRaw
      ? ovRaw.findIndex((expr) => evalFeelUnaryTest(expr, valB) === true)
      : ov.findIndex((v) => feelDeepEqual(v, valB));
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

  if (table.hitPolicy === 'COLLECT' && table.aggregation && table.outputs.length !== 1) {
    throw new Error(
      `DMN_COLLECT_MULTI_OUTPUT: COLLECT with aggregation '${table.aggregation}' is forbidden on multi-output table '${table.id}' (${table.outputs.length} outputs)`,
    );
  }
  if (
    (table.hitPolicy === 'PRIORITY' || table.hitPolicy === 'OUTPUT ORDER') &&
    !table.outputs.some((o) => o.outputValues && o.outputValues.length > 0)
  ) {
    throw new Error(
      `DMN_PRIORITY_MISSING_OUTPUT_VALUES: ${table.hitPolicy} table '${table.id}' requires <outputValues> to define priority ordering`,
    );
  }

  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return buildDefaultOutput(table);
  }

  // Validate all inputExpressions up-front so unsupported expressions never fail silently
  const resolvedInputs = table.inputs.map((inp) => resolveInputValue(input, inp.name, table.declaredNames));

  if (enforceCompleteDomain) {
    for (let i = 0; i < table.inputs.length; i += 1) {
      if (!isValidInputValue(table.inputs[i], resolvedInputs[i])) {
        return buildDefaultOutput(table);
      }
    }
  }

  const matchedRules = [];
  for (const rule of table.rules) {
    if (rule.inputEntries.length !== table.inputs.length) {
      throw new Error(
        `DMN_RULE_ARITY_MISMATCH: rule '${rule.id}' has ${rule.inputEntries.length} inputEntries, expected ${table.inputs.length}`,
      );
    }
    if (rule.outputEntries.length !== table.outputs.length) {
      throw new Error(
        `DMN_RULE_ARITY_MISMATCH: rule '${rule.id}' has ${rule.outputEntries.length} outputEntries, expected ${table.outputs.length}`,
      );
    }
    let allMatch = true;
    for (let i = 0; i < table.inputs.length; i += 1) {
      const expr = rule.inputEntries[i];
      const val = resolvedInputs[i];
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
      // OMG DMN 1.5 §8.2.11 Table 36: COLLECT COUNT (C#) counts distinct output values.
      const distinctVals = [];
      for (const r of matchedRules) {
        const val = r.outputEntries[0];
        if (!distinctVals.some((existing) => feelDeepEqual(existing, val))) {
          distinctVals.push(val);
        }
      }
      return {
        ruleId: matchedRules.map((r) => r.id),
        matched: true,
        output: distinctVals.length,
      };
    }
    const vals = matchedRules.map((r) => r.outputEntries[0]);
    if (table.aggregation === 'SUM') {
      if (vals.some((v) => typeof v !== 'number' || !Number.isFinite(v))) {
        throw new Error(`DMN_COLLECT_NON_NUMERIC: COLLECT SUM requires finite numeric outputs in '${table.id}'`);
      }
      return { ruleId: matchedRules.map((r) => r.id), matched: true, output: vals.reduce((acc, v) => acc + v, 0) };
    }
    if (table.aggregation === 'MIN' || table.aggregation === 'MAX') {
      // OMG FEEL 1.5 §10.3.4.4: min() and max() are defined on totally ordered types (finite numbers or strings)
      const allNum = vals.every((v) => typeof v === 'number' && Number.isFinite(v));
      const allStr = vals.every((v) => typeof v === 'string');
      if (!allNum && !allStr) {
        throw new Error(`DMN_COLLECT_NON_NUMERIC: COLLECT ${table.aggregation} requires homogeneous finite numeric or string outputs in '${table.id}'`);
      }
      if (allNum) {
        return {
          ruleId: matchedRules.map((r) => r.id),
          matched: true,
          output: table.aggregation === 'MIN' ? Math.min(...vals) : Math.max(...vals),
        };
      }
      const best = vals.reduce((acc, v) =>
        table.aggregation === 'MIN' ? (v < acc ? v : acc) : (v > acc ? v : acc),
      );
      return { ruleId: matchedRules.map((r) => r.id), matched: true, output: best };
    }
    throw new Error(`Unsupported COLLECT aggregation '${table.aggregation}' in '${table.id}'`);
  }

  throw new Error(`Unsupported DMN hitPolicy '${table.hitPolicy}' in '${table.id}'`);
}

/**
 * Evaluate a DMN 1.5 DRD decision by ID, recursively resolving <requiredDecision> dependencies
 * with cycle detection and binding upstream outputs under their variable/decision names.
 */
export function evaluateDmnDecision(model, decisionId, inputContext, options = {}, visited = new Set(), memo = new Map()) {
  if (memo.has(decisionId)) {
    return memo.get(decisionId);
  }
  const dec = model?.decisions?.get(decisionId);
  if (!dec) {
    throw new Error(`Unknown DMN decision '${decisionId}'`);
  }
  if (visited.has(decisionId)) {
    throw new Error(`DMN_DRD_CYCLE: cyclic requiredDecision detected at '${decisionId}'`);
  }
  visited.add(decisionId);

  const baseCtx = Object.assign(Object.create(null), inputContext && typeof inputContext === 'object' ? inputContext : {});
  const ctx = Object.assign(Object.create(null), baseCtx);
  for (const reqId of dec.requiredDecisions) {
    const depDec = model.decisions.get(reqId);
    const depRes = evaluateDmnDecision(model, reqId, baseCtx, options, new Set(visited), memo);
    if (depDec) {
      ctx[depDec.varName] = depRes.output;
      if (depDec.name && depDec.name !== depDec.varName && !Object.prototype.hasOwnProperty.call(baseCtx, depDec.name)) {
        ctx[depDec.name] = depRes.output;
      }
    }
  }

  const res = evaluateDmnTable(dec, ctx, options);
  memo.set(decisionId, res);
  return res;
}

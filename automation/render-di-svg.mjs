#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Deterministic 0-deps SVG Renderer for OMG BPMN 2.0.2 (<bpmndi:BPMNDiagram>)
// and OMG DMN 1.5 (<dmndi:DMNDI>) using the accessible Okabe-Ito palette.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseXmlStrict } from './dmn-evaluator.mjs';
import { XML_NCNAME_RE, XSD_DOUBLE_RE, resolveXmlQName, validateIdRef } from './xml-ast.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAX_XML_BYTES = 1_048_576;
const MAX_SVG_BYTES = 8 * 1024 * 1024; // 8 MiB output cap against reference amplification DoS (CWE-400/776)
const MAX_SVG_LABEL_CHARS = 240;

function resolveDiQName(node, rawRef, expectedTargetNs, modelNs, attrName = 'bpmnElement', { allowModelNsForUnprefixed = null } = {}) {
  const res = resolveXmlQName(node, rawRef, { expectedTargetNs, allowModelNsForUnprefixed });
  if (!res.ok) {
    if (res.reason === 'wrong_namespace' || res.reason === 'wrong_default_namespace') {
      throw new Error(`QName '${rawRef ?? ''}' in ${attrName} on <${node.name}> resolves to foreign namespace '${res.uri}'`);
    }
    throw new Error(`Invalid ${attrName} '${rawRef ?? ''}' on <${node.name}> (${res.reason})`);
  }
  if (!expectedTargetNs && res.prefix && res.uri !== modelNs) {
    throw new Error(`QName '${rawRef}' in ${attrName} resolves to foreign namespace '${res.uri}'`);
  }
  return res.local;
}

function truncateLabel(str, maxLen = MAX_SVG_LABEL_CHARS) {
  const s = String(str ?? '');
  if (s.length <= maxLen) return s;
  return `${s.slice(0, Math.max(1, maxLen - 1))}…`;
}

function createSvgBuffer(label) {
  const parts = [];
  let bytes = 0;
  return {
    push(line) {
      bytes += Buffer.byteLength(line, 'utf8') + 1;
      if (bytes > MAX_SVG_BYTES) {
        throw new Error(`${label} SVG output exceeds ${MAX_SVG_BYTES} byte cap`);
      }
      parts.push(line);
    },
    toString() {
      return `${parts.join('\n')}\n`;
    },
  };
}

export const OKABE_ITO = Object.freeze({
  blue: '#0072B2',
  skyBlue: '#56B4E9',
  bluishGreen: '#009E73',
  orange: '#E69F00',
  vermilion: '#D55E00',
  reddishPurple: '#CC79A7',
  yellow: '#F0E442',
  ink: '#0F172A',
  mutedInk: '#334155',
  border: '#475569',
  canvasBg: '#FFFFFF',
  poolBg: '#F8FAFC',
  laneBg: '#FFFFFF',
  subProcessBg: '#F1F5F9',
  blueFill: '#EBF5FB',
  skyFill: '#F0F9FF',
  greenFill: '#ECFDF5',
  orangeFill: '#FFFBEB',
  vermilionFill: '#FFF5F0',
});

function escapeXml(str) {
  return String(str ?? '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]/g, '')
    .replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function guardXmlInput(rawXml, label = 'XML') {
  if (typeof rawXml !== 'string') {
    throw new TypeError(`${label} must be a string`);
  }
  if (Buffer.byteLength(rawXml, 'utf8') > MAX_XML_BYTES) {
    throw new Error(`${label} exceeds ${MAX_XML_BYTES} byte cap`);
  }
  return parseXmlStrict(rawXml, label);
}

function walkAst(node, visitor) {
  if (!node) return;
  visitor(node);
  for (const ch of node.children ?? []) {
    walkAst(ch, visitor);
  }
}

function findDirectChild(node, localName, expectedNs = null) {
  return (
    (node?.children ?? []).find(
      (c) => c.localName === localName && (!expectedNs || c.namespaceUri === expectedNs),
    ) ?? null
  );
}

function wrapLines(text, maxCharsPerLine, maxLines = 4) {
  const cleaned = truncateLabel(String(text ?? '').replace(/\s+/g, ' ').trim(), MAX_SVG_LABEL_CHARS);
  if (!cleaned) return [];
  const words = cleaned.split(' ');
  const lines = [];
  let current = '';
  for (const word of words) {
    const safeWord = word.length > maxCharsPerLine * 2 ? truncateLabel(word, maxCharsPerLine * 2) : word;
    const candidate = current ? `${current} ${safeWord}` : safeWord;
    if (candidate.length <= maxCharsPerLine || !current) {
      current = candidate;
    } else {
      lines.push(current);
      current = safeWord;
    }
  }
  if (current) lines.push(current);
  if (lines.length > maxLines) {
    const trimmed = lines.slice(0, maxLines);
    const last = trimmed[maxLines - 1];
    trimmed[maxLines - 1] = last.length > 3 ? `${last.slice(0, Math.max(1, maxCharsPerLine - 1))}…` : last;
    return trimmed;
  }
  return lines;
}

function maxCharsForBounds(bounds, fontSize, fallbackChars) {
  if (!bounds || !Number.isFinite(bounds.width) || bounds.width <= 0) return fallbackChars;
  return Math.max(8, Math.floor((bounds.width - 4) / (fontSize * 0.58)));
}

function renderEventIcon(node, cx, cy, stroke, isThrowing) {
  const fill = isThrowing ? stroke : 'none';
  const hasDef = (defName) =>
    (node?.children ?? []).some((c) => c.localName === defName && c.namespaceUri === BPMN_NS);
  if (hasDef('messageEventDefinition')) {
    const flapStroke = isThrowing ? OKABE_ITO.canvasBg : stroke;
    return [
      `<g data-icon="message">`,
      `<rect x="${cx - 7}" y="${cy - 5}" width="14" height="10" rx="1" fill="${fill}" stroke="${stroke}" stroke-width="1.3"/>`,
      `<path d="M ${cx - 7} ${cy - 5} L ${cx} ${cy + 1} L ${cx + 7} ${cy - 5}" fill="none" stroke="${flapStroke}" stroke-width="1.3"/>`,
      `</g>`,
    ].join('');
  }
  if (hasDef('timerEventDefinition')) {
    return [
      `<g data-icon="timer">`,
      `<circle cx="${cx}" cy="${cy}" r="7.5" fill="none" stroke="${stroke}" stroke-width="1.3"/>`,
      `<path d="M ${cx} ${cy - 5} L ${cx} ${cy} L ${cx + 4} ${cy + 2}" fill="none" stroke="${stroke}" stroke-width="1.4" stroke-linecap="round"/>`,
      `</g>`,
    ].join('');
  }
  if (hasDef('errorEventDefinition')) {
    const d = `M ${cx - 6} ${cy + 5} L ${cx - 2} ${cy - 5} L ${cx + 2} ${cy + 1} L ${cx + 6} ${cy - 5} L ${cx + 2} ${cy + 5} L ${cx - 2} ${cy - 1} Z`;
    return `<path data-icon="error" d="${d}" fill="${fill}" stroke="${stroke}" stroke-width="1.2" stroke-linejoin="round"/>`;
  }
  if (hasDef('escalationEventDefinition')) {
    const d = `M ${cx} ${cy - 7} L ${cx + 6} ${cy + 5} L ${cx} ${cy + 1.5} L ${cx - 6} ${cy + 5} Z`;
    return `<path data-icon="escalation" d="${d}" fill="${fill}" stroke="${stroke}" stroke-width="1.3" stroke-linejoin="round"/>`;
  }
  if (hasDef('compensateEventDefinition')) {
    const d = `M ${cx - 7} ${cy} L ${cx - 1} ${cy - 5} L ${cx - 1} ${cy + 5} Z M ${cx} ${cy} L ${cx + 6} ${cy - 5} L ${cx + 6} ${cy + 5} Z`;
    return `<path data-icon="compensate" d="${d}" fill="${fill}" stroke="${stroke}" stroke-width="1.2" stroke-linejoin="round"/>`;
  }
  return '';
}

function renderDefaultFlowSlash(waypoints, stroke) {
  if (!waypoints || waypoints.length < 2) return '';
  const p0 = waypoints[0];
  const p1 = waypoints[1];
  const dx = p1.x - p0.x;
  const dy = p1.y - p0.y;
  const len = Math.hypot(dx, dy);
  if (len < 12) return '';
  const ux = dx / len;
  const uy = dy / len;
  const dist = Math.min(12, len * 0.35);
  const mx = p0.x + ux * dist;
  const my = p0.y + uy * dist;
  // Diagonal slash (~45 deg) across the flow direction
  const sx = (-uy + ux) * 4.5;
  const sy = (ux + uy) * 4.5;
  return `<line data-icon="default-flow" x1="${(mx - sx).toFixed(1)}" y1="${(my - sy).toFixed(1)}" x2="${(mx + sx).toFixed(1)}" y2="${(my + sy).toFixed(1)}" stroke="${stroke}" stroke-width="1.8" stroke-linecap="round"/>`;
}

function renderCenteredText(lines, cx, cy, fontSize = 11, fill = OKABE_ITO.ink, fontWeight = '500', vAlign = 'middle') {
  if (lines.length === 0) return '';
  const lineHeight = fontSize * 1.25;
  let startY;
  if (vAlign === 'bottom') {
    startY = cy - (lines.length - 1) * lineHeight;
  } else if (vAlign === 'top') {
    startY = cy + fontSize * 0.85;
  } else {
    startY = cy - ((lines.length - 1) * lineHeight) / 2 + fontSize * 0.35;
  }
  const tspans = lines
    .map((line, idx) => `<tspan x="${cx}" y="${(startY + idx * lineHeight).toFixed(1)}">${escapeXml(line)}</tspan>`)
    .join('');
  return `<text text-anchor="middle" font-family="Inter, system-ui, -apple-system, sans-serif" font-size="${fontSize}" font-weight="${fontWeight}" fill="${fill}">${tspans}</text>`;
}

const MAX_SVG_COORD = 1e7;
const MAX_SVG_CANVAS_SPAN = 32768;
const BPMN_NS = 'http://www.omg.org/spec/BPMN/20100524/MODEL';
const BPMNDI_NS = 'http://www.omg.org/spec/BPMN/20100524/DI';
const DMN15_NS = 'https://www.omg.org/spec/DMN/20230324/MODEL/';
const DMNDI_NS = 'https://www.omg.org/spec/DMN/20230324/DMNDI/';
const BPMN_DC_NS = 'http://www.omg.org/spec/DD/20100524/DC';
const BPMN_DI_NS = 'http://www.omg.org/spec/DD/20100524/DI';
const DMN_DC_NS = 'https://www.omg.org/spec/DMN/20180521/DC/';
const DMN_DI_NS = 'https://www.omg.org/spec/DMN/20180521/DI/';

function parseRequiredCoord(raw, fieldName) {
  const s = String(raw ?? '').trim();
  if (raw === undefined || raw === null || s === '') {
    throw new Error(`Missing required numeric coordinate '${fieldName}'`);
  }
  if (!XSD_DOUBLE_RE.test(s)) {
    throw new Error(`Invalid non-finite or non-XSD numeric coordinate '${fieldName}': '${s}'`);
  }
  const v = Number(s);
  if (!Number.isFinite(v) || Math.abs(v) > MAX_SVG_COORD) {
    throw new Error(`Invalid non-finite or out-of-range numeric coordinate '${fieldName}'`);
  }
  return v;
}

function parseBoundsFromAst(node, expectedDcNs = null) {
  const bNode = (node?.children ?? []).find(
    (ch) => ch.localName === 'Bounds' && (!expectedDcNs || ch.namespaceUri === expectedDcNs),
  );
  if (!bNode) return null;
  const a = bNode.attrs ?? {};
  const x = parseRequiredCoord(a.x, 'dc:Bounds/@x');
  const y = parseRequiredCoord(a.y, 'dc:Bounds/@y');
  const width = parseRequiredCoord(a.width, 'dc:Bounds/@width');
  const height = parseRequiredCoord(a.height, 'dc:Bounds/@height');
  if (width <= 0 || height <= 0) {
    throw new Error('Invalid non-positive width/height in dc:Bounds');
  }
  return { x, y, width, height };
}

function parseWaypointsFromAst(node, expectedDiNs = null) {
  const pts = [];
  for (const ch of node?.children ?? []) {
    if (ch.localName !== 'waypoint') continue;
    if (expectedDiNs && ch.namespaceUri !== expectedDiNs) continue;
    const a = ch.attrs ?? {};
    const x = parseRequiredCoord(a.x, 'di:waypoint/@x');
    const y = parseRequiredCoord(a.y, 'di:waypoint/@y');
    pts.push({ x, y });
  }
  return pts;
}

/**
 * Render an OMG BPMN 2.0.2 XML model with <bpmndi:BPMNDiagram> to deterministic SVG.
 */
export function renderBpmnToSvg(rawXml) {
  const astRoot = guardXmlInput(rawXml, 'BPMN XML');
  if (astRoot.localName !== 'definitions' || astRoot.namespaceUri !== BPMN_NS) {
    throw new Error(
      `BPMN XML root must be <definitions> in '${BPMN_NS}', got <${astRoot.name}> (ns='${astRoot.namespaceUri ?? ''}')`,
    );
  }
  const targetNs = astRoot.attrs?.targetNamespace ?? '';

  // Index semantic BPMN elements by id via strict XML AST (safe for nested subProcesses & CDATA)
  const elements = new Map();
  const shapeTags = new Set([
    'collaboration',
    'participant',
    'lane',
    'subProcess',
    'startEvent',
    'endEvent',
    'intermediateCatchEvent',
    'intermediateThrowEvent',
    'boundaryEvent',
    'exclusiveGateway',
    'eventBasedGateway',
    'parallelGateway',
    'inclusiveGateway',
    'complexGateway',
    'sendTask',
    'receiveTask',
    'serviceTask',
    'userTask',
    'scriptTask',
    'manualTask',
    'businessRuleTask',
    'callActivity',
    'task',
    'transaction',
    'textAnnotation',
    'dataObjectReference',
    'dataStoreReference',
  ]);
  const edgeTags = new Set([
    'dataInputAssociation',
    'dataOutputAssociation',
    'sequenceFlow',
    'messageFlow',
    'association',
  ]);
  const semanticTags = new Set([...shapeTags, ...edgeTags]);

  const defaultFlowIds = new Set();
  const shapes = [];
  const edges = [];
  const seenIds = new Set();
  const seenShapeRefs = new Set();
  const seenEdgeRefs = new Set();

  const walkSemantic = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.namespaceUri === BPMN_NS && node.localName === 'extensionElements') return;
    if (node.attrs?.id) {
      if (!XML_NCNAME_RE.test(node.attrs.id)) {
        throw new Error(`Invalid XML NCName id '${node.attrs.id}' in BPMN model`);
      }
      if (seenIds.has(node.attrs.id)) {
        throw new Error(`Duplicate XML id '${node.attrs.id}' in BPMN model`);
      }
      seenIds.add(node.attrs.id);
    }
    if (node.namespaceUri === BPMN_NS && semanticTags.has(node.localName)) {
      if (node.attrs?.id) {
        elements.set(node.attrs.id, { tag: node.localName, attrs: node.attrs, node });
      }
      if (node.attrs?.default) {
        const defRef = validateIdRef(node.attrs.default);
        if (!defRef.ok) {
          throw new Error(`Invalid xsd:IDREF '${node.attrs.default}' in default on <${node.name}> (${defRef.reason})`);
        }
        defaultFlowIds.add(defRef.local);
      }
    }
    for (const ch of node.children ?? []) {
      walkSemantic(ch);
    }
  };
  walkSemantic(astRoot);

  for (const diag of astRoot.children ?? []) {
    if (diag.namespaceUri !== BPMNDI_NS || diag.localName !== 'BPMNDiagram') continue;
    for (const plane of diag.children ?? []) {
      if (plane.namespaceUri !== BPMNDI_NS || plane.localName !== 'BPMNPlane') continue;
      for (const node of plane.children ?? []) {
        if (node.namespaceUri === BPMNDI_NS && node.localName === 'BPMNShape') {
          const bounds = parseBoundsFromAst(node, BPMN_DC_NS);
          if (!bounds) continue;
          const ref = resolveDiQName(node, node.attrs?.bpmnElement ?? '', targetNs, BPMN_NS, 'bpmnElement');
          if (seenShapeRefs.has(ref)) {
            throw new Error(`Duplicate <bpmndi:BPMNShape> for bpmnElement '${ref}'`);
          }
          seenShapeRefs.add(ref);
          const labelNode = (node.children ?? []).find(
            (c) => c.localName === 'BPMNLabel' && c.namespaceUri === BPMNDI_NS,
          );
          const labelBounds = labelNode ? parseBoundsFromAst(labelNode, BPMN_DC_NS) : null;
          shapes.push({
            id: node.attrs?.id ?? '',
            ref,
            isHorizontal: node.attrs?.isHorizontal === 'true',
            isExpanded: node.attrs?.isExpanded === 'false' ? false : true,
            isMarkerVisible: node.attrs?.isMarkerVisible === 'false' ? false : true,
            bounds,
            labelBounds,
          });
        } else if (node.namespaceUri === BPMNDI_NS && node.localName === 'BPMNEdge') {
          const waypoints = parseWaypointsFromAst(node, BPMN_DI_NS);
          if (waypoints.length < 2) continue;
          const ref = resolveDiQName(node, node.attrs?.bpmnElement ?? '', targetNs, BPMN_NS, 'bpmnElement');
          if (seenEdgeRefs.has(ref)) {
            throw new Error(`Duplicate <bpmndi:BPMNEdge> for bpmnElement '${ref}'`);
          }
          seenEdgeRefs.add(ref);
          const labelNode = (node.children ?? []).find(
            (c) => c.localName === 'BPMNLabel' && c.namespaceUri === BPMNDI_NS,
          );
          const labelBounds = labelNode ? parseBoundsFromAst(labelNode, BPMN_DC_NS) : null;
          edges.push({
            id: node.attrs?.id ?? '',
            ref,
            waypoints,
            labelBounds,
          });
        }
      }
    }
  }

  if (shapes.length === 0) {
    throw new Error('BPMN XML contains no <bpmndi:BPMNShape> elements');
  }
  for (const s of shapes) {
    const el = elements.get(s.ref);
    if (!el) {
      throw new Error(`Orphan <bpmndi:BPMNShape> references unknown semantic element '${s.ref}'`);
    }
    if (!shapeTags.has(el.tag)) {
      throw new Error(`<bpmndi:BPMNShape> cannot reference edge element '${s.ref}' (<${el.tag}>)`);
    }
  }
  for (const e of edges) {
    const el = elements.get(e.ref);
    if (!el) {
      throw new Error(`Orphan <bpmndi:BPMNEdge> references unknown semantic element '${e.ref}'`);
    }
    if (!edgeTags.has(el.tag)) {
      throw new Error(`<bpmndi:BPMNEdge> cannot reference shape element '${e.ref}' (<${el.tag}>)`);
    }
  }

  // Compute tight viewBox with margin
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  const expand = (x, y, w = 0, h = 0) => {
    if (x < minX) minX = x;
    if (y < minY) minY = y;
    if (x + w > maxX) maxX = x + w;
    if (y + h > maxY) maxY = y + h;
  };
  for (const s of shapes) {
    expand(s.bounds.x, s.bounds.y, s.bounds.width, s.bounds.height);
    if (s.labelBounds) expand(s.labelBounds.x, s.labelBounds.y, s.labelBounds.width, s.labelBounds.height);
  }
  for (const e of edges) {
    for (const p of e.waypoints) expand(p.x, p.y);
    if (e.labelBounds) expand(e.labelBounds.x, e.labelBounds.y, e.labelBounds.width, e.labelBounds.height);
  }

  const pad = 28;
  const vx = Math.floor(minX - pad);
  const vy = Math.floor(minY - pad);
  const vw = Math.ceil(maxX - minX + pad * 2);
  const vh = Math.ceil(maxY - minY + pad * 2);
  if (vw > MAX_SVG_CANVAS_SPAN || vh > MAX_SVG_CANVAS_SPAN) {
    throw new Error(`BPMN SVG canvas span (${vw}x${vh}) exceeds ${MAX_SVG_CANVAS_SPAN}px cap`);
  }

  const titleEl = [...elements.values()].find((e) => e.tag === 'collaboration');
  const titleText = truncateLabel(titleEl?.attrs.name ?? 'OMG BPMN 2.0.2 Diagram');

  const parts = createSvgBuffer('BPMN');
  parts.push(`<?xml version="1.0" encoding="UTF-8"?>`);
  parts.push(`<!-- SPDX-License-Identifier: MIT -->`);
  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${vx} ${vy} ${vw} ${vh}" width="${vw}" height="${vh}" role="img" aria-label="${escapeXml(titleText)}">`,
  );
  parts.push(`  <title>${escapeXml(titleText)}</title>`);
  parts.push(`  <defs>`);
  parts.push(`    <marker id="arrow-seq" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
  parts.push(`      <path d="M 0 1 L 10 5 L 0 9 z" fill="${OKABE_ITO.ink}"/>`);
  parts.push(`    </marker>`);
  parts.push(`    <marker id="arrow-msg" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
  parts.push(`      <path d="M 0 1 L 10 5 L 0 9 z" fill="${OKABE_ITO.canvasBg}" stroke="${OKABE_ITO.blue}" stroke-width="1.5"/>`);
  parts.push(`    </marker>`);
  parts.push(`    <marker id="msg-start" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="7" markerHeight="7" orient="auto">`);
  parts.push(`      <circle cx="5" cy="5" r="3.5" fill="${OKABE_ITO.canvasBg}" stroke="${OKABE_ITO.blue}" stroke-width="1.5"/>`);
  parts.push(`    </marker>`);
  parts.push(`    <marker id="arrow-assoc" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
  parts.push(`      <path d="M 1 1 L 9 5 L 1 9" fill="none" stroke="${OKABE_ITO.vermilion}" stroke-width="1.5"/>`);
  parts.push(`    </marker>`);
  parts.push(`    <marker id="arrow-data-assoc" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
  parts.push(`      <path d="M 1 1 L 9 5 L 1 9" fill="none" stroke="${OKABE_ITO.blue}" stroke-width="1.5"/>`);
  parts.push(`    </marker>`);
  parts.push(`  </defs>`);
  parts.push(`  <rect x="${vx}" y="${vy}" width="${vw}" height="${vh}" fill="${OKABE_ITO.canvasBg}"/>`);

  // Render shapes in document z-order (pools -> lanes -> subprocesses -> tasks/gateways/events)
  for (const s of shapes) {
    const el = elements.get(s.ref);
    const { x, y, width: w, height: h } = s.bounds;
    const name = el.attrs.name ?? '';

    if (el.tag === 'participant') {
      const isBlackBox = !el.attrs.processRef;
      const fill = isBlackBox ? OKABE_ITO.skyFill : OKABE_ITO.poolBg;
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="participant">`);
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="4" fill="${fill}" stroke="${OKABE_ITO.blue}" stroke-width="2"/>`);
      if (isBlackBox) {
        parts.push(`    ${renderCenteredText(wrapLines(name, 54, 2), x + w / 2, y + h / 2, 13, OKABE_ITO.ink, '600')}`);
      } else {
        parts.push(`    <rect x="${x}" y="${y}" width="30" height="${h}" fill="${OKABE_ITO.blue}" opacity="0.14"/>`);
        parts.push(`    <line x1="${x + 30}" y1="${y}" x2="${x + 30}" y2="${y + h}" stroke="${OKABE_ITO.blue}" stroke-width="1.5"/>`);
        const cx = x + 15;
        const cy = y + h / 2;
        parts.push(
          `    <text x="${cx}" y="${cy}" transform="rotate(-90 ${cx} ${cy})" text-anchor="middle" dominant-baseline="central" font-family="Inter, system-ui, -apple-system, sans-serif" font-size="12" font-weight="700" fill="${OKABE_ITO.ink}">${escapeXml(truncateLabel(name))}</text>`,
        );
      }
      parts.push(`  </g>`);
    } else if (el.tag === 'lane') {
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="lane">`);
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${OKABE_ITO.laneBg}" fill-opacity="0.7" stroke="${OKABE_ITO.border}" stroke-width="1" stroke-dasharray="4 2"/>`);
      parts.push(`    <text x="${x + 12}" y="${y + 18}" font-family="Inter, system-ui, -apple-system, sans-serif" font-size="11" font-weight="600" fill="${OKABE_ITO.mutedInk}">${escapeXml(truncateLabel(name))}</text>`);
      parts.push(`  </g>`);
    } else if (el.tag === 'subProcess') {
      const isEventSub = el.attrs.triggeredByEvent === 'true';
      const subDash = isEventSub ? ' stroke-dasharray="6 3"' : '';
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="subProcess">`);
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="10" fill="${OKABE_ITO.subProcessBg}" stroke="${OKABE_ITO.blue}" stroke-width="1.8"${subDash}/>`);
      parts.push(`    <text x="${x + 14}" y="${y + 20}" font-family="Inter, system-ui, -apple-system, sans-serif" font-size="11.5" font-weight="700" fill="${OKABE_ITO.blue}">${escapeXml(truncateLabel(name))}</text>`);
      if (s.isExpanded === false) {
        const mx = x + w / 2;
        const my = y + h - 12;
        parts.push(`    <rect data-icon="collapsed" x="${mx - 7}" y="${my - 7}" width="14" height="14" fill="none" stroke="${OKABE_ITO.blue}" stroke-width="1.4"/>`);
        parts.push(`    <path d="M ${mx} ${my - 4} L ${mx} ${my + 4} M ${mx - 4} ${my} L ${mx + 4} ${my}" stroke="${OKABE_ITO.blue}" stroke-width="1.4"/>`);
      }
      parts.push(`  </g>`);
    } else if (el.tag.endsWith('Gateway')) {
      const cx = x + w / 2;
      const cy = y + h / 2;
      const pts = `${cx},${y} ${x + w},${cy} ${cx},${y + h} ${x},${cy}`;
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="${escapeXml(el.tag)}">`);
      parts.push(`    <polygon points="${pts}" fill="${OKABE_ITO.orangeFill}" stroke="${OKABE_ITO.orange}" stroke-width="2"/>`);
      if (el.tag === 'exclusiveGateway' && s.isMarkerVisible !== false) {
        parts.push(`    <path data-icon="exclusive" d="M ${cx - 8} ${cy - 8} L ${cx + 8} ${cy + 8} M ${cx + 8} ${cy - 8} L ${cx - 8} ${cy + 8}" stroke="${OKABE_ITO.ink}" stroke-width="2.2" stroke-linecap="round"/>`);
      } else if (el.tag === 'parallelGateway') {
        parts.push(`    <path data-icon="parallel" d="M ${cx} ${cy - 9} L ${cx} ${cy + 9} M ${cx - 9} ${cy} L ${cx + 9} ${cy}" stroke="${OKABE_ITO.ink}" stroke-width="2.4" stroke-linecap="round"/>`);
      } else if (el.tag === 'inclusiveGateway') {
        parts.push(`    <circle data-icon="inclusive" cx="${cx}" cy="${cy}" r="9" fill="none" stroke="${OKABE_ITO.ink}" stroke-width="2.4"/>`);
      } else if (el.tag === 'complexGateway') {
        parts.push(`    <path data-icon="complex" d="M ${cx} ${cy - 9} L ${cx} ${cy + 9} M ${cx - 9} ${cy} L ${cx + 9} ${cy} M ${cx - 6.5} ${cy - 6.5} L ${cx + 6.5} ${cy + 6.5} M ${cx + 6.5} ${cy - 6.5} L ${cx - 6.5} ${cy + 6.5}" stroke="${OKABE_ITO.ink}" stroke-width="2" stroke-linecap="round"/>`);
      } else if (el.tag === 'eventBasedGateway') {
        const pent = [
          [0, -6],
          [5.7, -1.9],
          [3.5, 4.9],
          [-3.5, 4.9],
          [-5.7, -1.9],
        ]
          .map(([px, py]) => `${(cx + px).toFixed(1)},${(cy + py).toFixed(1)}`)
          .join(' ');
        parts.push(`    <g data-icon="eventBased">`);
        parts.push(`      <circle cx="${cx}" cy="${cy}" r="11" fill="none" stroke="${OKABE_ITO.ink}" stroke-width="1.5"/>`);
        parts.push(`      <circle cx="${cx}" cy="${cy}" r="8.5" fill="none" stroke="${OKABE_ITO.ink}" stroke-width="1.2"/>`);
        parts.push(`      <polygon points="${pent}" fill="none" stroke="${OKABE_ITO.ink}" stroke-width="1.2"/>`);
        parts.push(`    </g>`);
      }
      if (name) {
        const lx = s.labelBounds ? s.labelBounds.x + s.labelBounds.width / 2 : cx;
        const ly = s.labelBounds ? s.labelBounds.y + s.labelBounds.height / 2 : y + h + 16;
        const maxChars = maxCharsForBounds(s.labelBounds, 10, 20);
        parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 3), lx, ly, 10, OKABE_ITO.ink, '500')}`);
      }
      parts.push(`  </g>`);
    } else if (el.tag.endsWith('Event')) {
      const cx = x + w / 2;
      const cy = y + h / 2;
      const r = Math.min(w, h) / 2;
      let stroke = OKABE_ITO.bluishGreen;
      let fill = OKABE_ITO.greenFill;
      let strokeWidth = 2;
      let dash = '';
      let doubleRing = false;
      const isThrowing = el.tag === 'endEvent' || el.tag === 'intermediateThrowEvent';

      if (el.tag === 'endEvent') {
        stroke = OKABE_ITO.vermilion;
        fill = OKABE_ITO.vermilionFill;
        strokeWidth = 3.2;
      } else if (el.tag === 'intermediateCatchEvent' || el.tag === 'intermediateThrowEvent') {
        stroke = OKABE_ITO.orange;
        fill = OKABE_ITO.orangeFill;
        doubleRing = true;
      } else if (el.tag === 'boundaryEvent') {
        const isNonInterrupting = el.attrs.cancelActivity === 'false';
        stroke = isNonInterrupting ? OKABE_ITO.orange : OKABE_ITO.vermilion;
        fill = isNonInterrupting ? OKABE_ITO.orangeFill : OKABE_ITO.vermilionFill;
        dash = isNonInterrupting ? ' stroke-dasharray="4 2"' : '';
        doubleRing = true;
      }

      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="${escapeXml(el.tag)}">`);
      parts.push(`    <circle cx="${cx}" cy="${cy}" r="${r}" fill="${fill}" stroke="${stroke}" stroke-width="${strokeWidth}"${dash}/>`);
      if (doubleRing) {
        parts.push(`    <circle cx="${cx}" cy="${cy}" r="${Math.max(4, r - 3.5)}" fill="none" stroke="${stroke}" stroke-width="1.3"${dash}/>`);
      }
      const iconSvg = renderEventIcon(el.node, cx, cy, stroke, isThrowing);
      if (iconSvg) {
        parts.push(`    ${iconSvg}`);
      }
      if (name) {
        const lx = s.labelBounds ? s.labelBounds.x + s.labelBounds.width / 2 : cx;
        const ly = s.labelBounds ? s.labelBounds.y + s.labelBounds.height / 2 : y + h + 15;
        const maxChars = maxCharsForBounds(s.labelBounds, 9.5, 18);
        parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 3), lx, ly, 9.5, OKABE_ITO.ink, '500')}`);
      }
      parts.push(`  </g>`);
    } else if (el.tag === 'textAnnotation') {
      const annText = findDirectChild(el.node, 'text', BPMN_NS)?.text?.trim() || name;
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="textAnnotation">`);
      parts.push(`    <path d="M ${x + 12} ${y} H ${x} V ${y + h} H ${x + 12}" fill="none" stroke="${OKABE_ITO.border}" stroke-width="1.8"/>`);
      const maxChars = Math.max(12, Math.floor((w - 16) / 6.2));
      parts.push(`    ${renderCenteredText(wrapLines(annText, maxChars, 4), x + w / 2, y + h / 2, 10, OKABE_ITO.mutedInk, '500')}`);
      parts.push(`  </g>`);
    } else if (el.tag === 'dataObjectReference') {
      const fold = Math.min(12, Math.floor(w * 0.25));
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="dataObjectReference">`);
      parts.push(`    <path d="M ${x} ${y} H ${x + w - fold} L ${x + w} ${y + fold} V ${y + h} H ${x} Z" fill="${OKABE_ITO.skyFill}" stroke="${OKABE_ITO.blue}" stroke-width="1.6"/>`);
      parts.push(`    <path d="M ${x + w - fold} ${y} V ${y + fold} H ${x + w}" fill="none" stroke="${OKABE_ITO.blue}" stroke-width="1.4"/>`);
      if (name) {
        const lx = s.labelBounds ? s.labelBounds.x + s.labelBounds.width / 2 : x + w / 2;
        const ly = s.labelBounds ? s.labelBounds.y + s.labelBounds.height / 2 : y + h + 14;
        parts.push(`    ${renderCenteredText(wrapLines(name, 18, 2), lx, ly, 9.5, OKABE_ITO.ink, '500')}`);
      }
      parts.push(`  </g>`);
    } else if (el.tag === 'dataStoreReference') {
      const ry = Math.min(8, Math.max(4, Math.floor(h * 0.16)));
      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="dataStoreReference">`);
      parts.push(`    <path d="M ${x} ${y + ry} V ${y + h - ry} A ${w / 2} ${ry} 0 0 0 ${x + w} ${y + h - ry} V ${y + ry}" fill="${OKABE_ITO.skyFill}" stroke="${OKABE_ITO.blue}" stroke-width="1.6"/>`);
      parts.push(`    <ellipse cx="${x + w / 2}" cy="${y + ry}" rx="${w / 2}" ry="${ry}" fill="${OKABE_ITO.skyFill}" stroke="${OKABE_ITO.blue}" stroke-width="1.6"/>`);
      if (name) {
        const lx = s.labelBounds ? s.labelBounds.x + s.labelBounds.width / 2 : x + w / 2;
        const ly = s.labelBounds ? s.labelBounds.y + s.labelBounds.height / 2 : y + h + 14;
        parts.push(`    ${renderCenteredText(wrapLines(name, 18, 2), lx, ly, 9.5, OKABE_ITO.ink, '500')}`);
      }
      parts.push(`  </g>`);
    } else {
      // Tasks & Call Activities
      let stroke = OKABE_ITO.blue;
      let fill = OKABE_ITO.blueFill;
      let strokeWidth = 1.8;
      let badge = '';

      if (el.tag === 'businessRuleTask') {
        stroke = OKABE_ITO.blue;
        fill = OKABE_ITO.skyFill;
        badge = 'DMN';
      } else if (el.tag === 'sendTask') {
        stroke = OKABE_ITO.blue;
        fill = OKABE_ITO.blueFill;
        badge = 'MSG';
      } else if (el.tag === 'receiveTask') {
        stroke = OKABE_ITO.blue;
        fill = OKABE_ITO.skyFill;
        badge = 'RCV';
      } else if (el.tag === 'serviceTask') {
        stroke = el.attrs.isForCompensation === 'true' ? OKABE_ITO.vermilion : OKABE_ITO.bluishGreen;
        fill = el.attrs.isForCompensation === 'true' ? OKABE_ITO.vermilionFill : OKABE_ITO.greenFill;
        badge = el.attrs.isForCompensation === 'true' ? 'COMP' : 'SVC';
      } else if (el.tag === 'userTask') {
        stroke = OKABE_ITO.bluishGreen;
        fill = OKABE_ITO.greenFill;
        badge = 'USR';
      } else if (el.tag === 'scriptTask') {
        stroke = OKABE_ITO.reddishPurple;
        fill = OKABE_ITO.poolBg;
        badge = 'SCR';
      } else if (el.tag === 'manualTask') {
        stroke = OKABE_ITO.orange;
        fill = OKABE_ITO.orangeFill;
        badge = 'MAN';
      } else if (el.tag === 'callActivity') {
        stroke = OKABE_ITO.vermilion;
        fill = OKABE_ITO.vermilionFill;
        strokeWidth = 3.2;
        badge = 'CALL';
      }

      parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="${escapeXml(el.tag)}">`);
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${strokeWidth}"/>`);
      if (badge) {
        parts.push(`    <text x="${x + 8}" y="${y + 14}" font-family="Inter, system-ui, -apple-system, sans-serif" font-size="8.5" font-weight="700" fill="${stroke}">${badge}</text>`);
      }
      const maxChars = Math.max(12, Math.floor((w - 16) / 6.2));
      const miNode = findDirectChild(el.node, 'multiInstanceLoopCharacteristics', BPMN_NS);
      const textCy = miNode ? y + h / 2 : y + h / 2 + 4;
      parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 4), x + w / 2, textCy, 10.5, OKABE_ITO.ink, '500')}`);
      if (miNode) {
        const mx = x + w / 2;
        const my = y + h - 8;
        if (miNode.attrs?.isSequential === 'true') {
          parts.push(`    <path data-icon="multi-instance-sequential" d="M ${mx - 6} ${my - 4} H ${mx + 6} M ${mx - 6} ${my} H ${mx + 6} M ${mx - 6} ${my + 4} H ${mx + 6}" stroke="${stroke}" stroke-width="1.6" stroke-linecap="round"/>`);
        } else {
          parts.push(`    <path data-icon="multi-instance-parallel" d="M ${mx - 4} ${my - 5} V ${my + 5} M ${mx} ${my - 5} V ${my + 5} M ${mx + 4} ${my - 5} V ${my + 5}" stroke="${stroke}" stroke-width="1.6" stroke-linecap="round"/>`);
        }
      }
      parts.push(`  </g>`);
    }
  }

  // Render edges
  for (const e of edges) {
    const el = elements.get(e.ref);
    const ptsAttr = e.waypoints.map((p) => `${p.x},${p.y}`).join(' ');
    let stroke = OKABE_ITO.ink;
    let dash = '';
    let marker = 'url(#arrow-seq)';
    let markerStartAttr = '';

    if (el.tag === 'messageFlow') {
      stroke = OKABE_ITO.blue;
      dash = ' stroke-dasharray="6 4"';
      marker = 'url(#arrow-msg)';
      markerStartAttr = ' marker-start="url(#msg-start)"';
    } else if (el.tag === 'association') {
      stroke = OKABE_ITO.vermilion;
      dash = ' stroke-dasharray="3 3"';
      marker = 'url(#arrow-assoc)';
    } else if (el.tag === 'dataInputAssociation' || el.tag === 'dataOutputAssociation') {
      stroke = OKABE_ITO.blue;
      dash = ' stroke-dasharray="3 3"';
      marker = 'url(#arrow-data-assoc)';
    }

    parts.push(`  <g data-element-id="${escapeXml(e.ref)}" data-type="${escapeXml(el.tag)}">`);
    parts.push(`    <polyline points="${ptsAttr}" fill="none" stroke="${stroke}" stroke-width="1.6"${dash}${markerStartAttr} marker-end="${marker}"/>`);
    if (el.tag === 'sequenceFlow' && defaultFlowIds.has(e.ref)) {
      const slash = renderDefaultFlowSlash(e.waypoints, stroke);
      if (slash) parts.push(`    ${slash}`);
    }
    if (el.attrs.name && e.labelBounds) {
      const lx = e.labelBounds.x + e.labelBounds.width / 2;
      const maxChars = maxCharsForBounds(e.labelBounds, 9.5, 24);
      const wrapped = wrapLines(el.attrs.name, maxChars, 3);
      let vAlign = 'middle';
      let ly = e.labelBounds.y + e.labelBounds.height / 2;
      const lbBottom = e.labelBounds.y + e.labelBounds.height;
      for (let wi = 0; wi < e.waypoints.length - 1; wi += 1) {
        const a = e.waypoints[wi];
        const b = e.waypoints[wi + 1];
        if (Math.abs(a.y - b.y) <= 1) {
          const segMinX = Math.min(a.x, b.x);
          const segMaxX = Math.max(a.x, b.x);
          if (e.labelBounds.x + e.labelBounds.width >= segMinX && e.labelBounds.x <= segMaxX) {
            if (lbBottom <= a.y + 4 && a.y - lbBottom <= 24) {
              vAlign = 'bottom';
              ly = Math.min(lbBottom - 2, a.y - 5);
              break;
            }
            if (e.labelBounds.y >= a.y - 4 && e.labelBounds.y - a.y <= 24) {
              vAlign = 'top';
              ly = Math.max(e.labelBounds.y + 1, a.y + 5);
              break;
            }
          }
        }
      }
      parts.push(`    ${renderCenteredText(wrapped, lx, ly, 9.5, OKABE_ITO.mutedInk, '500', vAlign)}`);
    }
    parts.push(`  </g>`);
  }

  parts.push(`</svg>`);
  return parts.toString();
}

/**
 * Render an OMG DMN 1.5 XML model with <dmndi:DMNDI> to deterministic SVG.
 */
export function renderDmnToSvg(rawXml) {
  const astRoot = guardXmlInput(rawXml, 'DMN XML');
  if (astRoot.localName !== 'definitions' || astRoot.namespaceUri !== DMN15_NS) {
    throw new Error(
      `DMN XML root must be <definitions> in '${DMN15_NS}', got <${astRoot.name}> (ns='${astRoot.namespaceUri ?? ''}')`,
    );
  }
  const targetNs = astRoot.attrs?.namespace ?? '';

  const dmnSemanticTags = new Set([
    'decision',
    'inputData',
    'knowledgeSource',
    'businessKnowledgeModel',
    'informationRequirement',
    'authorityRequirement',
    'knowledgeRequirement',
  ]);
  const elements = new Map();
  const shapes = [];
  const edges = [];
  const seenIds = new Set();
  const seenShapeRefs = new Set();
  const seenEdgeRefs = new Set();
  let diagName = null;

  const walkDmnSemantic = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.namespaceUri === DMN15_NS && node.localName === 'extensionElements') return;
    if (node.attrs?.id) {
      if (seenIds.has(node.attrs.id)) {
        throw new Error(`Duplicate XML id '${node.attrs.id}' in DMN model`);
      }
      seenIds.add(node.attrs.id);
    }
    if (node.namespaceUri === DMN15_NS && dmnSemanticTags.has(node.localName)) {
      if (node.attrs?.id) {
        elements.set(node.attrs.id, { tag: node.localName, attrs: node.attrs });
      }
    }
    for (const ch of node.children ?? []) {
      walkDmnSemantic(ch);
    }
  };
  walkDmnSemantic(astRoot);

  for (const dmndi of astRoot.children ?? []) {
    if (dmndi.namespaceUri !== DMNDI_NS || dmndi.localName !== 'DMNDI') continue;
    for (const diag of dmndi.children ?? []) {
      if (diag.namespaceUri !== DMNDI_NS || diag.localName !== 'DMNDiagram') continue;
      if (diagName === null && diag.attrs?.name) {
        diagName = diag.attrs.name;
      }
      for (const node of diag.children ?? []) {
        if (node.namespaceUri === DMNDI_NS && node.localName === 'DMNShape') {
          const bounds = parseBoundsFromAst(node, DMN_DC_NS);
          if (!bounds) continue;
          const ref = resolveDiQName(node, node.attrs?.dmnElementRef ?? '', targetNs, DMN15_NS, 'dmnElementRef', { allowModelNsForUnprefixed: DMN15_NS });
          if (seenShapeRefs.has(ref)) {
            throw new Error(`Duplicate <dmndi:DMNShape> for dmnElementRef '${ref}'`);
          }
          seenShapeRefs.add(ref);
          shapes.push({
            id: node.attrs?.id ?? '',
            ref,
            bounds,
          });
        } else if (node.namespaceUri === DMNDI_NS && node.localName === 'DMNEdge') {
          const waypoints = parseWaypointsFromAst(node, DMN_DI_NS);
          if (waypoints.length < 2) continue;
          const ref = resolveDiQName(node, node.attrs?.dmnElementRef ?? '', targetNs, DMN15_NS, 'dmnElementRef', { allowModelNsForUnprefixed: DMN15_NS });
          if (seenEdgeRefs.has(ref)) {
            throw new Error(`Duplicate <dmndi:DMNEdge> for dmnElementRef '${ref}'`);
          }
          seenEdgeRefs.add(ref);
          edges.push({
            id: node.attrs?.id ?? '',
            ref,
            waypoints,
          });
        }
      }
    }
  }

  if (shapes.length === 0) {
    throw new Error('DMN XML contains no <dmndi:DMNShape> elements');
  }
  for (const s of shapes) {
    if (!elements.has(s.ref)) {
      throw new Error(`Orphan <dmndi:DMNShape> references unknown semantic element '${s.ref}'`);
    }
  }
  for (const e of edges) {
    if (!elements.has(e.ref)) {
      throw new Error(`Orphan <dmndi:DMNEdge> references unknown semantic element '${e.ref}'`);
    }
  }

  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const s of shapes) {
    minX = Math.min(minX, s.bounds.x);
    minY = Math.min(minY, s.bounds.y);
    maxX = Math.max(maxX, s.bounds.x + s.bounds.width);
    maxY = Math.max(maxY, s.bounds.y + s.bounds.height);
  }
  for (const e of edges) {
    for (const p of e.waypoints) {
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x);
      maxY = Math.max(maxY, p.y);
    }
  }

  const pad = 36;
  const vx = Math.floor(minX - pad);
  const vy = Math.floor(minY - pad);
  const vw = Math.ceil(maxX - minX + pad * 2);
  const vh = Math.ceil(maxY - minY + pad * 2);
  if (vw > MAX_SVG_CANVAS_SPAN || vh > MAX_SVG_CANVAS_SPAN) {
    throw new Error(`DMN SVG canvas span (${vw}x${vh}) exceeds ${MAX_SVG_CANVAS_SPAN}px cap`);
  }

  const titleText = truncateLabel(diagName ?? 'OMG DMN 1.5 DRD Diagram');

  const parts = createSvgBuffer('DMN');
  parts.push(`<?xml version="1.0" encoding="UTF-8"?>`);
  parts.push(`<!-- SPDX-License-Identifier: MIT -->`);
  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${vx} ${vy} ${vw} ${vh}" width="${vw}" height="${vh}" role="img" aria-label="${escapeXml(titleText)}">`,
  );
  parts.push(`  <title>${escapeXml(titleText)}</title>`);
  parts.push(`  <defs>`);
  parts.push(`    <marker id="dmn-info-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
  parts.push(`      <path d="M 0 1 L 10 5 L 0 9 z" fill="${OKABE_ITO.ink}"/>`);
  parts.push(`    </marker>`);
  parts.push(`    <marker id="dmn-auth-dot" viewBox="0 0 10 10" refX="5" refY="5" markerWidth="7" markerHeight="7" orient="auto">`);
  parts.push(`      <circle cx="5" cy="5" r="3.5" fill="${OKABE_ITO.orange}"/>`);
  parts.push(`    </marker>`);
  parts.push(`    <marker id="dmn-know-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
  parts.push(`      <path d="M 1 1 L 9 5 L 1 9" fill="none" stroke="${OKABE_ITO.blue}" stroke-width="1.6"/>`);
  parts.push(`    </marker>`);
  parts.push(`  </defs>`);
  parts.push(`  <rect x="${vx}" y="${vy}" width="${vw}" height="${vh}" fill="${OKABE_ITO.canvasBg}"/>`);

  // Render DRD edges first so shapes sit cleanly on top
  for (const e of edges) {
    const el = elements.get(e.ref);
    const ptsAttr = e.waypoints.map((p) => `${p.x},${p.y}`).join(' ');
    const isAuth = el.tag === 'authorityRequirement';
    const isKnow = el.tag === 'knowledgeRequirement';
    const stroke = isAuth ? OKABE_ITO.orange : isKnow ? OKABE_ITO.blue : OKABE_ITO.ink;
    const dash = isAuth || isKnow ? ' stroke-dasharray="5 4"' : '';
    const marker = isAuth ? 'url(#dmn-auth-dot)' : isKnow ? 'url(#dmn-know-arrow)' : 'url(#dmn-info-arrow)';
    parts.push(`  <g data-element-id="${escapeXml(e.ref)}" data-type="${escapeXml(el.tag)}">`);
    parts.push(`    <polyline points="${ptsAttr}" fill="none" stroke="${stroke}" stroke-width="1.8"${dash} marker-end="${marker}"/>`);
    parts.push(`  </g>`);
  }

  // Render DRD shapes
  for (const s of shapes) {
    const el = elements.get(s.ref);
    const { x, y, width: w, height: h } = s.bounds;
    const name = el.attrs.name ?? s.ref;
    const maxChars = Math.max(14, Math.floor((w - 20) / 6.5));

    parts.push(`  <g data-element-id="${escapeXml(s.ref)}" data-type="${escapeXml(el.tag)}">`);
    if (el.tag === 'decision') {
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="4" fill="${OKABE_ITO.blueFill}" stroke="${OKABE_ITO.blue}" stroke-width="2.2"/>`);
      parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 3), x + w / 2, y + h / 2, 12, OKABE_ITO.ink, '700')}`);
    } else if (el.tag === 'inputData') {
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${Math.round(h / 2)}" fill="${OKABE_ITO.greenFill}" stroke="${OKABE_ITO.bluishGreen}" stroke-width="2"/>`);
      parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 2), x + w / 2, y + h / 2, 11, OKABE_ITO.ink, '600')}`);
    } else if (el.tag === 'knowledgeSource') {
      const waveY = y + h - 8;
      const d = `M ${x} ${y} H ${x + w} V ${waveY} Q ${x + (w * 3) / 4} ${y + h + 6} ${x + w / 2} ${waveY} T ${x} ${waveY} Z`;
      parts.push(`    <path d="${d}" fill="${OKABE_ITO.orangeFill}" stroke="${OKABE_ITO.orange}" stroke-width="2"/>`);
      parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 3), x + w / 2, y + (h - 6) / 2, 10.5, OKABE_ITO.ink, '600')}`);
    } else {
      parts.push(`    <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="6" fill="${OKABE_ITO.skyFill}" stroke="${OKABE_ITO.skyBlue}" stroke-width="2"/>`);
      parts.push(`    ${renderCenteredText(wrapLines(name, maxChars, 3), x + w / 2, y + h / 2, 11, OKABE_ITO.ink, '600')}`);
    }
    parts.push(`  </g>`);
  }

  parts.push(`</svg>`);
  return parts.toString();
}

/**
 * Load and render a single .bpmn or .dmn file with anti-symlink (lstatSync) guard.
 */
export function renderModelFileToSvg(filePath) {
  const resolved = path.resolve(filePath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Symlink rejected for model file: ${filePath}`);
  }
  if (fs.realpathSync(resolved) !== resolved) {
    throw new Error(`Symlinked ancestor directory rejected for model file: ${filePath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`Model path is not a regular file: ${filePath}`);
  }
  if (stat.size > MAX_XML_BYTES) {
    throw new Error(`Model file exceeds ${MAX_XML_BYTES} byte cap: ${filePath}`);
  }
  const rawXml = fs.readFileSync(resolved, 'utf8');
  if (filePath.endsWith('.bpmn')) {
    return renderBpmnToSvg(rawXml);
  }
  if (filePath.endsWith('.dmn')) {
    return renderDmnToSvg(rawXml);
  }
  throw new Error(`Unsupported model extension: ${filePath}`);
}

/**
 * Render all canonical BPMN and DMN models into outDir (default: docs/diagrams).
 */
export function renderAllModels({
  bpmnDir = path.join(REPO_ROOT, 'models', 'bpmn'),
  dmnDir = path.join(REPO_ROOT, 'models', 'dmn'),
  outDir = path.join(REPO_ROOT, 'docs', 'diagrams'),
} = {}) {
  for (const dir of [bpmnDir, dmnDir]) {
    const resolved = path.resolve(dir);
    if (fs.lstatSync(resolved).isSymbolicLink() || fs.realpathSync(resolved) !== resolved) {
      throw new Error(`Symlink rejected for model directory: ${dir}`);
    }
  }
  const resolvedOutDir = path.resolve(outDir);
  // Check nearest existing ancestor BEFORE mkdirSync to prevent creating directories through a symlinked ancestor (CWE-59)
  let probe = resolvedOutDir;
  while (true) {
    try {
      const st = fs.lstatSync(probe);
      if (st.isSymbolicLink() || fs.realpathSync(probe) !== probe) {
        throw new Error(`Symlinked ancestor directory rejected for output directory: ${outDir}`);
      }
      break;
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
      const parent = path.dirname(probe);
      if (parent === probe) break;
      probe = parent;
    }
  }
  fs.mkdirSync(resolvedOutDir, { recursive: true });
  if (fs.lstatSync(resolvedOutDir).isSymbolicLink() || fs.realpathSync(resolvedOutDir) !== resolvedOutDir) {
    throw new Error(`Symlinked ancestor directory rejected for output directory: ${outDir}`);
  }
  const generated = [];

  const inputs = [
    ...fs.readdirSync(bpmnDir).filter((f) => f.endsWith('.bpmn')).sort().map((f) => path.join(bpmnDir, f)),
    ...fs.readdirSync(dmnDir).filter((f) => f.endsWith('.dmn')).sort().map((f) => path.join(dmnDir, f)),
  ];

  for (const srcPath of inputs) {
    const svg = renderModelFileToSvg(srcPath);
    const baseName = path.basename(srcPath).replace(/\.(bpmn|dmn)$/, '.svg');
    const outPath = path.join(resolvedOutDir, baseName);
    try {
      if (fs.lstatSync(outPath).isSymbolicLink()) {
        throw new Error(`Symlink rejected for output file: ${outPath}`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    fs.writeFileSync(outPath, svg, 'utf8');
    generated.push({ source: srcPath, output: outPath, bytes: Buffer.byteLength(svg, 'utf8') });
  }

  return generated;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const generated = renderAllModels();
    for (const item of generated) {
      console.log(`[OK] Rendered ${path.relative(REPO_ROOT, item.output)} (${item.bytes} bytes)`);
    }
    process.exit(0);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

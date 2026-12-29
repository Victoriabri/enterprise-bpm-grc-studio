#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Standalone Zero-Dependency Strict OMG BPMN 2.0.2 & DMN 1.5 XML Validator (RCM-03 / RCM-04)
// Enforces anti-XXE, anti-symlink (lstatSync), XSD tProcess order, BPMN DI geometry (Liang-Barsky, anchoring,
// Pool/Lane containment, z-order, BPMNLabel), DMNDI, FEEL 1.5 syntax, unreachable defaults, and numeric range overlap.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  extractTopLevelNot,
  parseFeelLiteral,
  parseXmlStrict,
  splitFeelList,
  unescapeXml,
} from '../automation/dmn-evaluator.mjs';

const BPMN_NS = 'http://www.omg.org/spec/BPMN/20100524/MODEL';
const DMN15_NS = 'https://www.omg.org/spec/DMN/20230324/MODEL/';
const MAX_XML_BYTES = 1_048_576; // 1 MiB XML size cap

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

function stripComments(xml) {
  return xml
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, (_, inner) =>
      inner.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'),
    );
}

function parseAttrs(raw) {
  const attrs = Object.create(null);
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1]] = unescapeXml(m[2] !== undefined ? m[2] : m[3]);
  }
  return attrs;
}

function checkAntiXxeAndWellFormed(xml, fileLabel, errors) {
  if (typeof xml === 'string' && Buffer.byteLength(xml, 'utf8') > MAX_XML_BYTES) {
    errors.push({ code: 'XML_SIZE_LIMIT_EXCEEDED', file: fileLabel, detail: `XML exceeds ${MAX_XML_BYTES} byte cap` });
    return false;
  }
  if (/<!DOCTYPE\b/i.test(xml) || /<!ENTITY\b/i.test(xml) || /<!NOTATION\b/i.test(xml)) {
    errors.push({ code: 'XML_XXE_FORBIDDEN', file: fileLabel, detail: 'Forbidden <!DOCTYPE, <!ENTITY, or <!NOTATION declaration detected' });
    return false;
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

const XML_ATTRS_CHUNK = '(?:"[^"]*"|\'[^\']*\'|[^>"\'])*?';

function extractTags(xml, tagName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${tagName}\\b(${XML_ATTRS_CHUNK})(?:/>|>([\\s\\S]*?)</(?:[A-Za-z0-9_.-]+:)?${tagName}>)`, 'g');
  const results = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    results.push({ attrs: parseAttrs(m[1] ?? ''), body: m[2] ?? '', rawAttrs: m[1] ?? '', index: m.index });
  }
  return results;
}

function extractOpenTags(xml, tagName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_.-]+:)?${tagName}\\b(${XML_ATTRS_CHUNK})/?>`, 'g');
  const results = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    results.push({ attrs: parseAttrs(m[1] ?? ''), index: m.index });
  }
  return results;
}

/**
 * Extract direct child element tag names in document order inside an XML element body.
 */
function extractDirectChildTags(body) {
  const children = [];
  const tokenRe = /<(\/)?(?:[A-Za-z0-9_.-]+:)?([A-Za-z_][\w.-]*)\b(?:"[^"]*"|'[^']*'|[^>"'])*?(\/)?>/g;
  let depth = 0;
  let m;
  while ((m = tokenRe.exec(body)) !== null) {
    const isClose = Boolean(m[1]);
    const tag = m[2];
    const isSelfClose = Boolean(m[3]);
    if (isClose) {
      depth = Math.max(0, depth - 1);
    } else if (isSelfClose) {
      if (depth === 0) children.push({ tag, index: m.index });
    } else {
      if (depth === 0) children.push({ tag, index: m.index });
      depth += 1;
    }
  }
  return children;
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

const ISO_INTERVAL_FULL_RE = /^([\[\(\]])\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*\.\.\s*(-?(?:\d+(?:\.\d+)?|\.\d+))\s*([\]\)\[])$/;

function isValidFeelUnaryAtom(atom) {
  const t = atom.trim();
  if (t === '-' || t === 'true' || t === 'false' || t === 'null') return true;
  if (/^"(?:[^"\\]|\\.)*"$/.test(t)) return true;
  if (/^-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(t)) return true;
  if (/^(<=|>=|<|>|=(?!=))\s*-?(?:\d+(?:\.\d+)?|\.\d+)$/.test(t)) return true;
  const rm = ISO_INTERVAL_FULL_RE.exec(t);
  if (rm) {
    const lo = Number(rm[2]);
    const hi = Number(rm[3]);
    const loInc = rm[1] === '[';
    const hiInc = rm[4] === ']';
    return lo < hi || (lo === hi && loInc && hiInc);
  }
  return false;
}

const MAX_XML_ELEMENTS = 20000;

/**
 * Validate FEEL 1.5 unary test syntax for DMN <inputEntry>.
 */
export function isValidFeelUnaryTest(raw) {
  const t = (raw ?? '').trim();
  if (t === '' || t === '-') return true;
  if (/==|\bin\s*\(/.test(t)) return false;
  const notInner = extractTopLevelNot(t);
  if (notInner !== null) {
    const trimmedInner = notInner.trim();
    if (trimmedInner === '' || trimmedInner === '-') return false;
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
  if (t === '' || /==/.test(t)) return false;
  try {
    parseFeelLiteral(t);
    return true;
  } catch {
    return false;
  }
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

function normalizeFeelCellToken(token) {
  const trimmed = String(token ?? '').trim();
  const raw = trimmed.startsWith('=') && !trimmed.startsWith('==') ? trimmed.slice(1).trim() : trimmed;
  try {
    return JSON.stringify(parseFeelLiteral(raw));
  } catch {
    return raw;
  }
}

function nonNumericCellsCanOverlap(exprA, exprB) {
  const a = (exprA ?? '').trim();
  const b = (exprB ?? '').trim();
  if (a === '-' || b === '-' || a === '' || b === '') return true;
  const notA = extractTopLevelNot(a);
  const notB = extractTopLevelNot(b);
  if (notA !== null && notB !== null) return true;
  if (notA !== null) {
    const excludedA = new Set(splitFeelList(notA).map(normalizeFeelCellToken));
    const listB = splitFeelList(b).map(normalizeFeelCellToken);
    return listB.some((item) => !excludedA.has(item));
  }
  if (notB !== null) {
    const excludedB = new Set(splitFeelList(notB).map(normalizeFeelCellToken));
    const listA = splitFeelList(a).map(normalizeFeelCellToken);
    return listA.some((item) => !excludedB.has(item));
  }
  const setA = new Set(splitFeelList(a).map(normalizeFeelCellToken));
  const setB = splitFeelList(b).map(normalizeFeelCellToken);
  return setB.some((item) => setA.has(item));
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
  const xml = stripComments(rawXml);
  const elemCount = (xml.match(/<[A-Za-z_]/g) ?? []).length;
  if (elemCount > MAX_XML_ELEMENTS) {
    errors.push({ code: 'BPMN_ELEMENT_CAP_EXCEEDED', file: fileLabel, detail: `XML element count (${elemCount}) exceeds cap (${MAX_XML_ELEMENTS})` });
    return errors;
  }

  // OMG BPMN 2.0.2 §8.3.1: global xsd:ID uniqueness + global event definition targets
  const seenXmlIds = new Set();
  const definedErrorIds = new Set();
  const definedMessageIds = new Set();
  const definedEscalationIds = new Set();
  const walkBpmnAst = (node) => {
    const id = node.attrs?.id;
    if (id) {
      if (seenXmlIds.has(id)) {
        errors.push({ code: 'BPMN_DUPLICATE_ID', file: fileLabel, detail: `Duplicate xsd:ID '${id}' violates OMG BPMN 2.0.2 §8.3.1` });
      } else {
        seenXmlIds.add(id);
      }
    }
    if (node.localName === 'error' && id) definedErrorIds.add(id);
    if (node.localName === 'message' && id) definedMessageIds.add(id);
    if (node.localName === 'escalation' && id) definedEscalationIds.add(id);
    for (const ch of node.children ?? []) walkBpmnAst(ch);
  };
  walkBpmnAst(astRoot);

  // Validate errorRef / messageRef / escalationRef resolution (§10.4.5)
  const checkEventDefRefs = (node) => {
    if (node.localName === 'errorEventDefinition' && node.attrs?.errorRef && !definedErrorIds.has(node.attrs.errorRef)) {
      errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `errorEventDefinition references unknown errorRef '${node.attrs.errorRef}'` });
    }
    if (node.localName === 'messageEventDefinition' && node.attrs?.messageRef && !definedMessageIds.has(node.attrs.messageRef)) {
      errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `messageEventDefinition references unknown messageRef '${node.attrs.messageRef}'` });
    }
    if (node.localName === 'escalationEventDefinition' && node.attrs?.escalationRef && !definedEscalationIds.has(node.attrs.escalationRef)) {
      errors.push({ code: 'BPMN_BROKEN_EVENT_REF', file: fileLabel, detail: `escalationEventDefinition references unknown escalationRef '${node.attrs.escalationRef}'` });
    }
    for (const ch of node.children ?? []) checkEventDefRefs(ch);
  };
  checkEventDefRefs(astRoot);

  const defTag = extractOpenTags(xml, 'definitions')[0];
  const hasBpmnNs = defTag && Object.values(defTag.attrs).includes(BPMN_NS);
  if (!hasBpmnNs) {
    errors.push({ code: 'BPMN_MISSING_OMG_NS', file: fileLabel, detail: `Missing OMG BPMN 2.0.2 namespace (${BPMN_NS}) on <definitions>` });
  }
  if (!defTag?.attrs?.targetNamespace || defTag.attrs.targetNamespace.trim().length === 0) {
    errors.push({ code: 'BPMN_MISSING_TARGET_NAMESPACE', file: fileLabel, detail: 'Missing required targetNamespace attribute on <definitions> (OMG BPMN 2.0.2 §8.2 Table 8.1)' });
  }

  // Collect collaborations & participants / pools
  const validPlaneTargets = new Set();
  for (const col of extractOpenTags(xml, 'collaboration')) {
    if (col.attrs.id) validPlaneTargets.add(col.attrs.id);
  }
  const participants = extractOpenTags(xml, 'participant');
  const processToPool = new Map();
  const poolIds = new Set();
  for (const p of participants) {
    if (p.attrs.id) poolIds.add(p.attrs.id);
    if (p.attrs.processRef && p.attrs.id) {
      processToPool.set(p.attrs.processRef, p.attrs.id);
    }
  }

  const processes = extractTags(xml, 'process');
  if (processes.length === 0) {
    errors.push({ code: 'BPMN_NO_PROCESS', file: fileLabel, detail: 'No <bpmn:process> element found' });
    return errors;
  }
  const processIds = new Set(processes.map((p) => p.attrs.id).filter(Boolean));
  for (const pid of processIds) validPlaneTargets.add(pid);
  for (const p of participants) {
    if (p.attrs.processRef && !processIds.has(p.attrs.processRef)) {
      errors.push({
        code: 'BPMN_PARTICIPANT_BROKEN_REF',
        file: fileLabel,
        detail: `Participant '${p.attrs.id ?? '?'}' references unknown processRef '${p.attrs.processRef}'`,
      });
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

  for (const proc of processes) {
    const procId = proc.attrs.id ?? '<unnamed>';
    const poolId = processToPool.get(procId) ?? procId;
    const body = proc.body;

    // OMG XSD tProcess element order: documentation/laneSet -> flowElement* -> artifact*
    let seenFlowElement = false;
    let seenArtifact = false;
    for (const child of extractDirectChildTags(body)) {
      if (ARTIFACT_TAGS.has(child.tag)) {
        seenArtifact = true;
      } else if (child.tag === 'sequenceFlow' || FLOW_NODE_TAGS.has(child.tag)) {
        if (seenArtifact) {
          errors.push({
            code: 'BPMN_XSD_ELEMENT_ORDER',
            file: fileLabel,
            detail: `<${child.tag}> violates OMG XSD tProcess element order (laneSet -> flowElement* -> artifact*) in '${procId}'`,
          });
        }
        seenFlowElement = true;
      } else if (child.tag === 'laneSet' && (seenFlowElement || seenArtifact)) {
        errors.push({
          code: 'BPMN_XSD_ELEMENT_ORDER',
          file: fileLabel,
          detail: `<laneSet> violates OMG XSD tProcess element order (must precede flowElement* and artifact*) in '${procId}'`,
        });
      }
    }

    // Lanes & flowNodeRef mapping
    for (const lane of extractTags(body, 'lane')) {
      const laneId = lane.attrs.id;
      if (!laneId) continue;
      requiredShapeIds.add(laneId);
      for (const ref of extractTags(lane.body, 'flowNodeRef')) {
        const refId = ref.body.trim();
        if (refId) nodeToLane.set(refId, laneId);
      }
    }

    // Collect top-level and nested flow nodes
    const flowNodes = new Map();
    const boundaryInfo = new Map();
    const compTargets = new Set();
    const subProcessBodies = new Map();

    for (const sp of extractTags(body, 'subProcess')) {
      if (sp.attrs.id) subProcessBodies.set(sp.attrs.id, sp.body);
    }

    for (const tag of FLOW_NODE_TAGS) {
      for (const el of extractOpenTags(body, tag)) {
        const id = el.attrs.id;
        if (!id) continue;
        if (tag === 'task') {
          errors.push({
            code: 'BPMN_GENERIC_TASK_ANALYTIC',
            file: fileLabel,
            detail: `Generic <bpmn:task> '${id}' is forbidden in Analytic strict mode (use typed task)`,
          });
        }
        flowNodes.set(id, { tag, attrs: el.attrs });
        allFlowNodes.set(id, { tag, attrs: el.attrs, poolId });
        nodeToPool.set(id, poolId);
        requiredShapeIds.add(id);
        if (el.attrs.isForCompensation === 'true') {
          compTargets.add(id);
        }
      }
    }

    for (const [spId, spBody] of subProcessBodies.entries()) {
      for (const tag of FLOW_NODE_TAGS) {
        for (const el of extractOpenTags(spBody, tag)) {
          if (el.attrs.id) nodeToSubProcess.set(el.attrs.id, spId);
        }
      }
    }

    // Boundary events
    for (const be of extractTags(body, 'boundaryEvent')) {
      const id = be.attrs.id;
      if (!id) continue;
      allBoundaries.add(id);
      const cancelAct = be.attrs.cancelActivity !== 'false';
      const isError = /<(?:[A-Za-z0-9_.-]+:)?errorEventDefinition\b/.test(be.body);
      const isComp = /<(?:[A-Za-z0-9_.-]+:)?compensateEventDefinition\b/.test(be.body);
      const hasAnyEventDef = /<(?:[A-Za-z0-9_.-]+:)?[A-Za-z]+EventDefinition\b/.test(be.body);
      boundaryInfo.set(id, { cancelAct, isError, isComp, attachedToRef: be.attrs.attachedToRef });

      if (!hasAnyEventDef) {
        errors.push({ code: 'BPMN_BOUNDARY_MISSING_EVENT_DEF', file: fileLabel, detail: `Boundary event ${id} must declare at least one *EventDefinition (OMG BPMN 2.0.2 §10.4.4)` });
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
      if (isComp && new RegExp(`<(?:[A-Za-z0-9_.-]+:)?compensateEventDefinition\\b${XML_ATTRS_CHUNK}\\bactivityRef=`).test(be.body)) {
        errors.push({
          code: 'BPMN_COMPENSATION_CATCH_ACTIVITY_REF',
          file: fileLabel,
          detail: `Catching compensation boundary ${id} must not specify activityRef (only valid on throw events per OMG BPMN 2.0.2 §10.4.5)`,
        });
      }
      if (!be.attrs.attachedToRef || !flowNodes.has(be.attrs.attachedToRef)) {
        errors.push({ code: 'BPMN_BOUNDARY_ORPHAN', file: fileLabel, detail: `Boundary event ${id} missing valid attachedToRef` });
      }
    }

    // Sequence flows + FEEL conditionExpression syntax check
    const seqFlows = extractTags(body, 'sequenceFlow');
    const outMap = new Map();
    const inMap = new Map();
    for (const id of flowNodes.keys()) {
      outMap.set(id, []);
      inMap.set(id, []);
    }

    for (const sf of seqFlows) {
      const { id, sourceRef, targetRef, name } = sf.attrs;
      if (id) {
        requiredEdgeIds.add(id);
        edgeEndpoints.set(id, { sourceRef, targetRef, kind: 'sequenceFlow' });
        if (name && name.trim().length > 0) {
          allNamedFlows.set(id, { tag: 'sequenceFlow', name });
        }
      }
      const conds = extractTags(sf.body, 'conditionExpression');
      for (const cond of conds) {
        const expr = unescapeXml(cond.body).trim();
        if (/==|\bin\s*\(/.test(expr)) {
          errors.push({
            code: 'BPMN_CONDITION_SYNTAX_NON_FEEL',
            file: fileLabel,
            detail: `conditionExpression on '${id ?? '?'}' uses Python-style '==' or 'in (...)' instead of OMG FEEL 1.5`,
          });
        }
      }
      if (!sourceRef || !targetRef || !flowNodes.has(sourceRef) || !flowNodes.has(targetRef)) {
        errors.push({ code: 'BPMN_SEQFLOW_BROKEN_REF', file: fileLabel, detail: `SequenceFlow ${id ?? '?'} references node outside process ${procId} (cross-pool or missing)` });
        continue;
      }
      outMap.get(sourceRef).push({ id, targetRef, hasCondition: conds.length > 0 });
      inMap.get(targetRef).push({ id, sourceRef });
    }

    // Associations (for compensation handlers & textAnnotations)
    const textAnnotationIds = new Set(extractOpenTags(body, 'textAnnotation').map((t) => t.attrs.id).filter(Boolean));
    const compAssociatedSources = new Set();
    for (const assoc of extractOpenTags(body, 'association')) {
      const { id, sourceRef, targetRef } = assoc.attrs;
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

    // Gateway rules: XOR default & no condition on default, Event-Based Gateway targets (§10.5.5)
    for (const [id, info] of flowNodes.entries()) {
      const outs = outMap.get(id) ?? [];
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
        for (const o of outs) {
          const tgt = flowNodes.get(o.targetRef);
          if (o.hasCondition) {
            errors.push({ code: 'BPMN_EBG_CONDITION_FORBIDDEN', file: fileLabel, detail: `EventBasedGateway ${id} outgoing flow ${o.id} must not have <conditionExpression>` });
          }
          if (tgt && tgt.tag !== 'intermediateCatchEvent' && tgt.tag !== 'receiveTask') {
            errors.push({ code: 'BPMN_EBG_INVALID_TARGET', file: fileLabel, detail: `EventBasedGateway ${id} target ${o.targetRef} (${tgt.tag}) must be intermediateCatchEvent or receiveTask (§10.5.5)` });
          }
        }
      }
    }

    // Static Reachability & Structural Gateway Antipattern Check (Heuristic — not full Petri-net reachability)
    const nestedIds = new Set(nodeToSubProcess.keys());
    const topNodes = [...flowNodes.entries()].filter(([id]) => !nestedIds.has(id));
    const starts = topNodes.filter(([, info]) => info.tag === 'startEvent').map(([id]) => id);
    const ends = topNodes.filter(([, info]) => info.tag === 'endEvent').map(([id]) => id);

    // Heuristic gateway-mismatch check across top-level AND subProcess flowNodes:
    // detects XOR/EBG/OR-split -> AND-join (including mixed AND->XOR-early-exit->AND deadlocks) and AND-split -> XOR-join (lack of sync)
    const canReachTarget = (startNode, targetNode) => {
      const vis = new Set();
      const qReach = [startNode];
      while (qReach.length > 0) {
        const cur = qReach.shift();
        if (cur === targetNode) return true;
        if (vis.has(cur)) continue;
        vis.add(cur);
        for (const e of outMap.get(cur) ?? []) {
          if (!vis.has(e.targetRef)) qReach.push(e.targetRef);
        }
      }
      return false;
    };

    for (const [gwId, gwInfo] of flowNodes.entries()) {
      if (gwInfo.tag !== 'parallelGateway' && gwInfo.tag !== 'exclusiveGateway') continue;
      const ins = inMap.get(gwId) ?? [];
      if (ins.length < 2) continue;
      const upstreamSplits = new Set();
      let sawParallelSplit = false;
      let sawExclusiveOrEbgSplit = false;
      let sawInclusiveSplit = false;
      let hasLeakyExclusiveBeforeAnd = false;
      for (const inEdge of ins) {
        const seen = new Set([gwId]);
        const bfsQ = [inEdge.sourceRef];
        while (bfsQ.length > 0) {
          const cur = bfsQ.shift();
          if (!cur || seen.has(cur)) continue;
          seen.add(cur);
          const curInfo = flowNodes.get(cur);
          const curOuts = outMap.get(cur) ?? [];
          if (
            curOuts.length >= 2 &&
            (curInfo?.tag === 'exclusiveGateway' ||
              curInfo?.tag === 'parallelGateway' ||
              curInfo?.tag === 'eventBasedGateway' ||
              curInfo?.tag === 'inclusiveGateway')
          ) {
            upstreamSplits.add(`${curInfo.tag}:${cur}`);
            if (curInfo.tag === 'parallelGateway') {
              sawParallelSplit = true;
            } else if (curInfo.tag === 'inclusiveGateway') {
              sawInclusiveSplit = true;
            } else {
              sawExclusiveOrEbgSplit = true;
              if (gwInfo.tag === 'parallelGateway' && curOuts.some((o) => !canReachTarget(o.targetRef, gwId))) {
                hasLeakyExclusiveBeforeAnd = true;
              }
            }
            continue;
          }
          for (const prev of inMap.get(cur) ?? []) {
            if (!seen.has(prev.sourceRef)) bfsQ.push(prev.sourceRef);
          }
        }
      }
      if (gwInfo.tag === 'parallelGateway' && (hasLeakyExclusiveBeforeAnd || sawInclusiveSplit || (sawExclusiveOrEbgSplit && !sawParallelSplit))) {
        errors.push({
          code: 'BPMN_GATEWAY_DEADLOCK_XOR_TO_AND',
          file: fileLabel,
          detail: `Structural deadlock: non-parallel/leaky split(s) [${[...upstreamSplits].join(', ')}] merge into parallelGateway ${gwId}`,
        });
      } else if (gwInfo.tag === 'exclusiveGateway' && sawParallelSplit) {
        const parallelSplits = [...upstreamSplits].filter((s) => s.startsWith('parallelGateway:'));
        errors.push({
          code: 'BPMN_GATEWAY_LACK_OF_SYNC_AND_TO_XOR',
          file: fileLabel,
          detail: `Lack of synchronization: AND-split(s) [${parallelSplits.join(', ')}] merge into exclusiveGateway ${gwId}`,
        });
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

    for (const [id] of topNodes) {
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

    for (const [id] of topNodes) {
      const be = boundaryInfo.get(id);
      if (be?.isComp || compTargets.has(id)) continue;
      if (!canEnd.has(id)) {
        errors.push({ code: 'BPMN_SINK_NODE', file: fileLabel, detail: `Node ${id} in ${procId} cannot reach any EndEvent (potential deadlock)` });
      }
    }

    // SubProcess internal soundness BFS
    for (const [spId, spBody] of subProcessBodies.entries()) {
      const spNodes = new Map();
      for (const tag of FLOW_NODE_TAGS) {
        for (const el of extractOpenTags(spBody, tag)) {
          if (el.attrs.id) spNodes.set(el.attrs.id, tag);
        }
      }
      const spStarts = [...spNodes.entries()].filter(([, t]) => t === 'startEvent').map(([id]) => id);
      const spEnds = [...spNodes.entries()].filter(([, t]) => t === 'endEvent').map(([id]) => id);
      if (spStarts.length === 0) {
        errors.push({ code: 'BPMN_SUBPROCESS_NO_START', file: fileLabel, detail: `SubProcess ${spId} lacks a StartEvent` });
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
      }
      for (const id of spNodes.keys()) {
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
        if (be?.isComp || compTargets.has(id)) continue;
        if (!spCanEnd.has(id)) {
          errors.push({ code: 'BPMN_SUBPROCESS_SINK_NODE', file: fileLabel, detail: `Node ${id} in SubProcess ${spId} cannot reach any EndEvent (sink)` });
        }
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
  for (const mf of extractOpenTags(xml, 'messageFlow')) {
    const { id, sourceRef, targetRef, name } = mf.attrs;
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
      errors.push({ code: 'BPMN_MSGFLOW_BROKEN_REF', file: fileLabel, detail: `MessageFlow ${id ?? '?'} references unknown endpoint` });
    } else if (srcPool === tgtPool) {
      errors.push({ code: 'BPMN_MSGFLOW_SAME_POOL', file: fileLabel, detail: `MessageFlow ${id ?? '?'} connects nodes within the same Pool (${srcPool})` });
    }
    const srcNode = allFlowNodes.get(sourceRef);
    const tgtNode = allFlowNodes.get(targetRef);
    if (srcNode && FORBIDDEN_MSG_SOURCES.has(srcNode.tag)) {
      errors.push({
        code: 'BPMN_MSGFLOW_INVALID_SOURCE',
        file: fileLabel,
        detail: `MessageFlow ${id ?? '?'} cannot originate from <${srcNode.tag}> '${sourceRef}' (OMG BPMN 2.0.2 Table 9.1)`,
      });
    }
    if (tgtNode && FORBIDDEN_MSG_TARGETS.has(tgtNode.tag)) {
      errors.push({
        code: 'BPMN_MSGFLOW_INVALID_TARGET',
        file: fileLabel,
        detail: `MessageFlow ${id ?? '?'} cannot target <${tgtNode.tag}> '${targetRef}' (OMG BPMN 2.0.2 Table 9.1)`,
      });
    }
  }

  // BPMN DI coverage, plane target, geometry, z-order, containment, anchoring, Liang-Barsky crossings & BPMNLabel
  const planes = extractOpenTags(xml, 'BPMNPlane');
  for (const pl of planes) {
    const planeTarget = pl.attrs.bpmnElement;
    if (!planeTarget || !validPlaneTargets.has(planeTarget)) {
      errors.push({
        code: 'BPMN_DI_INVALID_PLANE',
        file: fileLabel,
        detail: `BPMNPlane '${pl.attrs.id ?? '?'}' references unknown bpmnElement '${planeTarget ?? ''}'`,
      });
    }
  }
  const shapeInfo = new Map();
  let shapeOrder = 0;
  for (const sh of extractTags(xml, 'BPMNShape')) {
    const elId = sh.attrs.bpmnElement;
    if (!elId) continue;
    const boundsTags = extractOpenTags(sh.body, 'Bounds');
    const b = boundsTags[0]?.attrs;
    const bounds = b
      ? { x: Number(b.x), y: Number(b.y), w: Number(b.width), h: Number(b.height) }
      : null;
    if (bounds && (!Number.isFinite(bounds.x) || !Number.isFinite(bounds.y) || !Number.isFinite(bounds.w) || !Number.isFinite(bounds.h) || bounds.w <= 0 || bounds.h <= 0)) {
      errors.push({
        code: 'BPMN_DI_INVALID_BOUNDS',
        file: fileLabel,
        detail: `BPMNShape '${elId}' has non-finite or non-positive dc:Bounds`,
      });
    }
    const hasLabel = /<(?:[A-Za-z0-9_-]+:)?BPMNLabel\b[\s\S]*?<(?:[A-Za-z0-9_-]+:)?Bounds\b/.test(sh.body);
    let labelBounds = null;
    const lblMatch = /<(?:[A-Za-z0-9_-]+:)?BPMNLabel\b[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?BPMNLabel>/.exec(sh.body);
    if (lblMatch) {
      const lb = extractOpenTags(lblMatch[1], 'Bounds')[0]?.attrs;
      if (lb) labelBounds = { x: Number(lb.x), y: Number(lb.y), w: Number(lb.width), h: Number(lb.height) };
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
  for (const edge of extractTags(xml, 'BPMNEdge')) {
    const elId = edge.attrs.bpmnElement;
    if (!elId) continue;
    const waypoints = extractOpenTags(edge.body, 'waypoint').map((wp) => ({
      x: Number(wp.attrs.x),
      y: Number(wp.attrs.y),
    }));
    const hasLabel = /<(?:[A-Za-z0-9_-]+:)?BPMNLabel\b[\s\S]*?<(?:[A-Za-z0-9_-]+:)?Bounds\b/.test(edge.body);
    let labelBounds = null;
    const lblMatch = /<(?:[A-Za-z0-9_-]+:)?BPMNLabel\b[^>]*>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?BPMNLabel>/.exec(edge.body);
    if (lblMatch) {
      const lb = extractOpenTags(lblMatch[1], 'Bounds')[0]?.attrs;
      if (lb) labelBounds = { x: Number(lb.x), y: Number(lb.y), w: Number(lb.width), h: Number(lb.height) };
    }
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

    // Liang-Barsky intersection check against non-endpoint, non-subProcess flow nodes
    for (let i = 0; i < waypoints.length - 1; i += 1) {
      const p1 = waypoints[i];
      const p2 = waypoints[i + 1];
      for (const [nodeId, nodeMeta] of allFlowNodes.entries()) {
        if (nodeId === ep.sourceRef || nodeId === ep.targetRef) continue;
        if (nodeMeta.tag === 'subProcess') continue;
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

  // BPMN_DI_SHAPE_OVERLAP & BPMN_DI_LABEL_OVERLAP (strict visual collision checks)
  const boxesOverlap = (a, b, tol = 0) =>
    a.x + tol < b.x + b.w && a.x + a.w > b.x + tol && a.y + tol < b.y + b.h && a.y + a.h > b.y + tol;

  const leafShapes = [];
  for (const [nodeId, meta] of allFlowNodes.entries()) {
    if (meta.tag === 'subProcess' || allBoundaries.has(nodeId)) continue;
    const sh = shapeInfo.get(nodeId);
    if (sh?.bounds) leafShapes.push({ id: nodeId, bounds: sh.bounds });
  }
  for (let i = 0; i < leafShapes.length; i += 1) {
    for (let j = i + 1; j < leafShapes.length; j += 1) {
      if (boxesOverlap(leafShapes[i].bounds, leafShapes[j].bounds, 2)) {
        errors.push({
          code: 'BPMN_DI_SHAPE_OVERLAP',
          file: fileLabel,
          detail: `Shapes '${leafShapes[i].id}' and '${leafShapes[j].id}' overlap in BPMNDI`,
        });
      }
    }
  }
  for (const [edgeId, edgeData] of edgesMap.entries()) {
    if (!edgeData.labelBounds) continue;
    for (const leaf of leafShapes) {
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
  if (!checkAntiXxeAndWellFormed(rawXml, fileLabel, errors)) {
    return errors;
  }
  const xml = stripComments(rawXml);
  const elemCount = (xml.match(/<[A-Za-z_]/g) ?? []).length;
  if (elemCount > MAX_XML_ELEMENTS) {
    errors.push({ code: 'DMN_ELEMENT_CAP_EXCEEDED', file: fileLabel, detail: `XML element count (${elemCount}) exceeds cap (${MAX_XML_ELEMENTS})` });
    return errors;
  }

  const defTag = extractOpenTags(xml, 'definitions')[0];
  const hasDmnNs = defTag && Object.values(defTag.attrs).includes(DMN15_NS);
  if (!hasDmnNs) {
    errors.push({ code: 'DMN_MISSING_15_NS', file: fileLabel, detail: `Missing OMG DMN 1.5 namespace (${DMN15_NS}) on <definitions>` });
  }

  // Collect DRD IDs & requirements for href, cycle, and DMNDI integrity
  const definedIds = new Set();
  for (const tag of ['inputData', 'decision', 'knowledgeSource', 'businessKnowledgeModel']) {
    for (const el of extractOpenTags(xml, tag)) {
      if (el.attrs.id) definedIds.add(el.attrs.id);
    }
  }
  const requiredReqIds = new Set();
  for (const reqTag of ['informationRequirement', 'authorityRequirement', 'knowledgeRequirement']) {
    for (const el of extractOpenTags(xml, reqTag)) {
      if (el.attrs.id) requiredReqIds.add(el.attrs.id);
    }
  }
  for (const reqTag of ['requiredInput', 'requiredDecision', 'requiredAuthority', 'requiredKnowledge']) {
    for (const el of extractOpenTags(xml, reqTag)) {
      const href = el.attrs.href ?? '';
      const targetId = href.startsWith('#') ? href.slice(1) : href;
      if (!targetId || !definedIds.has(targetId)) {
        errors.push({ code: 'DMN_DRD_BROKEN_HREF', file: fileLabel, detail: `${reqTag} href="${href}" target not found in DRD` });
      }
    }
  }
  // DRD cycle detection on <decision>/<informationRequirement>/<requiredDecision>
  const drdDeps = new Map();
  for (const dec of extractTags(xml, 'decision')) {
    const decId = dec.attrs.id;
    if (!decId) continue;
    const deps = extractOpenTags(dec.body, 'requiredDecision')
      .map((r) => (r.attrs.href ?? '').replace(/^#/, ''))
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

  // DMNDI visual interchange check (including dc:Bounds and di:waypoint geometry)
  const dmndiBlocks = extractTags(xml, 'DMNDI');
  if (dmndiBlocks.length === 0) {
    errors.push({ code: 'DMN_MISSING_DMNDI', file: fileLabel, detail: 'Missing <dmndi:DMNDI> DRD visual interchange block' });
  } else {
    const dmndiBody = dmndiBlocks[0].body;
    const dmnShapeTags = extractTags(dmndiBody, 'DMNShape');
    const dmnShapes = new Set();
    for (const s of dmnShapeTags) {
      const ref = s.attrs.dmnElementRef;
      if (!ref) continue;
      dmnShapes.add(ref);
      const b = extractOpenTags(s.body, 'Bounds')[0]?.attrs;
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
    const dmnEdgeTags = extractTags(dmndiBody, 'DMNEdge');
    const dmnEdges = new Set();
    for (const e of dmnEdgeTags) {
      const ref = e.attrs.dmnElementRef;
      if (!ref) continue;
      dmnEdges.add(ref);
      const wps = extractOpenTags(e.body, 'waypoint');
      if (wps.length < 2 || wps.some((wp) => !Number.isFinite(Number(wp.attrs.x)) || !Number.isFinite(Number(wp.attrs.y)))) {
        errors.push({ code: 'DMN_DMNDI_INSUFFICIENT_WAYPOINTS', file: fileLabel, detail: `DMNEdge for '${ref}' requires >= 2 numeric <di:waypoint> elements` });
      }
    }
    for (const reqId of requiredReqIds) {
      if (!dmnEdges.has(reqId)) {
        errors.push({ code: 'DMN_DMNDI_MISSING_EDGE', file: fileLabel, detail: `Missing <dmndi:DMNEdge> for requirement '${reqId}'` });
      }
    }
  }

  const itemDefAllowedValues = new Map();
  for (const idef of extractTags(xml, 'itemDefinition')) {
    const idefName = idef.attrs.name;
    if (!idefName) continue;
    const avTags = extractTags(idef.body, 'allowedValues');
    if (avTags.length > 0) {
      const avText = unescapeXml(extractTags(avTags[0].body, 'text')[0]?.body ?? '').trim();
      if (avText) {
        itemDefAllowedValues.set(idefName, new Set(splitFeelList(avText)));
      }
    }
  }

  const tables = extractTags(xml, 'decisionTable');
  if (tables.length === 0) {
    errors.push({ code: 'DMN_NO_DECISION_TABLE', file: fileLabel, detail: 'No <decisionTable> found' });
    return errors;
  }

  for (const tbl of tables) {
    const tblId = tbl.attrs.id ?? '<unnamed>';
    const hp = (tbl.attrs.hitPolicy ?? 'UNIQUE').toUpperCase();
    if (!VALID_DMN_HIT_POLICIES.has(hp)) {
      errors.push({ code: 'DMN_INVALID_HIT_POLICY', file: fileLabel, detail: `Table ${tblId} uses unsupported hitPolicy="${hp}"` });
    }

    const inputs = extractTags(tbl.body, 'input');
    const outputs = extractTags(tbl.body, 'output');
    const rules = extractTags(tbl.body, 'rule');

    if (outputs.length === 0) {
      errors.push({ code: 'DMN_NO_OUTPUTS', file: fileLabel, detail: `Table ${tblId} has no <output> columns` });
    }
    if (rules.length === 0) {
      errors.push({ code: 'DMN_NO_RULES', file: fileLabel, detail: `Table ${tblId} has no <rule> rows` });
    }

    const parsedRules = rules.map((rule) => {
      const ruleId = rule.attrs.id ?? '<unnamed>';
      const inEntries = extractTags(rule.body, 'inputEntry').map((ie) => {
        const t = extractTags(ie.body, 'text');
        return t.length > 0 ? unescapeXml(t[0].body).trim() : '';
      });
      const outEntries = extractTags(rule.body, 'outputEntry').map((oe) => {
        const t = extractTags(oe.body, 'text');
        return t.length > 0 ? unescapeXml(t[0].body).trim() : '';
      });
      const isCatchAll = inEntries.length > 0 && inEntries.every((e) => e === '-' || e === '');
      return { id: ruleId, inEntries, outEntries, isCatchAll };
    });

    const hasCatchAllRule = parsedRules.some((r) => r.isCatchAll);
    const hasAnyDefaultOutput = outputs.some((o) => /<(?:[A-Za-z0-9_-]+:)?defaultOutputEntry\b/.test(o.body));

    if ((hp === 'FIRST' || hp === 'UNIQUE') && hasCatchAllRule && hasAnyDefaultOutput) {
      errors.push({
        code: 'DMN_UNREACHABLE_DEFAULT_OUTPUT',
        file: fileLabel,
        detail: `${hp} decisionTable '${tblId}' declares <defaultOutputEntry> alongside an all-'-' catch-all rule (unreachable dead default)`,
      });
    }

    const outputAllowedSets = [];
    for (const out of outputs) {
      const outId = out.attrs.id ?? '<unnamed>';
      const hasDef = /<(?:[A-Za-z0-9_-]+:)?defaultOutputEntry\b/.test(out.body);
      if (!hasDef && !hasCatchAllRule) {
        errors.push({ code: 'DMN_MISSING_DEFAULT_OUTPUT', file: fileLabel, detail: `Output ${outId} in ${tblId} lacks fail-closed <defaultOutputEntry> or catch-all rule` });
      }
      const ovTags = extractTags(out.body, 'outputValues');
      const outTypeRef = out.attrs.typeRef ?? '';
      const itemDefAllowed = itemDefAllowedValues.get(outTypeRef) ?? null;
      if ((hp === 'PRIORITY' || hp === 'OUTPUT ORDER') && ovTags.length === 0 && !itemDefAllowed) {
        errors.push({ code: 'DMN_PRIORITY_MISSING_OUTPUT_VALUES', file: fileLabel, detail: `Output ${outId} in ${hp} table ${tblId} requires <outputValues> or <itemDefinition>/<allowedValues>` });
      }
      const allowedSet = ovTags.length > 0
        ? new Set(splitFeelList(unescapeXml(extractTags(ovTags[0].body, 'text')[0]?.body ?? '')))
        : itemDefAllowed;
      outputAllowedSets.push(allowedSet);

      const defTags = extractTags(out.body, 'defaultOutputEntry');
      if (defTags.length > 0) {
        const defText = unescapeXml(extractTags(defTags[0].body, 'text')[0]?.body ?? '').trim();
        if (!isValidFeelOutputExpr(defText)) {
          errors.push({
            code: 'DMN_DEFAULT_OUTPUT_FEEL_ERROR',
            file: fileLabel,
            detail: `Output ${outId} <defaultOutputEntry> '${defText}' is not a valid FEEL 1.5 output expression`,
          });
        } else if (allowedSet && !allowedSet.has(defText)) {
          errors.push({
            code: 'DMN_DEFAULT_OUTPUT_NOT_ALLOWED',
            file: fileLabel,
            detail: `Output ${outId} <defaultOutputEntry> '${defText}' is not listed in <outputValues>`,
          });
        }
      }
    }

    // Rule arity, FEEL 1.5 syntax, and outputValues membership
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
        }
        const allowed = outputAllowedSets[j];
        if (allowed && !allowed.has(rule.outEntries[j])) {
          errors.push({
            code: 'DMN_OUTPUT_VALUE_NOT_ALLOWED',
            file: fileLabel,
            detail: `Rule ${rule.id} outputEntry[${j}] '${rule.outEntries[j]}' is not listed in <outputValues>`,
          });
        }
      }
    }

    // DMN 1.5 §8.2.11 rule overlap check for UNIQUE tables (numeric AND non-numeric columns, incl. itemDefinition & not()).
    // Note: overlaps are legal and intended in PRIORITY tables (resolved by <outputValues> order).
    if (hp === 'UNIQUE') {
      const itemDefBaseType = new Map();
      for (const idef of extractTags(xml, 'itemDefinition')) {
        const name = idef.attrs.name;
        const tr = extractTags(idef.body, 'typeRef')[0];
        if (name && tr) itemDefBaseType.set(name, unescapeXml(tr.body).trim());
      }
      const parseNumericIntervalList = (expr) => {
        const parts = splitFeelList(expr);
        if (parts.length === 0) return null;
        const intervals = [];
        for (const p of parts) {
          const iv = parseNumericInterval(p);
          if (!iv) return null;
          intervals.push(iv);
        }
        return intervals;
      };

      const colTypes = inputs.map((inp, colIdx) => {
        const expr = extractOpenTags(inp.body, 'inputExpression')[0];
        const declared = expr?.attrs?.typeRef;
        if (declared) return itemDefBaseType.get(declared) ?? declared;
        // typeRef is optional in DMN15.xsd: infer 'number' when non-wildcard cells are numeric intervals/comparisons
        const nonWild = parsedRules.map((r) => (r.inEntries[colIdx] ?? '').trim()).filter((v) => v !== '' && v !== '-');
        if (nonWild.length > 0 && nonWild.every((v) => parseNumericIntervalList(v) !== null)) {
          return 'number';
        }
        return 'string';
      });

      const cellsCanOverlap = (exprA, exprB, typeRef) => {
        const a = (exprA ?? '').trim();
        const b = (exprB ?? '').trim();
        if (a === '-' || b === '-' || a === '' || b === '') return true;
        if (typeRef === 'number') {
          const listA = parseNumericIntervalList(a);
          const listB = parseNumericIntervalList(b);
          if (listA && listB) {
            return listA.some((ia) => listB.some((ib) => intervalsOverlap(ia, ib)));
          }
        }
        return nonNumericCellsCanOverlap(a, b);
      };

      for (let a = 0; a < parsedRules.length; a += 1) {
        for (let b = a + 1; b < parsedRules.length; b += 1) {
          const rA = parsedRules[a];
          const rB = parsedRules[b];
          let allColsOverlap = true;
          let hasNumericOverlap = false;
          for (let k = 0; k < inputs.length; k += 1) {
            if (!cellsCanOverlap(rA.inEntries[k], rB.inEntries[k], colTypes[k])) {
              allColsOverlap = false;
              break;
            }
            if (colTypes[k] === 'number' && parseNumericInterval(rA.inEntries[k]) && parseNumericInterval(rB.inEntries[k])) {
              hasNumericOverlap = true;
            }
          }
          if (allColsOverlap) {
            errors.push({
              code: hasNumericOverlap ? 'DMN_NUMERIC_RANGE_OVERLAP' : 'DMN_UNIQUE_RULE_OVERLAP',
              file: fileLabel,
              detail: `UNIQUE table '${tblId}' rules '${rA.id}' and '${rB.id}' can match simultaneously`,
            });
          }
        }
      }
    }
  }

  return errors;
}

function listFilesSafe(dirPath, ext) {
  if (!fs.existsSync(dirPath)) return [];
  const resolvedDir = path.resolve(dirPath);
  if (fs.lstatSync(resolvedDir).isSymbolicLink() || fs.realpathSync(resolvedDir) !== resolvedDir) {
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

  const bpmnDocs = [];
  for (const file of bpmnFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    const label = path.basename(file);
    errors.push(...validateBpmnXml(raw, label));
    const cleaned = stripComments(raw);
    for (const m of cleaned.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/g)) {
      allXmlIds.add(m[1] ?? m[2]);
    }
    bpmnDocs.push({ label, xml: cleaned });
  }

  // Cross-file CallActivity contract check (OMG BPMN 2.0.2 §10.2.5):
  // requires <bpmn:import>, namespace-qualified QName, and a None Start Event in target process.
  const processIndex = new Map();
  for (const doc of bpmnDocs) {
    const defs = extractOpenTags(doc.xml, 'definitions')[0]?.attrs ?? {};
    const tns = defs.targetNamespace ?? '';
    for (const proc of extractTags(doc.xml, 'process')) {
      const pid = proc.attrs.id;
      if (!pid) continue;
      // Exclude nested <subProcess> bodies so internal subProcess startEvents cannot mask a missing top-level None Start Event
      const topLevelBody = proc.body.replace(/<(?:[A-Za-z0-9_-]+:)?subProcess\b[\s\S]*?<\/(?:[A-Za-z0-9_-]+:)?subProcess>/g, '');
      const hasNoneStart = extractTags(topLevelBody, 'startEvent').some(
        (se) => !/<(?:[A-Za-z0-9_-]+:)?(?:message|timer|signal|conditional|error|escalation|compensate)EventDefinition\b/.test(se.body),
      );
      processIndex.set(`${tns}#${pid}`, { label: doc.label, pid, hasNoneStart });
      processIndex.set(pid, { label: doc.label, pid, hasNoneStart, tns });
    }
  }
  for (const doc of bpmnDocs) {
    const defs = extractOpenTags(doc.xml, 'definitions')[0]?.attrs ?? {};
    const imports = extractOpenTags(doc.xml, 'import').map((im) => im.attrs);
    for (const im of imports) {
      if (im.location && bpmnDir) {
        const baseDir = path.resolve(bpmnDir);
        const resolvedLoc = path.resolve(baseDir, im.location);
        const exists = fs.existsSync(resolvedLoc);
        const isSymlink = exists && (fs.lstatSync(resolvedLoc).isSymbolicLink() || fs.realpathSync(resolvedLoc) !== resolvedLoc);
        if (!resolvedLoc.startsWith(`${baseDir}${path.sep}`) || !exists || isSymlink) {
          errors.push({
            code: 'BPMN_IMPORT_MISSING_FILE',
            file: doc.label,
            detail: `<bpmn:import location="${im.location}"> escapes, is a symlink, or does not exist in BPMN directory`,
          });
        }
      }
    }
    for (const ca of extractOpenTags(doc.xml, 'callActivity')) {
      const ce = ca.attrs.calledElement;
      if (!ce) continue;
      if (ce.includes(':')) {
        const [prefix, localPid] = ce.split(':', 2);
        const ns = defs[`xmlns:${prefix}`];
        const hasImport = ns && imports.some((im) => im.namespace === ns);
        if (!hasImport) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_MISSING_IMPORT',
            file: doc.label,
            detail: `CallActivity '${ca.attrs.id}' references '${ce}' without matching <bpmn:import> for namespace '${ns ?? '?'}'`,
          });
        }
        const target = processIndex.get(`${ns ?? ''}#${localPid}`);
        if (!target) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_UNRESOLVED_TARGET',
            file: doc.label,
            detail: `CallActivity '${ca.attrs.id}' target '${ce}' not found in BPMN directory`,
          });
        } else if (!target.hasNoneStart) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_NO_NONE_START',
            file: doc.label,
            detail: `CallActivity '${ca.attrs.id}' targets '${localPid}' in '${target.label}' which lacks a None Start Event (OMG §10.2.5)`,
          });
        }
      } else {
        const localProc = extractTags(doc.xml, 'process').some((p) => p.attrs.id === ce);
        if (!localProc) {
          errors.push({
            code: 'BPMN_CALLACTIVITY_MISSING_IMPORT',
            file: doc.label,
            detail: `CallActivity '${ca.attrs.id}' references cross-file '${ce}' without namespace QName and <bpmn:import>`,
          });
        }
      }
    }
  }
  for (const file of dmnFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    const cleaned = stripComments(raw);
    for (const m of cleaned.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/g)) {
      allXmlIds.add(m[1] ?? m[2]);
    }
    errors.push(...validateDmnXml(raw, path.basename(file)));
  }

  let rcmAnchorsChecked = 0;
  if (rcmPath) {
    const resolvedRcm = path.resolve(rcmPath);
    let rcmStat;
    try {
      rcmStat = fs.lstatSync(resolvedRcm);
    } catch {
      throw new Error(`RCM file not found: ${rcmPath}`);
    }
    if (rcmStat.isSymbolicLink() || !rcmStat.isFile() || fs.realpathSync(resolvedRcm) !== resolvedRcm) {
      throw new Error(`Unsafe or symlinked RCM file rejected: ${rcmPath}`);
    }
    if (rcmStat.size > MAX_XML_BYTES) {
      throw new Error(`RCM file exceeds ${MAX_XML_BYTES} byte cap: ${rcmPath}`);
    }
    const rcmText = fs.readFileSync(resolvedRcm, 'utf8');
    for (const line of rcmText.split('\n')) {
      if (!/^\|\s*\*\*`RCM-\d+`\*\*/.test(line)) continue;
      const cols = line.split('|').map((c) => c.trim());
      // Column 9 is "BPMN / DMN Anchor"
      const anchorCol = cols[9] ?? '';
      for (const m of anchorCol.matchAll(/`([A-Za-z][A-Za-z0-9_]+)`/g)) {
        const anchorId = m[1];
        if (!/^(?:Start|Task|GW|Lane|Boundary|Throw|Call|End|Table|Sub|CHG_R|INC_R)/.test(anchorId)) continue;
        rcmAnchorsChecked += 1;
        if (!allXmlIds.has(anchorId)) {
          errors.push({
            code: 'RCM_ANCHOR_MISSING',
            file: path.basename(resolvedRcm),
            detail: `RCM anchor '${anchorId}' not found in canonical BPMN/DMN XML models`,
          });
        }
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

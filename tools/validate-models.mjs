#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Standalone Zero-Dependency OMG BPMN 2.0.2 & DMN 1.5 XML Validator (RCM-03 / RCM-04)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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

function stripComments(xml) {
  return xml.replace(/<!--[\s\S]*?-->/g, '');
}

function parseAttrs(raw) {
  const attrs = Object.create(null);
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*"([^"]*)"/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1]] = m[2];
  }
  return attrs;
}

function checkAntiXxe(xml, fileLabel, errors) {
  if (typeof xml === 'string' && Buffer.byteLength(xml, 'utf8') > MAX_XML_BYTES) {
    errors.push({ code: 'XML_SIZE_LIMIT_EXCEEDED', file: fileLabel, detail: `XML exceeds ${MAX_XML_BYTES} byte cap` });
    return false;
  }
  if (/<!DOCTYPE\b/i.test(xml) || /<!ENTITY\b/i.test(xml) || /<!NOTATION\b/i.test(xml)) {
    errors.push({ code: 'XML_XXE_FORBIDDEN', file: fileLabel, detail: 'Forbidden <!DOCTYPE, <!ENTITY, or <!NOTATION declaration detected' });
    return false;
  }
  return true;
}

function extractTags(xml, tagName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${tagName}\\b([^>]*?)(?:/>|>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${tagName}>)`, 'g');
  const results = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    results.push({ attrs: parseAttrs(m[1] ?? ''), body: m[2] ?? '', rawAttrs: m[1] ?? '' });
  }
  return results;
}

function extractOpenTags(xml, tagName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${tagName}\\b([^>]*?)/?>`, 'g');
  const results = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    results.push({ attrs: parseAttrs(m[1] ?? '') });
  }
  return results;
}

/**
 * Validate a single BPMN 2.0.2 XML string.
 */
export function validateBpmnXml(rawXml, fileLabel = '<memory.bpmn>') {
  const errors = [];
  if (!checkAntiXxe(rawXml, fileLabel, errors)) {
    return errors;
  }
  const xml = stripComments(rawXml);

  if (!xml.includes(BPMN_NS)) {
    errors.push({ code: 'BPMN_MISSING_OMG_NS', file: fileLabel, detail: `Missing OMG BPMN 2.0.2 namespace (${BPMN_NS})` });
  }

  // Collect participants / pools
  const participants = extractOpenTags(xml, 'participant');
  const processToPool = new Map();
  const poolIds = new Set();
  for (const p of participants) {
    if (p.attrs.id) poolIds.add(p.attrs.id);
    if (p.attrs.processRef && p.attrs.id) {
      processToPool.set(p.attrs.processRef, p.attrs.id);
    }
  }

  // Extract processes
  const processes = extractTags(xml, 'process');
  if (processes.length === 0) {
    errors.push({ code: 'BPMN_NO_PROCESS', file: fileLabel, detail: 'No <bpmn:process> element found' });
    return errors;
  }

  const nodeToPool = new Map();
  const requiredShapeIds = new Set([...poolIds]);
  const requiredEdgeIds = new Set();

  for (const proc of processes) {
    const procId = proc.attrs.id ?? '<unnamed>';
    const poolId = processToPool.get(procId) ?? procId;
    const body = proc.body;

    // Lanes
    for (const lane of extractOpenTags(body, 'lane')) {
      if (lane.attrs.id) requiredShapeIds.add(lane.attrs.id);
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
        flowNodes.set(id, { tag, attrs: el.attrs });
        nodeToPool.set(id, poolId);
        requiredShapeIds.add(id);
        if (el.attrs.isForCompensation === 'true') {
          compTargets.add(id);
        }
      }
    }

    // Check boundary events (Error must be interrupting; Compensation must be non-interrupting & associated)
    for (const be of extractTags(body, 'boundaryEvent')) {
      const id = be.attrs.id;
      if (!id) continue;
      const cancelAct = be.attrs.cancelActivity !== 'false';
      const isError = /<(?:[A-Za-z0-9_-]+:)?errorEventDefinition\b/.test(be.body);
      const isComp = /<(?:[A-Za-z0-9_-]+:)?compensateEventDefinition\b/.test(be.body);
      boundaryInfo.set(id, { cancelAct, isError, isComp, attachedToRef: be.attrs.attachedToRef });

      if (isError && !cancelAct) {
        errors.push({ code: 'BPMN_ERROR_BOUNDARY_NON_INTERRUPTING', file: fileLabel, detail: `Error boundary ${id} must be interrupting` });
      }
      if (isComp && cancelAct) {
        errors.push({ code: 'BPMN_COMPENSATION_BOUNDARY_INTERRUPTING', file: fileLabel, detail: `Compensation boundary ${id} must be non-interrupting (cancelActivity="false")` });
      }
      if (!be.attrs.attachedToRef || !flowNodes.has(be.attrs.attachedToRef)) {
        errors.push({ code: 'BPMN_BOUNDARY_ORPHAN', file: fileLabel, detail: `Boundary event ${id} missing valid attachedToRef` });
      }
    }

    // Sequence flows
    const seqFlows = extractOpenTags(body, 'sequenceFlow');
    const outMap = new Map();
    const inMap = new Map();
    for (const id of flowNodes.keys()) {
      outMap.set(id, []);
      inMap.set(id, []);
    }

    for (const sf of seqFlows) {
      const { id, sourceRef, targetRef } = sf.attrs;
      if (id) requiredEdgeIds.add(id);
      if (!sourceRef || !targetRef || !flowNodes.has(sourceRef) || !flowNodes.has(targetRef)) {
        errors.push({ code: 'BPMN_SEQFLOW_BROKEN_REF', file: fileLabel, detail: `SequenceFlow ${id ?? '?'} references node outside process ${procId} (cross-pool or missing)` });
        continue;
      }
      outMap.get(sourceRef).push({ id, targetRef });
      inMap.get(targetRef).push({ id, sourceRef });
    }

    // Associations (for compensation handlers)
    const compAssociatedSources = new Set();
    for (const assoc of extractOpenTags(body, 'association')) {
      const { id, sourceRef, targetRef } = assoc.attrs;
      if (id) requiredEdgeIds.add(id);
      if (!sourceRef || !targetRef || !flowNodes.has(sourceRef) || !flowNodes.has(targetRef)) {
        errors.push({ code: 'BPMN_ASSOC_BROKEN_REF', file: fileLabel, detail: `Association ${id ?? '?'} has invalid endpoint` });
      } else if (boundaryInfo.get(sourceRef)?.isComp) {
        compAssociatedSources.add(sourceRef);
        if (!compTargets.has(targetRef)) {
          errors.push({ code: 'BPMN_COMPENSATION_TARGET_INVALID', file: fileLabel, detail: `Association ${id ?? '?'} target ${targetRef} must set isForCompensation="true"` });
        }
      }
    }
    for (const [beId, be] of boundaryInfo.entries()) {
      if (be.isComp && !compAssociatedSources.has(beId)) {
        errors.push({ code: 'BPMN_COMPENSATION_MISSING_ASSOC', file: fileLabel, detail: `Compensation boundary ${beId} lacks an <association> to a compensation handler` });
      }
    }

    // Check XOR gateways with >= 2 outgoing flows have default
    for (const [id, info] of flowNodes.entries()) {
      if (info.tag === 'exclusiveGateway') {
        const outs = outMap.get(id) ?? [];
        if (outs.length >= 2) {
          const defId = info.attrs.default;
          if (!defId || !outs.some((o) => o.id === defId)) {
            errors.push({ code: 'BPMN_XOR_MISSING_DEFAULT', file: fileLabel, detail: `ExclusiveGateway ${id} splits into ${outs.length} paths without a valid default flow` });
          }
        }
      }
    }

    // Soundness BFS: identify start & end nodes in process scope (excluding nested subProcess internals handled separately)
    const nestedIds = new Set();
    for (const spBody of subProcessBodies.values()) {
      for (const tag of FLOW_NODE_TAGS) {
        for (const el of extractOpenTags(spBody, tag)) {
          if (el.attrs.id) nestedIds.add(el.attrs.id);
        }
      }
    }

    const topNodes = [...flowNodes.entries()].filter(([id]) => !nestedIds.has(id));
    const starts = topNodes.filter(([, info]) => info.tag === 'startEvent').map(([id]) => id);
    const ends = topNodes.filter(([, info]) => info.tag === 'endEvent').map(([id]) => id);

    if (starts.length === 0) {
      errors.push({ code: 'BPMN_NO_START_EVENT', file: fileLabel, detail: `Process ${procId} has no StartEvent` });
    }
    if (ends.length === 0) {
      errors.push({ code: 'BPMN_NO_END_EVENT', file: fileLabel, detail: `Process ${procId} has no EndEvent` });
    }

    // Forward reachability (include boundary events attached to reachable activities + compensation targets)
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

    // Reverse reachability to EndEvent (no sink traps, except compensation boundary/targets)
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

    // Internal SubProcess soundness BFS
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
    }
  }

  // Message flows: must cross pools (never intra-pool)
  const msgFlows = extractOpenTags(xml, 'messageFlow');
  for (const mf of msgFlows) {
    const { id, sourceRef, targetRef } = mf.attrs;
    if (id) requiredEdgeIds.add(id);
    const srcPool = poolIds.has(sourceRef) ? sourceRef : nodeToPool.get(sourceRef);
    const tgtPool = poolIds.has(targetRef) ? targetRef : nodeToPool.get(targetRef);
    if (!srcPool || !tgtPool) {
      errors.push({ code: 'BPMN_MSGFLOW_BROKEN_REF', file: fileLabel, detail: `MessageFlow ${id ?? '?'} references unknown endpoint` });
    } else if (srcPool === tgtPool) {
      errors.push({ code: 'BPMN_MSGFLOW_SAME_POOL', file: fileLabel, detail: `MessageFlow ${id ?? '?'} connects nodes within the same Pool (${srcPool})` });
    }
  }

  // BPMN DI coverage: 100% shapes & 100% edges with >= 2 waypoints
  const shapes = new Set(extractOpenTags(xml, 'BPMNShape').map((s) => s.attrs.bpmnElement).filter(Boolean));
  for (const id of requiredShapeIds) {
    if (!shapes.has(id)) {
      errors.push({ code: 'BPMN_DI_MISSING_SHAPE', file: fileLabel, detail: `Missing <bpmndi:BPMNShape> for element ${id}` });
    }
  }

  const edgesMap = new Map();
  for (const edge of extractTags(xml, 'BPMNEdge')) {
    const elId = edge.attrs.bpmnElement;
    if (!elId) continue;
    const waypoints = extractOpenTags(edge.body, 'waypoint');
    edgesMap.set(elId, waypoints.length);
  }
  for (const id of requiredEdgeIds) {
    if (!edgesMap.has(id)) {
      errors.push({ code: 'BPMN_DI_MISSING_EDGE', file: fileLabel, detail: `Missing <bpmndi:BPMNEdge> for flow ${id}` });
    } else if (edgesMap.get(id) < 2) {
      errors.push({ code: 'BPMN_DI_INSUFFICIENT_WAYPOINTS', file: fileLabel, detail: `BPMNEdge for ${id} requires >= 2 waypoints` });
    }
  }

  return errors;
}

/**
 * Validate a single DMN 1.5 XML string.
 */
export function validateDmnXml(rawXml, fileLabel = '<memory.dmn>') {
  const errors = [];
  if (!checkAntiXxe(rawXml, fileLabel, errors)) {
    return errors;
  }
  const xml = stripComments(rawXml);

  if (!xml.includes(DMN15_NS)) {
    errors.push({ code: 'DMN_MISSING_15_NS', file: fileLabel, detail: `Missing OMG DMN 1.5 namespace (${DMN15_NS})` });
  }

  // Collect DRD IDs for href integrity
  const definedIds = new Set();
  for (const tag of ['inputData', 'decision', 'knowledgeSource', 'businessKnowledgeModel']) {
    for (const el of extractOpenTags(xml, tag)) {
      if (el.attrs.id) definedIds.add(el.attrs.id);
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

    for (const out of outputs) {
      const outId = out.attrs.id ?? '<unnamed>';
      if (!/<(?:[A-Za-z0-9_-]+:)?defaultOutputEntry\b/.test(out.body)) {
        errors.push({ code: 'DMN_MISSING_DEFAULT_OUTPUT', file: fileLabel, detail: `Output ${outId} in ${tblId} lacks fail-closed <defaultOutputEntry>` });
      }
      if ((hp === 'PRIORITY' || hp === 'OUTPUT ORDER') && !/<(?:[A-Za-z0-9_-]+:)?outputValues\b/.test(out.body)) {
        errors.push({ code: 'DMN_PRIORITY_MISSING_OUTPUT_VALUES', file: fileLabel, detail: `Output ${outId} in ${hp} table ${tblId} requires <outputValues>` });
      }
    }

    for (const rule of rules) {
      const ruleId = rule.attrs.id ?? '<unnamed>';
      const inEntries = extractTags(rule.body, 'inputEntry');
      const outEntries = extractTags(rule.body, 'outputEntry');
      if (inEntries.length !== inputs.length) {
        errors.push({ code: 'DMN_RULE_INPUT_ARITY', file: fileLabel, detail: `Rule ${ruleId} has ${inEntries.length} inputEntries, expected ${inputs.length}` });
      }
      if (outEntries.length !== outputs.length) {
        errors.push({ code: 'DMN_RULE_OUTPUT_ARITY', file: fileLabel, detail: `Rule ${ruleId} has ${outEntries.length} outputEntries, expected ${outputs.length}` });
      }
    }
  }

  return errors;
}

function listFilesSafe(dirPath, ext) {
  if (!fs.existsSync(dirPath)) return [];
  if (fs.lstatSync(dirPath).isSymbolicLink()) {
    throw new Error(`Symlink rejected as models directory: ${dirPath}`);
  }
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new Error(`Symlink rejected in models directory: ${entry.name}`);
    }
    if (entry.isFile() && entry.name.endsWith(ext)) {
      const full = path.join(dirPath, entry.name);
      if (fs.lstatSync(full).size > MAX_XML_BYTES) {
        throw new Error(`XML file exceeds ${MAX_XML_BYTES} byte cap: ${entry.name}`);
      }
      files.push(full);
    }
  }
  return files.sort();
}

export function validateModelDirectories({ bpmnDir, dmnDir }) {
  const bpmnFiles = listFilesSafe(bpmnDir, '.bpmn');
  const dmnFiles = listFilesSafe(dmnDir, '.dmn');
  const errors = [];

  for (const file of bpmnFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    errors.push(...validateBpmnXml(raw, path.basename(file)));
  }
  for (const file of dmnFiles) {
    const raw = fs.readFileSync(file, 'utf8');
    errors.push(...validateDmnXml(raw, path.basename(file)));
  }

  return {
    tool: 'validate-models',
    version: '1.0.0',
    bpmn_scanned: bpmnFiles.length,
    dmn_scanned: dmnFiles.length,
    errors_count: errors.length,
    errors,
    status: errors.length === 0 && bpmnFiles.length > 0 && dmnFiles.length > 0 ? 'PASS' : 'FAIL',
  };
}

function parseCliArgs(argv) {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const args = {
    bpmnDir: path.join(repoRoot, 'models', 'bpmn'),
    dmnDir: path.join(repoRoot, 'models', 'dmn'),
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--bpmn-dir' && argv[i + 1]) {
      args.bpmnDir = path.resolve(argv[++i]);
    } else if (token === '--dmn-dir' && argv[i + 1]) {
      args.dmnDir = path.resolve(argv[++i]);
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
      console.log('Usage: node tools/validate-models.mjs [--bpmn-dir <dir>] [--dmn-dir <dir>] [--json]');
      process.exit(0);
    }
    const report = validateModelDirectories({ bpmnDir: cli.bpmnDir, dmnDir: cli.dmnDir });
    if (cli.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`[${report.status}] bpmn=${report.bpmn_scanned} dmn=${report.dmn_scanned} errors=${report.errors_count}`);
    }
    process.exit(report.status === 'PASS' ? 0 : 1);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Offline Process Mining CLI & Library (Zero-Dep Node.js ESM)
// Derives CHG-01 conformance dynamically from the canonical BPMN 2.0.2 XML graph.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_CHG01_BPMN = path.join(REPO_ROOT, 'models', 'bpmn', 'CHG-01-change-approval-collaboration.bpmn');
const MAX_XML_BYTES = 1_048_576;

export const CHG01_MILESTONE_NODE_MAP = Object.freeze({
  REQUEST_SUBMITTED: ['Task_SubmitRFC_01'],
  RISK_EVALUATED: ['Task_EvalDMN01_01'],
  APPROVAL_GRANTED: ['Task_SendApproval_01'],
  APPROVAL_REJECTED: ['Task_SendRejection_01'],
  CHANGE_DEPLOYED: ['Task_ExecuteRelease_01'],
  COMPENSATED_AND_ESCALATED: ['Throw_CompRollback_01', 'Call_OpenIncident_01'],
  CLOSED: ['End_ChangeReleased_01', 'End_IncidentOpened_01', 'End_ChangeRejected_01', 'End_SlaEscalated_01'],
});

function parseAttrs(raw) {
  const attrs = Object.create(null);
  const re = /([A-Za-z_][\w:.-]*)\s*=\s*"([^"]*)"/g;
  let m;
  while ((m = re.exec(raw)) !== null) {
    attrs[m[1]] = m[2];
  }
  return attrs;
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

/**
 * Extract a directed milestone transition graph directly from a BPMN 2.0.2 XML collaboration.
 * Respects message-catch synchronization barriers (messageCatch events require their incoming messageFlow).
 */
export function extractBpmnTransitionGraph(rawXml, milestoneNodeMap = CHG01_MILESTONE_NODE_MAP) {
  if (typeof rawXml !== 'string') {
    throw new TypeError('rawXml must be a string');
  }
  if (Buffer.byteLength(rawXml, 'utf8') > MAX_XML_BYTES) {
    throw new Error(`BPMN XML exceeds ${MAX_XML_BYTES} byte cap`);
  }
  if (/<!DOCTYPE\b/i.test(rawXml) || /<!ENTITY\b/i.test(rawXml) || /<!NOTATION\b/i.test(rawXml)) {
    throw new Error('Forbidden XXE declaration in BPMN XML');
  }

  const xml = rawXml.replace(/<!--[\s\S]*?-->/g, '');
  const adjacency = new Map();
  const addEdge = (src, tgt) => {
    if (!src || !tgt) return;
    if (!adjacency.has(src)) adjacency.set(src, new Set());
    adjacency.get(src).add(tgt);
  };

  // Identify message-catching intermediate events that act as collaboration barriers
  const messageCatchTargets = new Set();
  for (const mf of extractOpenTags(xml, 'messageFlow')) {
    if (mf.attrs.targetRef) {
      messageCatchTargets.add(mf.attrs.targetRef);
    }
    addEdge(mf.attrs.sourceRef, mf.attrs.targetRef);
  }

  const intermediateMsgCatches = new Set();
  for (const ice of extractTags(xml, 'intermediateCatchEvent')) {
    if (ice.attrs.id && /<(?:[A-Za-z0-9_-]+:)?messageEventDefinition\b/.test(ice.body) && messageCatchTargets.has(ice.attrs.id)) {
      intermediateMsgCatches.add(ice.attrs.id);
    }
  }

  // Sequence flows (do not bypass message-catch synchronization barriers from event-based gateways)
  for (const sf of extractOpenTags(xml, 'sequenceFlow')) {
    if (intermediateMsgCatches.has(sf.attrs.targetRef)) continue;
    addEdge(sf.attrs.sourceRef, sf.attrs.targetRef);
  }

  // Boundary events are triggered from their attached activity
  for (const be of extractOpenTags(xml, 'boundaryEvent')) {
    if (be.attrs.attachedToRef && be.attrs.id) {
      addEdge(be.attrs.attachedToRef, be.attrs.id);
    }
  }

  // Identify process startEvents (non-message-start root triggers) and endEvents
  const startNodeIds = [];
  for (const se of extractTags(xml, 'startEvent')) {
    if (se.attrs.id && !messageCatchTargets.has(se.attrs.id)) {
      startNodeIds.push(se.attrs.id);
    }
  }
  const endNodeIds = new Set(extractOpenTags(xml, 'endEvent').map((e) => e.attrs.id).filter(Boolean));

  // Reverse map: nodeId -> milestone name
  const nodeToMilestone = new Map();
  for (const [milestone, nodeIds] of Object.entries(milestoneNodeMap)) {
    for (const nodeId of nodeIds) {
      nodeToMilestone.set(nodeId, milestone);
    }
  }

  // BFS from a set of starting BPMN nodes to find the next reachable milestones without crossing another milestone
  const reachableNextMilestones = (seedNodes, originMilestone = null) => {
    const found = new Set();
    const visited = new Set(seedNodes);
    const queue = [...seedNodes];
    while (queue.length > 0) {
      const cur = queue.shift();
      for (const nxt of adjacency.get(cur) ?? []) {
        const ms = nodeToMilestone.get(nxt);
        if (ms && ms !== originMilestone) {
          found.add(ms);
          continue; // stop at first distinct milestone boundary
        }
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    return found;
  };

  const startMilestones = reachableNextMilestones(startNodeIds);
  const endMilestones = new Set();
  for (const [milestone, nodeIds] of Object.entries(milestoneNodeMap)) {
    if (nodeIds.some((id) => endNodeIds.has(id))) {
      endMilestones.add(milestone);
    }
  }

  const transitions = new Map();
  for (const [milestone, nodeIds] of Object.entries(milestoneNodeMap)) {
    transitions.set(milestone, reachableNextMilestones(nodeIds, milestone));
  }

  return {
    startMilestones,
    endMilestones,
    transitions,
  };
}

/**
 * Load a BPMN transition graph from disk with anti-symlink (lstatSync) protection.
 */
export function loadBpmnTransitionGraph(bpmnPath = DEFAULT_CHG01_BPMN, milestoneNodeMap = CHG01_MILESTONE_NODE_MAP) {
  const stat = fs.lstatSync(bpmnPath);
  if (stat.isSymbolicLink()) {
    throw new Error(`Symlink rejected for BPMN model: ${bpmnPath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`BPMN model path is not a regular file: ${bpmnPath}`);
  }
  if (stat.size > MAX_XML_BYTES) {
    throw new Error(`BPMN model exceeds ${MAX_XML_BYTES} byte cap: ${bpmnPath}`);
  }
  const rawXml = fs.readFileSync(bpmnPath, 'utf8');
  return extractBpmnTransitionGraph(rawXml, milestoneNodeMap);
}

/**
 * Check a single activity trace against a BPMN-derived milestone transition graph.
 */
export function checkTraceConformanceAgainstBpmn(trace, graph) {
  if (!Array.isArray(trace) || trace.length === 0) {
    return { conformant: false, violations: ['empty_trace'] };
  }
  const violations = [];
  if (!graph.startMilestones.has(trace[0])) {
    violations.push(`invalid_start:${trace[0]}`);
  }
  for (let i = 0; i < trace.length - 1; i += 1) {
    const from = trace[i];
    const to = trace[i + 1];
    const allowedNext = graph.transitions.get(from);
    if (!allowedNext || !allowedNext.has(to)) {
      violations.push(`illegal_transition:${from}->${to}`);
    }
  }
  const last = trace[trace.length - 1];
  if (!graph.endMilestones.has(last)) {
    violations.push(`invalid_end:${last}`);
  }
  return {
    conformant: violations.length === 0,
    violations,
  };
}

function percentile(sortedValues, p) {
  if (sortedValues.length === 0) return null;
  const idx = Math.ceil((p / 100) * sortedValues.length) - 1;
  const clamped = Math.max(0, Math.min(sortedValues.length - 1, idx));
  return Math.round(sortedValues[clamped] * 100) / 100;
}

/**
 * Compute process mining KPIs from an array of event objects, deriving CHG-01 conformance
 * dynamically from the canonical BPMN 2.0.2 XML graph.
 */
export function mineEventLog(events, options = {}) {
  const processFilter = options.processId ?? null;
  const minCases = Number.isInteger(options.minCases) && options.minCases >= 1 ? options.minCases : 5;
  const chg01Graph = options.bpmnXml
    ? extractBpmnTransitionGraph(options.bpmnXml)
    : loadBpmnTransitionGraph(options.bpmnPath ?? DEFAULT_CHG01_BPMN);

  if (!Array.isArray(events)) {
    throw new TypeError('events must be an array');
  }

  const filtered = processFilter
    ? events.filter((e) => e && e.process_id === processFilter)
    : events.filter((e) => e && typeof e.case_id === 'string');

  const casesMap = new Map();
  const dmnCounts = Object.create(null);
  let validEventsCount = 0;

  for (const ev of filtered) {
    if (!ev.case_id || !ev.activity) continue;
    validEventsCount += 1;
    if (!casesMap.has(ev.case_id)) {
      casesMap.set(ev.case_id, {
        case_id: ev.case_id,
        process_id: ev.process_id ?? 'UNKNOWN',
        events: [],
      });
    }
    casesMap.get(ev.case_id).events.push(ev);
    if (typeof ev.dmn_rule === 'string' && ev.dmn_rule.length > 0) {
      dmnCounts[ev.dmn_rule] = (dmnCounts[ev.dmn_rule] ?? 0) + 1;
    }
  }

  const casesCount = casesMap.size;
  if (casesCount < minCases) {
    return {
      tool: 'event-log-miner',
      version: '2.0.0',
      status: 'SKIP',
      reason: 'insufficient_sample_size',
      conformance_source: 'bpmn_graph',
      process_filter: processFilter ?? 'ALL',
      min_cases_required: minCases,
      cases_count: casesCount,
      events_count: validEventsCount,
      variants_count: 0,
      top_variants: [],
      cycle_time_minutes: { p50: null, p90: null, valid_samples: 0 },
      chg01_conformance_pct: null,
      chg01_first_pass_pct: null,
      chg01_non_conformant_cases: [],
      dmn_rule_distribution: dmnCounts,
    };
  }

  const variantCounts = new Map();
  const durationsMin = [];
  const nonConformantCases = [];
  let chg01Total = 0;
  let chg01Conformant = 0;
  let chg01FirstPass = 0;

  for (const c of casesMap.values()) {
    c.events.sort((a, b) => {
      const ta = Date.parse(a.timestamp);
      const tb = Date.parse(b.timestamp);
      if (Number.isFinite(ta) && Number.isFinite(tb)) return ta - tb;
      if (Number.isFinite(ta)) return -1;
      if (Number.isFinite(tb)) return 1;
      return 0;
    });
    const trace = c.events.map((e) => e.activity);
    const variantKey = `${c.process_id}: ${trace.join(' -> ')}`;
    variantCounts.set(variantKey, (variantCounts.get(variantKey) ?? 0) + 1);

    const startMs = Date.parse(c.events[0].timestamp);
    const endMs = Date.parse(c.events[c.events.length - 1].timestamp);
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      durationsMin.push((endMs - startMs) / 60000);
    }

    if (c.process_id === 'CHG-01') {
      chg01Total += 1;
      const check = checkTraceConformanceAgainstBpmn(trace, chg01Graph);
      if (check.conformant) {
        chg01Conformant += 1;
      } else {
        nonConformantCases.push({ case_id: c.case_id, violations: check.violations });
      }
      const hasCompensation = trace.includes('COMPENSATED_AND_ESCALATED');
      const lastOutcome = c.events[c.events.length - 1]?.outcome;
      if (check.conformant && !hasCompensation && lastOutcome === 'success') {
        chg01FirstPass += 1;
      }
    }
  }

  durationsMin.sort((a, b) => a - b);
  const topVariants = [...variantCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([variant, count]) => ({ variant, count }));

  return {
    tool: 'event-log-miner',
    version: '2.0.0',
    status: 'PASS',
    reason: null,
    conformance_source: 'bpmn_graph',
    process_filter: processFilter ?? 'ALL',
    min_cases_required: minCases,
    cases_count: casesCount,
    events_count: validEventsCount,
    variants_count: variantCounts.size,
    top_variants: topVariants,
    cycle_time_minutes: {
      p50: percentile(durationsMin, 50),
      p90: percentile(durationsMin, 90),
      valid_samples: durationsMin.length,
    },
    chg01_conformance_pct: chg01Total > 0 ? Math.round((chg01Conformant / chg01Total) * 10000) / 100 : null,
    chg01_first_pass_pct: chg01Total > 0 ? Math.round((chg01FirstPass / chg01Total) * 10000) / 100 : null,
    chg01_non_conformant_cases: nonConformantCases,
    dmn_rule_distribution: dmnCounts,
  };
}

function parseCliArgs(argv) {
  const args = { inFile: null, bpmnFile: null, processId: null, minCases: 5, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--in' && argv[i + 1]) {
      args.inFile = argv[++i];
    } else if (token === '--bpmn' && argv[i + 1]) {
      args.bpmnFile = argv[++i];
    } else if (token === '--process-id' && argv[i + 1]) {
      args.processId = argv[++i];
    } else if (token === '--min-cases' && argv[i + 1]) {
      const parsedMin = Number(argv[++i]);
      if (!Number.isInteger(parsedMin) || parsedMin < 1) {
        throw new Error('--min-cases must be a positive integer');
      }
      args.minCases = parsedMin;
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
      console.log('Usage: node automation/event-log-miner.mjs --in <file.json> [--bpmn <CHG-01.bpmn>] [--process-id CHG-01] [--min-cases 5] [--json]');
      process.exit(0);
    }
    const defaultInput = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'sample-event-log.json');
    const targetPath = path.resolve(cli.inFile ?? defaultInput);
    const stat = fs.lstatSync(targetPath);
    if (stat.isSymbolicLink()) {
      throw new Error(`Symlink rejected for event log: ${targetPath}`);
    }
    const raw = fs.readFileSync(targetPath, 'utf8');
    const parsed = JSON.parse(raw);
    const events = Array.isArray(parsed) ? parsed : parsed.events;
    const report = mineEventLog(events, {
      processId: cli.processId,
      minCases: cli.minCases,
      bpmnPath: cli.bpmnFile ? path.resolve(cli.bpmnFile) : DEFAULT_CHG01_BPMN,
    });
    if (cli.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`[${report.status}] cases=${report.cases_count} variants=${report.variants_count} chg01_conformance=${report.chg01_conformance_pct}% p50=${report.cycle_time_minutes.p50}m p90=${report.cycle_time_minutes.p90}m`);
    }
    process.exit(0);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

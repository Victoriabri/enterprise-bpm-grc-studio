#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Zero-Dependency Directed Mutation Testing Runner (runs in isolated os.tmpdir(), never mutates repo tree)

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const MUTATIONS = [
  // Domain 1: BPMN Soundness / Metamodelo
  {
    id: 'M1-1',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Disable BPMN_DEAD_TRANSITION check in runBoundedSoundness',
    target: 'if (!firedAcrossScope.has(nid)) {',
    replacement: 'if (false && !firedAcrossScope.has(nid)) {',
  },
  {
    id: 'M1-2',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Relax loopCardinality <= 0 to < 0 (allows loopCardinality=0)',
    target: 'if (!txt || (Number.isFinite(asNum) && (!Number.isInteger(asNum) || asNum <= 0))) {',
    replacement: 'if (!txt || (Number.isFinite(asNum) && (!Number.isInteger(asNum) || asNum < 0))) {',
  },
  {
    id: 'M1-3',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Disable EventBasedGateway (§10.5.5) rules',
    target: "if (info.tag === 'eventBasedGateway') {",
    replacement: "if (false && info.tag === 'eventBasedGateway') {",
  },
  {
    id: 'M1-4',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Disable structural deadlock detection (option-to-complete)',
    target: 'if (!canComplete.has(st)) {',
    replacement: 'if (false && !canComplete.has(st)) {',
  },

  // Domain 2: DMN / FEEL Hit Policies
  {
    id: 'M2-1',
    domain: 'DMN/FEEL Hit Policies',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Flip COLLECT MAX comparator on strings (v > acc -> v < acc)',
    target: "table.aggregation === 'MIN' ? (v < acc ? v : acc) : (v > acc ? v : acc),",
    replacement: "table.aggregation === 'MIN' ? (v < acc ? v : acc) : (v < acc ? v : acc),",
  },
  {
    id: 'M2-2',
    domain: 'DMN/FEEL Hit Policies',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Ignore <defaultOutputEntry> in RULE ORDER / OUTPUT ORDER',
    target: 'return { ruleId: null, matched: false, output: hasAnyDefault ? [buildDefaultScalarOrObj()] : [] };',
    replacement: 'return { ruleId: null, matched: false, output: [] };',
  },
  {
    id: 'M2-3',
    domain: 'DMN/FEEL Hit Policies',
    file: 'tools/validate-models.mjs',
    desc: 'Drop transitive allowedValues inheritance in itemDefinition',
    target: 'allowedExprs.push(itemDefAllowedValues.get(cur));',
    replacement: '/* mutated: drop inherited allowedValues */',
  },
  {
    id: 'M2-4',
    domain: 'DMN/FEEL Hit Policies',
    file: 'models/dmn/DMN-02-incident-severity-routing.dmn',
    desc: 'Mutate real DMN-02 model: >= 3 to > 3 (boundary gap at recurrence_7d = 3)',
    target: '<inputEntry id="IR3_I3"><text>&gt;= 3</text></inputEntry>',
    replacement: '<inputEntry id="IR3_I3"><text>&gt; 3</text></inputEntry>',
  },

  // Domain 3: Parser XML / Namespaces
  {
    id: 'M3-1',
    domain: 'Parser XML/NS',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Disable unpaired UTF-16 surrogate rejection in parseXmlStrict',
    target: 'if (UNPAIRED_SURROGATE_RE.test(xml)) {',
    replacement: 'if (false && UNPAIRED_SURROGATE_RE.test(xml)) {',
  },
  {
    id: 'M3-2',
    domain: 'Parser XML/NS',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Disable reserved namespace URI rejection on xmlns:<pfx>',
    target: "attrs[k] === 'http://www.w3.org/2000/xmlns/' ||\n          attrs[k] === 'http://www.w3.org/XML/1998/namespace'",
    replacement: 'false',
  },
  {
    id: 'M3-3',
    domain: 'Parser XML/NS',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Disable MAX_XML_DEPTH=64 DoS guard',
    target: 'if (stack.length >= MAX_XML_DEPTH) {',
    replacement: 'if (false && stack.length >= MAX_XML_DEPTH) {',
  },
  {
    id: 'M3-4',
    domain: 'Parser XML/NS',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Disable duplicate expanded attribute check (XML NS 1.0 §6.3)',
    target: 'if (seenExpandedAttrs.has(expandedKey)) {',
    replacement: 'if (false && seenExpandedAttrs.has(expandedKey)) {',
  },

  // Domain 4: Webhook / Crypto / Replay
  {
    id: 'M4-1',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Relax DEFAULT_MAX_PAST_SKEW_SEC from 300 to 350',
    target: 'const DEFAULT_MAX_PAST_SKEW_SEC = 300;',
    replacement: 'const DEFAULT_MAX_PAST_SKEW_SEC = 350;',
  },
  {
    id: 'M4-2',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Relax DEFAULT_MAX_FUTURE_SKEW_SEC from 30 to 150',
    target: 'const DEFAULT_MAX_FUTURE_SKEW_SEC = 30;',
    replacement: 'const DEFAULT_MAX_FUTURE_SKEW_SEC = 150;',
  },
  {
    id: 'M4-3',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Remove maxPastSkewSec < 0 || > 3600 bounds check',
    target: 'maxPastSkewSec < 0 ||\n    maxPastSkewSec > 3600 ||',
    replacement: 'false ||',
  },
  {
    id: 'M4-4',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Bypass crypto.timingSafeEqual in verifyHmacSignature',
    target: 'if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) {',
    replacement: 'if (false && !crypto.timingSafeEqual(providedBuf, expectedBuf)) {',
  },

  // Domain 5: Process Mining / sod_audit / IPE-01
  {
    id: 'M5-1',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable approval_before_risk_eval_complete causal SoD check',
    target: 'if (approveEvents.some((a) => a._startMs < minRiskCompleteMs)) {',
    replacement: 'if (false && approveEvents.some((a) => a._startMs < minRiskCompleteMs)) {',
  },
  {
    id: 'M5-2',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Remove Unicode NFKC & Cf format-char stripping in normActor',
    target: "v.normalize('NFKC').replace(/\\p{Cf}/gu, '').trim().toLowerCase()",
    replacement: 'v.trim().toLowerCase()',
  },
  {
    id: 'M5-3',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable requester_equals_secondary_approver SoD check',
    target: 'if (secActor && (reqActors.has(secActor) || reqSkeletons.has(toConfusableSkeleton(secActor)))) {',
    replacement: 'if (false && secActor && (reqActors.has(secActor) || reqSkeletons.has(toConfusableSkeleton(secActor)))) {',
  },
  {
    id: 'M5-4',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Off-by-one on CHG-01 SLA threshold (> to >=)',
    target: 'if (slaMeasuredMs > slaThresholdMs) {',
    replacement: 'if (slaMeasuredMs >= slaThresholdMs) {',
  },
  // Audit-R2 directed mutants (F-07, F-11, F-14, F-16, F-17)
  {
    id: 'M1-5',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Disable BPMN_BOUNDARY_HAS_INCOMING check (OMG §10.4.4)',
    target: "if (info.tag === 'boundaryEvent' && ins.length > 0) {",
    replacement: "if (false && info.tag === 'boundaryEvent' && ins.length > 0) {",
  },
  {
    id: 'M2-5',
    domain: 'DMN/FEEL Hit Policies',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Revert COLLECT COUNT numeric defaultOutputEntry to hardcoded 1 (OMG §8.3.2)',
    target: "if (typeof defVal === 'number' && Number.isFinite(defVal)) {\n            return { ruleId: null, matched: false, output: defVal };\n          }",
    replacement: "if (false && typeof defVal === 'number' && Number.isFinite(defVal)) {\n            return { ruleId: null, matched: false, output: defVal };\n          }",
  },
  {
    id: 'M3-5',
    domain: 'Parser XML/NS',
    file: 'automation/dmn-evaluator.mjs',
    desc: 'Disable reserved xmlns element prefix rejection (W3C XML NS 1.0 §3)',
    target: "if (tagPrefix === 'xmlns') {",
    replacement: "if (false && tagPrefix === 'xmlns') {",
  },
  {
    id: 'M3-6',
    domain: 'Parser XML/NS',
    file: 'automation/render-di-svg.mjs',
    desc: 'Disable BPMN root <definitions> validation in renderBpmnToSvg (CWE-436)',
    target: "if (astRoot.localName !== 'definitions' || astRoot.namespaceUri !== BPMN_NS) {",
    replacement: "if (false && (astRoot.localName !== 'definitions' || astRoot.namespaceUri !== BPMN_NS)) {",
  },
  {
    id: 'M4-5',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Disable fail-closed replayCache check when signed timestamp is missing (CWE-294)',
    target: "tsPrefix === null ||\n      parsedTsSec === null",
    replacement: 'false',
  },
  {
    id: 'M5-5',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Revert INC-01 multi-classification SLA check to first SEVERITY_CLASSIFIED only',
    target: "const sevEvents = events.filter((e) => e.activity === 'SEVERITY_CLASSIFIED');",
    replacement: "const sevEvents = [events.find((e) => e.activity === 'SEVERITY_CLASSIFIED')].filter(Boolean);",
  },
];

function copyDirExcludingGit(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirExcludingGit(s, d);
    } else if (entry.isFile()) {
      fs.copyFileSync(s, d);
    }
  }
}

function runCmd(cwd, cmd, args) {
  try {
    execFileSync(cmd, args, { cwd, stdio: 'pipe', timeout: 20_000 });
    return true;
  } catch {
    return false;
  }
}

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'bpm-mutation-check-'));
try {
  copyDirExcludingGit(REPO_ROOT, sandbox);
  const results = [];
  for (const m of MUTATIONS) {
    const fullPath = path.join(sandbox, m.file);
    const orig = fs.readFileSync(fullPath, 'utf8');
    if (!orig.includes(m.target)) {
      throw new Error(`Mutation target not found for ${m.id} in ${m.file}`);
    }
    fs.writeFileSync(fullPath, orig.replace(m.target, m.replacement), 'utf8');
    let valOk = false;
    let mineOk = false;
    let testOk = false;
    try {
      valOk = runCmd(sandbox, 'npm', ['run', 'validate']);
      mineOk = runCmd(sandbox, 'npm', ['run', 'mine:synthetic-fixture']);
      testOk = runCmd(sandbox, 'npm', ['test']);
    } finally {
      fs.writeFileSync(fullPath, orig, 'utf8');
    }
    const killedBy = [];
    if (!valOk) killedBy.push('validate');
    if (!mineOk) killedBy.push('mine');
    if (!testOk) killedBy.push('test');
    results.push({
      id: m.id,
      domain: m.domain,
      file: m.file,
      status: killedBy.length > 0 ? 'KILLED' : 'SURVIVED',
      killedBy: killedBy.join(',') || '-',
      desc: m.desc,
    });
  }

  const killed = results.filter((r) => r.status === 'KILLED').length;
  const survived = results.length - killed;
  const summary = {
    tool: 'mutation-check',
    total: results.length,
    killed,
    survived,
    mutation_score_pct: Math.round((killed / results.length) * 10000) / 100,
    status: survived === 0 ? 'PASS' : 'FAIL',
    results,
  };
  console.log(JSON.stringify(summary, null, 2));
  process.exit(survived === 0 ? 0 : 1);
} finally {
  fs.rmSync(sandbox, { recursive: true, force: true });
}

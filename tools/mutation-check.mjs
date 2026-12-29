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
    desc: 'Relax loopCardinality positive integer regex to allow 0',
    target: 'const isPosInt = /^[1-9]\\d*$/.test(txt);',
    replacement: 'const isPosInt = /^\\d+$/.test(txt);',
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
    target: 'if (approveEvents.some((a) => a._startMs < maxRiskCompleteMs)) {',
    replacement: 'if (false && approveEvents.some((a) => a._startMs < maxRiskCompleteMs)) {',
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
    target: "if (typeof defVal === 'number') {\n            if (!Number.isInteger(defVal) || defVal < 0) {\n              throw new Error(`DMN_COLLECT_INVALID_COUNT_DEFAULT: COLLECT COUNT numeric defaultOutputEntry must be a non-negative integer in '${table.id}'`);\n            }\n            return { ruleId: null, matched: false, output: defVal };\n          }",
    replacement: "if (false && typeof defVal === 'number') {\n            return { ruleId: null, matched: false, output: defVal };\n          }",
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
  // --- Audit-R3 Root-Cause Targeted Mutants ---
  {
    id: 'M1-6',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Omit <bpmn:transaction> from subProcessNodes container validation (F-03)',
    target: 'const subProcessNodes = findNodesByLocalName(proc, SUBPROCESS_CONTAINER_TAGS, BPMN_NS);',
    replacement: "const subProcessNodes = findNodesByLocalName(proc, 'subProcess', BPMN_NS);",
  },
  {
    id: 'M1-7',
    domain: 'BPMN Soundness/Metamodelo',
    file: 'tools/validate-models.mjs',
    desc: 'Disable OMG §13.2.2 !reachesActive clause in Völzer OR-join check (F-09)',
    target: 'if (reachesMissing && !reachesActive) return true;',
    replacement: 'if (reachesMissing) return true;',
  },
  {
    id: 'M2-6',
    domain: 'DMN/FEEL Hit Policies',
    file: 'tools/validate-models.mjs',
    desc: 'Revert omitted DMN inputExpression typeRef from Any to string (F-12)',
    target: "return { baseType: 'Any', isCollection: false };",
    replacement: "return { baseType: 'string', isCollection: false };",
  },
  {
    id: 'M2-7',
    domain: 'DMN/FEEL Hit Policies',
    file: 'tools/validate-models.mjs',
    desc: 'Remove open-interval guard in isValidBpmnFeelCondition (F-14)',
    target: 'if (!isIntervalLiteral) {',
    replacement: 'if (true) {',
  },
  {
    id: 'M3-7',
    domain: 'Parser XML/NS',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable BPMN root <definitions> check in extractBpmnTransitionGraph (F-15)',
    target: "if (root.localName !== 'definitions' || root.namespaceUri !== BPMN_NS) {",
    replacement: 'if (false) {',
  },
  {
    id: 'M3-8',
    domain: 'Parser XML/NS',
    file: 'automation/render-di-svg.mjs',
    desc: 'Disable duplicate XML id rejection in renderBpmnToSvg (F-15)',
    target: 'if (seenIds.has(node.attrs.id)) {',
    replacement: 'if (false && seenIds.has(node.attrs.id)) {',
  },
  {
    id: 'M4-6',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Disable default module-level replayCache in processJiraWebhook (F-07c)',
    target: 'const effectiveReplayCache = replayCache === undefined ? DEFAULT_REPLAY_CACHE : replayCache;',
    replacement: 'const effectiveReplayCache = replayCache;',
  },
  {
    id: 'M4-7',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/webhook-handler.mjs',
    desc: 'Remove Unicode Cf format-char rejection from FORBIDDEN_SUMMARY_RE (F-18)',
    target: 'export const FORBIDDEN_SUMMARY_RE = /[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\p{Cs}\\u034f\\u115f\\u1160\\u17b4\\u17b5\\u180e\\ufffe\\uffff]/u;',
    replacement: 'export const FORBIDDEN_SUMMARY_RE = /[\\x00-\\x1f\\x7f-\\x9f\\u202A-\\u202E\\u2066-\\u2069]/;',
  },
  {
    id: 'M5-6',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable --expected-sha256 vs manifest sha256 constant-time cross-check (F-01)',
    target: 'if (aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {',
    replacement: 'if (false) {',
  },
  {
    id: 'M5-7',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable strict RFC 4648 canonical Base64 check in verifyManifestSignature (F-08)',
    target: "if (!/^[A-Za-z0-9+/]{86}==$/.test(sigStr)) {\n      return { valid: false, reason: 'invalid_signature_encoding' };\n    }\n    const sigBuf = Buffer.from(sigStr, 'base64');\n    if (sigBuf.length !== 64 || sigBuf.toString('base64') !== sigStr) {",
    replacement: "const sigBuf = Buffer.from(sigStr, 'base64');\n    if (sigBuf.length === 0) {",
  },
  {
    id: 'M2-8',
    domain: 'DMN/FEEL Hit Policies',
    file: 'tools/validate-models.mjs',
    desc: 'Disable MAX_DMN_RULE_PAIRS / MAX_ERRORS CWE-400 cap (AUD-04)',
    target: 'if (++dmnPairsChecked > MAX_DMN_RULE_PAIRS || errors.length >= MAX_ERRORS) {',
    replacement: 'if (false) {',
  },
  {
    id: 'M3-9',
    domain: 'Parser XML/NS',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable <bpmn:extensionElements> pruning in event-log-miner walkAst (AUD-01)',
    target: "if (node.namespaceUri === BPMN_NS && node.localName === 'extensionElements') return;",
    replacement: "if (false && node.namespaceUri === BPMN_NS && node.localName === 'extensionElements') return;",
  },
  {
    id: 'M4-8',
    domain: 'Webhook/Crypto/Replay',
    file: 'automation/n8n-change-governance.blueprint.json',
    desc: 'Revert n8n SUMMARY_FORBIDDEN_RE to legacy C0-only regex (AUD-08)',
    target: 'const SUMMARY_FORBIDDEN_RE = /[\\\\p{Cc}\\\\p{Cf}\\\\p{Zl}\\\\p{Zp}\\\\p{Cs}\\\\u034f\\\\u115f\\\\u1160\\\\u17b4\\\\u17b5\\\\u180e\\\\ufffe\\\\uffff]/u;',
    replacement: 'const SUMMARY_FORBIDDEN_RE = /[\\\\x00-\\\\x1f\\\\x7f-\\\\x9f\\\\u202A-\\\\u202E\\\\u2066-\\\\u2069]/;',
  },
  {
    id: 'M5-8',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Disable symmetric ACTOR_ASCII_RE check on requester_id (AUD-02)',
    target: "if (!ACTOR_ASCII_RE.test(r1)) {\n            pushCaseViolation({ case_id: c.case_id, process_id: 'CHG-01', requester_actor: r1, reason: 'invalid_actor_identifier' });\n          }",
    replacement: 'if (false) {}',
  },
  {
    id: 'M5-9',
    domain: 'Process Mining/sod_audit/IPE-01',
    file: 'automation/event-log-miner.mjs',
    desc: 'Revert reportStatus default to fail-open PASS without provenance (AUD-03)',
    target: "let reportStatus = 'UNVERIFIED_PROVENANCE';\n  if (hasFindings) {",
    replacement: "let reportStatus = 'PASS';\n  if (false && hasFindings) {",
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

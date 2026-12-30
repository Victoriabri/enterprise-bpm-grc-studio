#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Lean Governance Contract Checker (RCM-04): Anti-XXE, Common Executable, DMN Level 3, RCM Anchors & Buy-before-Build <= 1.5:1
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const errors = [];

function countLines(rel) {
  const abs = path.join(REPO_ROOT, rel);
  return fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8').split('\n').length : 0;
}

function checkXmlSafety(rel) {
  const raw = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
  if (/<!DOCTYPE|<!ENTITY/i.test(raw)) errors.push(`${rel}: forbidden DOCTYPE/ENTITY (XXE risk)`);
  const ids = [...raw.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]);
  const seen = new Set();
  for (const id of ids) {
    if (seen.has(id)) errors.push(`${rel}: duplicate XML id="${id}"`);
    seen.add(id);
  }
  return { raw, ids: seen };
}

// 1. Verify BPMN Common Executable contracts
const chg = checkXmlSafety('models/bpmn/CHG-01-change-approval-collaboration.bpmn');
const inc = checkXmlSafety('models/bpmn/INC-01-incident-triage-escalation.bpmn');

for (const [name, xml] of [['CHG-01', chg.raw], ['INC-01', inc.raw]]) {
  if (!xml.includes('isExecutable="true"')) errors.push(`${name}: missing isExecutable="true"`);
  if (!xml.includes('<bpmn:correlationKey')) errors.push(`${name}: missing <bpmn:correlationKey>`);
  if (xml.includes('attachedToRef="tns:')) errors.push(`${name}: inconsistent QName prefix in attachedToRef`);
}
if (!chg.raw.includes('PT23H30M') || !chg.raw.includes('PT24H')) errors.push('CHG-01: missing asymmetric SLA (PT23H30M vs PT24H)');
if (!chg.raw.includes('<bpmn:completionCondition')) errors.push('CHG-01: missing multi-instance completionCondition');
if (!chg.raw.includes('<bpmn:inclusiveGateway')) errors.push('CHG-01: missing inclusiveGateway (OR)');
if (/<bpmn:inclusiveGateway[^>]*id="GW_OrNotifySplit_01"[^>]*default="/.test(chg.raw)) {
  errors.push('CHG-01: GW_OrNotifySplit_01 must not set default= (breaks OMG BPMN 2.0.2 §13.2.2 unconditional ITSM)');
}
if (chg.raw.includes('<bpmn:loopCardinality') && chg.raw.includes('camunda:collection=')) {
  errors.push('CHG-01: Task_CabReview_01 must not mix loopCardinality with camunda:collection');
}
if (!chg.raw.includes('camunda:collection="${S(cab_reviewers).elements()}"') || !chg.raw.includes('camunda:elementVariable="reviewer"')) {
  errors.push('CHG-01: Task_CabReview_01 missing Operaton camunda:collection/elementVariable');
}
for (const v of ['change_id', 'security_or_data_exposure', 'service_outage_tier1', 'recurrence_7d']) {
  if (!chg.raw.includes(`<camunda:in source="${v}" target="${v}"/>`)) {
    errors.push(`CHG-01: Call_OpenIncident_01 missing <camunda:in> propagation for ${v}`);
  }
}
for (const [name, xml] of [['CHG-01', chg.raw], ['INC-01', inc.raw]]) {
  for (const m of xml.matchAll(/<bpmn:(?:conditionExpression|completionCondition)[^>]*>([^<]+)<\/bpmn:(?:conditionExpression|completionCondition)>/g)) {
    if (!/^\$\{.+\}$/.test(m[1].trim())) {
      errors.push(`${name}: non-JUEL expression in gateway/MI: ${m[1].trim()}`);
    }
  }
}
if (!chg.raw.includes('triggeredByEvent="true"')) errors.push('CHG-01: missing Event Sub-Process');
if (!inc.raw.includes('GW_MergeSev1_02')) errors.push('INC-01: missing explicit GW_MergeSev1_02 XOR merge');
if (!inc.raw.includes('<bpmn:parallelGateway')) errors.push('INC-01: missing parallelGateway (AND)');

// 2. Verify DMN 1.5 Level 3 contracts
const dmn1 = checkXmlSafety('models/dmn/DMN-01-change-risk-matrix.dmn');
const dmn2 = checkXmlSafety('models/dmn/DMN-02-incident-severity-routing.dmn');
for (const marker of ['<decisionService', '<businessKnowledgeModel', '<requiredDecision', 'hitPolicy="COLLECT"', 'day of week(', 'planned_deploy_ts = null then true', 'has_automated_rollback = true']) {
  if (!dmn1.raw.includes(marker)) errors.push(`DMN-01: missing Level 3 / fail-closed marker ${marker}`);
}
for (const f of fs.readdirSync(path.join(REPO_ROOT, 'automation')).filter((x) => /\.(m?js)$/.test(x))) {
  const src = fs.readFileSync(path.join(REPO_ROOT, 'automation', f), 'utf8');
  if (src.includes('evaluateDmn01Reference')) {
    errors.push(`automation/${f}: forbidden duplicated DMN shadow engine (evaluateDmn01Reference)`);
  }
}

// 3. Verify Buy-before-Build LOC ratio (custom runtime/tooling <= 1.5x canonical models)
const modelFiles = [
  'models/bpmn/CHG-01-change-approval-collaboration.bpmn',
  'models/bpmn/INC-01-incident-triage-escalation.bpmn',
  'models/dmn/DMN-01-change-risk-matrix.dmn',
  'models/dmn/DMN-02-incident-severity-routing.dmn',
];
const customFiles = [
  'automation/dmn-client.mjs',
  'automation/oidc-sod-guard.mjs',
  'automation/webhook-handler.mjs',
  'tools/check-governance-contracts.mjs',
  'tools/render-dmn-md.mjs',
  'tools/generate-ipe02.mjs',
  'runtime/operaton/run-execution-suite.mjs',
  'runtime/dmn-kie-service/src/main/java/org/enterprise/bpm/DmnKieServer.java',
  'quant/des_simulator.py',
  'quant/conformance_miner.py',
];
const modelLoc = modelFiles.reduce((a, f) => a + countLines(f), 0);
const customLoc = customFiles.reduce((a, f) => a + countLines(f), 0);
const ratio = Number((customLoc / Math.max(1, modelLoc)).toFixed(2));
if (ratio > 1.5) errors.push(`Buy-before-Build ratio ${ratio}:1 exceeds 1.5:1 cap (custom=${customLoc}, models=${modelLoc})`);

// 4. Verify n8n blueprint delegates DMN (no duplicated if/else DMN rules, active=false)
const n8n = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation/n8n-change-governance.blueprint.json'), 'utf8'));
if (n8n.active !== false) errors.push('n8n blueprint must remain inactive (active: false)');
const n8nText = JSON.stringify(n8n);
if (!n8nText.includes('DS_ChangeRiskGovernance')) errors.push('n8n blueprint must call DS_ChangeRiskGovernance');

const report = {
  tool: 'check-governance-contracts',
  model_loc: modelLoc,
  custom_loc: customLoc,
  buy_before_build_ratio: ratio,
  errors_count: errors.length,
  errors,
  status: errors.length === 0 ? 'PASS' : 'FAIL',
};
console.log(JSON.stringify(report, null, 2));
if (errors.length > 0) process.exit(1);

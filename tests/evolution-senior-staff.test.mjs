// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateDmn01Remote, evaluateDmn02Remote, FAIL_CLOSED_DMN01, FAIL_CLOSED_DMN02 } from '../automation/dmn-client.mjs';
import { MockOidcIdP, SqliteGovernanceStore, verifyCryptographicSoD } from '../automation/oidc-sod-guard.mjs';
import { computeHmacSignature, processGovernanceWebhook } from '../automation/webhook-handler.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const unescXml = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"').trim();

function matchesFeelUnaryTest(expr, val) {
  if (expr === '-') return true;
  if (val === null || val === undefined) return false;
  if (typeof val === 'boolean') {
    return expr.split(',').map((s) => s.trim()).includes(String(val));
  }
  if (typeof val === 'string') {
    return expr.split(',').map((s) => s.trim().replace(/^"|"$/g, '')).includes(val);
  }
  if (typeof val === 'number') {
    if (/^>=\s*(-?\d+)$/.test(expr)) return val >= Number(expr.match(/^>=\s*(-?\d+)$/)[1]);
    if (/^<=\s*(-?\d+)$/.test(expr)) return val <= Number(expr.match(/^<=\s*(-?\d+)$/)[1]);
    const rng = expr.match(/^([[(])\s*(-?\d+)\.\.(-?\d+)\s*([\])])$/);
    if (rng) {
      const lo = Number(rng[2]);
      const hi = Number(rng[3]);
      return (rng[1] === '[' ? val >= lo : val > lo) && (rng[4] === ']' ? val <= hi : val < hi);
    }
    return expr.split(',').map((s) => Number(s.trim())).includes(val);
  }
  return false;
}

function parseChangeRiskTableRules(dmnXml) {
  const tableMatch = dmnXml.match(/<decisionTable id="Table_DMN_01_ChangeRisk"[^>]*>([\s\S]*?)<\/decisionTable>/);
  assert.ok(tableMatch, 'Table_DMN_01_ChangeRisk must exist');
  const rules = [];
  for (const rm of tableMatch[1].matchAll(/<rule id="([^"]+)">([\s\S]*?)<\/rule>/g)) {
    const ins = [...rm[2].matchAll(/<inputEntry[^>]*><text>([\s\S]*?)<\/text><\/inputEntry>/g)].map((m) => unescXml(m[1]));
    const outs = [...rm[2].matchAll(/<outputEntry[^>]*><text>([\s\S]*?)<\/text><\/outputEntry>/g)].map((m) => unescXml(m[1]).replace(/^"|"$/g, ''));
    rules.push({
      id: rm[1],
      ins,
      risk_level: outs[0],
      approval_gate: outs[1],
      min_approvers: Number(outs[2]),
      cab_sla_duration: outs[3],
    });
  }
  return rules;
}

test('Pilar 1: CHG-01 & INC-01 satisfy OMG BPMN 2.0.2 Common Executable contracts', () => {
  const chg = fs.readFileSync(path.join(REPO_ROOT, 'models/bpmn/CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const inc = fs.readFileSync(path.join(REPO_ROOT, 'models/bpmn/INC-01-incident-triage-escalation.bpmn'), 'utf8');

  assert.match(chg, /isExecutable="true"/);
  assert.match(chg, /<bpmn:correlationKey id="CorrKey_ChangeId_01"/);
  assert.match(chg, /PT23H30M/);
  assert.match(chg, /PT24H/);
  assert.match(chg, /<bpmn:completionCondition[^>]*>\$\{execution\.getVariable\('cab_rejected'\) == true or nrOfCompletedInstances &gt;= 2\}<\/bpmn:completionCondition>/);
  assert.match(chg, /<bpmn:inclusiveGateway id="GW_OrNotifySplit_01"/);
  assert.doesNotMatch(chg, /<bpmn:inclusiveGateway[^>]*id="GW_OrNotifySplit_01"[^>]*default="/);
  assert.match(chg, /<bpmn:sequenceFlow id="SF_G_OrItsm"[\s\S]*?\$\{true\}/);
  assert.match(chg, /camunda:collection="\$\{S\(cab_reviewers\)\.elements\(\)\}"/);
  assert.match(chg, /camunda:elementVariable="reviewer"/);
  assert.doesNotMatch(chg, /<bpmn:loopCardinality/);
  assert.match(chg, /<camunda:in source="change_id" target="change_id"\/>/);
  assert.match(chg, /<camunda:in source="security_or_data_exposure" target="security_or_data_exposure"\/>/);
  assert.match(chg, /<camunda:in source="service_outage_tier1" target="service_outage_tier1"\/>/);
  assert.match(chg, /<camunda:in source="recurrence_7d" target="recurrence_7d"\/>/);
  assert.match(chg, /<bpmn:subProcess id="Sub_CancelRFC_01"[^>]*triggeredByEvent="true"/);
  assert.match(chg, /<bpmn:messageFlow id="MF_CHG_Cancelled"[^>]*sourceRef="Task_LogCancellation_01" targetRef="Catch_Rejected_01"/);
  assert.doesNotMatch(chg, /attachedToRef="tns:/);

  assert.match(inc, /isExecutable="true"/);
  assert.match(inc, /<bpmn:exclusiveGateway id="GW_MergeSev1_02"/);
  assert.match(inc, /<bpmn:parallelGateway id="GW_AndSev1Split_02"/);
  assert.match(inc, /<bpmn:parallelGateway id="GW_AndSev1Join_02"/);
  assert.match(inc, /\$\{execution\.getVariable\('severity'\) == 'SEV-2'\}/);
  assert.match(inc, /\$\{execution\.getVariable\('severity'\) == 'SEV-3'\}/);
  assert.match(inc, /\$\{execution\.getVariable\('security_exposure_detected'\) == false\}/);
});

test('Pilar 2: DMN-01 algebraic UNIQUE proof, monotonicity & fail-closed contracts', () => {
  const dmn = fs.readFileSync(path.join(REPO_ROOT, 'models/dmn/DMN-01-change-risk-matrix.dmn'), 'utf8');
  assert.match(dmn, /<decisionService id="DS_ChangeRiskGovernance"/);
  assert.match(dmn, /<businessKnowledgeModel id="BKM_ComputeRiskIndex"/);
  assert.match(dmn, /<requiredDecision href="#Decision_BlastRadius"\/>/);
  assert.match(dmn, /hitPolicy="COLLECT"/);
  assert.match(dmn, /planned_deploy_ts\.time offset/);
  assert.match(dmn, /if planned_deploy_ts = null then true else/);
  assert.match(dmn, /<inputExpression id="InExpr_EV_Rb" typeRef="boolean"><text>has_automated_rollback = true<\/text><\/inputExpression>/);

  const rules = parseChangeRiskTableRules(dmn);
  assert.equal(rules.length, 9);

  const blasts = [1, 2, 3, 4];
  const regs = ['NONE', 'INTERNAL', 'REGULATED_SOX_PII'];
  const rollbacks = [true, false];
  const riskOrder = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const evalCell = (b, reg, rb, idx) => {
    const matched = rules.filter(
      (r) => matchesFeelUnaryTest(r.ins[0], b)
        && matchesFeelUnaryTest(r.ins[1], reg)
        && matchesFeelUnaryTest(r.ins[2], rb)
        && matchesFeelUnaryTest(r.ins[3], idx),
    );
    assert.equal(matched.length, 1, `UNIQUE violation for (${b}, ${reg}, ${rb}, ${idx}): matched=${matched.map((m) => m.id).join(',')}`);
    return matched[0];
  };

  // Exhaustive Cartesian product: 4 x 3 x 2 x 101 = 2,424 states
  const grid = new Map();
  for (const b of blasts) {
    for (const reg of regs) {
      for (const rb of rollbacks) {
        for (let idx = 0; idx <= 100; idx += 1) {
          grid.set(`${b}|${reg}|${rb}|${idx}`, evalCell(b, reg, rb, idx));
        }
      }
    }
  }
  assert.equal(grid.size, 2424);

  // Explicit P0 monotonicity checks
  const blast4HighRisk = grid.get('4|INTERNAL|false|100');
  assert.equal(blast4HighRisk.risk_level, 'CRITICAL');
  assert.equal(blast4HighRisk.approval_gate, 'CAB_DUAL_APPROVAL');
  assert.equal(blast4HighRisk.min_approvers, 2);

  const blast4Sub75 = grid.get('4|INTERNAL|true|65');
  assert.equal(blast4Sub75.risk_level, 'HIGH');
  assert.equal(blast4Sub75.approval_gate, 'CAB_REVIEW');
  assert.equal(blast4Sub75.min_approvers, 1);

  // Global monotonicity across Blast, Reg, Rollback (true -> false), and RiskIndex
  for (const b of blasts) {
    for (let rIdx = 0; rIdx < regs.length; rIdx += 1) {
      for (const rb of rollbacks) {
        for (let idx = 0; idx <= 100; idx += 1) {
          const cur = grid.get(`${b}|${regs[rIdx]}|${rb}|${idx}`);
          if (b < 4) {
            const nextB = grid.get(`${b + 1}|${regs[rIdx]}|${rb}|${idx}`);
            assert.ok(riskOrder[nextB.risk_level] >= riskOrder[cur.risk_level], `Blast monotonicity failed at (${b},${regs[rIdx]},${rb},${idx})`);
          }
          if (rIdx < regs.length - 1) {
            const nextR = grid.get(`${b}|${regs[rIdx + 1]}|${rb}|${idx}`);
            assert.ok(riskOrder[nextR.risk_level] >= riskOrder[cur.risk_level], `Reg monotonicity failed at (${b},${regs[rIdx]},${rb},${idx})`);
          }
          if (rb === true) {
            const noRb = grid.get(`${b}|${regs[rIdx]}|false|${idx}`);
            assert.ok(riskOrder[noRb.risk_level] >= riskOrder[cur.risk_level], `Rollback monotonicity failed at (${b},${regs[rIdx]},${idx})`);
          }
          if (idx < 100) {
            const nextI = grid.get(`${b}|${regs[rIdx]}|${rb}|${idx + 1}`);
            assert.ok(riskOrder[nextI.risk_level] >= riskOrder[cur.risk_level], `RiskIndex monotonicity failed at (${b},${regs[rIdx]},${rb},${idx})`);
          }
        }
      }
    }
  }
});

test('Pilar 2b: evaluateDmn01Remote KIE HTTP integration & fail-closed on missing/error/timeout', async () => {
  // Missing baseUrl fails closed
  const noUrl = await evaluateDmn01Remote({}, { baseUrl: null });
  assert.equal(noUrl.risk_level, 'CRITICAL');
  assert.equal(noUrl.approval_gate, 'CAB_DUAL_APPROVAL');
  assert.equal(noUrl.min_approvers, 2);
  assert.equal(noUrl.source, 'FAIL_CLOSED_FALLBACK');

  let mode = 'ok';
  const server = http.createServer((req, res) => {
    if (mode === 'timeout') {
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
      }, 250);
      return;
    }
    if (mode === 'error') {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'INTERNAL' }));
      return;
    }
    if (mode === 'hasErrors') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ hasErrors: true, 'Change Risk and Approval Gate': { approval_gate: 'AUTO_STANDARD', min_approvers: 0 } }));
      return;
    }
    if (req.url === '/dmn/v1/evaluate/DMN-02') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        hasErrors: false,
        'Incident Severity and SLA Routing': {
          severity: 'SEV-2',
          response_sla: '2h_ONCALL_SRE',
          pir_requirement: 'MANDATORY_PIR_AND_TEST',
        },
      }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      hasErrors: false,
      'Change Risk and Approval Gate': {
        risk_level: 'LOW',
        approval_gate: 'AUTO_STANDARD',
        min_approvers: 0,
        cab_sla_duration: 'PT0M',
      },
      'Required Evidence Artifacts': ['SAST_AND_CI_RECEIPT', 'ROLLBACK_DRY_RUN_LOG'],
    }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const okRes = await evaluateDmn01Remote({ change_scope: 'documentation' }, { baseUrl });
    assert.equal(okRes.approval_gate, 'AUTO_STANDARD');
    assert.equal(okRes.min_approvers, 0);
    assert.equal(okRes.source, 'APACHE_KIE_DMN_1_5');
    assert.deepEqual(okRes.required_evidence, ['SAST_AND_CI_RECEIPT', 'ROLLBACK_DRY_RUN_LOG']);

    const okDmn2 = await evaluateDmn02Remote({ security_or_data_exposure: false, service_outage_tier1: true, recurrence_7d: 0 }, { baseUrl });
    assert.equal(okDmn2.severity, 'SEV-2');
    assert.equal(okDmn2.response_sla, '2h_ONCALL_SRE');
    assert.equal(okDmn2.source, 'APACHE_KIE_DMN_1_5');

    const noUrlDmn2 = await evaluateDmn02Remote({}, { baseUrl: null });
    assert.equal(noUrlDmn2.severity, FAIL_CLOSED_DMN02.severity);
    assert.equal(noUrlDmn2.source, 'FAIL_CLOSED_FALLBACK');

    mode = 'error';
    const errRes = await evaluateDmn01Remote({}, { baseUrl });
    assert.equal(errRes.approval_gate, FAIL_CLOSED_DMN01.approval_gate);
    assert.equal(errRes.source, 'FAIL_CLOSED_FALLBACK');
    const errDmn2 = await evaluateDmn02Remote({}, { baseUrl });
    assert.equal(errDmn2.severity, FAIL_CLOSED_DMN02.severity);

    mode = 'hasErrors';
    const kieErrRes = await evaluateDmn01Remote({}, { baseUrl });
    assert.equal(kieErrRes.approval_gate, FAIL_CLOSED_DMN01.approval_gate);
    assert.equal(kieErrRes.source, 'FAIL_CLOSED_FALLBACK');

    mode = 'timeout';
    const timeoutRes = await evaluateDmn01Remote({}, { baseUrl, timeoutMs: 40 });
    assert.equal(timeoutRes.approval_gate, FAIL_CLOSED_DMN01.approval_gate);
    assert.equal(timeoutRes.source, 'FAIL_CLOSED_FALLBACK');
  } finally {
    server.close();
  }

  // Verify Operaton E2E runner wires real KIE DMN & webhook/SoD guard (no mocked external task completions)
  const suiteSrc = fs.readFileSync(path.join(REPO_ROOT, 'runtime/operaton/run-execution-suite.mjs'), 'utf8');
  assert.match(suiteSrc, /processGovernanceWebhook/);
  assert.match(suiteSrc, /evaluateDmn01Remote/);
  assert.match(suiteSrc, /evaluateDmn02Remote/);
  assert.doesNotMatch(suiteSrc, /completeExternalTask\('chg01-eval-dmn01'/);
  assert.doesNotMatch(suiteSrc, /completeExternalTask\('inc01-eval-dmn02'/);
  assert.doesNotMatch(suiteSrc, /completeExternalTask\('chg01-verify-hmac-sod'/);
});

test('Pilar 4: OIDC/JWT EdDSA cryptographic SoD, SQLite anti-replay, injected DMN & fail-closed webhook', async () => {
  const idp = new MockOidcIdP();
  const store = new SqliteGovernanceStore(':memory:');
  const nowSec = 1770000000;
  const nowMs = nowSec * 1000;
  const secret = 'super-secret-test-key-32-chars!!';

  const reqJwt = idp.issueToken({ sub: 'alice.eng', roles: ['requester'], nowSec });
  const peerJwt = idp.issueToken({ sub: 'dana.peer', roles: ['peer_reviewer'], changeId: 'CHG-2026-0042', nowSec });
  const app1Jwt = idp.issueToken({ sub: 'bob.cab', roles: ['cab_reviewer'], changeId: 'CHG-2026-0042', nowSec });
  const app2Jwt = idp.issueToken({ sub: 'carol.cab', roles: ['cab_reviewer'], changeId: 'CHG-2026-0042', nowSec });

  // Self-approval must fail cryptographic SoD
  const selfSod = verifyCryptographicSoD(idp, { requesterJwt: reqJwt, approverJwt: reqJwt, minApprovers: 1, nowSec });
  assert.equal(selfSod.ok, false);

  // peer_reviewer must NOT satisfy CAB_REVIEW or CAB_DUAL_APPROVAL
  const peerOnCab = verifyCryptographicSoD(idp, {
    requesterJwt: reqJwt, approverJwt: peerJwt, minApprovers: 1, approvalGate: 'CAB_REVIEW', changeId: 'CHG-2026-0042', nowSec,
  });
  assert.equal(peerOnCab.ok, false);
  assert.equal(peerOnCab.code, 'INSUFFICIENT_ROLE');

  const peerOnDual = verifyCryptographicSoD(idp, {
    requesterJwt: reqJwt, approverJwt: peerJwt, secondaryApproverJwt: app2Jwt, minApprovers: 2, approvalGate: 'CAB_DUAL_APPROVAL', changeId: 'CHG-2026-0042', nowSec,
  });
  assert.equal(peerOnDual.ok, false);
  assert.equal(peerOnDual.code, 'INSUFFICIENT_ROLE');

  // Cross-RFC JWT replay (change_id mismatch) must fail closed
  const crossRfc = verifyCryptographicSoD(idp, {
    requesterJwt: reqJwt, approverJwt: app1Jwt, minApprovers: 1, approvalGate: 'CAB_REVIEW', changeId: 'CHG-2026-9999', nowSec,
  });
  assert.equal(crossRfc.ok, false);
  assert.equal(crossRfc.reason, 'CHANGE_ID_MISMATCH');

  // Dual CAB approval succeeds with injected KIE evaluator & 3 distinct EdDSA-signed identities
  const payload = JSON.stringify({
    change_id: 'CHG-2026-0042',
    change_scope: 'iam_security_policy',
    service_tier: 'tier-1',
    touches_regulated_data: true,
    data_classification: 'REGULATED_SOX_PII',
    has_automated_rollback: true,
    planned_deploy_ts: '2026-05-05T10:00:00Z',
    summary: 'Rotate production IAM trust policy with dual CAB approval',
  });
  const sig = computeHmacSignature(payload, secret, nowSec);
  const headers = {
    'x-timestamp': String(nowSec),
    'x-signature-256': sig,
    'x-oidc-requester-jwt': reqJwt,
    'x-oidc-approver-jwt': app1Jwt,
    'x-oidc-secondary-approver-jwt': app2Jwt,
  };

  const mockKieDual = async () => ({
    risk_level: 'CRITICAL',
    approval_gate: 'CAB_DUAL_APPROVAL',
    min_approvers: 2,
    cab_sla_duration: 'PT23H30M',
    required_evidence: ['SAST_AND_CI_RECEIPT', 'DPO_COMPLIANCE_SIGNOFF', 'SIGNED_CAB_MINUTES'],
    source: 'APACHE_KIE_DMN_1_5',
  });

  const res1 = await processGovernanceWebhook({ rawBody: payload, headers, secret, idp, store, dmnEvaluator: mockKieDual, nowMs });
  assert.equal(res1.status, 201);
  assert.equal(res1.decision.approval_gate, 'CAB_DUAL_APPROVAL');
  assert.equal(res1.idempotent_ticket.created, true);

  // Exact replay blocked by SQLite anti-replay store (401)
  const replay = await processGovernanceWebhook({ rawBody: payload, headers, secret, idp, store, dmnEvaluator: mockKieDual, nowMs });
  assert.equal(replay.status, 401);

  // Missing persistent store must fail closed (500 REPLAY_STORE_REQUIRED)
  const noStore = await processGovernanceWebhook({ rawBody: payload, headers, secret, idp, dmnEvaluator: mockKieDual, nowMs });
  assert.equal(noStore.status, 500);
  assert.equal(noStore.code, 'REPLAY_STORE_REQUIRED');

  // Conflicting gate for existing change_id must return 409 IDEMPOTENCY_CONFLICT
  const sigConflict = computeHmacSignature(payload, secret, nowSec + 5);
  const conflictRes = await processGovernanceWebhook({
    rawBody: payload,
    headers: { ...headers, 'x-timestamp': String(nowSec + 5), 'x-signature-256': sigConflict },
    secret,
    idp,
    store,
    dmnEvaluator: async () => ({ risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', min_approvers: 1, cab_sla_duration: 'PT23H30M', required_evidence: [] }),
    nowMs: nowMs + 5000,
  });
  assert.equal(conflictRes.status, 409);
  assert.equal(conflictRes.code, 'IDEMPOTENCY_CONFLICT');

  // Without dmnBaseUrl or dmnEvaluator, webhook must fail closed to CAB_DUAL_APPROVAL (min_approvers: 2)
  const payload2 = JSON.stringify({
    change_id: 'CHG-2026-0043',
    change_scope: 'documentation',
    service_tier: 'tier-3',
    touches_regulated_data: false,
    data_classification: 'PUBLIC',
    has_automated_rollback: true,
    planned_deploy_ts: '2026-05-05T10:00:00Z',
    summary: 'Minor README wording update without KIE endpoint configured',
  });
  const app1Jwt43 = idp.issueToken({ sub: 'bob.cab', roles: ['cab_reviewer'], changeId: 'CHG-2026-0043', nowSec });
  const app2Jwt43 = idp.issueToken({ sub: 'carol.cab', roles: ['cab_reviewer'], changeId: 'CHG-2026-0043', nowSec });
  const sig2 = computeHmacSignature(payload2, secret, nowSec + 1);
  const singleApproverHeaders = {
    'x-timestamp': String(nowSec + 1),
    'x-signature-256': sig2,
    'x-oidc-requester-jwt': reqJwt,
    'x-oidc-approver-jwt': app1Jwt43,
  };
  const failClosedDenied = await processGovernanceWebhook({ rawBody: payload2, headers: singleApproverHeaders, secret, idp, store, nowMs: nowMs + 1000 });
  assert.equal(failClosedDenied.status, 403);

  // Throwing dmnEvaluator also fails closed to CAB_DUAL_APPROVAL with full fail-closed evidence
  const sig3 = computeHmacSignature(payload2, secret, nowSec + 2);
  const dualHeaders = {
    'x-timestamp': String(nowSec + 2),
    'x-signature-256': sig3,
    'x-oidc-requester-jwt': reqJwt,
    'x-oidc-approver-jwt': app1Jwt43,
    'x-oidc-secondary-approver-jwt': app2Jwt43,
  };
  const failClosedThrown = await processGovernanceWebhook({
    rawBody: payload2,
    headers: dualHeaders,
    secret,
    idp,
    store,
    dmnEvaluator: async () => { throw new Error('KIE_UNAVAILABLE'); },
    nowMs: nowMs + 2000,
  });
  assert.equal(failClosedThrown.status, 201);
  assert.equal(failClosedThrown.decision.approval_gate, 'CAB_DUAL_APPROVAL');
  assert.equal(failClosedThrown.decision.source, 'FAIL_CLOSED_FALLBACK');
  assert.ok(failClosedThrown.decision.required_evidence.includes('DPO_COMPLIANCE_SIGNOFF'));
  assert.ok(failClosedThrown.decision.required_evidence.includes('FREEZE_WINDOW_WAIVER'));

  // n8n blueprint must NOT silently default omitted data_classification to 'INTERNAL' (fail-open)
  const n8nRaw = fs.readFileSync(path.join(REPO_ROOT, 'automation/n8n-change-governance.blueprint.json'), 'utf8');
  assert.doesNotMatch(n8nRaw, /data_classification \|\| 'INTERNAL'/);
  store.close();
});

test('Pilar 3: DES + Erlang-C/Kingman + IEEE 1849 XES + OCEL 2.0 + 4D Conformance + AICPA n=25 + IPE-02', () => {
  const des = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/des-validation-report.json'), 'utf8'));
  assert.equal(des.design.replications, 30);
  assert.equal(des.design.crn, true);
  assert.equal(des.design.cab_sla_timeout_hours, 23.5);
  assert.equal(des.queue_discipline, 'FCFS_exact_parity');
  assert.equal(des.design.nhpp.method, 'lewis_shedler_thinning');
  assert.equal(des.design.welch_warmup.as_is.stabilized, true);
  assert.equal(des.design.welch_warmup.to_be.stabilized, true);
  assert.ok(des.as_is_des.queue_renege_rate.mean >= 0.0 && des.as_is_des.queue_renege_rate.mean <= 1.0);

  // Apples-to-apples Wq comparison (CAB-conditional vs global) + analytical Kingman alignment
  assert.ok(des.to_be_des.wq_cab_hours.mean < des.as_is_des.wq_cab_hours.mean, 'To-Be automation must reduce CAB queue wait');
  assert.ok(des.to_be_des.wq_all_hours.mean < des.to_be_des.wq_cab_hours.mean, 'Global Wq must be lower than CAB-conditional Wq');
  assert.ok(des.analytical_validation.to_be.rho < des.analytical_validation.as_is.rho);
  const kingmanRelDiff = Math.abs(des.to_be_des.wq_cab_hours.mean - des.analytical_validation.to_be.kingman_wq_h)
    / des.analytical_validation.to_be.kingman_wq_h;
  assert.ok(kingmanRelDiff < 0.25, `wq_cab_hours must align with Kingman approximation (relDiff=${kingmanRelDiff})`);

  // Real time-integrated Little's Law validation (< 10% relative error)
  assert.ok(des.analytical_validation.as_is.littles_law.littles_law_rel_error_pct < 10.0);
  assert.ok(des.analytical_validation.to_be.littles_law.littles_law_rel_error_pct < 10.0);

  // Rigorous Student-t CI95 (df=29 -> 2.0452) and non-negative [0, 1] bounds on SLA breach rate
  assert.equal(des.as_is_des.sla_24h_breach_rate.t_crit, 2.0452);
  assert.ok(des.as_is_des.sla_24h_breach_rate.ci95_low >= 0.0 && des.as_is_des.sla_24h_breach_rate.ci95_high <= 1.0);
  assert.ok(des.to_be_des.sla_24h_breach_rate.ci95_low >= 0.0 && des.to_be_des.sla_24h_breach_rate.ci95_high <= 1.0);

  const xes = fs.readFileSync(path.join(REPO_ROOT, 'artifacts/des-event-log.xes'), 'utf8');
  assert.match(xes, /xes\.version="1849-2023"/);

  const ocel = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/des-ocel2.json'), 'utf8'));
  assert.ok(ocel.objectTypes.some((o) => o.name === 'ChangeRequest'));
  assert.ok(ocel.objectTypes.some((o) => o.name === 'Incident'));

  // Every declared OCEL 2.0 eventType must actually be emitted
  const emittedTypes = new Set(ocel.events.map((e) => e.type));
  for (const et of ocel.eventTypes) {
    assert.ok(emittedTypes.has(et.name), `Declared OCEL 2.0 eventType ${et.name} was never emitted`);
  }
  // Zero orphan Incident objects (every Incident must be linked to Rollback_And_Incident_Opened)
  const incidentIds = ocel.objects.filter((o) => o.type === 'Incident').map((o) => o.id);
  assert.ok(incidentIds.length > 0, 'Expected at least one Incident object');
  const linkedIncidentIds = new Set(
    ocel.events
      .filter((e) => e.type === 'Rollback_And_Incident_Opened')
      .flatMap((e) => e.relationships.map((r) => r.objectId)),
  );
  for (const incId of incidentIds) {
    assert.ok(linkedIncidentIds.has(incId), `Orphan Incident object detected: ${incId}`);
  }
  // AUTO_STANDARD approvals must link to auto-gate, not a human CAB reviewer
  assert.ok(
    ocel.events.some((e) => e.type === 'Approval_Granted' && e.relationships.some((r) => r.objectId === 'auto-gate')),
    'AUTO_STANDARD Approval_Granted events must link to auto-gate',
  );

  // Non-trivial 4D Conformance: anomaly detection (fitness < 1.0) & clean traces (== 1.0)
  const conf = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/conformance-4d-report.json'), 'utf8'));
  assert.ok(conf.backend_roles && typeof conf.backend_roles.r4pm === 'string' && typeof conf.backend_roles.python_astar_wfnet === 'string');
  if (process.env.REQUIRE_REAL_BACKENDS === '1') {
    assert.equal(des.engine, 'simpy==4.1.1');
    assert.equal(conf.r4pm_backend.used, true);
    assert.equal(conf.r4pm_backend.ocel_events_crosscheck_ok, true);
    assert.ok(conf.engine.startsWith('r4pm==0.7.1'));
  }
  assert.ok(conf.metrics_4d.fitness_optimal_alignments < 1.0, 'Injected anomalies must lower fitness below 1.0');
  assert.ok(conf.metrics_4d.fitness_optimal_alignments > 0.9);
  assert.equal(conf.metrics_4d.fitness_clean_traces, 1.0);
  assert.ok(conf.anomalous_test_cases_detected.length >= 1);
  assert.ok(conf.metrics_4d.precision_etc > 0 && conf.metrics_4d.precision_etc < 1.0, 'ETC precision must be non-trivial (< 1.0)');
  assert.ok(conf.metrics_4d.generalization_oos > 0);
  assert.ok(conf.metrics_4d.simplicity > 0 && conf.metrics_4d.simplicity < 1.0);

  const wp = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/aicpa-n25-workpaper.json'), 'utf8'));
  assert.match(wp.audit_scope, /^ToE_SIMULATED/);
  assert.equal(wp.sample_size_n, 25);
  assert.ok(wp.population_exceptions_count >= 1, 'Population scan must detect injected control exceptions');
  assert.equal(wp.population_conclusion, 'POPULATION_EXCEPTIONS_FOUND');
  assert.equal(
    wp.conclusion,
    wp.exceptions_count === 0 && wp.population_exceptions_count === 0 ? 'PASS_SIMULATED_TOE' : 'EXCEPTIONS_FOUND',
  );
  assert.equal(wp.conclusion, 'EXCEPTIONS_FOUND', 'Known population exceptions must prevent PASS_SIMULATED_TOE');

  const ipe02 = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/ipe-02-git-merge-log.json'), 'utf8'));
  assert.equal(ipe02.ipe_id, 'IPE-02');
});

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { evaluateDmn01Reference, evaluateDmn01Remote } from '../automation/dmn-client.mjs';
import { MockOidcIdP, SqliteGovernanceStore, verifyCryptographicSoD } from '../automation/oidc-sod-guard.mjs';
import { computeHmacSignature, processGovernanceWebhook } from '../automation/webhook-handler.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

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
  assert.doesNotMatch(chg, /attachedToRef="tns:/);

  assert.match(inc, /isExecutable="true"/);
  assert.match(inc, /<bpmn:exclusiveGateway id="GW_MergeSev1_02"/);
  assert.match(inc, /<bpmn:parallelGateway id="GW_AndSev1Split_02"/);
  assert.match(inc, /<bpmn:parallelGateway id="GW_AndSev1Join_02"/);
  assert.match(inc, /\$\{execution\.getVariable\('severity'\) == 'SEV-2'\}/);
  assert.match(inc, /\$\{execution\.getVariable\('severity'\) == 'SEV-3'\}/);
  assert.match(inc, /\$\{execution\.getVariable\('security_exposure_detected'\) == false\}/);
});

test('Pilar 2: DMN-01 Level 3 DRD + BKM + COLLECT + temporal freeze window + fail-closed', async () => {
  const dmn = fs.readFileSync(path.join(REPO_ROOT, 'models/dmn/DMN-01-change-risk-matrix.dmn'), 'utf8');
  assert.match(dmn, /<decisionService id="DS_ChangeRiskGovernance"/);
  assert.match(dmn, /<businessKnowledgeModel id="BKM_ComputeRiskIndex"/);
  assert.match(dmn, /<requiredDecision href="#Decision_BlastRadius"\/>/);
  assert.match(dmn, /hitPolicy="COLLECT"/);

  // Standard LOW outside freeze window (Tuesday 10:00Z)
  const low = evaluateDmn01Reference({
    change_scope: 'documentation',
    service_tier: 'tier-3',
    touches_regulated_data: false,
    data_classification: 'PUBLIC',
    has_automated_rollback: true,
    planned_deploy_ts: '2026-05-05T10:00:00Z',
  });
  assert.equal(low.approval_gate, 'AUTO_STANDARD');
  assert.equal(low.min_approvers, 0);
  assert.ok(low.required_evidence.includes('SAST_AND_CI_RECEIPT'));

  // Freeze-window escalation (Saturday 10:00Z)
  const freeze = evaluateDmn01Reference({
    change_scope: 'documentation',
    service_tier: 'tier-3',
    touches_regulated_data: false,
    data_classification: 'PUBLIC',
    has_automated_rollback: true,
    planned_deploy_ts: '2026-05-09T10:00:00Z',
  });
  assert.equal(freeze.approval_gate, 'PEER_AND_OWNER_APPROVAL');
  assert.equal(freeze.in_freeze_window, true);
  assert.ok(freeze.required_evidence.includes('FREEZE_WINDOW_WAIVER'));

  // Fail-closed on null/missing inputs & unreachable KIE endpoint
  const nullRes = evaluateDmn01Reference({ change_scope: null, touches_regulated_data: null });
  assert.equal(nullRes.approval_gate, 'CAB_DUAL_APPROVAL');
  const remoteFail = await evaluateDmn01Remote({}, { baseUrl: null });
  assert.equal(remoteFail.approval_gate, 'CAB_DUAL_APPROVAL');
});

test('Pilar 4: OIDC/JWT EdDSA cryptographic SoD, SQLite anti-replay & ticket idempotency', async () => {
  const idp = new MockOidcIdP();
  const store = new SqliteGovernanceStore(':memory:');
  const nowSec = 1770000000;
  const nowMs = nowSec * 1000;
  const secret = 'super-secret-test-key-32-chars!!';

  const reqJwt = idp.issueToken({ sub: 'alice.eng', roles: ['requester'], nowSec });
  const app1Jwt = idp.issueToken({ sub: 'bob.cab', roles: ['cab_reviewer'], nowSec });
  const app2Jwt = idp.issueToken({ sub: 'carol.cab', roles: ['cab_reviewer'], nowSec });

  // Self-approval must fail cryptographic SoD
  const selfSod = verifyCryptographicSoD(idp, { requesterJwt: reqJwt, approverJwt: reqJwt, minApprovers: 1, nowSec });
  assert.equal(selfSod.ok, false);

  // Dual CAB approval succeeds with 3 distinct EdDSA-signed identities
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

  const res1 = await processGovernanceWebhook({ rawBody: payload, headers, secret, idp, store, nowMs });
  assert.equal(res1.status, 201);
  assert.equal(res1.decision.approval_gate, 'CAB_DUAL_APPROVAL');
  assert.equal(res1.idempotent_ticket.created, true);

  // Exact replay blocked by SQLite anti-replay store (401)
  const replay = await processGovernanceWebhook({ rawBody: payload, headers, secret, idp, store, nowMs });
  assert.equal(replay.status, 401);
  store.close();
});

test('Pilar 3: DES + Erlang-C/Kingman + IEEE 1849 XES + OCEL 2.0 + 4D Conformance + AICPA n=25 + IPE-02', () => {
  const des = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/des-validation-report.json'), 'utf8'));
  assert.equal(des.design.replications, 30);
  assert.equal(des.design.crn, true);
  assert.ok(des.to_be_des.wq_hours.mean < des.as_is_des.wq_hours.mean, 'To-Be automation must reduce CAB queue wait');
  assert.ok(des.analytical_validation.to_be.rho < des.analytical_validation.as_is.rho);

  const xes = fs.readFileSync(path.join(REPO_ROOT, 'artifacts/des-event-log.xes'), 'utf8');
  assert.match(xes, /xes\.version="1849-2023"/);

  const ocel = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/des-ocel2.json'), 'utf8'));
  assert.ok(ocel.objectTypes.some((o) => o.name === 'ChangeRequest'));
  assert.ok(ocel.objectTypes.some((o) => o.name === 'Incident'));

  const conf = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/conformance-4d-report.json'), 'utf8'));
  assert.ok(conf.metrics_4d.fitness_optimal_alignments >= 0.99);
  assert.ok(conf.metrics_4d.precision_etc > 0);
  assert.ok(conf.metrics_4d.generalization_oos > 0);
  assert.ok(conf.metrics_4d.simplicity > 0);

  const wp = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/aicpa-n25-workpaper.json'), 'utf8'));
  assert.equal(wp.sample_size_n, 25);
  assert.equal(wp.exceptions_count, 0);

  const ipe02 = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'artifacts/ipe-02-git-merge-log.json'), 'utf8'));
  assert.equal(ipe02.ipe_id, 'IPE-02');
});

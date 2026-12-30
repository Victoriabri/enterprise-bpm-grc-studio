#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Live Operaton 2.0.0 (Apache-2.0) BPMN 2.0.2 Common Executable Integration Suite
// Deploys CHG-01 & INC-01 via REST API and verifies 4+ end-to-end execution paths with explicit assertions.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const WORKER_ID = 'ci-operaton-execution-suite';

const MSG = {
  RFC: 'Signed Change Request (HMAC-SHA256)',
  APPROVED: 'Approval Token & Release Window',
  REJECTED: 'Rejection / Rework Notice',
  CANCEL_RFC: 'Requester RFC Withdrawal Notice',
};

function varMap(obj = {}) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'boolean') out[k] = { value: v, type: 'Boolean' };
    else if (typeof v === 'number' && Number.isInteger(v)) out[k] = { value: v, type: 'Integer' };
    else out[k] = { value: String(v), type: 'String' };
  }
  return out;
}

function createClient(baseUrl) {
  async function apiJson(endpoint, opts = {}) {
    const res = await fetch(`${baseUrl}${endpoint}`, opts);
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Operaton ${opts.method || 'GET'} ${endpoint} failed (${res.status}): ${text}`);
    }
    return text ? JSON.parse(text) : null;
  }

  async function deployModels() {
    const form = new FormData();
    form.append('deployment-name', 'enterprise-bpm-grc-studio-ci');
    form.append('enable-duplicate-filtering', 'true');
    for (const rel of [
      'models/bpmn/CHG-01-change-approval-collaboration.bpmn',
      'models/bpmn/INC-01-incident-triage-escalation.bpmn',
    ]) {
      const abs = path.join(REPO_ROOT, rel);
      const xml = fs.readFileSync(abs);
      form.append(path.basename(rel), new Blob([xml], { type: 'application/xml' }), path.basename(rel));
    }
    return apiJson('/deployment/create', { method: 'POST', body: form });
  }

  async function startProcess(key, businessKey, vars = {}) {
    return apiJson(`/process-definition/key/${encodeURIComponent(key)}/start`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ businessKey, variables: varMap(vars) }),
    });
  }

  async function correlateMessage(messageName, businessKey, vars = {}) {
    return apiJson('/message', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        messageName,
        businessKey,
        processVariables: varMap(vars),
        resultEnabled: true,
      }),
    });
  }

  async function fetchOneExternalTask(topicName, businessKey) {
    const tasks = await apiJson('/external-task/fetchAndLock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workerId: WORKER_ID,
        maxTasks: 5,
        topics: [{ topicName, lockDuration: 15000, businessKey }],
      }),
    });
    assert.ok(tasks.length >= 1, `Expected external task for topic="${topicName}" businessKey="${businessKey}", found 0`);
    return tasks[0];
  }

  async function completeExternalTask(topicName, businessKey, vars = {}) {
    const task = await fetchOneExternalTask(topicName, businessKey);
    await apiJson(`/external-task/${encodeURIComponent(task.id)}/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ workerId: WORKER_ID, variables: varMap(vars) }),
    });
    return task;
  }

  async function throwExternalBpmnError(topicName, businessKey, errorCode, vars = {}) {
    const task = await fetchOneExternalTask(topicName, businessKey);
    await apiJson(`/external-task/${encodeURIComponent(task.id)}/bpmnError`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        workerId: WORKER_ID,
        errorCode,
        errorMessage: `Simulated ${errorCode}`,
        variables: varMap(vars),
      }),
    });
    return task;
  }

  async function getUserTasks(processInstanceId) {
    return apiJson(`/task?processInstanceId=${encodeURIComponent(processInstanceId)}`);
  }

  async function completeUserTask(taskId, vars = {}) {
    await apiJson(`/task/${encodeURIComponent(taskId)}/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ variables: varMap(vars) }),
    });
  }

  async function getActivityHistory(processInstanceId) {
    return apiJson(`/history/activity-instance?processInstanceId=${encodeURIComponent(processInstanceId)}`);
  }

  async function assertCompletedCleanly(processInstanceId, label) {
    const hist = await apiJson(`/history/process-instance/${encodeURIComponent(processInstanceId)}`);
    assert.equal(hist.state, 'COMPLETED', `${label}: expected COMPLETED, got ${hist.state}`);
    const execs = await apiJson(`/execution?processInstanceId=${encodeURIComponent(processInstanceId)}`);
    assert.equal(execs.length, 0, `${label}: expected 0 orphan executions, got ${execs.length}`);
  }

  return {
    apiJson,
    deployModels,
    startProcess,
    correlateMessage,
    completeExternalTask,
    throwExternalBpmnError,
    getUserTasks,
    completeUserTask,
    getActivityHistory,
    assertCompletedCleanly,
  };
}

function activityIds(history) {
  return new Set(history.map((h) => h.activityId));
}

async function runScenario1AutoStandardOrSplit(c) {
  const bk = 'CHG-2026-S1-AUTO-OR';
  const eng = await c.startProcess('Process_Engineering_01', bk, {
    change_id: bk,
    touches_regulated_data: false,
    service_tier: 'tier-1',
  });
  await c.completeExternalTask('chg01-submit-rfc', bk);

  const [govStart] = await c.correlateMessage(MSG.RFC, bk, {
    change_id: bk,
    touches_regulated_data: false,
    service_tier: 'tier-1',
  });
  const govId = govStart.processInstance.id;

  await c.completeExternalTask('chg01-verify-hmac-sod', bk, {
    hmac_valid: true,
    schema_valid: true,
    sod_compliant: true,
  });
  await c.completeExternalTask('chg01-eval-dmn01', bk, {
    approval_gate: 'AUTO_STANDARD',
  });

  // Inclusive OR-split must execute BOTH unconditional ITSM AND tier-1 Exec Comms (and NOT DPO)
  await c.completeExternalTask('chg01-register-itsm', bk);
  await c.completeExternalTask('chg01-notify-exec', bk);
  await c.completeExternalTask('chg01-send-approval', bk);

  await c.correlateMessage(MSG.APPROVED, bk, { change_id: bk });
  await c.completeExternalTask('chg01-execute-release', bk);
  await c.completeExternalTask('chg01-verify-health', bk);

  const govHist = await c.getActivityHistory(govId);
  const engHist = await c.getActivityHistory(eng.id);
  const govActs = activityIds(govHist);
  const engActs = activityIds(engHist);

  assert.ok(govActs.has('Task_RegisterItsm_01'), 'S1: Task_RegisterItsm_01 must execute');
  assert.ok(govActs.has('Task_NotifyExecComms_01'), 'S1: Task_NotifyExecComms_01 must execute');
  assert.ok(!govActs.has('Task_NotifyDpo_01'), 'S1: Task_NotifyDpo_01 must NOT execute');
  assert.ok(govActs.has('GW_OrNotifyJoin_01'), 'S1: GW_OrNotifyJoin_01 must converge');
  assert.ok(govActs.has('End_GovApproved_01'), 'S1: End_GovApproved_01 must be reached');
  assert.ok(engActs.has('Catch_Approved_01'), 'S1: Catch_Approved_01 must correlate');
  assert.ok(engActs.has('End_ChangeReleased_01'), 'S1: End_ChangeReleased_01 must be reached');

  await c.assertCompletedCleanly(govId, 'S1 Governance');
  await c.assertCompletedCleanly(eng.id, 'S1 Engineering');
  return { scenario: 'S1_AUTO_STANDARD_OR_SPLIT', business_key: bk, gov_id: govId, eng_id: eng.id, status: 'PASS' };
}

async function runScenario2CabDualRejectShortCircuit(c) {
  const bk = 'CHG-2026-S2-CAB-SHORTCIRCUIT';
  const eng = await c.startProcess('Process_Engineering_01', bk, { change_id: bk });
  await c.completeExternalTask('chg01-submit-rfc', bk);

  const [govStart] = await c.correlateMessage(MSG.RFC, bk, {
    change_id: bk,
    touches_regulated_data: true,
    service_tier: 'tier-2',
    cab_reviewers: JSON.stringify(['cab.bob', 'cab.carol']),
  });
  const govId = govStart.processInstance.id;

  await c.completeExternalTask('chg01-verify-hmac-sod', bk, {
    hmac_valid: true,
    schema_valid: true,
    sod_compliant: true,
  });
  await c.completeExternalTask('chg01-eval-dmn01', bk, {
    approval_gate: 'CAB_DUAL_APPROVAL',
  });
  await c.completeExternalTask('chg01-register-itsm', bk);
  await c.completeExternalTask('chg01-notify-dpo', bk);

  const cabTasks = await c.getUserTasks(govId);
  assert.equal(cabTasks.length, 2, `S2: expected 2 parallel CAB tasks, got ${cabTasks.length}`);
  assert.ok(cabTasks.every((t) => t.taskDefinitionKey === 'Task_CabReview_01'), 'S2: tasks must be Task_CabReview_01');

  // 1st reviewer rejects -> completionCondition must short-circuit and cancel 2nd reviewer task
  await c.completeUserTask(cabTasks[0].id, {
    cab_rejected: true,
    cab_verdict: 'REJECTED',
    cab_approved_count: 0,
  });
  const remainingCabTasks = await c.getUserTasks(govId);
  assert.equal(remainingCabTasks.length, 0, 'S2: 2nd CAB task must be cancelled by short-circuit');

  await c.completeExternalTask('chg01-send-rejection', bk);
  await c.correlateMessage(MSG.REJECTED, bk, { change_id: bk });

  const engTasks = await c.getUserTasks(eng.id);
  assert.equal(engTasks.length, 1, 'S2: expected Task_CloseRejected_01');
  assert.equal(engTasks[0].taskDefinitionKey, 'Task_CloseRejected_01');
  await c.completeUserTask(engTasks[0].id);

  const govActs = activityIds(await c.getActivityHistory(govId));
  const engActs = activityIds(await c.getActivityHistory(eng.id));
  assert.ok(govActs.has('End_GovRejected_01'), 'S2: End_GovRejected_01 must be reached');
  assert.ok(engActs.has('End_ChangeRejected_01'), 'S2: End_ChangeRejected_01 must be reached');

  await c.assertCompletedCleanly(govId, 'S2 Governance');
  await c.assertCompletedCleanly(eng.id, 'S2 Engineering');
  return { scenario: 'S2_CAB_DUAL_SHORT_CIRCUIT_REJECT', business_key: bk, gov_id: govId, eng_id: eng.id, status: 'PASS' };
}

async function runScenario3DeployFailCompensationInc01(c) {
  const bk = 'CHG-2026-S3-ROLLBACK-INC01';
  const eng = await c.startProcess('Process_Engineering_01', bk, { change_id: bk });
  await c.completeExternalTask('chg01-submit-rfc', bk);

  const [govStart] = await c.correlateMessage(MSG.RFC, bk, {
    change_id: bk,
    touches_regulated_data: false,
    service_tier: 'tier-2',
  });
  const govId = govStart.processInstance.id;

  await c.completeExternalTask('chg01-verify-hmac-sod', bk, {
    hmac_valid: true,
    schema_valid: true,
    sod_compliant: true,
  });
  await c.completeExternalTask('chg01-eval-dmn01', bk, { approval_gate: 'AUTO_STANDARD' });
  await c.completeExternalTask('chg01-register-itsm', bk);
  await c.completeExternalTask('chg01-send-approval', bk);

  await c.correlateMessage(MSG.APPROVED, bk, { change_id: bk });
  await c.completeExternalTask('chg01-execute-release', bk);

  // Trigger smoke failure -> compensation rollback -> Call_OpenIncident_01 (Process_SRE_02)
  await c.throwExternalBpmnError('chg01-verify-health', bk, 'ERR_DEPLOY_SMOKE_FAIL', {
    security_or_data_exposure: true,
    service_outage_tier1: true,
    recurrence_7d: 1,
  });
  await c.completeExternalTask('chg01-auto-rollback', bk);

  const children = await c.apiJson(`/process-instance?superProcessInstance=${encodeURIComponent(eng.id)}`);
  assert.equal(children.length, 1, 'S3: Call_OpenIncident_01 must spawn Process_SRE_02');
  const sreId = children[0].id;

  const sreVars = await c.apiJson(`/history/variable-instance?processInstanceId=${encodeURIComponent(sreId)}`);
  const varByName = Object.fromEntries(sreVars.map((v) => [v.name, v.value]));
  assert.equal(varByName.change_id, bk, 'S3: change_id must propagate to INC-01');
  assert.equal(varByName.security_or_data_exposure, true, 'S3: security_or_data_exposure must propagate');
  assert.equal(varByName.service_outage_tier1, true, 'S3: service_outage_tier1 must propagate');
  assert.equal(varByName.recurrence_7d, 1, 'S3: recurrence_7d must propagate');

  await c.completeExternalTask('inc01-eval-dmn02', bk, { severity: 'SEV-1' });

  // Parallel SEV-1 containment (UserTask) + forensic preservation (ExternalTask)
  const sreTasks = await c.getUserTasks(sreId);
  assert.equal(sreTasks.length, 1, 'S3: expected Task_Sev1Containment_02');
  assert.equal(sreTasks[0].taskDefinitionKey, 'Task_Sev1Containment_02');
  await c.completeUserTask(sreTasks[0].id);
  await c.completeExternalTask('inc01-preserve-forensics', bk);

  const pirTasks = await c.getUserTasks(sreId);
  assert.equal(pirTasks.length, 1, 'S3: expected Task_PublishPIR_02');
  assert.equal(pirTasks[0].taskDefinitionKey, 'Task_PublishPIR_02');
  await c.completeUserTask(pirTasks[0].id, { pir_published: true });

  const engActs = activityIds(await c.getActivityHistory(eng.id));
  const sreActs = activityIds(await c.getActivityHistory(sreId));
  assert.ok(engActs.has('Task_AutoRollback_01'), 'S3: Task_AutoRollback_01 compensation must execute');
  assert.ok(engActs.has('Call_OpenIncident_01'), 'S3: Call_OpenIncident_01 must execute');
  assert.ok(engActs.has('End_IncidentOpened_01'), 'S3: End_IncidentOpened_01 must be reached');
  assert.ok(sreActs.has('Task_Sev1Containment_02'), 'S3: Task_Sev1Containment_02 must execute');
  assert.ok(sreActs.has('Task_PreserveForensics_02'), 'S3: Task_PreserveForensics_02 must execute');
  assert.ok(sreActs.has('End_IncidentResolved_02'), 'S3: End_IncidentResolved_02 must be reached');

  await c.assertCompletedCleanly(govId, 'S3 Governance');
  await c.assertCompletedCleanly(sreId, 'S3 INC-01 SRE');
  await c.assertCompletedCleanly(eng.id, 'S3 Engineering');
  return { scenario: 'S3_DEPLOY_FAIL_COMPENSATION_INC01', business_key: bk, gov_id: govId, eng_id: eng.id, sre_id: sreId, status: 'PASS' };
}

async function runScenario4EventSubProcessAndSodReject(c) {
  // 4a: Interrupting Event Sub-Process (Sub_CancelRFC_01) with Engineering closure (zero 24h orphan wait)
  const bkCancel = 'CHG-2026-S4A-CANCEL-RFC';
  const engCancel = await c.startProcess('Process_Engineering_01', bkCancel, { change_id: bkCancel });
  await c.completeExternalTask('chg01-submit-rfc', bkCancel);
  const [govCancel] = await c.correlateMessage(MSG.RFC, bkCancel, {
    change_id: bkCancel,
    touches_regulated_data: false,
    service_tier: 'tier-2',
  });
  const govCancelId = govCancel.processInstance.id;
  await c.completeExternalTask('chg01-verify-hmac-sod', bkCancel, {
    hmac_valid: true,
    schema_valid: true,
    sod_compliant: true,
  });
  await c.completeExternalTask('chg01-eval-dmn01', bkCancel, { approval_gate: 'PEER_AND_OWNER_APPROVAL' });
  await c.completeExternalTask('chg01-register-itsm', bkCancel);

  const peerTasks = await c.getUserTasks(govCancelId);
  assert.equal(peerTasks.length, 1, 'S4a: expected Task_PeerOwnerReview_01 before withdrawal');
  await c.correlateMessage(MSG.CANCEL_RFC, bkCancel, { change_id: bkCancel });
  await c.completeExternalTask('chg01-log-cancellation', bkCancel);

  // Correlate withdrawal closure notice back to Pool_Engineering_01 (MF_CHG_Cancelled)
  await c.correlateMessage(MSG.REJECTED, bkCancel, { change_id: bkCancel });
  const engCancelTasks = await c.getUserTasks(engCancel.id);
  assert.equal(engCancelTasks.length, 1, 'S4a: expected Task_CloseRejected_01 in Engineering');
  await c.completeUserTask(engCancelTasks[0].id);

  const cancelActs = activityIds(await c.getActivityHistory(govCancelId));
  const engCancelActs = activityIds(await c.getActivityHistory(engCancel.id));
  assert.ok(cancelActs.has('Sub_CancelRFC_01'), 'S4a: Sub_CancelRFC_01 must execute');
  assert.ok(cancelActs.has('End_RfcCancelled_01'), 'S4a: End_RfcCancelled_01 must be reached');
  assert.ok(engCancelActs.has('End_ChangeRejected_01'), 'S4a: Engineering must close cleanly without 24h orphan wait');
  await c.assertCompletedCleanly(govCancelId, 'S4a Governance Cancel');
  await c.assertCompletedCleanly(engCancel.id, 'S4a Engineering Cancel');

  // 4b: Fail-closed SoD rejection at GW_SodValid_01
  const bkSod = 'CHG-2026-S4B-SOD-FAILCLOSED';
  const engSod = await c.startProcess('Process_Engineering_01', bkSod, { change_id: bkSod });
  await c.completeExternalTask('chg01-submit-rfc', bkSod);
  const [govSod] = await c.correlateMessage(MSG.RFC, bkSod, { change_id: bkSod });
  const govSodId = govSod.processInstance.id;

  await c.completeExternalTask('chg01-verify-hmac-sod', bkSod, {
    hmac_valid: true,
    schema_valid: true,
    sod_compliant: false,
  });
  await c.completeExternalTask('chg01-send-sod-rejection', bkSod);
  await c.correlateMessage(MSG.REJECTED, bkSod, { change_id: bkSod });
  const closeTasks = await c.getUserTasks(engSod.id);
  assert.equal(closeTasks.length, 1, 'S4b: expected Task_CloseRejected_01');
  await c.completeUserTask(closeTasks[0].id);

  const sodGovActs = activityIds(await c.getActivityHistory(govSodId));
  const sodEngActs = activityIds(await c.getActivityHistory(engSod.id));
  assert.ok(sodGovActs.has('End_GovRejectedSod_01'), 'S4b: End_GovRejectedSod_01 must be reached');
  assert.ok(!sodGovActs.has('Task_EvalDMN01_01'), 'S4b: Task_EvalDMN01_01 must NOT execute on SoD failure');
  assert.ok(sodEngActs.has('End_ChangeRejected_01'), 'S4b: End_ChangeRejected_01 must be reached');

  await c.assertCompletedCleanly(govSodId, 'S4b Governance SoD Reject');
  await c.assertCompletedCleanly(engSod.id, 'S4b Engineering SoD Reject');
  return {
    scenario: 'S4_EVENT_SUBPROCESS_AND_SOD_REJECT',
    cancel_gov_id: govCancelId,
    cancel_eng_id: engCancel.id,
    sod_gov_id: govSodId,
    sod_eng_id: engSod.id,
    status: 'PASS',
  };
}

async function runScenario5CabDualUnanimousAndInc01Sev2Escalation(c) {
  // 5a: Dual CAB unanimous approval -> End_GovApproved_01 -> End_ChangeReleased_01
  const bkDual = 'CHG-2026-S5A-CAB-DUAL-UNANIMOUS';
  const engDual = await c.startProcess('Process_Engineering_01', bkDual, { change_id: bkDual });
  await c.completeExternalTask('chg01-submit-rfc', bkDual);
  const [govDual] = await c.correlateMessage(MSG.RFC, bkDual, {
    change_id: bkDual,
    touches_regulated_data: true,
    service_tier: 'tier-1',
    cab_reviewers: JSON.stringify(['cab.bob', 'cab.carol']),
  });
  const govDualId = govDual.processInstance.id;
  await c.completeExternalTask('chg01-verify-hmac-sod', bkDual, { hmac_valid: true, schema_valid: true, sod_compliant: true });
  await c.completeExternalTask('chg01-eval-dmn01', bkDual, { approval_gate: 'CAB_DUAL_APPROVAL' });
  await c.completeExternalTask('chg01-register-itsm', bkDual);
  await c.completeExternalTask('chg01-notify-dpo', bkDual);
  await c.completeExternalTask('chg01-notify-exec', bkDual);

  const dualTasks = await c.getUserTasks(govDualId);
  assert.equal(dualTasks.length, 2, 'S5a: expected 2 parallel CAB tasks');
  await c.completeUserTask(dualTasks[0].id, { cab_rejected: false, cab_approved_count: 1 });
  await c.completeUserTask(dualTasks[1].id, { cab_rejected: false, cab_approved_count: 2 });
  await c.completeExternalTask('chg01-send-approval', bkDual);
  await c.correlateMessage(MSG.APPROVED, bkDual, { change_id: bkDual });
  await c.completeExternalTask('chg01-execute-release', bkDual);
  await c.completeExternalTask('chg01-verify-health', bkDual);
  await c.assertCompletedCleanly(govDualId, 'S5a Governance Dual Approved');
  await c.assertCompletedCleanly(engDual.id, 'S5a Engineering Dual Released');

  // 5b: INC-01 SEV-2 Sub_RootCauseFix_02 -> Boundary_SecEscalation_02 -> SEV-1 AND containment+forensics -> PIR
  const bkInc = 'INC-2026-S5B-SEV2-ESC';
  const [incStart] = await c.correlateMessage('Structured Incident Alert', bkInc, { incident_id: bkInc });
  const incId = incStart.processInstance.id;
  await c.completeExternalTask('inc01-eval-dmn02', bkInc, { severity: 'SEV-2' });
  const rcTasks = await c.getUserTasks(incId);
  assert.equal(rcTasks.length, 1, 'S5b: expected Task_TraceRC_02');
  assert.equal(rcTasks[0].taskDefinitionKey, 'Task_TraceRC_02');
  await c.completeUserTask(rcTasks[0].id, { security_exposure_detected: true });

  const sev1Tasks = await c.getUserTasks(incId);
  assert.equal(sev1Tasks.length, 1, 'S5b: expected Task_Sev1Containment_02 after escalation');
  await c.completeUserTask(sev1Tasks[0].id);
  await c.completeExternalTask('inc01-preserve-forensics', bkInc);
  const pirTasks = await c.getUserTasks(incId);
  assert.equal(pirTasks.length, 1, 'S5b: expected Task_PublishPIR_02');
  await c.completeUserTask(pirTasks[0].id, { pir_published: true });
  await c.assertCompletedCleanly(incId, 'S5b INC-01 SEV-2 Escalation');
  return { scenario: 'S5_CAB_DUAL_UNANIMOUS_AND_INC01_SEV2_ESC', gov_id: govDualId, eng_id: engDual.id, inc_id: incId, status: 'PASS' };
}

export async function runExecutionSuite(baseUrl = process.env.OPERATON_BASE_URL || 'http://127.0.0.1:8080/engine-rest', { writeReport = true } = {}) {
  const c = createClient(baseUrl);
  const engines = await c.apiJson('/engine');
  const deployment = await c.deployModels();
  const defs = await c.apiJson(`/process-definition?deploymentId=${encodeURIComponent(deployment.id)}`);

  const deployedKeys = defs.map((d) => d.key).sort();
  for (const key of ['Process_Engineering_01', 'Process_Governance_01', 'Process_SRE_02']) {
    assert.ok(deployedKeys.includes(key), `Missing executable process definition: ${key}`);
  }

  const scenarios = [
    await runScenario1AutoStandardOrSplit(c),
    await runScenario2CabDualRejectShortCircuit(c),
    await runScenario3DeployFailCompensationInc01(c),
    await runScenario4EventSubProcessAndSodReject(c),
    await runScenario5CabDualUnanimousAndInc01Sev2Escalation(c),
  ];

  const report = {
    engine: engines,
    deployment_id: deployment.id,
    deployed_process_keys: deployedKeys,
    scenarios,
    status: 'PASS',
  };

  if (writeReport) {
    const outDir = path.join(REPO_ROOT, 'artifacts');
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'operaton-execution-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  }
  return report;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runExecutionSuite()
    .then((report) => {
      console.log(JSON.stringify({ status: report.status, deployed_process_keys: report.deployed_process_keys, scenarios_passed: report.scenarios.length }));
    })
    .catch((err) => {
      console.error(err.stack || err.message);
      process.exit(1);
    });
}

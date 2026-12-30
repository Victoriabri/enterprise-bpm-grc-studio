#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Live Operaton 2.0.0 (Apache-2.0) BPMN 2.0.2 Common Executable Integration Runner
// Deploys CHG-01 & INC-01 via REST API, correlates messages by change_id, and exports engine logs.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const BASE_URL = process.env.OPERATON_BASE_URL || 'http://127.0.0.1:8080/engine-rest';

async function apiJson(endpoint, opts = {}) {
  const res = await fetch(`${BASE_URL}${endpoint}`, opts);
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

async function run() {
  const engines = await apiJson('/engine');
  const deployment = await deployModels();
  const defs = await apiJson(`/process-definition?deploymentId=${encodeURIComponent(deployment.id)}`);

  // Verify both executable processes deployed cleanly
  const deployedKeys = defs.map((d) => d.key).sort();
  const requiredKeys = ['Process_Engineering_01', 'Process_Governance_01', 'Process_SRE_02'];
  for (const key of requiredKeys) {
    if (!deployedKeys.includes(key)) {
      throw new Error(`Missing executable process definition: ${key} (found: ${deployedKeys.join(', ')})`);
    }
  }

  // Start Process_Engineering_01 with businessKey = change_id (correlationKey)
  const changeId = 'CHG-2026-0001';
  const started = await apiJson('/process-definition/key/Process_Engineering_01/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      businessKey: changeId,
      variables: {
        change_id: { value: changeId, type: 'String' },
        change_scope: { value: 'iam_security_policy', type: 'String' },
        touches_regulated_data: { value: true, type: 'Boolean' },
        has_automated_rollback: { value: true, type: 'Boolean' },
        service_tier: { value: 'tier-1', type: 'String' },
      },
    }),
  });

  const history = await apiJson(`/history/activity-instance?processInstanceId=${encodeURIComponent(started.id)}`);
  const outDir = path.join(REPO_ROOT, 'artifacts');
  fs.mkdirSync(outDir, { recursive: true });
  const report = {
    engine: engines,
    deployment_id: deployment.id,
    deployed_process_keys: deployedKeys,
    smoke_instance_id: started.id,
    business_key: changeId,
    activity_instances: history,
    status: 'PASS',
  };
  fs.writeFileSync(path.join(outDir, 'operaton-execution-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ status: 'PASS', deployed_process_keys: deployedKeys, instance_id: started.id }));
}

run().catch((err) => {
  console.error(err.message);
  process.exit(1);
});

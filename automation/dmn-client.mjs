// SPDX-License-Identifier: MIT
// Apache KIE / Drools DMN 1.5 Level 3 DecisionService Client with Fail-Closed Contract
const FAIL_CLOSED_DMN01 = Object.freeze({
  risk_level: 'CRITICAL',
  approval_gate: 'CAB_DUAL_APPROVAL',
  min_approvers: 2,
  cab_sla_duration: 'PT23H30M',
  required_evidence: ['SAST_AND_CI_RECEIPT', 'SIGNED_CAB_MINUTES'],
  source: 'FAIL_CLOSED_FALLBACK',
});

/**
 * Invokes Apache KIE DMN 1.5 DecisionService DS_ChangeRiskGovernance over HTTP.
 * Fails closed to CRITICAL / CAB_DUAL_APPROVAL on timeout, network error, or invalid response.
 */
export async function evaluateDmn01Remote(inputs, { baseUrl = process.env.KIE_DMN_BASE_URL, timeoutMs = 5000 } = {}) {
  if (!baseUrl) return { ...FAIL_CLOSED_DMN01 };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${baseUrl.replace(/\/$/, '')}/dmn/v1/evaluate/DS_ChangeRiskGovernance`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(inputs),
      signal: ctrl.signal,
    });
    if (!res.ok) return { ...FAIL_CLOSED_DMN01 };
    const body = await res.json();
    const gate = body?.['Change Risk and Approval Gate'];
    if (!gate || body.hasErrors || !gate.approval_gate) return { ...FAIL_CLOSED_DMN01 };
    return {
      risk_level: gate.risk_level,
      approval_gate: gate.approval_gate,
      min_approvers: gate.min_approvers,
      cab_sla_duration: gate.cab_sla_duration,
      required_evidence: body['Required Evidence Artifacts'] || [],
      source: 'APACHE_KIE_DMN_1_5',
    };
  } catch {
    return { ...FAIL_CLOSED_DMN01 };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Local parity reference mirroring DMN-01 Level 3 DRD + BKM_ComputeRiskIndex for offline unit tests.
 * Production and CI always evaluate the canonical XML via Apache KIE / Drools DMN 10.x.
 */
export function evaluateDmn01Reference(inputs = {}) {
  const { change_scope, service_tier, touches_regulated_data, data_classification = 'INTERNAL', has_automated_rollback, planned_deploy_ts = null } = inputs;
  const blastMap = { iam_security_policy: 4, database_schema: 4 };
  let blast = blastMap[change_scope] ?? null;
  if (blast === null) {
    if (change_scope === 'application_code' || change_scope === 'workflow_automation') {
      blast = service_tier === 'tier-1' ? 3 : service_tier === 'tier-2' || service_tier === 'tier-3' ? 2 : null;
    } else if (change_scope === 'standard_config' || change_scope === 'documentation') {
      blast = service_tier === 'tier-1' ? 2 : service_tier === 'tier-2' || service_tier === 'tier-3' ? 1 : null;
    }
  }
  const reg =
    touches_regulated_data === true || data_classification === 'REGULATED_SOX_PII'
      ? 'REGULATED_SOX_PII'
      : touches_regulated_data === false && (data_classification === 'INTERNAL' || data_classification === 'CONFIDENTIAL')
        ? 'INTERNAL'
        : touches_regulated_data === false && data_classification === 'PUBLIC'
          ? 'NONE'
          : null;

  let inFreeze = false;
  if (typeof planned_deploy_ts === 'string') {
    const dt = new Date(planned_deploy_ts);
    if (!Number.isNaN(dt.getTime())) {
      const dow = dt.getUTCDay(); // 0=Sun, 5=Fri, 6=Sat
      const hour = dt.getUTCHours();
      inFreeze = dow === 0 || dow === 6 || (dow === 5 && hour >= 16) || hour < 8 || hour >= 19;
    }
  }
  const windowPenalty = inFreeze ? 25 : 0;

  if (blast === null || reg === null || typeof has_automated_rollback !== 'boolean') {
    return { ...FAIL_CLOSED_DMN01, in_freeze_window: inFreeze, source: 'DMN01_FAIL_CLOSED_DEFAULT' };
  }
  const riskIndex = Math.min(100, blast * 15 + (reg === 'REGULATED_SOX_PII' ? 30 : reg === 'INTERNAL' ? 5 : 0) + (has_automated_rollback ? 0 : 25) + windowPenalty);

  let risk_level = 'CRITICAL';
  let approval_gate = 'CAB_DUAL_APPROVAL';
  let min_approvers = 2;
  let cab_sla_duration = 'PT23H30M';
  if (blast === 4 && reg === 'REGULATED_SOX_PII' && riskIndex >= 75) {
    risk_level = 'CRITICAL'; approval_gate = 'CAB_DUAL_APPROVAL'; min_approvers = 2;
  } else if (blast <= 3 && riskIndex >= 75) {
    risk_level = 'CRITICAL'; approval_gate = 'CAB_DUAL_APPROVAL'; min_approvers = 2;
  } else if (blast === 4 || reg === 'REGULATED_SOX_PII' || !has_automated_rollback || blast === 3) {
    risk_level = 'HIGH'; approval_gate = 'CAB_REVIEW'; min_approvers = 1;
  } else if (blast === 2 || (blast === 1 && riskIndex >= 35)) {
    risk_level = 'MEDIUM'; approval_gate = 'PEER_AND_OWNER_APPROVAL'; min_approvers = 1;
  } else {
    risk_level = 'LOW'; approval_gate = 'AUTO_STANDARD'; min_approvers = 0; cab_sla_duration = 'PT0M';
  }

  const required_evidence = ['SAST_AND_CI_RECEIPT'];
  required_evidence.push(has_automated_rollback ? 'ROLLBACK_DRY_RUN_LOG' : 'MANUAL_BACKOUT_RUNBOOK');
  if (reg === 'REGULATED_SOX_PII') required_evidence.push('DPO_COMPLIANCE_SIGNOFF');
  if (risk_level === 'HIGH' || risk_level === 'CRITICAL') required_evidence.push('SIGNED_CAB_MINUTES');
  if (inFreeze) required_evidence.push('FREEZE_WINDOW_WAIVER');

  return { risk_level, approval_gate, min_approvers, cab_sla_duration, risk_index: riskIndex, in_freeze_window: inFreeze, required_evidence, source: 'DMN01_LEVEL3_REFERENCE' };
}

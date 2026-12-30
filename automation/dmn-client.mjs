// SPDX-License-Identifier: MIT
// Apache KIE / Drools DMN 1.5 Level 3 DecisionService Client with Fail-Closed Contract
export const FAIL_CLOSED_DMN01 = Object.freeze({
  risk_level: 'CRITICAL',
  approval_gate: 'CAB_DUAL_APPROVAL',
  min_approvers: 2,
  cab_sla_duration: 'PT23H30M',
  required_evidence: Object.freeze([
    'SAST_AND_CI_RECEIPT',
    'MANUAL_BACKOUT_RUNBOOK',
    'DPO_COMPLIANCE_SIGNOFF',
    'SIGNED_CAB_MINUTES',
    'FREEZE_WINDOW_WAIVER',
  ]),
  source: 'FAIL_CLOSED_FALLBACK',
});

export const FAIL_CLOSED_DMN02 = Object.freeze({
  severity: 'SEV-1',
  response_sla: '15m_SECURITY_COMMANDER',
  pir_requirement: 'MANDATORY_PIR_AND_TEST',
  source: 'FAIL_CLOSED_FALLBACK',
});

function failClosedCopy() {
  return { ...FAIL_CLOSED_DMN01, required_evidence: [...FAIL_CLOSED_DMN01.required_evidence] };
}

function failClosedDmn02Copy() {
  return { ...FAIL_CLOSED_DMN02 };
}

/**
 * Invokes Apache KIE DMN 1.5 DecisionService DS_ChangeRiskGovernance over HTTP.
 * Fails closed to CRITICAL / CAB_DUAL_APPROVAL on missing baseUrl, timeout, network error, or invalid response.
 */
export async function evaluateDmn01Remote(inputs, { baseUrl = process.env.KIE_DMN_BASE_URL, timeoutMs = 5000 } = {}) {
  if (!baseUrl) return failClosedCopy();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${baseUrl.replace(/\/$/, '')}/dmn/v1/evaluate/DS_ChangeRiskGovernance`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(inputs),
      signal: ctrl.signal,
    });
    if (!res.ok) return failClosedCopy();
    const body = await res.json();
    const gate = body?.['Change Risk and Approval Gate'];
    if (!gate || body.hasErrors || !gate.approval_gate || typeof gate.min_approvers !== 'number') {
      return failClosedCopy();
    }
    return {
      risk_level: gate.risk_level,
      approval_gate: gate.approval_gate,
      min_approvers: gate.min_approvers,
      cab_sla_duration: gate.cab_sla_duration,
      required_evidence: Array.isArray(body['Required Evidence Artifacts']) ? body['Required Evidence Artifacts'] : [],
      source: 'APACHE_KIE_DMN_1_5',
    };
  } catch {
    return failClosedCopy();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Invokes Apache KIE DMN 1.5 DMN-02 Incident Severity Routing over HTTP.
 * Fails closed to SEV-1 / 15m_SECURITY_COMMANDER on missing baseUrl, timeout, network error, or invalid response.
 */
export async function evaluateDmn02Remote(inputs, { baseUrl = process.env.KIE_DMN_BASE_URL, timeoutMs = 5000 } = {}) {
  if (!baseUrl) return failClosedDmn02Copy();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${baseUrl.replace(/\/$/, '')}/dmn/v1/evaluate/DMN-02`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(inputs),
      signal: ctrl.signal,
    });
    if (!res.ok) return failClosedDmn02Copy();
    const body = await res.json();
    const routing = body?.['Incident Severity and SLA Routing'];
    if (!routing || body.hasErrors || !routing.severity || !routing.response_sla) {
      return failClosedDmn02Copy();
    }
    return {
      severity: routing.severity,
      response_sla: routing.response_sla,
      pir_requirement: routing.pir_requirement || 'MANDATORY_PIR_AND_TEST',
      source: 'APACHE_KIE_DMN_1_5',
    };
  } catch {
    return failClosedDmn02Copy();
  } finally {
    clearTimeout(timer);
  }
}

// SPDX-License-Identifier: MIT
// Enterprise Change & Incident Governance Webhook Handler (Zero-Dep Node.js ESM)
// Enforces RCM-01 (HMAC timingSafeEqual), RCM-02 (SoD), and RCM-03 (DMN-01 / DMN-02 fail-closed parity).

import crypto from 'node:crypto';

export const ALLOWED_CHANGE_SCOPES = Object.freeze([
  'iam_security_policy',
  'database_schema',
  'application_code',
  'workflow_automation',
  'standard_config',
  'documentation',
]);

export const ALLOWED_SERVICE_TIERS = Object.freeze([
  'tier-1',
  'tier-2',
  'tier-3',
]);

const CHANGE_ID_RE = /^CHG-\d{4}-\d{4}$/;
const ACTOR_ID_RE = /^[a-z0-9._-]{3,64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/i;

/**
 * Compute HMAC-SHA256 signature header ("sha256=<64-hex>").
 */
export function computeHmacSignature(rawBody, secret) {
  if (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) {
    throw new TypeError('rawBody must be a string or Buffer');
  }
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new TypeError('secret must be a non-empty string');
  }
  const digest = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  return `sha256=${digest}`;
}

/**
 * Verify HMAC-SHA256 signature in constant time (fail-closed).
 */
export function verifyHmacSignature(rawBody, signatureHeader, secret) {
  if (
    (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) ||
    typeof signatureHeader !== 'string' ||
    typeof secret !== 'string' ||
    secret.length === 0
  ) {
    return false;
  }
  if (!signatureHeader.startsWith('sha256=')) {
    return false;
  }
  const providedHex = signatureHeader.slice('sha256='.length);
  if (!HEX64_RE.test(providedHex)) {
    return false;
  }
  const expectedHex = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const providedBuf = Buffer.from(providedHex.toLowerCase(), 'hex');
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), 'hex');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

/**
 * Validate change request payload against automation/schemas/change-request.schema.json
 * and enforce Segregation of Duties (RCM-02: requester_id !== approver_id).
 */
export function validateChangeRequest(payload) {
  const errors = [];
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, status: 400, code: 'SCHEMA_VALIDATION_FAILED', errors: ['payload must be a JSON object'] };
  }
  const proto = Object.getPrototypeOf(payload);
  if (proto !== Object.prototype && proto !== null) {
    return { valid: false, status: 400, code: 'SCHEMA_VALIDATION_FAILED', errors: ['payload must be a plain object'] };
  }

  const allowedKeys = new Set([
    'change_id',
    'requester_id',
    'approver_id',
    'change_scope',
    'touches_regulated_data',
    'has_automated_rollback',
    'service_tier',
    'summary',
  ]);
  for (const key of Object.keys(payload)) {
    if (!allowedKeys.has(key)) {
      errors.push(`unexpected property: ${key}`);
    }
  }

  if (typeof payload.change_id !== 'string' || !CHANGE_ID_RE.test(payload.change_id)) {
    errors.push('change_id must match ^CHG-\\d{4}-\\d{4}$');
  }
  if (typeof payload.requester_id !== 'string' || !ACTOR_ID_RE.test(payload.requester_id)) {
    errors.push('requester_id must be 3-64 lowercase alphanumeric/._- chars');
  }
  if (payload.approver_id !== undefined) {
    if (typeof payload.approver_id !== 'string' || !ACTOR_ID_RE.test(payload.approver_id)) {
      errors.push('approver_id must be 3-64 lowercase alphanumeric/._- chars');
    }
  }
  if (!ALLOWED_CHANGE_SCOPES.includes(payload.change_scope)) {
    errors.push(`change_scope must be one of: ${ALLOWED_CHANGE_SCOPES.join(', ')}`);
  }
  if (typeof payload.touches_regulated_data !== 'boolean') {
    errors.push('touches_regulated_data must be boolean');
  }
  if (typeof payload.has_automated_rollback !== 'boolean') {
    errors.push('has_automated_rollback must be boolean');
  }
  if (!ALLOWED_SERVICE_TIERS.includes(payload.service_tier)) {
    errors.push(`service_tier must be one of: ${ALLOWED_SERVICE_TIERS.join(', ')}`);
  }
  if (typeof payload.summary !== 'string' || payload.summary.trim().length < 5 || payload.summary.length > 240) {
    errors.push('summary must be a string of 5-240 characters');
  }

  if (errors.length > 0) {
    return { valid: false, status: 400, code: 'SCHEMA_VALIDATION_FAILED', errors };
  }

  // RCM-02: Segregation of Duties — requester cannot self-approve.
  if (payload.approver_id !== undefined && payload.approver_id === payload.requester_id) {
    return {
      valid: false,
      status: 403,
      code: 'SOD_VIOLATION',
      errors: ['approver_id must differ from requester_id (Segregation of Duties)'],
    };
  }

  return { valid: true, status: 200, code: 'OK', errors: [] };
}

/**
 * Deterministic 1:1 evaluator for models/dmn/DMN-01-change-risk-matrix.dmn (Hit Policy: FIRST).
 * Any unknown, missing, or out-of-domain input fails closed to DMN-01 R6 (CRITICAL / CAB_DUAL_APPROVAL).
 */
export function evaluateChangeRisk(input) {
  const failClosed = Object.freeze({
    risk_level: 'CRITICAL',
    approval_gate: 'CAB_DUAL_APPROVAL',
    dmn_rule: 'DMN-01 R6',
  });

  if (!input || typeof input !== 'object') {
    return { ...failClosed };
  }

  const {
    change_scope: scope,
    touches_regulated_data: regData,
    has_automated_rollback: rollback,
    service_tier: tier,
  } = input;

  // Enforce complete input domain before evaluating rules (fail-closed to R6 on any missing/out-of-domain field)
  if (
    !ALLOWED_CHANGE_SCOPES.includes(scope) ||
    typeof regData !== 'boolean' ||
    typeof rollback !== 'boolean' ||
    !ALLOWED_SERVICE_TIERS.includes(tier)
  ) {
    return { ...failClosed };
  }

  // R1: Security/IAM control plane or database schema change touching regulated data
  if ((scope === 'iam_security_policy' || scope === 'database_schema') && regData === true) {
    return { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R1' };
  }

  // R2: Any change missing verified automated rollback requires CAB review
  if (rollback === false) {
    return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R2' };
  }

  // R3: Tier-1 production application, workflow, or schema change with automated rollback
  if (
    (scope === 'application_code' || scope === 'workflow_automation' || scope === 'database_schema') &&
    rollback === true &&
    tier === 'tier-1'
  ) {
    return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R3' };
  }

  // R4: Tier-2 application or workflow change without regulated data and with rollback
  if (
    (scope === 'application_code' || scope === 'workflow_automation') &&
    regData === false &&
    rollback === true &&
    tier === 'tier-2'
  ) {
    return { risk_level: 'MEDIUM', approval_gate: 'PEER_AND_OWNER_APPROVAL', dmn_rule: 'DMN-01 R4' };
  }

  // R5: Pre-approved low-risk Standard change (docs/config) on non-Tier-1 with rollback
  if (
    (scope === 'documentation' || scope === 'standard_config') &&
    regData === false &&
    rollback === true &&
    (tier === 'tier-2' || tier === 'tier-3')
  ) {
    return { risk_level: 'LOW', approval_gate: 'AUTO_STANDARD', dmn_rule: 'DMN-01 R5' };
  }

  // R6: Fail-closed default
  return { ...failClosed };
}

/**
 * Deterministic 1:1 evaluator for models/dmn/DMN-02-incident-severity-routing.dmn (Hit Policy: PRIORITY).
 * Any unknown, missing, or out-of-domain input fails closed to SEV-1 / 15m_SECURITY_COMMANDER.
 */
export function evaluateIncidentSeverity(input) {
  const failClosed = Object.freeze({
    severity: 'SEV-1',
    response_sla: '15m_SECURITY_COMMANDER',
    pir_requirement: 'MANDATORY_PIR_AND_RCM_UPDATE',
    dmn_rule: 'DMN-02 DEFAULT',
  });

  if (!input || typeof input !== 'object') {
    return { ...failClosed };
  }

  const {
    security_or_data_exposure: secExp,
    service_outage_tier1: tier1Outage,
    recurrence_7d: rec7d,
  } = input;

  // R1 (Priority 1): Security or regulated data exposure always escalates to SEV-1
  if (secExp === true) {
    return {
      severity: 'SEV-1',
      response_sla: '15m_SECURITY_COMMANDER',
      pir_requirement: 'MANDATORY_PIR_AND_RCM_UPDATE',
      dmn_rule: 'DMN-02 R1',
    };
  }

  // Enforce complete input domain for lower severities (fail-closed to SEV-1)
  if (typeof secExp !== 'boolean' || typeof tier1Outage !== 'boolean' || typeof rec7d !== 'number' || !Number.isFinite(rec7d)) {
    return { ...failClosed };
  }

  // R2 (Priority 2): Tier-1 outage without security exposure
  if (secExp === false && tier1Outage === true) {
    return {
      severity: 'SEV-2',
      response_sla: '2h_ONCALL_SRE',
      pir_requirement: 'MANDATORY_PIR_AND_TEST',
      dmn_rule: 'DMN-02 R2',
    };
  }

  // R3 (Priority 2): Recurring minor failures (>= 3 in 7 days)
  if (secExp === false && tier1Outage === false && typeof rec7d === 'number' && Number.isFinite(rec7d) && rec7d >= 3) {
    return {
      severity: 'SEV-2',
      response_sla: '2h_ONCALL_SRE',
      pir_requirement: 'MANDATORY_PIR_AND_TEST',
      dmn_rule: 'DMN-02 R3',
    };
  }

  // R4 (Priority 3): Isolated non-blocking defect (1..2 in 7 days)
  if (secExp === false && tier1Outage === false && typeof rec7d === 'number' && Number.isFinite(rec7d) && rec7d >= 1 && rec7d <= 2) {
    return {
      severity: 'SEV-3',
      response_sla: '1BD_QUEUE',
      pir_requirement: 'LOG_AND_TREND',
      dmn_rule: 'DMN-02 R4',
    };
  }

  return { ...failClosed };
}

/**
 * In-memory idempotent mock Jira ticket store for offline execution and tests.
 */
export function createMockTicketStore() {
  const tickets = new Map();
  let seq = 100;
  return {
    getByChangeId(changeId) {
      return tickets.get(changeId) ?? null;
    },
    upsert(changeId, record) {
      if (tickets.has(changeId)) {
        return { duplicate: true, ticket: tickets.get(changeId) };
      }
      seq += 1;
      const ticket = Object.freeze({
        jira_key: `CHGOPS-${seq}`,
        change_id: changeId,
        ...record,
      });
      tickets.set(changeId, ticket);
      return { duplicate: false, ticket };
    },
    size() {
      return tickets.size;
    },
  };
}

/**
 * End-to-end idempotent webhook processor:
 *   1. Verify HMAC-SHA256 in constant time (RCM-01)
 *   2. Parse JSON & enforce schema + SoD (RCM-02)
 *   3. Evaluate DMN-01 Change Risk fail-closed (RCM-03)
 *   4. Persist idempotently in Jira store
 */
export function processJiraWebhook({ rawBody, signatureHeader, secret, ticketStore }) {
  if (!verifyHmacSignature(rawBody, signatureHeader, secret)) {
    return { status: 401, code: 'INVALID_SIGNATURE', errors: ['HMAC-SHA256 verification failed'] };
  }

  let payload;
  try {
    payload = JSON.parse(typeof rawBody === 'string' ? rawBody : rawBody.toString('utf8'));
  } catch {
    return { status: 400, code: 'INVALID_JSON', errors: ['Request body is not valid JSON'] };
  }

  const validation = validateChangeRequest(payload);
  if (!validation.valid) {
    return { status: validation.status, code: validation.code, errors: validation.errors };
  }

  const decision = evaluateChangeRisk(payload);
  const store = ticketStore ?? createMockTicketStore();
  const { duplicate, ticket } = store.upsert(payload.change_id, {
    requester_id: payload.requester_id,
    approver_id: payload.approver_id ?? null,
    change_scope: payload.change_scope,
    service_tier: payload.service_tier,
    decision,
    status: decision.approval_gate === 'AUTO_STANDARD' ? 'AUTO_APPROVED' : 'PENDING_APPROVAL',
  });

  return {
    status: duplicate ? 200 : 201,
    code: duplicate ? 'IDEMPOTENT_REPLAY' : 'CREATED',
    duplicate,
    ticket,
    decision: ticket.decision,
  };
}

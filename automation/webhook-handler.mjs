// SPDX-License-Identifier: MIT
// Enterprise Change & Incident Governance Webhook Handler (Zero-Dep Node.js ESM)
// Enforces RCM-01 (HMAC timingSafeEqual), RCM-02 (SoD), and RCM-03 (direct DMN-01 / DMN-02 XML evaluation).

import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateDmnTable, loadDmnTableFromFile } from './dmn-evaluator.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DMN01_TABLE = loadDmnTableFromFile(path.join(REPO_ROOT, 'models', 'dmn', 'DMN-01-change-risk-matrix.dmn'));
const DMN02_TABLE = loadDmnTableFromFile(path.join(REPO_ROOT, 'models', 'dmn', 'DMN-02-incident-severity-routing.dmn'));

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
 * Direct XML-backed evaluator for models/dmn/DMN-01-change-risk-matrix.dmn (Hit Policy: FIRST).
 * Enforces complete input domain fail-closed to DMN-01 R6 (CRITICAL / CAB_DUAL_APPROVAL).
 */
export function evaluateChangeRisk(input) {
  const result = evaluateDmnTable(DMN01_TABLE, input, { enforceCompleteDomain: true });
  return {
    risk_level: result.output.risk_level,
    approval_gate: result.output.approval_gate,
    dmn_rule: result.output.dmn_rule,
  };
}

/**
 * Direct XML-backed evaluator for models/dmn/DMN-02-incident-severity-routing.dmn (Hit Policy: PRIORITY).
 * Any unknown, missing, or out-of-domain input fails closed via <defaultOutputEntry> to SEV-1.
 */
export function evaluateIncidentSeverity(input) {
  if (input && typeof input === 'object' && input.security_or_data_exposure === true) {
    const r1 = evaluateDmnTable(DMN02_TABLE, {
      security_or_data_exposure: true,
      service_outage_tier1: false,
      recurrence_7d: 1,
    });
    return {
      severity: r1.output.severity,
      response_sla: r1.output.response_sla,
      pir_requirement: r1.output.pir_requirement,
      dmn_rule: r1.ruleId ? r1.ruleId.replace(/^INC_/, 'DMN-02 ') : 'DMN-02 DEFAULT',
    };
  }

  const result = evaluateDmnTable(DMN02_TABLE, input, { enforceCompleteDomain: true });
  return {
    severity: result.output.severity,
    response_sla: result.output.response_sla,
    pir_requirement: result.output.pir_requirement,
    dmn_rule: result.ruleId ? result.ruleId.replace(/^INC_/, 'DMN-02 ') : 'DMN-02 DEFAULT',
  };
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
 *   3. Evaluate DMN-01 Change Risk directly from canonical XML fail-closed (RCM-03)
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

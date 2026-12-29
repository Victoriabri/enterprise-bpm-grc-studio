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
export const FORBIDDEN_SUMMARY_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\u034f\u115f\u1160\u17b4\u17b5\u180e\ufffe\uffff]/u;

const NON_HUMAN_SERVICE_ACCOUNTS = new Set([
  'auto-gate',
  'dmn-engine',
  'release-pipeline',
  'alert-router',
  'ci-runner',
  'audit-bot',
]);
const NON_HUMAN_ACTOR_RE =
  /(?:^|[-_.])(bot|svc|service[-_.]?account|auto|automation|system|ci|cd|pipeline|runner|engine|router|daemon|worker|cron|webhook|n8n|github[-_.]?actions|gitlab[-_.]?runner|robot|machine)(?:$|[-_.0-9])/i;

export function isNonHumanServiceAccount(actor) {
  return typeof actor === 'string' && actor.length > 0 && (NON_HUMAN_SERVICE_ACCOUNTS.has(actor) || NON_HUMAN_ACTOR_RE.test(actor));
}

const MIN_HMAC_SECRET_LEN = 16;
const DEFAULT_MAX_PAST_SKEW_SEC = 300;
const DEFAULT_MAX_FUTURE_SKEW_SEC = 30;

/**
 * Bounded in-memory TTL anti-replay cache (zero external deps; evicts expired entries and caps size).
 */
export function createInMemoryReplayCache({ maxEntries = 10_000 } = {}) {
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError('maxEntries must be a positive integer');
  }
  const entries = new Map();
  const prune = (nowMs) => {
    for (const [k, exp] of entries.entries()) {
      if (exp <= nowMs) entries.delete(k);
    }
  };
  return {
    has(key, nowMs = Date.now()) {
      const exp = entries.get(key);
      if (exp === undefined) return false;
      if (exp <= nowMs) {
        entries.delete(key);
        return false;
      }
      return true;
    },
    add(key, expiresAtMs, nowMs = Date.now()) {
      if (entries.size >= maxEntries) {
        prune(nowMs);
        // Fail-closed: never evict unexpired active replay keys on saturation
        if (entries.size >= maxEntries) {
          return false;
        }
      }
      entries.set(key, expiresAtMs);
      return true;
    },
    size() {
      return entries.size;
    },
  };
}

/**
 * Compute HMAC-SHA256 signature header ("sha256=<64-hex>").
 * When timestampSec is provided, signs `${timestampSec}.${rawBody}` for anti-replay binding.
 */
export function computeHmacSignature(rawBody, secret, timestampSec = null) {
  if (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) {
    throw new TypeError('rawBody must be a string or Buffer');
  }
  if (typeof secret !== 'string' || secret.length < MIN_HMAC_SECRET_LEN) {
    throw new TypeError(`secret must be a string of at least ${MIN_HMAC_SECRET_LEN} characters`);
  }
  const hmac = crypto.createHmac('sha256', secret);
  if (timestampSec !== null && timestampSec !== undefined) {
    hmac.update(`${String(timestampSec)}.`);
  }
  const digest = hmac.update(rawBody).digest('hex');
  return `sha256=${digest}`;
}

/**
 * Verify HMAC-SHA256 signature in constant time (fail-closed).
 * Enforces anti-replay timestamp binding by default (options.requireTimestamp !== false);
 * pass { requireTimestamp: false } explicitly for legacy unsigned-timestamp mode.
 */
export const MAX_WEBHOOK_BYTES = 65_536;

export function verifyHmacSignature(rawBody, signatureHeader, secret, options = {}) {
  if (
    (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) ||
    Buffer.byteLength(rawBody, 'utf8') > MAX_WEBHOOK_BYTES ||
    typeof signatureHeader !== 'string' ||
    typeof secret !== 'string' ||
    secret.length < MIN_HMAC_SECRET_LEN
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
  const tsHeader = options?.timestampHeader;
  const requireTs = options?.requireTimestamp !== false;
  if (requireTs && (tsHeader === undefined || tsHeader === null || tsHeader === '')) {
    return false;
  }
  let tsPrefix = null;
  let parsedTsSec = null;
  const nowMs = options?.nowMs ?? Date.now();
  const maxPastSkewSec = options?.maxPastSkewSec ?? options?.maxSkewSec ?? DEFAULT_MAX_PAST_SKEW_SEC;
  const maxFutureSkewSec = options?.maxFutureSkewSec ?? DEFAULT_MAX_FUTURE_SKEW_SEC;
  // Fail-closed on non-finite or out-of-range skew/clock options (closes NaN/Infinity bypass)
  if (
    !Number.isFinite(nowMs) ||
    !Number.isFinite(maxPastSkewSec) ||
    maxPastSkewSec < 0 ||
    maxPastSkewSec > 3600 ||
    !Number.isFinite(maxFutureSkewSec) ||
    maxFutureSkewSec < 0 ||
    maxFutureSkewSec > 3600
  ) {
    return false;
  }
  if (tsHeader !== undefined && tsHeader !== null && tsHeader !== '') {
    if (!/^\d{10}$/.test(String(tsHeader).trim())) {
      return false;
    }
    const tsSec = Number(String(tsHeader).trim());
    const nowSec = Math.floor(nowMs / 1000);
    if (!Number.isFinite(tsSec) || (nowSec - tsSec) > maxPastSkewSec || (tsSec - nowSec) > maxFutureSkewSec) {
      return false;
    }
    parsedTsSec = tsSec;
    tsPrefix = `${tsSec}.`;
  }
  const hmac = crypto.createHmac('sha256', secret);
  if (tsPrefix !== null) {
    hmac.update(tsPrefix);
  }
  const expectedHex = hmac.update(rawBody).digest('hex');
  const providedBuf = Buffer.from(providedHex.toLowerCase(), 'hex');
  const expectedBuf = Buffer.from(expectedHex.toLowerCase(), 'hex');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return false;
  }
  if (options?.replayCache !== undefined && options?.replayCache !== null) {
    if (
      typeof options.replayCache.has !== 'function' ||
      typeof options.replayCache.add !== 'function' ||
      tsPrefix === null ||
      parsedTsSec === null
    ) {
      // Fail-closed (CWE-294): replayCache cannot enforce bounded replay protection without a valid signed timestamp
      return false;
    }
    const replayKey = crypto.createHash('sha256').update(`${tsPrefix}${providedHex.toLowerCase()}`).digest('hex');
    if (options.replayCache.has(replayKey, nowMs)) {
      return false;
    }
    // Bind replay expiration strictly to signed tsSec + maxPastSkewSec + 2s rounding margin (closes sub-second CWE-294 bypass)
    const expiresAtMs = Math.max(nowMs + 2000, (parsedTsSec + maxPastSkewSec + 2) * 1000);
    const stored = options.replayCache.add(replayKey, expiresAtMs, nowMs);
    if (stored === false) {
      return false;
    }
  }
  return true;
}

/**
 * Validate change request payload against automation/schemas/change-request.schema.json
 * and enforce intake Segregation of Duties nominated-approver pre-check
 * (RCM-02: requester_id !== approver_id; production SOX SoD additionally requires IdP/OIDC identity binding in Task_CabReview_01).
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
    'secondary_approver_id',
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
  if (typeof payload.approver_id !== 'string' || !ACTOR_ID_RE.test(payload.approver_id)) {
    errors.push('approver_id is required and must be 3-64 lowercase alphanumeric/._- chars');
  }
  if (
    payload.secondary_approver_id !== undefined &&
    (typeof payload.secondary_approver_id !== 'string' || !ACTOR_ID_RE.test(payload.secondary_approver_id))
  ) {
    errors.push('secondary_approver_id, when provided, must be 3-64 lowercase alphanumeric/._- chars');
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
  if (
    typeof payload.summary !== 'string' ||
    payload.summary.trim().length < 5 ||
    payload.summary.length > 240 ||
    FORBIDDEN_SUMMARY_RE.test(payload.summary)
  ) {
    errors.push('summary must be a string of 5-240 printable characters without control characters');
  }

  if (errors.length > 0) {
    return { valid: false, status: 400, code: 'SCHEMA_VALIDATION_FAILED', errors };
  }

  // RCM-02: Segregation of Duties — requester cannot self-approve; secondary approver must be distinct;
  // approvers must be human actors (block bot/service accounts, AUD2-06).
  if (payload.approver_id === payload.requester_id) {
    return {
      valid: false,
      status: 403,
      code: 'SOD_VIOLATION',
      errors: ['approver_id must differ from requester_id (Segregation of Duties)'],
    };
  }
  if (isNonHumanServiceAccount(payload.approver_id)) {
    return {
      valid: false,
      status: 403,
      code: 'SOD_VIOLATION',
      errors: ['approver_id must be a human actor, not a bot or service account (Segregation of Duties)'],
    };
  }
  if (
    payload.secondary_approver_id !== undefined &&
    (payload.secondary_approver_id === payload.requester_id || payload.secondary_approver_id === payload.approver_id)
  ) {
    return {
      valid: false,
      status: 403,
      code: 'SOD_VIOLATION',
      errors: ['secondary_approver_id must differ from both requester_id and approver_id (Dual Approval SoD)'],
    };
  }
  if (payload.secondary_approver_id !== undefined && isNonHumanServiceAccount(payload.secondary_approver_id)) {
    return {
      valid: false,
      status: 403,
      code: 'SOD_VIOLATION',
      errors: ['secondary_approver_id must be a human actor, not a bot or service account (Dual Approval SoD)'],
    };
  }

  return { valid: true, status: 200, code: 'OK', errors: [] };
}

/**
 * Direct XML-backed evaluator for models/dmn/DMN-01-change-risk-matrix.dmn (Hit Policy: UNIQUE).
 * Enforces complete input domain fail-closed via <defaultOutputEntry> to DMN-01 DEFAULT (CRITICAL / CAB_DUAL_APPROVAL).
 */
export function evaluateChangeRisk(input) {
  const result = evaluateDmnTable(DMN01_TABLE, input, { enforceCompleteDomain: true });
  return {
    risk_level: result.output.risk_level,
    approval_gate: result.output.approval_gate,
    dmn_rule: result.output.dmn_rule ?? (result.ruleId ? result.ruleId.replace(/^CHG_/, 'DMN-01 ') : 'DMN-01 DEFAULT'),
  };
}

/**
 * Direct XML-backed evaluator for models/dmn/DMN-02-incident-severity-routing.dmn (Hit Policy: UNIQUE).
 * Any unknown, missing, or out-of-domain input fails closed via <defaultOutputEntry> to SEV-1.
 */
export function evaluateIncidentSeverity(input) {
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
        const existing = tickets.get(changeId);
        if (record.payload_sha256 && existing.payload_sha256 && record.payload_sha256 !== existing.payload_sha256) {
          return { duplicate: true, conflict: true, ticket: existing };
        }
        return { duplicate: true, conflict: false, ticket: existing };
      }
      seq += 1;
      const ticket = Object.freeze({
        jira_key: `CHGOPS-${seq}`,
        change_id: changeId,
        ...record,
      });
      tickets.set(changeId, ticket);
      return { duplicate: false, conflict: false, ticket };
    },
    size() {
      return tickets.size;
    },
  };
}

function canonicalJsonStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJsonStringify(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(value[k])}`).join(',')}}`;
}

/**
 * End-to-end idempotent webhook processor:
 *   1. Verify HMAC-SHA256 in constant time with fail-closed anti-replay timestamp (RCM-01)
 *   2. Parse JSON & enforce schema + SoD (RCM-02)
 *   3. Evaluate DMN-01 Change Risk directly from canonical XML fail-closed (RCM-03)
 *   4. Persist idempotently in Jira store using canonicalized JSON digest
 */
const DEFAULT_REPLAY_CACHE = createInMemoryReplayCache();

export function processJiraWebhook({
  rawBody,
  signatureHeader,
  secret,
  ticketStore,
  timestampHeader,
  nowMs,
  requireTimestamp = true,
  maxPastSkewSec,
  maxFutureSkewSec,
  replayCache,
}) {
  if ((typeof rawBody === 'string' || Buffer.isBuffer(rawBody)) && Buffer.byteLength(rawBody, 'utf8') > MAX_WEBHOOK_BYTES) {
    return {
      status: 413,
      code: 'PAYLOAD_TOO_LARGE',
      errors: [`Request body exceeds ${MAX_WEBHOOK_BYTES} byte cap`],
    };
  }
  const effectiveReplayCache = replayCache === undefined ? DEFAULT_REPLAY_CACHE : replayCache;
  if (
    !verifyHmacSignature(rawBody, signatureHeader, secret, {
      timestampHeader,
      nowMs,
      requireTimestamp,
      maxPastSkewSec,
      maxFutureSkewSec,
      replayCache: effectiveReplayCache,
    })
  ) {
    return { status: 401, code: 'INVALID_SIGNATURE', errors: ['HMAC-SHA256 verification failed'] };
  }

  const rawText = typeof rawBody === 'string' ? rawBody : rawBody.toString('utf8');
  let payload;
  try {
    payload = JSON.parse(rawText);
  } catch {
    return { status: 400, code: 'INVALID_JSON', errors: ['Request body is not valid JSON'] };
  }

  const validation = validateChangeRequest(payload);
  if (!validation.valid) {
    return { status: validation.status, code: validation.code, errors: validation.errors };
  }

  const decision = evaluateChangeRisk(payload);
  const store = ticketStore ?? createMockTicketStore();
  const payloadSha256 = crypto.createHash('sha256').update(canonicalJsonStringify(payload)).digest('hex');
  const initialStatus =
    decision.approval_gate === 'AUTO_STANDARD'
      ? 'AUTO_APPROVED'
      : decision.approval_gate === 'CAB_DUAL_APPROVAL' && !payload.secondary_approver_id
        ? 'PENDING_DUAL_APPROVAL'
        : 'PENDING_APPROVAL';
  const { duplicate, conflict, ticket } = store.upsert(payload.change_id, {
    requester_id: payload.requester_id,
    approver_id: payload.approver_id,
    ...(payload.secondary_approver_id ? { secondary_approver_id: payload.secondary_approver_id } : {}),
    change_scope: payload.change_scope,
    service_tier: payload.service_tier,
    payload_sha256: payloadSha256,
    decision,
    status: initialStatus,
  });

  if (conflict) {
    return {
      status: 409,
      code: 'IDEMPOTENCY_CONFLICT',
      errors: [`change_id '${payload.change_id}' already exists with a different payload`],
    };
  }

  return {
    status: duplicate ? 200 : 201,
    code: duplicate ? 'IDEMPOTENT_REPLAY' : 'CREATED',
    duplicate,
    ticket,
    decision: ticket.decision,
  };
}

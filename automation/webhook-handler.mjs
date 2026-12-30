// SPDX-License-Identifier: MIT
// Enterprise Change Governance Webhook Handler (RCM-01 HMAC + SQLite Anti-Replay + RCM-02 OIDC SoD + RCM-03 DMN Level 3)
import crypto from 'node:crypto';
import { evaluateDmn01Remote, FAIL_CLOSED_DMN01 } from './dmn-client.mjs';
import { verifyCryptographicSoD } from './oidc-sod-guard.mjs';

export const MAX_WEBHOOK_BYTES = 65_536;
const CHANGE_ID_RE = /^CHG-\d{4}-\d{4}$/;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const FORBIDDEN_SUMMARY_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\u034f\u115f\u1160\u17b4\u17b5\u180e\ufffe\uffff]/u;
const ALLOWED_KEYS = new Set([
  'change_id', 'change_scope', 'touches_regulated_data', 'data_classification',
  'has_automated_rollback', 'service_tier', 'planned_deploy_ts', 'summary',
]);

export function computeHmacSignature(rawBody, secret, timestampSec) {
  const hmac = crypto.createHmac('sha256', secret);
  if (timestampSec !== undefined && timestampSec !== null) hmac.update(`${String(timestampSec)}.`);
  return `sha256=${hmac.update(rawBody).digest('hex')}`;
}

export function verifyHmacSignature(rawBody, sigHeader, secret, { timestampHeader, nowMs = Date.now(), maxPastSkewSec = 300, maxFutureSkewSec = 30, store = null } = {}) {
  if ((typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) || Buffer.byteLength(rawBody, 'utf8') > MAX_WEBHOOK_BYTES) return false;
  if (typeof secret !== 'string' || secret.length < 16 || typeof sigHeader !== 'string' || !sigHeader.startsWith('sha256=')) return false;
  const hex = sigHeader.slice(7);
  if (!HEX64_RE.test(hex) || !/^\d{10}$/.test(String(timestampHeader ?? '').trim())) return false;

  const tsSec = Number(String(timestampHeader).trim());
  const nowSec = Math.floor(nowMs / 1000);
  if ((nowSec - tsSec) > maxPastSkewSec || (tsSec - nowSec) > maxFutureSkewSec) return false;

  const expected = crypto.createHmac('sha256', secret).update(`${tsSec}.`).update(rawBody).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(hex.toLowerCase(), 'hex'), Buffer.from(expected, 'hex'))) return false;

  if (store) {
    const replayKey = crypto.createHash('sha256').update(`${tsSec}.${hex.toLowerCase()}`).digest('hex');
    const expiresAt = Math.max(nowMs + 2000, (tsSec + maxPastSkewSec + 2) * 1000);
    if (!store.recordReplayOnce(replayKey, expiresAt, nowMs)) return false;
  }
  return true;
}

export async function processGovernanceWebhook({
  rawBody, headers = {}, secret, idp, store = null,
  dmnBaseUrl = null, dmnEvaluator = null, nowMs = Date.now(),
}) {
  if (!store || typeof store.recordReplayOnce !== 'function' || typeof store.upsertTicketIdempotent !== 'function') {
    return { status: 500, code: 'REPLAY_STORE_REQUIRED' };
  }
  if (Buffer.byteLength(rawBody || '', 'utf8') > MAX_WEBHOOK_BYTES) {
    return { status: 413, code: 'PAYLOAD_TOO_LARGE' };
  }
  const okHmac = verifyHmacSignature(rawBody, headers['x-signature-256'], secret, {
    timestampHeader: headers['x-timestamp'],
    nowMs,
    store,
  });
  if (!okHmac) return { status: 401, code: 'INVALID_SIGNATURE_OR_REPLAY' };

  let payload;
  try {
    payload = JSON.parse(Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody);
  } catch {
    return { status: 400, code: 'INVALID_JSON' };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return { status: 400, code: 'SCHEMA_ERROR' };
  for (const k of Object.keys(payload)) {
    if (!ALLOWED_KEYS.has(k)) return { status: 400, code: 'SCHEMA_ERROR', error: `Unexpected property: ${k}` };
  }
  if (!CHANGE_ID_RE.test(payload.change_id || '')) return { status: 400, code: 'SCHEMA_ERROR', error: 'Invalid change_id' };
  if (typeof payload.summary !== 'string' || payload.summary.trim().length < 5 || payload.summary.length > 240 || FORBIDDEN_SUMMARY_RE.test(payload.summary)) {
    return { status: 400, code: 'SCHEMA_ERROR', error: 'Invalid summary' };
  }

  let decision;
  if (typeof dmnEvaluator === 'function') {
    try {
      const evaluated = await dmnEvaluator(payload);
      decision = evaluated?.approval_gate && typeof evaluated.min_approvers === 'number'
        ? evaluated
        : { ...FAIL_CLOSED_DMN01, required_evidence: [...FAIL_CLOSED_DMN01.required_evidence] };
    } catch {
      decision = { ...FAIL_CLOSED_DMN01, required_evidence: [...FAIL_CLOSED_DMN01.required_evidence] };
    }
  } else {
    decision = await evaluateDmn01Remote(payload, { baseUrl: dmnBaseUrl });
  }

  const sod = verifyCryptographicSoD(idp, {
    requesterJwt: headers['x-oidc-requester-jwt'],
    approverJwt: headers['x-oidc-approver-jwt'],
    secondaryApproverJwt: headers['x-oidc-secondary-approver-jwt'],
    minApprovers: decision.min_approvers,
    approvalGate: decision.approval_gate,
    changeId: payload.change_id,
    nowSec: Math.floor(nowMs / 1000),
  });
  if (!sod.ok) return { status: 403, code: sod.code, reason: sod.reason };

  const ticketRes = store.upsertTicketIdempotent({
    change_id: payload.change_id,
    requester_sub: sod.requester,
    approval_gate: decision.approval_gate,
    risk_level: decision.risk_level,
    nowMs,
  });
  if (ticketRes.conflict) {
    return { status: 409, code: 'IDEMPOTENCY_CONFLICT', change_id: payload.change_id, existing_ticket: ticketRes.ticket };
  }

  return {
    status: 201,
    code: decision.approval_gate === 'AUTO_STANDARD' ? 'AUTO_APPROVED' : 'APPROVED_WITH_SOD',
    change_id: payload.change_id,
    decision,
    sod,
    idempotent_ticket: ticketRes,
  };
}

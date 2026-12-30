#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Offline Process Mining CLI & Library (Zero-Dep Node.js ESM)
// Derives CHG-01 and INC-01 conformance dynamically from canonical BPMN 2.0.2 XML graphs,
// computes Waiting vs. Service vs. Lead Time decomposition, DFG bottlenecks, SLA breaches,
// and CHG <-> INC correlation via linked_change_id.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateDmnTable, loadDmnTableFromFile, parseXmlStrict } from './dmn-evaluator.mjs';
import { resolveXmlQName, walkAst as safeWalkAst } from './xml-ast.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_CHG01_BPMN = path.join(REPO_ROOT, 'models', 'bpmn', 'CHG-01-change-approval-collaboration.bpmn');
const DEFAULT_INC01_BPMN = path.join(REPO_ROOT, 'models', 'bpmn', 'INC-01-incident-triage-escalation.bpmn');
const DEFAULT_DMN01_PATH = path.join(REPO_ROOT, 'models', 'dmn', 'DMN-01-change-risk-matrix.dmn');
const DEFAULT_DMN02_PATH = path.join(REPO_ROOT, 'models', 'dmn', 'DMN-02-incident-severity-routing.dmn');
const cachedDmnTables = new Map();
function getCachedDmnTable(filePath) {
  const resolved = path.resolve(filePath);
  if (!cachedDmnTables.has(resolved)) {
    cachedDmnTables.set(resolved, loadDmnTableFromFile(resolved));
  }
  return cachedDmnTables.get(resolved);
}
const MAX_XML_BYTES = 1_048_576;
const HEX64_RE = /^[0-9a-f]{64}$/i;

export const INC01_SLA_BY_SEVERITY_MS = Object.freeze({
  'SEV-1': 15 * 60 * 1000,       // 15m (DMN-02 R1: 15m_SECURITY_COMMANDER)
  'SEV-2': 2 * 60 * 60 * 1000,   // 2h  (DMN-02 R2/R3: 2h_ONCALL_SRE)
  'SEV-3': 8 * 60 * 60 * 1000,   // 1BD = 8h (DMN-02 R4: 1BD_QUEUE)
});

export const SLA_THRESHOLDS_MS = Object.freeze({
  'CHG-01': 24 * 60 * 60 * 1000, // 24h lead time SLA
  'INC-01': INC01_SLA_BY_SEVERITY_MS,
});

export const CHG01_HUMAN_GATE_NODES = Object.freeze([
  'Task_PeerOwnerReview_01',
  'Task_CabSingleReview_01',
  'Task_CabReview_01',
]);

export const CHG01_MILESTONE_NODE_MAP = Object.freeze({
  REQUEST_SUBMITTED: ['Task_SubmitRFC_01'],
  RISK_EVALUATED: ['Task_EvalDMN01_01'],
  APPROVAL_GRANTED: ['Task_SendApproval_01'],
  APPROVAL_REJECTED: ['Task_SendRejection_01', 'Task_SendSodRejection_01'],
  CHANGE_DEPLOYED: ['Task_ExecuteRelease_01'],
  COMPENSATED_AND_ESCALATED: ['Throw_CompRollback_01', 'Call_OpenIncident_01'],
  CLOSED: ['End_ChangeReleased_01', 'End_IncidentOpened_01', 'End_ChangeRejected_01', 'End_SlaEscalated_01'],
});

export const INC01_MILESTONE_NODE_MAP = Object.freeze({
  ALERT_RECEIVED: ['Start_Alert_02', 'Start_EscalatedCall_02'],
  SEVERITY_CLASSIFIED: ['Task_EvalDMN02_02'],
  CONTAINED: ['Task_Sev1Containment_02'],
  REMEDIATED: ['Sub_RootCauseFix_02'],
  SLA_UPDATE_SENT: ['Task_SendSlaUpdate_02'],
  MINOR_LOGGED: ['Task_LogMinorSev3_02'],
  PIR_PUBLISHED: ['Task_PublishPIR_02'],
  CLOSED: ['End_IncidentResolved_02', 'End_Sev3Closed_02'],
});

const INC01_RESPONSE_MILESTONES = new Set(['CONTAINED', 'REMEDIATED', 'MINOR_LOGGED']);
const VALID_PROCESS_IDS = new Set(['CHG-01', 'INC-01']);
const VALID_ACTIVITIES = new Set([
  ...Object.keys(CHG01_MILESTONE_NODE_MAP),
  ...Object.keys(INC01_MILESTONE_NODE_MAP),
]);
const CASE_ID_RE = /^(CHG|INC)-[A-Za-z0-9._-]{1,60}$/;
const LINKED_CHG_RE = /^CHG-[A-Za-z0-9._-]{1,60}$/;
const ACTOR_ID_RE = /^[a-z0-9._-]+$/;
const STRICT_ISO_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/;

function parseStrictIsoUtc(str) {
  if (typeof str !== 'string') return Number.NaN;
  const m = STRICT_ISO_UTC_RE.exec(str);
  if (!m) return Number.NaN;
  const ms = Date.parse(str);
  if (!Number.isFinite(ms)) return Number.NaN;
  // Round-trip calendar check: reject impossible dates like 2026-02-31 that V8 silently rolls over to March 3
  const d = new Date(ms);
  if (
    d.getUTCFullYear() !== Number(m[1]) ||
    d.getUTCMonth() + 1 !== Number(m[2]) ||
    d.getUTCDate() !== Number(m[3]) ||
    d.getUTCHours() !== Number(m[4]) ||
    d.getUTCMinutes() !== Number(m[5]) ||
    d.getUTCSeconds() !== Number(m[6])
  ) {
    return Number.NaN;
  }
  return ms;
}
const DMN01_RESTRICTIVENESS = Object.freeze(
  Object.assign(Object.create(null), {
    'DMN-01 DEFAULT': 9,
    'DMN-01 R1': 8,
    'DMN-01 R2': 7,
    'DMN-01 R3': 6,
    'DMN-01 R4': 5,
    'DMN-01 R5': 4,
    'DMN-01 R6': 3,
    'DMN-01 R7': 2,
    'DMN-01 R8': 1,
  }),
);
const BPMN_NS = 'http://www.omg.org/spec/BPMN/20100524/MODEL';
const DMN_RULE_PATTERN = /^(?:DMN-01 (?:R[1-8]|DEFAULT)|DMN-02 (?:R[1-4]|DEFAULT))$/;

function getDmn01Rank(rule) {
  return typeof rule === 'string' && Object.prototype.hasOwnProperty.call(DMN01_RESTRICTIVENESS, rule)
    ? DMN01_RESTRICTIVENESS[rule]
    : 9;
}

function stripQNamePrefix(ref) {
  if (!ref || typeof ref !== 'string') return '';
  const idx = ref.indexOf(':');
  return idx === -1 ? ref : ref.slice(idx + 1);
}

/**
 * Compute SHA-256 hex digest of an event log payload (string, Buffer, or dataset object).
 */
export function computeEventLogSha256(input) {
  const payload =
    typeof input === 'string' || Buffer.isBuffer(input)
      ? input
      : `${JSON.stringify(input, null, 2)}\n`;
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Verify event log integrity against an expected 64-hex SHA-256 digest in constant time (IPE-01).
 */
export function verifyEventLogIntegrity(rawOrDataset, expectedSha256) {
  if (typeof expectedSha256 !== 'string' || !HEX64_RE.test(expectedSha256)) {
    return { valid: false, actual_sha256: null, expected_sha256: expectedSha256 ?? null, reason: 'invalid_expected_sha256' };
  }
  const actual = computeEventLogSha256(rawOrDataset);
  const actualBuf = Buffer.from(actual.toLowerCase(), 'hex');
  const expectedBuf = Buffer.from(expectedSha256.toLowerCase(), 'hex');
  const valid = actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
  return {
    valid,
    actual_sha256: actual,
    expected_sha256: expectedSha256.toLowerCase(),
    reason: valid ? null : 'sha256_mismatch',
  };
}

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function canonicalizeValue(val) {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(canonicalizeValue);
  const out = Object.create(null);
  for (const k of Object.keys(val).sort()) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) {
      throw new Error(`Forbidden prototype key '${k}' in canonicalized object`);
    }
    out[k] = canonicalizeValue(val[k]);
  }
  return out;
}

/**
 * Produce canonical deterministic JSON payload for Ed25519 manifest signing/verification (IPE-01).
 * Excludes only 'signature' so the signature binds all manifest metadata, sha256, and signature_algorithm.
 */
export function canonicalizeManifestPayload(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new TypeError('manifest must be a JSON object');
  }
  const clone = Object.create(null);
  for (const k of Object.keys(manifest).sort()) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) {
      throw new Error(`Forbidden prototype key '${k}' in manifest`);
    }
    if (k === 'signature') continue;
    clone[k] = canonicalizeValue(manifest[k]);
  }
  return JSON.stringify(clone);
}

/**
 * Verify Ed25519 detached signature on an IPE-01 manifest using Node.js native node:crypto (0 deps).
 */
export function verifyManifestSignature(manifest, publicKeyPem) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { valid: false, reason: 'invalid_manifest' };
  }
  if (manifest.signature_algorithm !== 'ed25519') {
    return { valid: false, reason: 'unsupported_signature_algorithm' };
  }
  if (typeof manifest.signature !== 'string' || manifest.signature.trim().length === 0) {
    return { valid: false, reason: 'missing_signature' };
  }
  if (typeof publicKeyPem !== 'string' || publicKeyPem.trim().length === 0) {
    return { valid: false, reason: 'missing_public_key' };
  }
  try {
    const keyObj = crypto.createPublicKey(publicKeyPem);
    if (keyObj.asymmetricKeyType !== 'ed25519') {
      return { valid: false, reason: 'unsupported_public_key_type' };
    }
    const payload = Buffer.from(canonicalizeManifestPayload(manifest), 'utf8');
    const sigStr = manifest.signature;
    if (!/^[A-Za-z0-9+/]{86}==$/.test(sigStr)) {
      return { valid: false, reason: 'invalid_signature_encoding' };
    }
    const sigBuf = Buffer.from(sigStr, 'base64');
    if (sigBuf.length !== 64 || sigBuf.toString('base64') !== sigStr) {
      return { valid: false, reason: 'invalid_signature_encoding' };
    }
    const ok = crypto.verify(null, payload, keyObj, sigBuf);
    return { valid: ok, reason: ok ? null : 'signature_mismatch' };
  } catch (err) {
    return { valid: false, reason: `signature_error:${err instanceof Error ? err.message : String(err)}` };
  }
}

function computeCaseEventsDigest(caseEvents) {
  const sorted = [...caseEvents].sort(
    (a, b) =>
      String(a.start_ts ?? '').localeCompare(String(b.start_ts ?? '')) ||
      String(a.complete_ts ?? '').localeCompare(String(b.complete_ts ?? '')) ||
      String(a.activity ?? '').localeCompare(String(b.activity ?? '')) ||
      String(a.resource ?? '').localeCompare(String(b.resource ?? '')) ||
      String(a.outcome ?? '').localeCompare(String(b.outcome ?? '')),
  );
  const canonical = sorted.map((ev) => canonicalizeValue(ev));
  return crypto.createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

/**
 * Build a deterministic COSO P13 IPE-01 reconciliation ledger (v2.0.0) binding distinct case_ids,
 * total events_count, and per-case event counts + SHA-256 digests.
 */
export function buildEventLogLedger(dataset) {
  if (!dataset || typeof dataset !== 'object' || !Array.isArray(dataset.events)) {
    throw new TypeError('dataset must be an object with an events array');
  }
  const byCase = new Map();
  for (const ev of dataset.events) {
    if (!ev || typeof ev.case_id !== 'string' || ev.case_id.length === 0) continue;
    if (!byCase.has(ev.case_id)) byCase.set(ev.case_id, []);
    byCase.get(ev.case_id).push(ev);
  }
  const caseIds = [...byCase.keys()].sort();
  const caseDigests = {};
  for (const cid of caseIds) {
    const evs = byCase.get(cid);
    caseDigests[cid] = {
      events_count: evs.length,
      events_sha256: computeCaseEventsDigest(evs),
    };
  }
  return {
    schema_version: '2.0.0',
    origin: 'SYNTHETIC / ILLUSTRATIVE (IPE-01 offline CI reconciliation fixture)',
    dataset_version: dataset.dataset_version ?? null,
    seed: dataset.seed ?? null,
    period_start: dataset.period_start ?? null,
    period_end: dataset.period_end ?? null,
    source_system: dataset.source_system ?? null,
    cases_count: caseIds.length,
    events_count: dataset.events.length,
    hash_algorithm: 'sha256',
    case_ids: caseIds,
    case_digests: caseDigests,
  };
}

/**
 * Reconcile distinct case_ids (and in v2.0.0 ledgers, per-case event counts & SHA-256 digests)
 * against an external source ledger (IPE-01 C&A: delta == 0).
 */
export function reconcileEventLogCaseIds(events, expected) {
  if (!Array.isArray(events)) {
    throw new TypeError('events must be an array');
  }
  const isLedgerObj = expected && typeof expected === 'object' && !Array.isArray(expected);
  const expectedCaseIds = isLedgerObj ? expected.case_ids : expected;
  if (!Array.isArray(expectedCaseIds)) {
    throw new TypeError('expectedCaseIds must be an array or v2.0.0 ledger object');
  }
  const byCase = new Map();
  for (const ev of events) {
    if (ev && typeof ev.case_id === 'string' && ev.case_id.length > 0) {
      if (!byCase.has(ev.case_id)) byCase.set(ev.case_id, []);
      byCase.get(ev.case_id).push(ev);
    }
  }
  const logIds = new Set(byCase.keys());
  const ledgerIds = new Set();
  for (const id of expectedCaseIds) {
    if (typeof id !== 'string' || id.length === 0) {
      throw new Error('Reconciliation ledger contains invalid non-string or empty case_id');
    }
    if (ledgerIds.has(id)) {
      throw new Error(`Reconciliation ledger contains duplicate case_id '${id}'`);
    }
    ledgerIds.add(id);
  }
  const missingFromLog = [...ledgerIds].filter((id) => !logIds.has(id)).sort();
  const extraInLog = [...logIds].filter((id) => !ledgerIds.has(id)).sort();
  const eventCountMismatches = [];
  const digestMismatches = [];
  const extraDigestKeys = [];
  let level = 'case_id_only';
  if (isLedgerObj && expected.hash_algorithm !== undefined && expected.hash_algorithm !== 'sha256') {
    throw new Error(`Reconciliation ledger uses unsupported hash_algorithm '${expected.hash_algorithm}' (expected 'sha256')`);
  }
  if (isLedgerObj && expected.case_digests && typeof expected.case_digests === 'object' && !Array.isArray(expected.case_digests)) {
    level = 'case_and_event_digest';
    for (const k of Object.keys(expected.case_digests)) {
      if (!ledgerIds.has(k)) extraDigestKeys.push(k);
    }
    for (const cid of ledgerIds) {
      const logEvs = byCase.get(cid);
      if (!logEvs) continue;
      const entry = expected.case_digests[cid];
      if (
        !entry ||
        typeof entry !== 'object' ||
        Array.isArray(entry) ||
        typeof entry.events_count !== 'number' ||
        !Number.isInteger(entry.events_count) ||
        entry.events_count < 0 ||
        typeof entry.events_sha256 !== 'string' ||
        !HEX64_RE.test(entry.events_sha256) ||
        Object.keys(entry).some((ek) => ek !== 'events_count' && ek !== 'events_sha256')
      ) {
        digestMismatches.push(cid);
        continue;
      }
      if (logEvs.length !== entry.events_count) {
        eventCountMismatches.push(cid);
      } else {
        const actualDig = computeCaseEventsDigest(logEvs);
        const aBuf = Buffer.from(actualDig, 'hex');
        const eBuf = Buffer.from(entry.events_sha256.toLowerCase(), 'hex');
        if (aBuf.length !== eBuf.length || !crypto.timingSafeEqual(aBuf, eBuf)) {
          digestMismatches.push(cid);
        }
      }
    }
  }
  const totalEventsMismatch =
    isLedgerObj && typeof expected.events_count === 'number' && events.length !== expected.events_count ? 1 : 0;
  const delta =
    missingFromLog.length +
    extraInLog.length +
    eventCountMismatches.length +
    digestMismatches.length +
    extraDigestKeys.length +
    totalEventsMismatch;
  return {
    valid: delta === 0,
    delta,
    reconciliation_level: level,
    ledger_count: ledgerIds.size,
    log_count: logIds.size,
    ledger_events_count: isLedgerObj && typeof expected.events_count === 'number' ? expected.events_count : null,
    log_events_count: events.length,
    missing_from_log: missingFromLog,
    extra_in_log: extraInLog,
    event_count_mismatches: eventCountMismatches,
    digest_mismatches: digestMismatches,
    extra_digest_keys: extraDigestKeys,
  };
}

/**
 * Validate a dual-timestamp event log dataset against automation/schemas/event-log.schema.json (IPE-01).
 */
export function validateEventLogDataset(dataset) {
  const errors = [];
  if (!dataset || typeof dataset !== 'object' || Array.isArray(dataset)) {
    return { valid: false, errors: ['dataset must be a JSON object'] };
  }
  const allowedTop = new Set([
    'dataset_version',
    'generator',
    'seed',
    'period_start',
    'period_end',
    'extracted_at',
    'source_system',
    'cases_summary',
    'origin',
    'events',
  ]);
  for (const k of Object.keys(dataset)) {
    if (!allowedTop.has(k)) errors.push(`unexpected top-level property: ${k}`);
  }
  if (typeof dataset.dataset_version !== 'string' || !/^\d+\.\d+\.\d+$/.test(dataset.dataset_version)) {
    errors.push('dataset_version must be semver string');
  }
  if (typeof dataset.generator !== 'string' || dataset.generator.length === 0 || dataset.generator.length > 128) {
    errors.push('generator must be a non-empty string (<= 128 chars)');
  }
  if (dataset.seed !== null && (!Number.isInteger(dataset.seed) || dataset.seed < 0)) {
    errors.push('seed must be a non-negative integer or null');
  }
  const periodStartMs = parseStrictIsoUtc(dataset.period_start);
  const periodEndMs = parseStrictIsoUtc(dataset.period_end);
  const extractedAtMs = parseStrictIsoUtc(dataset.extracted_at);
  if (!Number.isFinite(periodStartMs)) {
    errors.push('period_start must be a valid ISO-8601 UTC timestamp');
  }
  if (!Number.isFinite(periodEndMs)) {
    errors.push('period_end must be a valid ISO-8601 UTC timestamp');
  }
  if (Number.isFinite(periodStartMs) && Number.isFinite(periodEndMs) && periodStartMs > periodEndMs) {
    errors.push('period_start must be <= period_end');
  }
  if (!Number.isFinite(extractedAtMs)) {
    errors.push('extracted_at must be a valid ISO-8601 UTC timestamp');
  } else if (Number.isFinite(periodEndMs) && extractedAtMs < periodEndMs) {
    errors.push('extracted_at must be >= period_end');
  }
  if (typeof dataset.source_system !== 'string' || dataset.source_system.length === 0 || dataset.source_system.length > 128) {
    errors.push('source_system must be a non-empty string (<= 128 chars)');
  }
  if (typeof dataset.origin !== 'string' || dataset.origin.length === 0 || dataset.origin.length > 240) {
    errors.push('origin must be a non-empty string (<= 240 chars)');
  }
  if (!dataset.cases_summary || typeof dataset.cases_summary !== 'object' || Array.isArray(dataset.cases_summary)) {
    errors.push('cases_summary must be an object');
  } else {
    const allowedSummaryKeys = new Set(['total', 'CHG-01', 'INC-01']);
    for (const k of Object.keys(dataset.cases_summary)) {
      if (!allowedSummaryKeys.has(k)) {
        errors.push(`cases_summary: unexpected property '${k}'`);
      }
    }
    for (const k of ['total', 'CHG-01', 'INC-01']) {
      if (!Number.isInteger(dataset.cases_summary[k]) || dataset.cases_summary[k] < 0) {
        errors.push(`cases_summary.${k} must be a non-negative integer`);
      }
    }
  }
  if (!Array.isArray(dataset.events)) {
    errors.push('events must be an array');
    return { valid: false, errors };
  }

  const allowedEventKeys = new Set([
    'case_id',
    'process_id',
    'activity',
    'start_ts',
    'complete_ts',
    'resource',
    'dmn_rule',
    'outcome',
    'linked_change_id',
    'requester_id',
    'approver_id',
    'secondary_approver_id',
    'dmn_inputs',
  ]);
  const allowedDmnInputKeys = new Set([
    'change_scope',
    'touches_regulated_data',
    'has_automated_rollback',
    'service_tier',
    'security_or_data_exposure',
    'service_outage_tier1',
    'recurrence_7d',
  ]);
  const chgCases = new Set();
  const incCases = new Set();
  const caseToProcess = new Map();

  for (let i = 0; i < dataset.events.length; i += 1) {
    const ev = dataset.events[i];
    if (!ev || typeof ev !== 'object' || Array.isArray(ev)) {
      errors.push(`events[${i}] must be an object`);
      continue;
    }
    for (const k of Object.keys(ev)) {
      if (!allowedEventKeys.has(k)) errors.push(`events[${i}]: unexpected property '${k}'`);
    }
    if (typeof ev.case_id !== 'string' || !CASE_ID_RE.test(ev.case_id)) {
      errors.push(`events[${i}]: invalid case_id`);
    }
    if (!VALID_PROCESS_IDS.has(ev.process_id)) {
      errors.push(`events[${i}]: invalid process_id`);
    } else {
      if (typeof ev.case_id === 'string' && ev.case_id.length > 0) {
        const prevProc = caseToProcess.get(ev.case_id);
        if (prevProc && prevProc !== ev.process_id) {
          errors.push(`events[${i}]: case_id '${ev.case_id}' bound to multiple process_ids (${prevProc}, ${ev.process_id})`);
        } else {
          caseToProcess.set(ev.case_id, ev.process_id);
        }
      }
      if (ev.process_id === 'CHG-01') {
        if (typeof ev.case_id === 'string' && !ev.case_id.startsWith('CHG-')) {
          errors.push(`events[${i}]: CHG-01 case_id '${ev.case_id}' must start with 'CHG-'`);
        }
        chgCases.add(ev.case_id);
      } else {
        if (typeof ev.case_id === 'string' && !ev.case_id.startsWith('INC-')) {
          errors.push(`events[${i}]: INC-01 case_id '${ev.case_id}' must start with 'INC-'`);
        }
        incCases.add(ev.case_id);
      }
    }
    if (!VALID_ACTIVITIES.has(ev.activity)) {
      errors.push(`events[${i}]: invalid activity '${ev.activity}'`);
    } else if (
      (ev.process_id === 'CHG-01' && !Object.prototype.hasOwnProperty.call(CHG01_MILESTONE_NODE_MAP, ev.activity)) ||
      (ev.process_id === 'INC-01' && !Object.prototype.hasOwnProperty.call(INC01_MILESTONE_NODE_MAP, ev.activity))
    ) {
      errors.push(`events[${i}]: activity '${ev.activity}' does not belong to process '${ev.process_id}'`);
    }
    const startMs = parseStrictIsoUtc(ev.start_ts);
    const completeMs = parseStrictIsoUtc(ev.complete_ts);
    if (!Number.isFinite(startMs) || !Number.isFinite(completeMs) || completeMs < startMs) {
      errors.push(`events[${i}]: invalid or inverted dual timestamps`);
    } else if (Number.isFinite(periodStartMs) && Number.isFinite(periodEndMs) && (startMs < periodStartMs || completeMs > periodEndMs)) {
      errors.push(`events[${i}]: event timestamps outside declared [period_start, period_end]`);
    }
    if (ev.dmn_inputs !== undefined && ev.dmn_inputs !== null) {
      if (typeof ev.dmn_inputs !== 'object' || Array.isArray(ev.dmn_inputs)) {
        errors.push(`events[${i}]: dmn_inputs must be an object or null`);
      } else {
        for (const dk of Object.keys(ev.dmn_inputs)) {
          if (!allowedDmnInputKeys.has(dk)) {
            errors.push(`events[${i}]: unexpected dmn_inputs property '${dk}'`);
            continue;
          }
          const dv = ev.dmn_inputs[dk];
          if ((dk === 'change_scope' || dk === 'service_tier') && (typeof dv !== 'string' || dv.length === 0 || dv.length > 64)) {
            errors.push(`events[${i}]: dmn_inputs.${dk} must be a non-empty string (<= 64 chars)`);
          } else if (
            (dk === 'touches_regulated_data' ||
              dk === 'has_automated_rollback' ||
              dk === 'security_or_data_exposure' ||
              dk === 'service_outage_tier1') &&
            typeof dv !== 'boolean'
          ) {
            errors.push(`events[${i}]: dmn_inputs.${dk} must be a boolean`);
          } else if (dk === 'recurrence_7d' && (typeof dv !== 'number' || !Number.isFinite(dv) || dv < 0)) {
            errors.push(`events[${i}]: dmn_inputs.recurrence_7d must be a finite number >= 0`);
          }
        }
      }
    }
    if (typeof ev.resource !== 'string' || ev.resource.length === 0 || ev.resource.length > 64 || !ACTOR_ID_RE.test(ev.resource)) {
      errors.push(`events[${i}]: invalid resource`);
    }
    if (ev.dmn_rule !== null && (typeof ev.dmn_rule !== 'string' || ev.dmn_rule.length > 64 || !DMN_RULE_PATTERN.test(ev.dmn_rule))) {
      errors.push(`events[${i}]: dmn_rule must match DMN-01/DMN-02 canonical rule ID or null`);
    }
    if (typeof ev.outcome !== 'string' || ev.outcome.length === 0 || ev.outcome.length > 64) {
      errors.push(`events[${i}]: invalid outcome`);
    }
    if (ev.linked_change_id !== undefined && ev.linked_change_id !== null) {
      if (typeof ev.linked_change_id !== 'string' || !LINKED_CHG_RE.test(ev.linked_change_id)) {
        errors.push(`events[${i}]: invalid linked_change_id`);
      }
    }
    for (const actorField of ['requester_id', 'approver_id', 'secondary_approver_id']) {
      if (ev[actorField] !== undefined && ev[actorField] !== null) {
        if (
          typeof ev[actorField] !== 'string' ||
          ev[actorField].length === 0 ||
          ev[actorField].length > 64 ||
          !ACTOR_ID_RE.test(ev[actorField])
        ) {
          errors.push(`events[${i}]: invalid ${actorField}`);
        }
      }
    }
    if (errors.length >= 25) break;
  }

  if (errors.length === 0 && dataset.cases_summary) {
    if (dataset.cases_summary['CHG-01'] !== chgCases.size) {
      errors.push(`cases_summary['CHG-01'] (${dataset.cases_summary['CHG-01']}) != actual distinct cases (${chgCases.size})`);
    }
    if (dataset.cases_summary['INC-01'] !== incCases.size) {
      errors.push(`cases_summary['INC-01'] (${dataset.cases_summary['INC-01']}) != actual distinct cases (${incCases.size})`);
    }
    if (dataset.cases_summary.total !== chgCases.size + incCases.size) {
      errors.push(`cases_summary.total (${dataset.cases_summary.total}) != actual distinct cases (${chgCases.size + incCases.size})`);
    }
  }

  return { valid: errors.length === 0, errors };
}

function computeActiveUnionDurationMs(events) {
  const intervals = [];
  for (const ev of events) {
    if (ev._completeMs > ev._startMs) {
      intervals.push([ev._startMs, ev._completeMs]);
    }
  }
  if (intervals.length === 0) return 0;
  intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let total = 0;
  let [curStart, curEnd] = intervals[0];
  for (let i = 1; i < intervals.length; i += 1) {
    const [s, e] = intervals[i];
    if (s <= curEnd) {
      if (e > curEnd) curEnd = e;
    } else {
      total += curEnd - curStart;
      curStart = s;
      curEnd = e;
    }
  }
  total += curEnd - curStart;
  return total;
}

const SEV_ORDER = Object.freeze({ 'SEV-1': 3, 'SEV-2': 2, 'SEV-3': 1 });

function resolveInc01Severity(events, trace, dmn02Table = null) {
  // If escalated to SEV-1 containment (e.g. Boundary_SecEscalation_02), enforce strictest SEV-1 SLA
  if (trace.includes('CONTAINED')) {
    return 'SEV-1';
  }
  const sevEvents = events.filter((e) => e.activity === 'SEVERITY_CLASSIFIED');
  if (sevEvents.length > 0) {
    const candidates = [];
    for (const sevEv of sevEvents) {
      // Re-evaluate dmn_inputs directly when present so spoofed outcome='SEV-3' or prior classification cannot suppress SLA breach
      const hasInputs = sevEv.dmn_inputs && typeof sevEv.dmn_inputs === 'object' && !Array.isArray(sevEv.dmn_inputs);
      if (dmn02Table && hasInputs) {
        const evalRes = evaluateDmnTable(dmn02Table, sevEv.dmn_inputs, { enforceCompleteDomain: true });
        const evalSev = evalRes?.output?.severity;
        if (evalSev && SEV_ORDER[evalSev]) candidates.push(evalSev);
      }
      if (sevEv.dmn_rule === 'DMN-02 R1' || sevEv.dmn_rule === 'DMN-02 DEFAULT') candidates.push('SEV-1');
      else if (sevEv.dmn_rule === 'DMN-02 R2' || sevEv.dmn_rule === 'DMN-02 R3') candidates.push('SEV-2');
      else if (sevEv.dmn_rule === 'DMN-02 R4') candidates.push('SEV-3');
      else if (!hasInputs) candidates.push('SEV-1'); // fail-closed on unknown rule without dmn_inputs
      if (sevEv.outcome === 'SEV-1' || sevEv.outcome === 'SEV-2' || sevEv.outcome === 'SEV-3') {
        candidates.push(sevEv.outcome);
      }
    }
    if (candidates.length > 0) {
      return candidates.reduce((strictest, cur) => (SEV_ORDER[cur] > SEV_ORDER[strictest] ? cur : strictest));
    }
  }
  if (trace.includes('REMEDIATED')) return 'SEV-2';
  if (trace.includes('MINOR_LOGGED')) return 'SEV-3';
  return 'SEV-1'; // fail-closed to strictest SLA
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function round4(n) {
  return Math.round(n * 10000) / 10000;
}

/**
 * Extract a directed milestone transition graph directly from a BPMN 2.0.2 XML collaboration
 * using the strict XML AST (eliminates regex-XML, CDATA, dotted-prefix, and self-closing subProcess bugs).
 */
export function extractBpmnTransitionGraph(rawXml, milestoneNodeMap = CHG01_MILESTONE_NODE_MAP) {
  if (typeof rawXml !== 'string') {
    throw new TypeError('rawXml must be a string');
  }
  if (Buffer.byteLength(rawXml, 'utf8') > MAX_XML_BYTES) {
    throw new Error(`BPMN XML exceeds ${MAX_XML_BYTES} byte cap`);
  }
  const root = parseXmlStrict(rawXml, '<bpmn>');
  if (root.localName !== 'definitions' || root.namespaceUri !== BPMN_NS) {
    throw new Error(`BPMN XML root must be <definitions> in '${BPMN_NS}', got <${root.name}> (ns='${root.namespaceUri ?? ''}')`);
  }
  const targetNs = root.attrs?.targetNamespace ?? '';
  const resolveBpmnRef = (node, rawRef, isQName = true) => {
    if (!rawRef || typeof rawRef !== 'string') return '';
    const trimmed = rawRef.trim();
    if (!trimmed) return '';
    if (!isQName) {
      if (trimmed.includes(':')) {
        throw new Error(`Invalid xsd:IDREF '${trimmed}' with QName prefix on <${node.name}>`);
      }
      return trimmed;
    }
    const qRes = resolveXmlQName(node, trimmed, { expectedTargetNs: targetNs });
    if (!qRes.ok) {
      throw new Error(`Invalid QName '${trimmed}' on <${node.name}> (${qRes.reason})`);
    }
    return qRes.local;
  };
  const adjacency = new Map();
  const addEdge = (src, tgt) => {
    if (!src || !tgt) return;
    if (!adjacency.has(src)) adjacency.set(src, new Set());
    adjacency.get(src).add(tgt);
  };

  const blackBoxPools = new Set();
  const messageCatchTargets = new Set();
  const whiteBoxMessageCatchTargets = new Set();
  const blackBoxTriggeredStarts = new Set();
  const intermediateMsgCatches = new Set();
  const sequenceFlows = [];
  const topStartEvents = [];
  const endNodeIds = new Set();
  const allNodeIds = new Set();

  // Pass 1: collect black-box pools, subProcess descendants, and message flows (strictly BPMN_NS, pruning extensionElements & documentation via xml-ast SSOT)
  const inSubProcessNodes = new Set();
  safeWalkAst(root, (node) => {
    if (node.namespaceUri !== BPMN_NS) return;
    if (node.attrs?.id) allNodeIds.add(node.attrs.id);
    if (node.localName === 'participant' && node.attrs.id && !node.attrs.processRef) {
      blackBoxPools.add(node.attrs.id);
    }
    if (node.localName === 'subProcess') {
      for (const ch of node.children ?? []) {
        if (!inSubProcessNodes.has(ch)) {
          safeWalkAst(ch, (desc) => inSubProcessNodes.add(desc));
        }
      }
    }
  });
  safeWalkAst(root, (node) => {
    if (node.namespaceUri !== BPMN_NS) return;
    if (node.localName === 'messageFlow') {
      const src = resolveBpmnRef(node, node.attrs.sourceRef, true);
      const tgt = resolveBpmnRef(node, node.attrs.targetRef, true);
      if (tgt) {
        messageCatchTargets.add(tgt);
        if (blackBoxPools.has(src)) {
          blackBoxTriggeredStarts.add(tgt);
        } else {
          whiteBoxMessageCatchTargets.add(tgt);
        }
      }
      addEdge(src, tgt);
    }
  });

  // Pass 2: collect intermediate message catches, sequence flows, boundaries, parallelGateways, and top-level start/end events (strictly BPMN_NS)
  const nonInterruptingBoundaryNodes = [];
  const parallelGateways = new Set();
  safeWalkAst(root, (node) => {
    if (node.namespaceUri !== BPMN_NS) return;
    const inSubProcess = inSubProcessNodes.has(node);
    if (
      node.localName === 'intermediateCatchEvent' &&
      node.attrs.id &&
      whiteBoxMessageCatchTargets.has(node.attrs.id) &&
      node.children.some((c) => c.namespaceUri === BPMN_NS && c.localName === 'messageEventDefinition')
    ) {
      intermediateMsgCatches.add(node.attrs.id);
    } else if (node.localName === 'sequenceFlow') {
      sequenceFlows.push({
        sourceRef: resolveBpmnRef(node, node.attrs.sourceRef, false),
        targetRef: resolveBpmnRef(node, node.attrs.targetRef, false),
      });
    } else if (node.localName === 'boundaryEvent' && node.attrs.attachedToRef && node.attrs.id) {
      const attached = resolveBpmnRef(node, node.attrs.attachedToRef, true);
      addEdge(attached, node.attrs.id);
      if (node.attrs.cancelActivity === 'false') {
        nonInterruptingBoundaryNodes.push({ id: node.attrs.id, attachedToRef: attached });
      }
    } else if (node.localName === 'parallelGateway' && !inSubProcess && node.attrs.id) {
      parallelGateways.add(node.attrs.id);
    } else if (node.localName === 'startEvent' && !inSubProcess && node.attrs.id) {
      topStartEvents.push(node.attrs.id);
    } else if (node.localName === 'endEvent' && !inSubProcess && node.attrs.id) {
      endNodeIds.add(node.attrs.id);
    }
  });

  for (const sf of sequenceFlows) {
    if (intermediateMsgCatches.has(sf.targetRef)) continue;
    addEdge(sf.sourceRef, sf.targetRef);
  }

  const startNodeIds = topStartEvents.filter(
    (id) => !messageCatchTargets.has(id) || blackBoxTriggeredStarts.has(id),
  );

  // Reverse map: nodeId -> milestone name
  const nodeToMilestone = new Map();
  for (const [milestone, nodeIds] of Object.entries(milestoneNodeMap)) {
    for (const nodeId of nodeIds) {
      nodeToMilestone.set(nodeId, milestone);
    }
  }

  // BFS from a set of starting BPMN nodes to find the next reachable milestones without crossing another milestone
  const reachableNextMilestones = (seedNodes, originMilestone = null) => {
    const found = new Set();
    const visited = new Set(seedNodes);
    const queue = [...seedNodes];
    while (queue.length > 0) {
      const cur = queue.shift();
      for (const nxt of adjacency.get(cur) ?? []) {
        const ms = nodeToMilestone.get(nxt);
        if (ms && ms !== originMilestone) {
          found.add(ms);
          continue; // stop at first distinct milestone boundary
        }
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    return found;
  };

  // Derive non-interrupting boundary -> attached milestone scope directly from BPMN XML (zero hardcoding)
  const nonInterruptingBoundaries = new Map();
  for (const b of nonInterruptingBoundaryNodes) {
    const attachedMs = nodeToMilestone.get(b.attachedToRef);
    if (!attachedMs) continue;
    const bMsDirect = nodeToMilestone.get(b.id);
    const bMilestones = bMsDirect ? new Set([bMsDirect]) : reachableNextMilestones([b.id]);
    for (const bMs of bMilestones) {
      if (!nonInterruptingBoundaries.has(bMs)) nonInterruptingBoundaries.set(bMs, new Set());
      nonInterruptingBoundaries.get(bMs).add(attachedMs);
    }
  }

  // Derive parallel fork multi-step branch milestone chains directly from BPMN XML parallelGateway splits
  const inDegree = new Map();
  for (const [, targets] of adjacency.entries()) {
    for (const t of targets) {
      inDegree.set(t, (inDegree.get(t) ?? 0) + 1);
    }
  }
  const parallelForks = [];
  for (const pgId of parallelGateways) {
    const outs = [...(adjacency.get(pgId) ?? [])];
    if (outs.length < 2) continue;
    const branchChains = [];
    const branchSets = [];
    let joinId = null;
    for (const outNode of outs) {
      const chain = [];
      const seen = new Set([pgId]);
      let cur = outNode;
      while (cur && !seen.has(cur)) {
        seen.add(cur);
        if (parallelGateways.has(cur) && (inDegree.get(cur) ?? 0) >= 2) {
          joinId = cur;
          break;
        }
        const ms = nodeToMilestone.get(cur);
        if (ms && (chain.length === 0 || chain[chain.length - 1] !== ms)) {
          chain.push(ms);
        }
        const nexts = [...(adjacency.get(cur) ?? [])];
        if (nexts.length === 1) {
          cur = nexts[0];
        } else {
          break;
        }
      }
      if (chain.length > 0) {
        branchChains.push(chain);
        branchSets.push(new Set([chain[0]]));
      }
    }
    if (branchChains.length >= 2) {
      const afterJoin = joinId ? reachableNextMilestones([joinId]) : new Set();
      parallelForks.push({ gatewayId: pgId, joinId, branches: branchSets, branchChains, afterJoin });
    }
  }

  const startMilestones = new Set();
  const startBfsSeeds = [];
  for (const sid of startNodeIds) {
    const directMs = nodeToMilestone.get(sid);
    if (directMs) {
      startMilestones.add(directMs);
    } else {
      startBfsSeeds.push(sid);
    }
  }
  for (const ms of reachableNextMilestones(startBfsSeeds)) {
    startMilestones.add(ms);
  }

  const endMilestones = new Set();
  for (const [milestone, nodeIds] of Object.entries(milestoneNodeMap)) {
    if (nodeIds.some((id) => endNodeIds.has(id))) {
      endMilestones.add(milestone);
    }
  }

  const transitions = new Map();
  for (const [milestone, nodeIds] of Object.entries(milestoneNodeMap)) {
    transitions.set(milestone, reachableNextMilestones(nodeIds, milestone));
  }

  // Shortest valid milestone path length from startMilestones to endMilestones (for honest fitness denominator)
  let minPathLen = 2;
  const dist = new Map();
  const pQueue = [];
  for (const s of startMilestones) {
    dist.set(s, 1);
    pQueue.push(s);
  }
  let foundMin = Infinity;
  while (pQueue.length > 0) {
    const cur = pQueue.shift();
    const d = dist.get(cur);
    if (endMilestones.has(cur)) {
      foundMin = Math.min(foundMin, d);
      continue;
    }
    for (const nxt of transitions.get(cur) ?? []) {
      if (!dist.has(nxt)) {
        dist.set(nxt, d + 1);
        pQueue.push(nxt);
      }
    }
  }
  if (Number.isFinite(foundMin)) {
    minPathLen = Math.max(2, foundMin);
  }

  // All-pairs shortest milestone hops (for honest fitness penalty on multi-step governance skips)
  const shortestHops = new Map();
  for (const src of transitions.keys()) {
    const dMap = new Map([[src, 0]]);
    const bfsQ = [src];
    while (bfsQ.length > 0) {
      const cur = bfsQ.shift();
      const d = dMap.get(cur);
      for (const nxt of transitions.get(cur) ?? []) {
        if (!dMap.has(nxt)) {
          dMap.set(nxt, d + 1);
          bfsQ.push(nxt);
        }
      }
    }
    shortestHops.set(src, dMap);
  }
  const humanGateNodesPresent = CHG01_HUMAN_GATE_NODES.filter((id) => allNodeIds.has(id));

  return {
    startMilestones,
    endMilestones,
    transitions,
    nonInterruptingBoundaries,
    parallelForks,
    minPathLen,
    shortestHops,
    humanGateNodesPresent,
  };
}

/**
 * Load a BPMN transition graph from disk with anti-symlink (lstatSync) protection.
 */
export function loadBpmnTransitionGraph(bpmnPath = DEFAULT_CHG01_BPMN, milestoneNodeMap = CHG01_MILESTONE_NODE_MAP) {
  const resolved = path.resolve(bpmnPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Symlink rejected for BPMN model: ${bpmnPath}`);
  }
  if (fs.realpathSync(resolved) !== resolved) {
    throw new Error(`Symlinked ancestor directory rejected for BPMN model: ${bpmnPath}`);
  }
  if (!stat.isFile()) {
    throw new Error(`BPMN model path is not a regular file: ${bpmnPath}`);
  }
  if (stat.size > MAX_XML_BYTES) {
    throw new Error(`BPMN model exceeds ${MAX_XML_BYTES} byte cap: ${bpmnPath}`);
  }
  const rawXml = fs.readFileSync(resolved, 'utf8');
  return extractBpmnTransitionGraph(rawXml, milestoneNodeMap);
}

const NON_INTERRUPTING_MILESTONES = new Set(['SLA_UPDATE_SENT']);

function cmpAscii(a, b) {
  return a < b ? -1 : (a > b ? 1 : 0);
}

/**
 * Check a single activity trace against a BPMN-derived milestone transition graph
 * using bounded Milestone-Graph Replay (supports parallelGateway concurrency, XML-derived
 * non-interrupting boundary scoping, and van der Aalst-inspired m/c, r/p fitness).
 */
export function checkTraceConformanceAgainstBpmn(trace, graph, options = {}) {
  if (!Array.isArray(trace) || trace.length === 0) {
    return { conformant: false, violations: ['empty_trace'], fitness: 0 };
  }
  const violations = [];
  let missingTokens = 0;
  let remainingTokens = 0;
  const isNonInterrupting = (ms) => Boolean(graph.nonInterruptingBoundaries?.has(ms));

  if (!graph.startMilestones.has(trace[0])) {
    violations.push(`invalid_start:${trace[0]}`);
    missingTokens += 1;
  }

  const parallelForks = graph.parallelForks ?? [];
  const findForkForMilestone = (ms) => parallelForks.find((f) => f.branches.some((br) => br.has(ms))) ?? null;

  // Track active parallel fork session with per-branch cursors & causal timestamps (supports multi-step interleaved & sequential branches)
  let activeFork = null;
  let branchCursors = [];
  let branchLastEvents = [];
  let forkEntryCompleteMs = Number.NEGATIVE_INFINITY;
  let pendingJoinMaxCompleteMs = Number.NEGATIVE_INFINITY;
  const hasPendingBranches = () =>
    Boolean(activeFork) && branchCursors.some((cur, idx) => cur < activeFork.branchChains[idx].length);
  const enterForkIfMatched = (ms, ev = null, prevCompleteMs = Number.NEGATIVE_INFINITY) => {
    const fork = findForkForMilestone(ms);
    if (!fork) return false;
    const chains = fork.branchChains ?? fork.branches.map((br) => [[...br][0]]);
    const hitIdx = chains.findIndex((ch) => ch[0] === ms);
    if (hitIdx === -1) return false;
    activeFork = { ...fork, branchChains: chains };
    branchCursors = chains.map(() => 0);
    branchLastEvents = chains.map(() => null);
    forkEntryCompleteMs = Number.isFinite(prevCompleteMs) ? prevCompleteMs : Number.NEGATIVE_INFINITY;
    branchCursors[hitIdx] = 1;
    branchLastEvents[hitIdx] = ev;
    if (!hasPendingBranches()) {
      pendingJoinMaxCompleteMs = ev && Number.isFinite(ev._completeMs) ? ev._completeMs : forkEntryCompleteMs;
      activeFork = null;
      branchCursors = [];
      branchLastEvents = [];
    }
    return true;
  };
  const traceEvents = Array.isArray(options.events) && options.events.length === trace.length ? options.events : null;
  enterForkIfMatched(trace[0], traceEvents ? traceEvents[0] : null, Number.NEGATIVE_INFINITY);

  let mainPrev = trace[0];
  let mainEventCount = isNonInterrupting(trace[0]) ? 0 : 1;
  let consecutiveDualApprovals = trace[0] === 'APPROVAL_GRANTED' ? 1 : 0;
  let prevMainEvent = traceEvents ? traceEvents[0] : null;
  let maxPriorCompleteMs = traceEvents && Number.isFinite(traceEvents[0]?._completeMs) ? traceEvents[0]._completeMs : Number.NEGATIVE_INFINITY;
  const recordedViolationKeys = new Set();
  const pushViolation = (v) => {
    if (!recordedViolationKeys.has(v)) {
      recordedViolationKeys.add(v);
      violations.push(v);
    }
  };

  for (let i = 1; i < trace.length; i += 1) {
    const to = trace[i];
    const curEv = traceEvents ? traceEvents[i] : null;
    if (isNonInterrupting(to)) {
      const allowedAttached = graph.nonInterruptingBoundaries?.get(to);
      const isAllowedHere = allowedAttached ? allowedAttached.has(mainPrev) : false;
      if (!isAllowedHere) {
        pushViolation(`illegal_transition:${mainPrev}->${to}`);
        missingTokens += 1;
        remainingTokens += 1;
      } else if (
        curEv &&
        prevMainEvent &&
        Number.isFinite(curEv._startMs) &&
        Number.isFinite(prevMainEvent._completeMs) &&
        curEv._startMs > prevMainEvent._completeMs
      ) {
        pushViolation(`boundary_after_activity_complete:${mainPrev}->${to}`);
        missingTokens += 1;
        remainingTokens += 1;
      }
      continue;
    }

    mainEventCount += 1;

    // If inside an active parallel fork, advance matching branch cursor
    if (activeFork && hasPendingBranches()) {
      let matchedBranchIdx = -1;
      for (let idx = 0; idx < activeFork.branchChains.length; idx += 1) {
        const cur = branchCursors[idx];
        const chain = activeFork.branchChains[idx];
        if (cur < chain.length && chain[cur] === to) {
          matchedBranchIdx = idx;
          break;
        }
      }
      if (matchedBranchIdx !== -1) {
        const prevBranchEv = branchLastEvents[matchedBranchIdx];
        const prevBranchCompleteMs =
          prevBranchEv && Number.isFinite(prevBranchEv._completeMs) ? prevBranchEv._completeMs : forkEntryCompleteMs;
        if (curEv && Number.isFinite(curEv._startMs) && Number.isFinite(prevBranchCompleteMs) && curEv._startMs < prevBranchCompleteMs) {
          const prevLabel = prevBranchEv?.activity ?? mainPrev;
          pushViolation(`causal_overlap:${prevLabel}->${to}`);
          missingTokens += 1;
          remainingTokens += 1;
        }
        branchCursors[matchedBranchIdx] += 1;
        branchLastEvents[matchedBranchIdx] = curEv;
        mainPrev = to;
        prevMainEvent = curEv;
        if (curEv && Number.isFinite(curEv._completeMs)) {
          maxPriorCompleteMs = Math.max(maxPriorCompleteMs, curEv._completeMs);
        }
        if (!hasPendingBranches()) {
          let joinMax = forkEntryCompleteMs;
          for (const bev of branchLastEvents) {
            if (bev && Number.isFinite(bev._completeMs)) joinMax = Math.max(joinMax, bev._completeMs);
          }
          pendingJoinMaxCompleteMs = joinMax;
          activeFork = null;
          branchCursors = [];
          branchLastEvents = [];
        }
        continue;
      }
      // Leaving the parallel fork before all mandatory branches executed -> missing + remaining tokens
      for (let idx = 0; idx < activeFork.branchChains.length; idx += 1) {
        const cur = branchCursors[idx];
        const chain = activeFork.branchChains[idx];
        if (cur < chain.length) {
          violations.push(`missing_parallel_branch:${chain[cur]}`);
          missingTokens += 1;
          remainingTokens += 1;
        }
      }
      activeFork = null;
      branchCursors = [];
      branchLastEvents = [];
    }

    // Causal precedence check on sequential main-chain transitions (including post-join barrier)
    if (
      curEv &&
      prevMainEvent &&
      Number.isFinite(curEv._startMs) &&
      Number.isFinite(prevMainEvent._completeMs)
    ) {
      const isJoinOverlap = Number.isFinite(pendingJoinMaxCompleteMs) && curEv._startMs < pendingJoinMaxCompleteMs;
      const isEndOverlap =
        graph.endMilestones.has(to) &&
        Number.isFinite(maxPriorCompleteMs) &&
        (curEv._startMs < maxPriorCompleteMs || (Number.isFinite(curEv._completeMs) && curEv._completeMs < maxPriorCompleteMs));
      if (curEv._startMs < prevMainEvent._completeMs || isJoinOverlap || isEndOverlap) {
        pushViolation(`causal_overlap:${mainPrev}->${to}`);
        missingTokens += 1;
        remainingTokens += 1;
      }
    }
    pendingJoinMaxCompleteMs = Number.NEGATIVE_INFINITY;

    // CHG-01 legal 24h CAB SLA timeout (Boundary_CabSlaTimeout_01): RISK_EVALUATED -> CLOSED when sla_escalated & >= 24h
    const isLegalChg01SlaTimeout =
      options.processId === 'CHG-01' &&
      mainPrev === 'RISK_EVALUATED' &&
      to === 'CLOSED' &&
      options.lastOutcome === 'sla_escalated' &&
      (options.caseLeadMs ?? 0) >= SLA_THRESHOLDS_MS['CHG-01'];
    // CHG-01 legal Dual CAB approval (Task_CabReview_01 multi-instance cardinality 2): up to 2 consecutive APPROVAL_GRANTED
    const isLegalChg01DualApproval =
      options.processId === 'CHG-01' &&
      mainPrev === 'APPROVAL_GRANTED' &&
      to === 'APPROVAL_GRANTED' &&
      consecutiveDualApprovals < 2;
    const allowedNext = graph.transitions.get(mainPrev);
    if (!isLegalChg01SlaTimeout && !isLegalChg01DualApproval && (!allowedNext || !allowedNext.has(to))) {
      pushViolation(`illegal_transition:${mainPrev}->${to}`);
      const hops = graph.shortestHops?.get(mainPrev)?.get(to);
      const penalty = Number.isInteger(hops) && hops > 1 ? hops : (hops === undefined ? Math.max(graph.minPathLen ?? 3, 3) : 1);
      missingTokens += penalty;
      remainingTokens += penalty;
    }
    consecutiveDualApprovals = to === 'APPROVAL_GRANTED' ? (mainPrev === 'APPROVAL_GRANTED' ? consecutiveDualApprovals + 1 : 1) : 0;
    const prevCompleteForFork = prevMainEvent && Number.isFinite(prevMainEvent._completeMs) ? prevMainEvent._completeMs : Number.NEGATIVE_INFINITY;
    mainPrev = to;
    prevMainEvent = curEv;
    if (curEv && Number.isFinite(curEv._completeMs)) {
      maxPriorCompleteMs = Math.max(maxPriorCompleteMs, curEv._completeMs);
    }
    if (!activeFork) {
      enterForkIfMatched(to, curEv, prevCompleteForFork);
    }
  }

  // If trace ended while parallel branches were still pending
  if (activeFork && hasPendingBranches()) {
    for (let idx = 0; idx < activeFork.branchChains.length; idx += 1) {
      const cur = branchCursors[idx];
      const chain = activeFork.branchChains[idx];
      if (cur < chain.length) {
        violations.push(`missing_parallel_branch:${chain[cur]}`);
        remainingTokens += 1;
      }
    }
  }

  const last = trace[trace.length - 1];
  if (!graph.endMilestones.has(last)) {
    violations.push(`invalid_end:${last}`);
    remainingTokens += 1;
  }

  // RCM-05 mandatory PIR check for INC-01: SEV-1 (CONTAINED) and SEV-2 (REMEDIATED)
  // MUST record PIR_PUBLISHED before CLOSED (closes non-interrupting Boundary_SlaUpdate_02 FP).
  const enforceInc01Pir = options.requirePirBeforeClosed ?? graph.transitions.has('PIR_PUBLISHED');
  if (enforceInc01Pir && (trace.includes('CONTAINED') || trace.includes('REMEDIATED')) && trace.includes('CLOSED')) {
    const closedIdx = trace.lastIndexOf('CLOSED');
    const pirIdx = trace.indexOf('PIR_PUBLISHED');
    if (pirIdx === -1 || pirIdx > closedIdx) {
      violations.push('missing_mandatory_milestone:PIR_PUBLISHED_before_CLOSED');
      missingTokens += 1;
      remainingTokens += 1;
    }
  }

  // CHG-01 SLA timeout guard: REQUEST_SUBMITTED -> CLOSED is only legal via Catch_SlaTimeout_01 (PT24H)
  if (
    options.processId === 'CHG-01' &&
    trace.length === 2 &&
    trace[0] === 'REQUEST_SUBMITTED' &&
    trace[1] === 'CLOSED'
  ) {
    const elapsedMs = options.caseLeadMs ?? 0;
    const isSlaEscalated = options.lastOutcome === 'sla_escalated';
    if (elapsedMs < SLA_THRESHOLDS_MS['CHG-01'] || !isSlaEscalated) {
      violations.push('illegal_transition:REQUEST_SUBMITTED->CLOSED_without_24h_sla_timeout');
      missingTokens += 2;
      remainingTokens += 2;
    }
  }

  // Milestone-Graph Heuristic Replay score (0.5*(1 - m/c) + 0.5*(1 - r/p)), accounting for skipped milestones on truncated traces
  const minExpected = graph.minPathLen ?? 2;
  if (violations.length > 0 && mainEventCount < minExpected) {
    const skipped = minExpected - mainEventCount;
    missingTokens += skipped;
    remainingTokens += skipped;
  }
  const c = Math.max(1, mainEventCount + 1);
  const p = Math.max(1, mainEventCount + 1);
  const m = Math.min(c, missingTokens);
  const r = Math.min(p, remainingTokens);
  const fitness = violations.length === 0 ? 1 : round4(Math.max(0, 0.5 * (1 - m / c) + 0.5 * (1 - r / p)));
  return {
    conformant: violations.length === 0,
    violations,
    fitness,
  };
}

function percentile(sortedValues, p) {
  if (sortedValues.length === 0) return null;
  const idx = Math.ceil((p / 100) * sortedValues.length) - 1;
  const clamped = Math.max(0, Math.min(sortedValues.length - 1, idx));
  return round2(sortedValues[clamped]);
}

function computeStats(values) {
  if (values.length === 0) {
    return { count: 0, avg: null, p50: null, p95: null };
  }
  const sorted = [...values].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: sorted.length,
    avg: round2(sum / sorted.length),
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
  };
}

/**
 * Parse and validate event timestamps fail-closed.
 * Supports dual-timestamp { start_ts, complete_ts } and legacy single { timestamp }.
 * Rejects missing, malformed, or inverted (complete_ts < start_ts) timestamps.
 */
function parseEventTimestamps(ev) {
  const hasStart = ev.start_ts !== undefined && ev.start_ts !== null;
  const hasComplete = ev.complete_ts !== undefined && ev.complete_ts !== null;

  if (hasStart || hasComplete) {
    if (typeof ev.start_ts !== 'string' || typeof ev.complete_ts !== 'string') {
      throw new Error(`Invalid dual timestamp: both start_ts and complete_ts strings are required (case=${ev.case_id}, activity=${ev.activity})`);
    }
    const startMs = parseStrictIsoUtc(ev.start_ts);
    const completeMs = parseStrictIsoUtc(ev.complete_ts);
    if (!Number.isFinite(startMs) || !Number.isFinite(completeMs)) {
      throw new Error(`Unparseable dual timestamp (case=${ev.case_id}, activity=${ev.activity})`);
    }
    if (completeMs < startMs) {
      throw new Error(`Inverted timestamp: complete_ts < start_ts (case=${ev.case_id}, activity=${ev.activity})`);
    }
    return { startMs, completeMs };
  }

  if (typeof ev.timestamp === 'string') {
    const tsMs = parseStrictIsoUtc(ev.timestamp);
    if (!Number.isFinite(tsMs)) {
      throw new Error(`Unparseable legacy timestamp (case=${ev.case_id}, activity=${ev.activity})`);
    }
    return { startMs: tsMs, completeMs: tsMs };
  }

  throw new Error(`Missing event timestamps: expected start_ts/complete_ts (case=${ev.case_id}, activity=${ev.activity})`);
}

/**
 * Compute full process mining KPIs from an array of event objects:
 * - Dual-timestamp Waiting Time, Service Time, Lead Time decomposition (per case, per activity, per process)
 * - Directly-Follows Graph (DFG) with frequency, avg_wait_ms, p95_wait_ms, and top bottlenecks
 * - SLA breach detection (CHG-01 > 24h lead time; INC-01 severity-based SLAs per DMN-02: 15m/2h/8h)
 * - Dynamic BPMN XML conformance checking (fitness + exact deviations) for both CHG-01 and INC-01
 * - CHG <-> INC correlation via linked_change_id
 */
export function mineEventLog(events, options = {}) {
  const processFilter = options.processId ?? null;
  const minCases = Number.isInteger(options.minCases) && options.minCases >= 1 ? options.minCases : 5;

  const chg01Graph = options.bpmnXml
    ? extractBpmnTransitionGraph(options.bpmnXml, CHG01_MILESTONE_NODE_MAP)
    : loadBpmnTransitionGraph(options.bpmnPath ?? DEFAULT_CHG01_BPMN, CHG01_MILESTONE_NODE_MAP);

  const inc01Graph = options.incBpmnXml
    ? extractBpmnTransitionGraph(options.incBpmnXml, INC01_MILESTONE_NODE_MAP)
    : loadBpmnTransitionGraph(options.incBpmnPath ?? DEFAULT_INC01_BPMN, INC01_MILESTONE_NODE_MAP);

  if (!Array.isArray(events)) {
    throw new TypeError('events must be an array');
  }

  const filtered = processFilter
    ? events.filter((e) => e && e.process_id === processFilter)
    : events.filter((e) => e && typeof e.case_id === 'string');

  const casesMap = new Map();
  const dmnCounts = Object.create(null);
  let validEventsCount = 0;

  for (const ev of filtered) {
    if (!ev.case_id || !ev.activity) continue;
    const { startMs, completeMs } = parseEventTimestamps(ev);
    validEventsCount += 1;

    if (!casesMap.has(ev.case_id)) {
      casesMap.set(ev.case_id, {
        case_id: ev.case_id,
        process_id: ev.process_id ?? 'UNKNOWN',
        linked_change_id: null,
        events: [],
      });
    }
    const c = casesMap.get(ev.case_id);
    if (typeof ev.linked_change_id === 'string' && ev.linked_change_id.length > 0) {
      c.linked_change_id = ev.linked_change_id;
    }
    c.events.push({
      ...ev,
      resource: ev.resource ?? ev.actor_role ?? 'unknown',
      _startMs: startMs,
      _completeMs: completeMs,
      _seq: validEventsCount,
    });
    if (typeof ev.dmn_rule === 'string' && ev.dmn_rule.length > 0) {
      dmnCounts[ev.dmn_rule] = (dmnCounts[ev.dmn_rule] ?? 0) + 1;
    }
  }

  const casesCount = casesMap.size;
  if (casesCount < minCases) {
    return {
      tool: 'event-log-miner',
      version: '3.0.0',
      status: 'SKIP',
      reason: 'insufficient_sample_size',
      conformance_source: 'bpmn_graph',
      process_filter: processFilter ?? 'ALL',
      min_cases_required: minCases,
      cases_count: casesCount,
      events_count: validEventsCount,
      variants_count: 0,
      top_variants: [],
      cycle_time_minutes: { avg: null, p50: null, p90: null, p95: null, valid_samples: 0 },
      temporal_decomposition: {
        overall: {
          lead_time_ms: computeStats([]),
          service_time_ms: computeStats([]),
          waiting_time_ms: computeStats([]),
        },
        by_process: {},
        by_activity: {},
      },
      dfg: { edges: [], top_bottlenecks: [] },
      sla_breaches: {
        thresholds_ms: SLA_THRESHOLDS_MS,
        total_breaches: 0,
        by_process: {},
        breached_cases: [],
      },
      conformance: {
        overall: { total_cases: 0, conformant_cases: 0, conformance_pct: null, avg_fitness: null },
        by_process: {},
        non_conformant_cases: [],
      },
      chg_inc_correlation: {
        linked_incidents_count: 0,
        distinct_changes_causing_incidents: 0,
        change_failure_correlation_pct: null,
        orphan_links: [],
        pairs: [],
      },
      case_metrics: [],
      chg01_conformance_pct: null,
      chg01_first_pass_pct: null,
      chg01_non_conformant_cases: [],
      dmn_rule_distribution: dmnCounts,
    };
  }

  const variantCounts = new Map();
  const durationsMin = [];
  const overallLeadMs = [];
  const overallServiceMs = [];
  const overallWaitMs = [];

  const processTemporalBuckets = new Map();
  const activityBuckets = new Map();
  const dfgBuckets = new Map();

  const slaBreachedCases = [];
  const slaProcessTotals = new Map();
  const slaProcessBreaches = new Map();

  const conformanceByProcess = new Map();
  const allNonConformantCases = [];
  const chg01NonConformantCases = [];
  const caseMetrics = [];
  const chgCaseIndex = new Map();

  let chg01Total = 0;
  let chg01Conformant = 0;
  let chg01FirstPass = 0;
  const sodAuditViolations = [];
  let sodAuditChecked = 0;
  let sodAutoStandardExcluded = 0;
  let sodUnapprovedDeployBypasses = 0;

  for (const c of casesMap.values()) {
    c.events.sort((a, b) => a._startMs - b._startMs || a._completeMs - b._completeMs || a._seq - b._seq);

    const trace = c.events.map((e) => e.activity);
    const variantKey = `${c.process_id}: ${trace.join(' -> ')}`;
    variantCounts.set(variantKey, (variantCounts.get(variantKey) ?? 0) + 1);

    let minStartMs = c.events[0]._startMs;
    let maxCompleteMs = c.events[0]._completeMs;
    let runningMaxCompleteMs = c.events[0]._completeMs;
    let runningMaxMainCompleteMs = null;

    let prevMainActivity = null;
    for (let i = 0; i < c.events.length; i += 1) {
      const ev = c.events[i];
      const serviceMs = ev._completeMs - ev._startMs;
      // Measure true idle wait against the running high-water mark so concurrent/overlapping
      // events never produce phantom wait time.
      const waitMs = i === 0 ? 0 : Math.max(0, ev._startMs - runningMaxCompleteMs);
      if (ev._completeMs > runningMaxCompleteMs) runningMaxCompleteMs = ev._completeMs;

      if (ev._startMs < minStartMs) minStartMs = ev._startMs;
      if (ev._completeMs > maxCompleteMs) maxCompleteMs = ev._completeMs;

      if (!activityBuckets.has(ev.activity)) {
        activityBuckets.set(ev.activity, { service: [], waiting: [] });
      }
      activityBuckets.get(ev.activity).service.push(serviceMs);
      activityBuckets.get(ev.activity).waiting.push(waitMs);

      // Exclude non-interrupting parallel boundary events (e.g. SLA_UPDATE_SENT) from the main sequential DFG chain
      // and track main-chain high-water mark separately so SLA_UPDATE_SENT never understates DFG bottleneck waitMs.
      if (!NON_INTERRUPTING_MILESTONES.has(ev.activity)) {
        const dfgWaitMs = runningMaxMainCompleteMs === null ? 0 : Math.max(0, ev._startMs - runningMaxMainCompleteMs);
        if (runningMaxMainCompleteMs === null || ev._completeMs > runningMaxMainCompleteMs) {
          runningMaxMainCompleteMs = ev._completeMs;
        }
        if (prevMainActivity !== null) {
          const edgeKey = `${c.process_id}|${prevMainActivity}|${ev.activity}`;
          if (!dfgBuckets.has(edgeKey)) {
            dfgBuckets.set(edgeKey, {
              process_id: c.process_id,
              from: prevMainActivity,
              to: ev.activity,
              waits: [],
            });
          }
          dfgBuckets.get(edgeKey).waits.push(dfgWaitMs);
        }
        prevMainActivity = ev.activity;
      }
    }

    const caseLeadMs = maxCompleteMs - minStartMs;
    const activeUnionMs = computeActiveUnionDurationMs(c.events);
    // Use union active time so service_time_ms never exceeds lead_time_ms under concurrency
    // (for sequential non-overlapping events, activeUnionMs equals the sum of event durations).
    const caseServiceMs = activeUnionMs;
    const caseWaitMs = Math.max(0, caseLeadMs - activeUnionMs);
    durationsMin.push(caseLeadMs / 60000);
    overallLeadMs.push(caseLeadMs);
    overallServiceMs.push(caseServiceMs);
    overallWaitMs.push(caseWaitMs);

    // RCM-02 automated Segregation of Duties audit on CHG-01 AND INC-01 (IPE-01)
    const ACTOR_ASCII_RE = /^[a-z0-9._-]+$/;
    const NON_HUMAN_SERVICE_ACCOUNTS = new Set([
      'auto-gate',
      'dmn-engine',
      'release-pipeline',
      'alert-router',
      'ci-runner',
      'audit-bot',
    ]);
    const NON_HUMAN_ACTOR_RE = /(?:^|[-_.])(bot|svc|service[-_.]?account|auto|automation|system|ci|cd|pipeline|runner|engine|router|daemon|worker|cron|webhook|n8n|github[-_.]?actions|gitlab[-_.]?runner|robot|machine)(?:$|[-_.0-9])/i;
    const isNonHumanServiceAccount = (actor) =>
      typeof actor === 'string' && actor.length > 0 && (NON_HUMAN_SERVICE_ACCOUNTS.has(actor) || NON_HUMAN_ACTOR_RE.test(actor));
    const CONFUSABLE_MAP = {
      '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
      '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0455': 's', '\u0458': 'j',
      '\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v',
      '\u03bf': 'o', '\u03c1': 'p', '\u03c4': 't', '\u03c5': 'u', '\u03c7': 'x',
      '\u0454': 'e', '\u04bb': 'h', '\u04cf': 'l', '\u043c': 'm',
    };
    const toConfusableSkeleton = (s) =>
      s
        ? s.replace(/[\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0455\u0458\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7\u0454\u04bb\u04cf\u043c]/g, (ch) => CONFUSABLE_MAP[ch] ?? ch)
        : s;
    const normActor = (v) => {
      if (typeof v !== 'string' || v.trim().length === 0) return null;
      const base = v.normalize('NFKC').replace(/\p{Cf}/gu, '').trim().toLowerCase();
      const cleaned = base.replace(/\p{Mn}/gu, '');
      return cleaned.length > 0 ? cleaned : null;
    };
    const emittedCaseReasons = new Set();
    const pushCaseViolation = (obj) => {
      const dedupKey = `${obj.case_id}:${obj.reason}:${obj.requester_actor ?? ''}:${obj.approver_actor ?? ''}:${obj.deployer_actor ?? ''}`;
      if (emittedCaseReasons.has(dedupKey)) return;
      emittedCaseReasons.add(dedupKey);
      sodAuditViolations.push(obj);
    };
    if (c.process_id === 'CHG-01') {
      const dmn01Table = getCachedDmnTable(options.dmn01Path ?? DEFAULT_DMN01_PATH);
      const submitEvents = c.events.filter((e) => e.activity === 'REQUEST_SUBMITTED');
      const submitEv = submitEvents[0] ?? null;
      const riskEvents = c.events.filter((e) => e.activity === 'RISK_EVALUATED');
      let effectiveRiskRule = null;
      let maxRestrictiveness = -1;
      let allRiskEventsReverifiedR8 = riskEvents.length > 0;
      for (const re of riskEvents) {
        const declaredValid = typeof re.dmn_rule === 'string' && Object.prototype.hasOwnProperty.call(DMN01_RESTRICTIVENESS, re.dmn_rule);
        const declaredRank = getDmn01Rank(re.dmn_rule);
        let evalRule = declaredValid ? re.dmn_rule : 'DMN-01 DEFAULT';
        let evalRank = declaredValid ? declaredRank : 9;
        if (re.dmn_inputs && typeof re.dmn_inputs === 'object' && !Array.isArray(re.dmn_inputs)) {
          const evalRes = evaluateDmnTable(dmn01Table, re.dmn_inputs, { enforceCompleteDomain: true });
          evalRule = evalRes?.output?.dmn_rule ?? (evalRes?.ruleId ? evalRes.ruleId.replace(/^CHG_/, 'DMN-01 ') : 'DMN-01 DEFAULT');
          evalRank = getDmn01Rank(evalRule);
          if (evalRule !== re.dmn_rule) {
            pushCaseViolation({
              case_id: c.case_id,
              process_id: 'CHG-01',
              declared_rule: re.dmn_rule,
              evaluated_rule: evalRule,
              reason: 'dmn01_rule_mismatch',
            });
          }
          if (evalRule !== 'DMN-01 R8') {
            allRiskEventsReverifiedR8 = false;
          }
        } else {
          // Fail-closed (F-02): missing/null dmn_inputs ALWAYS escalates to DMN-01 DEFAULT (Dual CAB) for any rule R1..R8
          allRiskEventsReverifiedR8 = false;
          evalRule = 'DMN-01 DEFAULT';
          evalRank = 9;
          pushCaseViolation({
            case_id: c.case_id,
            process_id: 'CHG-01',
            declared_rule: re.dmn_rule ?? null,
            evaluated_rule: 'DMN-01 DEFAULT',
            reason: 'missing_dmn01_inputs',
          });
        }
        const rank = Math.max(declaredRank, evalRank);
        const chosenRule = evalRank >= declaredRank ? evalRule : re.dmn_rule;
        if (rank >= maxRestrictiveness) {
          maxRestrictiveness = rank;
          effectiveRiskRule = chosenRule;
        }
      }
      const approveEvents = c.events.filter((e) => e.activity === 'APPROVAL_GRANTED');
      const decisionEvents = c.events
        .filter((e) => e.activity === 'APPROVAL_GRANTED' || e.activity === 'APPROVAL_REJECTED')
        .sort(
          (a, b) =>
            a._completeMs - b._completeMs ||
            (a.activity === 'APPROVAL_REJECTED' ? 1 : 0) - (b.activity === 'APPROVAL_REJECTED' ? 1 : 0) ||
            a._startMs - b._startMs ||
            a._seq - b._seq,
        );
      const rejectEventsByStart = c.events
        .filter((e) => e.activity === 'APPROVAL_REJECTED')
        .sort((a, b) => a._startMs - b._startMs || a._completeMs - b._completeMs);
      const deployEvents = c.events.filter((e) => e.activity === 'CHANGE_DEPLOYED');
      if (riskEvents.length === 0 && (approveEvents.length > 0 || deployEvents.length > 0)) {
        // Fail-closed: approval/deployment without RISK_EVALUATED defaults to DMN-01 DEFAULT (CAB_DUAL_APPROVAL)
        effectiveRiskRule = 'DMN-01 DEFAULT';
        if (approveEvents.length > 0) {
          pushCaseViolation({
            case_id: c.case_id,
            process_id: 'CHG-01',
            reason: 'missing_risk_evaluated',
          });
        }
      }

      // Causal check: every APPROVAL_GRANTED must start at or after ALL completed RISK_EVALUATED events
      if (riskEvents.length > 0 && approveEvents.length > 0) {
        const maxRiskCompleteMs = Math.max(...riskEvents.map((r) => r._completeMs));
        if (approveEvents.some((a) => a._startMs < maxRiskCompleteMs)) {
          pushCaseViolation({
            case_id: c.case_id,
            process_id: 'CHG-01',
            reason: 'approval_before_risk_eval_complete',
          });
        }
      }

      // Collect requester actors from ALL events in the case (F-03) + submitEvents resources, and deploy actors in O(D)
      // Enforce symmetric ASCII actor checks on requester & deployer actors (AUD-02)
      const reqActors = new Set();
      const reqSkeletons = new Set();
      for (const ev of c.events) {
        const r1 = normActor(ev.requester_id);
        if (r1) {
          if (!ACTOR_ASCII_RE.test(r1)) {
            pushCaseViolation({ case_id: c.case_id, process_id: 'CHG-01', requester_actor: r1, reason: 'invalid_actor_identifier' });
          }
          reqActors.add(r1);
          reqSkeletons.add(toConfusableSkeleton(r1));
        }
      }
      for (const se of submitEvents) {
        const r2 = normActor(se.resource);
        if (r2) {
          if (!ACTOR_ASCII_RE.test(r2)) {
            pushCaseViolation({ case_id: c.case_id, process_id: 'CHG-01', requester_actor: r2, reason: 'invalid_actor_identifier' });
          }
          if (isNonHumanServiceAccount(r2) && !normActor(se.requester_id)) {
            pushCaseViolation({ case_id: c.case_id, process_id: 'CHG-01', requester_actor: r2, reason: 'non_human_requester' });
          }
          reqActors.add(r2);
          reqSkeletons.add(toConfusableSkeleton(r2));
        }
      }
      const deployActors = new Set();
      const deploySkeletons = new Set();
      for (const dep of deployEvents) {
        const da = normActor(dep.resource);
        if (da) {
          if (!ACTOR_ASCII_RE.test(da)) {
            pushCaseViolation({ case_id: c.case_id, process_id: 'CHG-01', deployer_actor: da, reason: 'invalid_actor_identifier' });
          }
          deployActors.add(da);
          deploySkeletons.add(toConfusableSkeleton(da));
        }
      }

      // O((D + A + R) log(D + A + R)) two-pointer incremental epoch sweep (closes F-01 O(D^2 * A) DoS)
      const sortedDeploys = [...deployEvents].sort((a, b) => a._startMs - b._startMs || a._seq - b._seq);
      let hadDeployBypass = false;
      let bypassReason = null;
      const auditedApprovals = [];
      const auditedApprovalSeqs = new Set();
      const deployEpochSnapshots = [];

      const recordEpochApproval = (ev, epochState) => {
        const appRawId = normActor(ev.approver_id);
        const appRes = normActor(ev.resource);
        const appActor = appRawId ?? appRes;
        if (!(appRes === 'auto-gate' && appRawId === null)) {
          epochState.allAutoGate = false;
        }
        const resValidAscii = appRes !== null && ACTOR_ASCII_RE.test(appRes);
        const appValidAscii = appActor !== null && ACTOR_ASCII_RE.test(appActor);
        const isResBot = appRes !== null && isNonHumanServiceAccount(appRes);
        const hasResMismatch = appRawId !== null && appRes !== null && !isResBot && appRawId !== appRes;
        // F-07a: Each APPROVAL_GRANTED event can credit at most ONE authenticated human approver (no single-event Dual CAB spoofing via secondary_approver_id)
        if (hasResMismatch) {
          if (resValidAscii && !isResBot) epochState.distinctApprovers.add(appRes);
        } else if (appValidAscii && !isNonHumanServiceAccount(appActor) && !isResBot) {
          epochState.distinctApprovers.add(appActor);
        }
        epochState.approvals.push(ev);
      };

      const makeEpoch = () => ({
        approvals: [],
        distinctApprovers: new Set(),
        allAutoGate: true,
        auditedCursor: 0,
        snapshotTakenCount: -1,
      });
      let decIdx = 0;
      let rejOverlapIdx = 0;
      let latestDecision = null;
      let hadEarlierApproval = false;
      let curEpoch = makeEpoch();

      if (sortedDeploys.length > 0) {
        for (const dep of sortedDeploys) {
          // Asymmetrically fail-closed: APPROVAL_REJECTED always applies on _completeMs <= dep._startMs (regardless of JSON order),
          // while APPROVAL_GRANTED on an exact tie requires _seq < dep._seq (arrival order before deploy).
          while (
            decIdx < decisionEvents.length &&
            (decisionEvents[decIdx]._completeMs < dep._startMs ||
              (decisionEvents[decIdx]._completeMs === dep._startMs &&
                (decisionEvents[decIdx].activity === 'APPROVAL_REJECTED' || decisionEvents[decIdx]._seq < dep._seq)))
          ) {
            const dev = decisionEvents[decIdx++];
            latestDecision = dev;
            if (dev.activity === 'APPROVAL_GRANTED') {
              hadEarlierApproval = true;
              recordEpochApproval(dev, curEpoch);
            } else {
              curEpoch = makeEpoch();
            }
          }
          // Check overlapping APPROVAL_REJECTED (started <= dep._completeMs && completed >= dep._startMs) in O(D + R)
          while (rejOverlapIdx < rejectEventsByStart.length && rejectEventsByStart[rejOverlapIdx]._completeMs < dep._startMs) {
            rejOverlapIdx += 1;
          }
          if (
            rejOverlapIdx < rejectEventsByStart.length &&
            rejectEventsByStart[rejOverlapIdx]._startMs <= dep._completeMs &&
            rejectEventsByStart[rejOverlapIdx]._completeMs >= dep._startMs
          ) {
            bypassReason = hadEarlierApproval ? 'deployed_after_approval_revocation' : 'unapproved_deploy_bypass';
            break;
          }
          if (!latestDecision) {
            bypassReason = 'unapproved_deploy_bypass';
            break;
          }
          if (latestDecision.activity !== 'APPROVAL_GRANTED') {
            bypassReason = hadEarlierApproval ? 'deployed_after_approval_revocation' : 'unapproved_deploy_bypass';
            break;
          }
          // O(1) incremental snapshot & amortized O(A) approval auditing (closes F-16 O(D * A) DoS)
          if (curEpoch.approvals.length !== curEpoch.snapshotTakenCount) {
            curEpoch.snapshotTakenCount = curEpoch.approvals.length;
            deployEpochSnapshots.push({
              count: curEpoch.approvals.length,
              distinctApproversCount: curEpoch.distinctApprovers.size,
              sampleApprovers: [...curEpoch.distinctApprovers].slice(0, 3),
              allAutoGate: curEpoch.allAutoGate,
            });
          }
          while (curEpoch.auditedCursor < curEpoch.approvals.length) {
            const aev = curEpoch.approvals[curEpoch.auditedCursor++];
            if (!auditedApprovalSeqs.has(aev._seq)) {
              auditedApprovalSeqs.add(aev._seq);
              auditedApprovals.push(aev);
            }
          }
        }
        if (bypassReason) {
          hadDeployBypass = true;
          sodUnapprovedDeployBypasses += 1;
          pushCaseViolation({
            case_id: c.case_id,
            process_id: 'CHG-01',
            reason: bypassReason,
          });
        }
      }

      // Always drain remaining decisionEvents (closes post-deploy self-approval blind spot, AUD-02)
      if (deployEpochSnapshots.length === 0 || decIdx < decisionEvents.length) {
        while (decIdx < decisionEvents.length) {
          const dev = decisionEvents[decIdx++];
          if (dev.activity === 'APPROVAL_GRANTED') {
            recordEpochApproval(dev, curEpoch);
          } else {
            curEpoch = makeEpoch();
          }
        }
        if (deployEpochSnapshots.length === 0) {
          deployEpochSnapshots.push({
            count: curEpoch.approvals.length,
            distinctApprovers: new Set(curEpoch.distinctApprovers),
            allAutoGate: curEpoch.allAutoGate,
          });
        }
        for (const aev of curEpoch.approvals) {
          if (!auditedApprovalSeqs.has(aev._seq)) {
            auditedApprovalSeqs.add(aev._seq);
            auditedApprovals.push(aev);
          }
        }
      }

      // Exclude AUTO_STANDARD ONLY if dmn_inputs were re-verified as DMN-01 R8 AND EVERY APPROVAL_GRANTED event in the case is strictly automated (AUD2-04)
      const allApproveEventsAutoGate =
        approveEvents.length > 0 &&
        approveEvents.every(
          (ev) =>
            normActor(ev.resource) === 'auto-gate' &&
            normActor(ev.approver_id) === null &&
            normActor(ev.secondary_approver_id) === null,
        );
      const isAutoStandard =
        Boolean(submitEv) &&
        allRiskEventsReverifiedR8 &&
        effectiveRiskRule === 'DMN-01 R8' &&
        allApproveEventsAutoGate &&
        deployEpochSnapshots.every((s) => s.allAutoGate);

      if (approveEvents.length > 0 || deployEvents.length > 0) {
        if (approveEvents.length > 0 && !submitEv) {
          pushCaseViolation({
            case_id: c.case_id,
            reason: 'missing_request_submitted',
          });
        }
        // F-04: Always enforce requester != deployer (even on AUTO_STANDARD)
        if (reqActors.size > 0 && deployActors.size > 0) {
          for (const depActor of deployActors) {
            if (reqActors.has(depActor) || reqSkeletons.has(toConfusableSkeleton(depActor))) {
              pushCaseViolation({
                case_id: c.case_id,
                requester_actor: depActor,
                deployer_actor: depActor,
                reason: 'requester_equals_deployer',
              });
            }
          }
        }
        if (isAutoStandard && !hadDeployBypass) {
          sodAutoStandardExcluded += 1;
        } else {
          sodAuditChecked += 1;
          // AUD2-03 & AUD2-04: Audit identity/SoD across ALL approveEvents of the case so neither APPROVAL_REJECTED nor R8 post-deploy can erase self-approvals
          for (const approveEv of approveEvents) {
            const appRawId = normActor(approveEv.approver_id);
            const appResource = normActor(approveEv.resource);
            const appActor = appRawId ?? appResource;
            const secActor = normActor(approveEv.secondary_approver_id);
            const isResBot = appResource !== null && isNonHumanServiceAccount(appResource);

            for (const cand of [appRawId, appResource, secActor]) {
              if (cand && !ACTOR_ASCII_RE.test(cand)) {
                pushCaseViolation({
                  case_id: c.case_id,
                  process_id: 'CHG-01',
                  approver_actor: cand,
                  reason: 'invalid_actor_identifier',
                });
              }
            }
            const ALLOWED_APPROVAL_OUTCOMES = new Set(['approved', 'primary_approved', 'secondary_approved', 'auto_standard', 'ok']);
            const appOutcome = String(approveEv.outcome ?? '').trim().toLowerCase();
            if (appOutcome && !ALLOWED_APPROVAL_OUTCOMES.has(appOutcome)) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'CHG-01',
                outcome: approveEv.outcome,
                reason: 'invalid_approval_outcome',
              });
            }
            const isAppBot = appRawId !== null && isNonHumanServiceAccount(appRawId);
            if (appResource === 'auto-gate' && !appRawId) {
              if (effectiveRiskRule !== 'DMN-01 R8' || !allRiskEventsReverifiedR8) {
                pushCaseViolation({
                  case_id: c.case_id,
                  process_id: 'CHG-01',
                  effective_rule: effectiveRiskRule,
                  reason: 'autogate_non_standard_approval',
                });
              }
            } else if (isAppBot || (isResBot && !appRawId)) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'CHG-01',
                effective_rule: effectiveRiskRule,
                approver_actor: isAppBot ? appRawId : appResource,
                reason: 'non_human_approver',
              });
            }
            // F-04: Reject single-resource spoofing of another approver_id
            if (appRawId && appResource && !isResBot && appRawId !== appResource) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'CHG-01',
                resource_actor: appResource,
                approver_actor: appRawId,
                reason: 'approver_resource_mismatch',
              });
            }

            const appActorSet = new Set([appActor, appResource].filter((a) => a && a !== 'auto-gate'));
            for (const a of appActorSet) {
              if (reqActors.has(a) || reqSkeletons.has(toConfusableSkeleton(a))) {
                pushCaseViolation({
                  case_id: c.case_id,
                  requester_actor: a,
                  approver_actor: a,
                  reason: 'requester_equals_approver',
                });
                break;
              }
            }
            if (secActor && (reqActors.has(secActor) || reqSkeletons.has(toConfusableSkeleton(secActor)))) {
              pushCaseViolation({
                case_id: c.case_id,
                requester_actor: secActor,
                approver_actor: secActor,
                reason: 'requester_equals_secondary_approver',
              });
            }
            if (secActor && (appActor === secActor || appActorSet.has(secActor))) {
              pushCaseViolation({
                case_id: c.case_id,
                approver_actor: appActor,
                secondary_approver_actor: secActor,
                reason: 'duplicate_secondary_approver',
              });
            }
            // O(1) deploy actor check (closes O(D^2 * A) nested loop)
            for (const a of appActorSet) {
              if (deployActors.has(a) || deploySkeletons.has(toConfusableSkeleton(a))) {
                pushCaseViolation({
                  case_id: c.case_id,
                  approver_actor: a,
                  deployer_actor: a,
                  reason: 'approver_equals_deployer',
                });
              }
            }
            if (secActor && (deployActors.has(secActor) || deploySkeletons.has(toConfusableSkeleton(secActor)))) {
              pushCaseViolation({
                case_id: c.case_id,
                approver_actor: secActor,
                deployer_actor: secActor,
                reason: 'approver_equals_deployer',
              });
            }
          }

          for (const snap of deployEpochSnapshots) {
            if (snap.count > 0 || approveEvents.length > 0) {
              const distCount = snap.distinctApproversCount ?? snap.distinctApprovers?.size ?? 0;
              const sampleApps = snap.sampleApprovers ?? (snap.distinctApprovers ? [...snap.distinctApprovers] : []);
              if (
                (effectiveRiskRule === 'DMN-01 R1' || effectiveRiskRule === 'DMN-01 DEFAULT') &&
                distCount < 2
              ) {
                pushCaseViolation({
                  case_id: c.case_id,
                  approvers: sampleApps,
                  reason:
                    effectiveRiskRule === 'DMN-01 DEFAULT'
                      ? 'missing_dual_approval_for_dmn01_default'
                      : 'missing_dual_approval_for_dmn01_r1',
                });
              } else if (snap.count > 0 && effectiveRiskRule !== 'DMN-01 R8' && distCount < 1) {
                pushCaseViolation({
                  case_id: c.case_id,
                  effective_rule: effectiveRiskRule,
                  reason: 'missing_human_approval',
                });
              }
            }
          }
        }
      }
    } else if (c.process_id === 'INC-01') {
      // RCM-02 detective post-hoc SoD for INC-01 emergency break-glass fixes:
      // PIR_PUBLISHED reviewer must be independent human, after execution completes, and before CLOSED starts.
      const dmn02Table = getCachedDmnTable(options.dmn02Path ?? DEFAULT_DMN02_PATH);
      const sevEvents = c.events.filter((e) => e.activity === 'SEVERITY_CLASSIFIED');
      let requiresPirByDmn02 = false;
      if (sevEvents.length === 0) {
        // F-05 fail-closed: missing SEVERITY_CLASSIFIED escalates to mandatory PIR (SEV-1 default)
        requiresPirByDmn02 = true;
        pushCaseViolation({
          case_id: c.case_id,
          process_id: 'INC-01',
          reason: 'inc01_missing_severity_classification',
        });
      }
      for (const se of sevEvents) {
        if (se.dmn_inputs && typeof se.dmn_inputs === 'object' && !Array.isArray(se.dmn_inputs)) {
          const evalRes = evaluateDmnTable(dmn02Table, se.dmn_inputs, { enforceCompleteDomain: true });
          const evalRule = evalRes?.output?.dmn_rule ?? (evalRes?.ruleId ? `DMN-02 ${evalRes.ruleId.replace(/^INC_/, '')}` : 'DMN-02 DEFAULT');
          const evalSeverity = evalRes?.output?.severity ?? 'SEV-1';
          if (se.dmn_rule && evalRule !== se.dmn_rule) {
            pushCaseViolation({
              case_id: c.case_id,
              process_id: 'INC-01',
              declared_rule: se.dmn_rule,
              evaluated_rule: evalRule,
              reason: 'dmn02_rule_mismatch',
            });
          }
          if (evalSeverity === 'SEV-1' || evalSeverity === 'SEV-2') {
            requiresPirByDmn02 = true;
          }
        } else {
          // Fail-closed: missing/null dmn_inputs cannot exempt an incident from mandatory PIR review
          requiresPirByDmn02 = true;
        }
      }
      const execEvents = c.events.filter((e) => e.activity === 'CONTAINED' || e.activity === 'REMEDIATED');
      const pirEvents = c.events.filter((e) => e.activity === 'PIR_PUBLISHED');
      const closedEvents = c.events.filter((e) => e.activity === 'CLOSED');
      const minClosedStartMs =
        closedEvents.length > 0 ? Math.min(...closedEvents.map((e) => e._startMs)) : Number.POSITIVE_INFINITY;
      if (execEvents.length > 0 || requiresPirByDmn02) {
        sodAuditChecked += 1;
        if (pirEvents.length === 0) {
          pushCaseViolation({
            case_id: c.case_id,
            process_id: 'INC-01',
            reason: 'inc01_missing_pir_review',
          });
        } else {
          const execActors = new Set();
          const execSkeletons = new Set();
          let minExecStartMs = Number.POSITIVE_INFINITY;
          let maxExecCompleteMs = Number.NEGATIVE_INFINITY;
          for (const e of execEvents) {
            const a1 = normActor(e.requester_id);
            const a2 = normActor(e.resource);
            if (a1) {
              if (!ACTOR_ASCII_RE.test(a1)) {
                pushCaseViolation({ case_id: c.case_id, process_id: 'INC-01', approver_actor: a1, reason: 'invalid_actor_identifier' });
              }
              execActors.add(a1);
              execSkeletons.add(toConfusableSkeleton(a1));
            }
            if (a2) {
              if (!ACTOR_ASCII_RE.test(a2)) {
                pushCaseViolation({ case_id: c.case_id, process_id: 'INC-01', approver_actor: a2, reason: 'invalid_actor_identifier' });
              }
              if (isNonHumanServiceAccount(a2) && !a1) {
                pushCaseViolation({ case_id: c.case_id, process_id: 'INC-01', executor_actor: a2, reason: 'inc01_non_human_executor' });
              }
              execActors.add(a2);
              execSkeletons.add(toConfusableSkeleton(a2));
            }
            if (e._startMs < minExecStartMs) minExecStartMs = e._startMs;
            if (e._completeMs > maxExecCompleteMs) maxExecCompleteMs = e._completeMs;
          }
          const ALLOWED_PIR_OUTCOMES = new Set(['pir_published', 'approved', 'published', 'ok']);
          for (const pirEv of pirEvents) {
            const pirOutcome = String(pirEv.outcome ?? '').trim().toLowerCase();
            if (pirOutcome && !ALLOWED_PIR_OUTCOMES.has(pirOutcome)) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'INC-01',
                outcome: pirEv.outcome,
                reason: 'invalid_pir_outcome',
              });
            }
            const pirApp = normActor(pirEv.approver_id);
            const pirRes = normActor(pirEv.resource);
            // F-06: Enforce strict ASCII actor identifiers on INC-01 PIR reviewers (parity with CHG-01)
            if (pirApp && !ACTOR_ASCII_RE.test(pirApp)) {
              pushCaseViolation({ case_id: c.case_id, process_id: 'INC-01', approver_actor: pirApp, reason: 'invalid_actor_identifier' });
            }
            if (pirRes && !ACTOR_ASCII_RE.test(pirRes)) {
              pushCaseViolation({ case_id: c.case_id, process_id: 'INC-01', approver_actor: pirRes, reason: 'invalid_actor_identifier' });
            }
            // F-05/F-07b: Require explicit human approver_id and block service/bot accounts
            if (
              !pirApp ||
              isNonHumanServiceAccount(pirApp) ||
              (pirRes && isNonHumanServiceAccount(pirRes))
            ) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'INC-01',
                reason: 'inc01_pir_non_human_reviewer',
              });
            }
            if (pirApp && pirRes && !isNonHumanServiceAccount(pirRes) && pirApp !== pirRes) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'INC-01',
                approver_actor: pirApp,
                resource_actor: pirRes,
                reason: 'inc01_pir_reviewer_resource_mismatch',
              });
            }
            const pirActors = [pirApp, pirRes].filter((a) => a && !isNonHumanServiceAccount(a));
            for (const pirActor of pirActors) {
              if (execActors.has(pirActor) || execSkeletons.has(toConfusableSkeleton(pirActor))) {
                pushCaseViolation({
                  case_id: c.case_id,
                  process_id: 'INC-01',
                  executor_actor: pirActor,
                  pir_reviewer_actor: pirActor,
                  reason: 'inc01_pir_self_review',
                });
                break;
              }
            }
            // F-05: PIR must start at/after execution completes and finish at/before CLOSED starts
            if (
              (Number.isFinite(minExecStartMs) && (pirEv._startMs < minExecStartMs || pirEv._completeMs < minExecStartMs)) ||
              (Number.isFinite(maxExecCompleteMs) && (pirEv._startMs < maxExecCompleteMs || pirEv._completeMs < maxExecCompleteMs))
            ) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'INC-01',
                reason: 'inc01_pir_predated',
              });
            }
            if (Number.isFinite(minClosedStartMs) && pirEv._completeMs > minClosedStartMs) {
              pushCaseViolation({
                case_id: c.case_id,
                process_id: 'INC-01',
                reason: 'inc01_pir_after_closed',
              });
            }
          }
        }
      }
    }

    if (!processTemporalBuckets.has(c.process_id)) {
      processTemporalBuckets.set(c.process_id, { lead: [], service: [], waiting: [] });
    }
    const pBucket = processTemporalBuckets.get(c.process_id);
    pBucket.lead.push(caseLeadMs);
    pBucket.service.push(caseServiceMs);
    pBucket.waiting.push(caseWaitMs);

    // Conformance checking against real BPMN XML graph (CHG-01 & INC-01)
    let conformanceCheck = null;
    if (c.process_id === 'CHG-01') {
      chg01Total += 1;
      const lastOutcome = c.events[c.events.length - 1]?.outcome;
      conformanceCheck = checkTraceConformanceAgainstBpmn(trace, chg01Graph, {
        processId: 'CHG-01',
        caseLeadMs,
        lastOutcome,
        events: c.events,
      });
      if (conformanceCheck.conformant) {
        chg01Conformant += 1;
      } else {
        const entry = {
          case_id: c.case_id,
          process_id: 'CHG-01',
          fitness: conformanceCheck.fitness,
          violations: conformanceCheck.violations,
        };
        chg01NonConformantCases.push(entry);
        allNonConformantCases.push(entry);
      }
      const hasCompensation = trace.includes('COMPENSATED_AND_ESCALATED');
      const hasDeploy = trace.includes('CHANGE_DEPLOYED');
      if (conformanceCheck.conformant && hasDeploy && !hasCompensation && lastOutcome === 'success') {
        chg01FirstPass += 1;
      }
    } else if (c.process_id === 'INC-01') {
      conformanceCheck = checkTraceConformanceAgainstBpmn(trace, inc01Graph, {
        processId: 'INC-01',
        events: c.events,
      });
      if (!conformanceCheck.conformant) {
        allNonConformantCases.push({
          case_id: c.case_id,
          process_id: 'INC-01',
          fitness: conformanceCheck.fitness,
          violations: conformanceCheck.violations,
        });
      }
    }

    if (conformanceCheck) {
      if (!conformanceByProcess.has(c.process_id)) {
        conformanceByProcess.set(c.process_id, { total: 0, conformant: 0, fitnessSum: 0 });
      }
      const cb = conformanceByProcess.get(c.process_id);
      cb.total += 1;
      if (conformanceCheck.conformant) cb.conformant += 1;
      cb.fitnessSum += conformanceCheck.fitness;
    }

    // SLA breach detection
    let slaBreached = false;
    let slaMeasuredMs = null;
    let slaThresholdMs = null;
    let slaMetric = null;

    if (c.process_id === 'CHG-01') {
      slaProcessTotals.set('CHG-01', (slaProcessTotals.get('CHG-01') ?? 0) + 1);
      slaMetric = 'lead_time_ms';
      slaMeasuredMs = caseLeadMs;
      slaThresholdMs = SLA_THRESHOLDS_MS['CHG-01'];
      if (slaMeasuredMs > slaThresholdMs) {
        slaBreached = true;
        slaProcessBreaches.set('CHG-01', (slaProcessBreaches.get('CHG-01') ?? 0) + 1);
        slaBreachedCases.push({
          case_id: c.case_id,
          process_id: 'CHG-01',
          metric: slaMetric,
          measured_ms: slaMeasuredMs,
          threshold_ms: slaThresholdMs,
          excess_ms: slaMeasuredMs - slaThresholdMs,
        });
      }
    } else if (c.process_id === 'INC-01') {
      slaProcessTotals.set('INC-01', (slaProcessTotals.get('INC-01') ?? 0) + 1);
      slaMetric = 'response_containment_ms';
      const dmn02Table = getCachedDmnTable(options.dmn02Path ?? DEFAULT_DMN02_PATH);
      const severity = resolveInc01Severity(c.events, trace, dmn02Table);
      const containedEvs = c.events.filter((e) => e.activity === 'CONTAINED');
      const remediatedEvs = c.events.filter((e) => e.activity === 'REMEDIATED');
      const minorEvs = c.events.filter((e) => e.activity === 'MINOR_LOGGED');
      const responseTierEvs = containedEvs.length > 0 ? containedEvs : remediatedEvs.length > 0 ? remediatedEvs : minorEvs;
      slaMeasuredMs =
        responseTierEvs.length > 0
          ? Math.max(...responseTierEvs.map((e) => e._completeMs)) - minStartMs
          : caseLeadMs;
      slaThresholdMs = INC01_SLA_BY_SEVERITY_MS[severity] ?? INC01_SLA_BY_SEVERITY_MS['SEV-1'];
      if (slaMeasuredMs > slaThresholdMs) {
        slaBreached = true;
        slaProcessBreaches.set('INC-01', (slaProcessBreaches.get('INC-01') ?? 0) + 1);
        slaBreachedCases.push({
          case_id: c.case_id,
          process_id: 'INC-01',
          severity,
          metric: slaMetric,
          measured_ms: slaMeasuredMs,
          threshold_ms: slaThresholdMs,
          excess_ms: slaMeasuredMs - slaThresholdMs,
        });
      }
    }

    const deployEvent = c.process_id === 'CHG-01' ? c.events.find((e) => e.activity === 'CHANGE_DEPLOYED') : null;

    const metricRecord = {
      case_id: c.case_id,
      process_id: c.process_id,
      lead_time_ms: caseLeadMs,
      service_time_ms: caseServiceMs,
      active_time_ms: activeUnionMs,
      waiting_time_ms: caseWaitMs,
      flow_efficiency_pct: caseLeadMs > 0 ? round2(Math.min(100, (activeUnionMs / caseLeadMs) * 100)) : 100,
      conformant: conformanceCheck ? conformanceCheck.conformant : null,
      fitness: conformanceCheck ? conformanceCheck.fitness : null,
      sla_breached: slaBreached,
      sla_measured_ms: slaMeasuredMs,
      sla_threshold_ms: slaThresholdMs,
      linked_change_id: c.linked_change_id,
      _startMs: minStartMs,
      _completeMs: maxCompleteMs,
      _deployCompleteMs: deployEvent ? deployEvent._completeMs : null,
      _hadRollback: trace.includes('COMPENSATED_AND_ESCALATED'),
    };
    caseMetrics.push(metricRecord);

    if (c.process_id === 'CHG-01') {
      chgCaseIndex.set(c.case_id, metricRecord);
    }
  }

  // CHG <-> INC correlation via linked_change_id (measured from CHANGE_DEPLOYED, not RFC submission)
  const linkedPairs = [];
  const linkedChangeIds = new Set();
  const orphanLinks = [];

  for (const m of caseMetrics) {
    if (m.process_id !== 'INC-01' || !m.linked_change_id) continue;
    const chg = chgCaseIndex.get(m.linked_change_id);
    if (!chg) {
      orphanLinks.push({ incident_case_id: m.case_id, linked_change_id: m.linked_change_id });
    } else {
      linkedChangeIds.add(chg.case_id);
    }
    const deployRefMs = chg ? (chg._deployCompleteMs ?? chg._startMs) : null;
    linkedPairs.push({
      incident_case_id: m.case_id,
      linked_change_id: m.linked_change_id,
      change_found: Boolean(chg),
      change_conformant: chg ? chg.conformant : null,
      change_had_rollback: chg ? chg._hadRollback : null,
      incident_sla_breached: m.sla_breached,
      time_to_incident_ms: deployRefMs !== null ? Math.max(0, m._startMs - deployRefMs) : null,
    });
  }

  // Build temporal decomposition aggregates (deterministic ASCII ordering)
  const byProcessTemporal = Object.create(null);
  for (const [pid, b] of [...processTemporalBuckets.entries()].sort((a, b) => cmpAscii(a[0], b[0]))) {
    byProcessTemporal[pid] = {
      lead_time_ms: computeStats(b.lead),
      service_time_ms: computeStats(b.service),
      waiting_time_ms: computeStats(b.waiting),
    };
  }

  const byActivityTemporal = Object.create(null);
  for (const [act, b] of [...activityBuckets.entries()].sort((a, b) => cmpAscii(a[0], b[0]))) {
    byActivityTemporal[act] = {
      count: b.service.length,
      service_time_ms: computeStats(b.service),
      waiting_time_ms: computeStats(b.waiting),
    };
  }

  // Build DFG & bottlenecks (ranked by total accumulated waiting time, then p95, then frequency)
  const dfgEdges = [...dfgBuckets.values()]
    .map((e) => {
      const stats = computeStats(e.waits);
      const totalWait = e.waits.reduce((acc, v) => acc + v, 0);
      return {
        process_id: e.process_id,
        from: e.from,
        to: e.to,
        frequency: e.waits.length,
        avg_wait_ms: stats.avg,
        p50_wait_ms: stats.p50,
        p95_wait_ms: stats.p95,
        total_wait_ms: totalWait,
      };
    })
    .sort((a, b) => b.frequency - a.frequency || cmpAscii(a.process_id, b.process_id) || cmpAscii(a.from, b.from) || cmpAscii(a.to, b.to));

  const topBottlenecks = [...dfgEdges]
    .sort((a, b) => (b.total_wait_ms ?? 0) - (a.total_wait_ms ?? 0) || (b.p95_wait_ms ?? 0) - (a.p95_wait_ms ?? 0) || b.frequency - a.frequency)
    .slice(0, 5);

  // Build SLA summary
  const slaByProcess = Object.create(null);
  for (const [pid, total] of [...slaProcessTotals.entries()].sort((a, b) => cmpAscii(a[0], b[0]))) {
    const breached = slaProcessBreaches.get(pid) ?? 0;
    slaByProcess[pid] = {
      threshold_ms: SLA_THRESHOLDS_MS[pid],
      total_cases: total,
      breached_cases: breached,
      breach_rate_pct: total > 0 ? round2((breached / total) * 100) : null,
    };
  }

  // Build conformance summary
  const conformanceProcessSummary = Object.create(null);
  let overallChecked = 0;
  let overallConformant = 0;
  let overallFitnessSum = 0;
  for (const [pid, cb] of [...conformanceByProcess.entries()].sort((a, b) => cmpAscii(a[0], b[0]))) {
    overallChecked += cb.total;
    overallConformant += cb.conformant;
    overallFitnessSum += cb.fitnessSum;
    conformanceProcessSummary[pid] = {
      total_cases: cb.total,
      conformant_cases: cb.conformant,
      conformance_pct: cb.total > 0 ? round2((cb.conformant / cb.total) * 100) : null,
      avg_fitness: cb.total > 0 ? round4(cb.fitnessSum / cb.total) : null,
    };
  }

  durationsMin.sort((a, b) => a - b);
  const topVariants = [...variantCounts.entries()]
    .sort((a, b) => b[1] - a[1] || cmpAscii(a[0], b[0]))
    .map(([variant, count]) => ({ variant, count }));

  const publicCaseMetrics = caseMetrics.map(({ _startMs, _completeMs, _deployCompleteMs, _hadRollback, ...rest }) => rest);

  const hasFindings = allNonConformantCases.length > 0 || sodAuditViolations.length > 0;
  const prov = options.provenance ?? null;
  let reportStatus = 'UNVERIFIED_PROVENANCE';
  if (hasFindings) {
    reportStatus = prov?.is_synthetic ? 'SYNTHETIC_FIXTURE_FINDINGS' : 'FINDINGS_DETECTED';
  } else if (prov && prov.manifest_verified && prov.signature_verified && prov.pubkey_pinned !== false && !prov.is_synthetic) {
    reportStatus = 'PASS';
  } else if (prov && prov.manifest_verified && prov.signature_verified && prov.pubkey_pinned === false && !prov.is_synthetic) {
    reportStatus = 'UNPINNED_SIGNATURE';
  } else if (prov?.is_synthetic) {
    reportStatus = 'SYNTHETIC_FIXTURE_PASS';
  }

  return {
    tool: 'event-log-miner',
    version: '3.0.0',
    status: reportStatus,
    reason: null,
    conformance_source: 'bpmn_graph',
    process_filter: processFilter ?? 'ALL',
    min_cases_required: minCases,
    cases_count: casesCount,
    events_count: validEventsCount,
    variants_count: variantCounts.size,
    top_variants: topVariants,
    cycle_time_minutes: {
      avg: durationsMin.length > 0 ? round2(durationsMin.reduce((a, b) => a + b, 0) / durationsMin.length) : null,
      p50: percentile(durationsMin, 50),
      p90: percentile(durationsMin, 90),
      p95: percentile(durationsMin, 95),
      valid_samples: durationsMin.length,
    },
    temporal_decomposition: {
      overall: {
        lead_time_ms: computeStats(overallLeadMs),
        service_time_ms: computeStats(overallServiceMs),
        waiting_time_ms: computeStats(overallWaitMs),
      },
      by_process: byProcessTemporal,
      by_activity: byActivityTemporal,
    },
    dfg: {
      edges: dfgEdges,
      top_bottlenecks: topBottlenecks,
    },
    sla_breaches: {
      thresholds_ms: SLA_THRESHOLDS_MS,
      total_breaches: slaBreachedCases.length,
      by_process: slaByProcess,
      breached_cases: slaBreachedCases,
    },
    conformance: {
      overall: {
        total_cases: overallChecked,
        conformant_cases: overallConformant,
        conformance_pct: overallChecked > 0 ? round2((overallConformant / overallChecked) * 100) : null,
        avg_fitness: overallChecked > 0 ? round4(overallFitnessSum / overallChecked) : null,
      },
      by_process: conformanceProcessSummary,
      non_conformant_cases: allNonConformantCases,
    },
    chg_inc_correlation: {
      linked_incidents_count: linkedPairs.length,
      distinct_changes_causing_incidents: linkedChangeIds.size,
      change_failure_correlation_pct: chg01Total > 0 ? round2((linkedChangeIds.size / chg01Total) * 100) : null,
      orphan_links: orphanLinks,
      pairs: linkedPairs,
    },
    case_metrics: publicCaseMetrics,
    chg01_conformance_pct: chg01Total > 0 ? round2((chg01Conformant / chg01Total) * 100) : null,
    chg01_first_pass_pct: chg01Total > 0 ? round2((chg01FirstPass / chg01Total) * 100) : null,
    chg01_non_conformant_cases: chg01NonConformantCases,
    sod_audit: {
      checked_cases: sodAuditChecked,
      auto_standard_excluded: sodAutoStandardExcluded,
      unapproved_deploy_bypasses: sodUnapprovedDeployBypasses,
      violations_count: sodAuditViolations.length,
      violations: sodAuditViolations,
    },
    dmn_rule_distribution: dmnCounts,
    ipe_provenance: options.provenance ?? {
      source_system: null,
      origin: 'in_memory_api',
      is_synthetic: null,
      dataset_version: null,
      seed: null,
      period_start: null,
      period_end: null,
      extracted_at: null,
      event_log_sha256: null,
      manifest_verified: false,
      signature_verified: false,
      signature_key_id: null,
      unsigned_manifest_allowed: false,
      ledger_reconciliation: { performed: false, level: null, delta: null, ledger_cases_count: null, ledger_events_count: null },
      cli_thresholds: null,
    },
  };
}

function parseCliArgs(argv) {
  const args = {
    inFile: null,
    bpmnFile: null,
    incBpmnFile: null,
    manifestFile: null,
    expectedSha256: null,
    pubkeyFile: null,
    reconcileIdsFile: null,
    allowUnverified: false,
    allowUnsignedManifest: false,
    allowUnpinnedPubkey: false,
    processId: null,
    minCases: 5,
    maxNonConformant: 0,
    maxSodViolations: 0,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--in' && argv[i + 1]) {
      args.inFile = argv[++i];
    } else if (token === '--bpmn' && argv[i + 1]) {
      args.bpmnFile = argv[++i];
    } else if (token === '--inc-bpmn' && argv[i + 1]) {
      args.incBpmnFile = argv[++i];
    } else if (token === '--manifest' && argv[i + 1]) {
      args.manifestFile = argv[++i];
    } else if (token === '--expected-sha256' && argv[i + 1]) {
      args.expectedSha256 = argv[++i];
    } else if (token === '--pubkey' && argv[i + 1]) {
      args.pubkeyFile = argv[++i];
    } else if (token === '--trusted-pubkey-sha256' && argv[i + 1]) {
      args.trustedPubkeySha256 = argv[++i];
    } else if (token === '--trusted-keys' && argv[i + 1]) {
      args.trustedKeysFile = argv[++i];
    } else if (token === '--reconcile-ids' && argv[i + 1]) {
      args.reconcileIdsFile = argv[++i];
    } else if (token === '--allow-unverified') {
      args.allowUnverified = true;
    } else if (token === '--allow-unsigned-manifest') {
      args.allowUnsignedManifest = true;
    } else if (token === '--allow-unpinned-pubkey') {
      args.allowUnpinnedPubkey = true;
    } else if (token === '--process-id' && argv[i + 1]) {
      args.processId = argv[++i];
    } else if (token === '--min-cases' && argv[i + 1]) {
      const parsedMin = Number(argv[++i]);
      if (!Number.isInteger(parsedMin) || parsedMin < 1) {
        throw new Error('--min-cases must be a positive integer');
      }
      args.minCases = parsedMin;
    } else if (token === '--max-non-conformant' && argv[i + 1]) {
      const v = Number(argv[++i]);
      if (!Number.isInteger(v) || v < 0) {
        throw new Error('--max-non-conformant must be a non-negative integer');
      }
      args.maxNonConformant = v;
    } else if (token === '--max-sod-violations' && argv[i + 1]) {
      const v = Number(argv[++i]);
      if (!Number.isInteger(v) || v < 0) {
        throw new Error('--max-sod-violations must be a non-negative integer');
      }
      args.maxSodViolations = v;
    } else if (token === '--json') {
      args.json = true;
    } else if (token === '--help' || token === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

function readSafeCliFile(filePath, label, maxBytes) {
  const resolved = path.resolve(filePath);
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Unsafe or symlinked path rejected for ${label}: ${resolved}`);
  }
  if (fs.realpathSync(resolved) !== resolved) {
    throw new Error(`Symlinked ancestor directory rejected for ${label}: ${resolved}`);
  }
  if (st.size > maxBytes) {
    throw new Error(`${label} exceeds ${maxBytes} byte cap: ${resolved}`);
  }
  return fs.readFileSync(resolved, 'utf8');
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const cli = parseCliArgs(process.argv.slice(2));
    if (cli.help) {
      console.log(
        'Usage: node automation/event-log-miner.mjs --in <file.json> [--manifest <manifest.json>] [--pubkey <ed25519.pem>] [--reconcile-ids <ledger.json>] [--expected-sha256 <hex64>] [--bpmn <CHG-01.bpmn>] [--inc-bpmn <INC-01.bpmn>] [--process-id CHG-01|INC-01] [--min-cases 5] [--json]',
      );
      process.exit(0);
    }
    const MAX_LOG_BYTES = 16 * 1024 * 1024;
    const defaultInput = path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'sample-event-log.json');
    const targetPath = path.resolve(cli.inFile ?? defaultInput);
    const stat = fs.lstatSync(targetPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Unsafe or symlinked path rejected for event log: ${targetPath}`);
    }
    if (fs.realpathSync(targetPath) !== targetPath) {
      throw new Error(`Symlinked ancestor directory rejected for event log: ${targetPath}`);
    }
    if (stat.size > MAX_LOG_BYTES) {
      throw new Error(`Event log exceeds ${MAX_LOG_BYTES} byte cap: ${targetPath}`);
    }
    const raw = fs.readFileSync(targetPath, 'utf8');
    let expectedSha = cli.expectedSha256;
    let parsedManifest = null;
    if (cli.manifestFile) {
      const mPath = path.resolve(cli.manifestFile);
      const mStat = fs.lstatSync(mPath);
      if (mStat.isSymbolicLink() || !mStat.isFile()) {
        throw new Error(`Unsafe or symlinked path rejected for manifest: ${mPath}`);
      }
      if (fs.realpathSync(mPath) !== mPath) {
        throw new Error(`Symlinked ancestor directory rejected for manifest: ${mPath}`);
      }
      if (mStat.size > MAX_LOG_BYTES) {
        throw new Error(`Manifest exceeds ${MAX_LOG_BYTES} byte cap: ${mPath}`);
      }
      parsedManifest = JSON.parse(fs.readFileSync(mPath, 'utf8'));
      // Fail-closed COSO P13 IPE-01: enforce strict manifest schema (all required fields present, no unknown fields)
      if (!parsedManifest || typeof parsedManifest !== 'object' || Array.isArray(parsedManifest)) {
        throw new Error('IPE-01 manifest fail-closed: manifest must be a JSON object');
      }
      const allowedManifestKeys = new Set([
        'schema_version',
        'schema',
        'file',
        'algorithm',
        'sha256',
        'bytes',
        'dataset_version',
        'seed',
        'period_start',
        'period_end',
        'extracted_at',
        'source_system',
        'events_count',
        'cases_summary',
        'ledger_sha256',
        'signature',
        'signature_algorithm',
        'key_id',
      ]);
      for (const mk of Object.keys(parsedManifest)) {
        if (!allowedManifestKeys.has(mk)) {
          throw new Error(`IPE-01 manifest fail-closed: unexpected manifest property '${mk}'`);
        }
      }
      if (typeof parsedManifest.sha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(parsedManifest.sha256)) {
        throw new Error('IPE-01 manifest fail-closed: missing or invalid sha256 field');
      }
      const requiredManifestFields = [
        'schema_version',
        'file',
        'algorithm',
        'sha256',
        'bytes',
        'dataset_version',
        'seed',
        'period_start',
        'period_end',
        'extracted_at',
        'source_system',
        'events_count',
        'cases_summary',
      ];
      for (const rf of requiredManifestFields) {
        if (rf === 'seed') {
          if (
            parsedManifest.seed === undefined ||
            (parsedManifest.seed !== null && (!Number.isInteger(parsedManifest.seed) || parsedManifest.seed < 0))
          ) {
            throw new Error("IPE-01 manifest fail-closed: missing or invalid field 'seed' (must be non-negative integer or null)");
          }
          continue;
        }
        if (parsedManifest[rf] === undefined || parsedManifest[rf] === null) {
          throw new Error(`IPE-01 manifest fail-closed: missing required field '${rf}'`);
        }
      }
      if (parsedManifest.algorithm !== 'sha256') {
        throw new Error(`IPE-01 manifest fail-closed: unsupported algorithm '${parsedManifest.algorithm}' (expected 'sha256')`);
      }
      if (parsedManifest.file !== path.basename(targetPath)) {
        throw new Error(`IPE-01 manifest fail-closed: file mismatch (expected '${parsedManifest.file}', got '${path.basename(targetPath)}')`);
      }
      if (parsedManifest.schema_version !== '1.1.0') {
        throw new Error(`IPE-01 manifest fail-closed: unsupported manifest schema_version '${parsedManifest.schema_version}' (expected '1.1.0')`);
      }
      if (parsedManifest.schema !== 'automation/schemas/event-log.schema.json') {
        throw new Error(`IPE-01 manifest fail-closed: invalid or missing schema '${parsedManifest.schema}'`);
      }
      if (parsedManifest.key_id !== undefined) {
        if (typeof parsedManifest.key_id !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(parsedManifest.key_id)) {
          throw new Error('IPE-01 manifest fail-closed: invalid key_id format');
        }
        if (!parsedManifest.signature || parsedManifest.signature_algorithm !== 'ed25519') {
          throw new Error('IPE-01 manifest fail-closed: key_id requires Ed25519 signature and signature_algorithm');
        }
      }
      if (parsedManifest.bytes !== Buffer.byteLength(raw, 'utf8')) {
        throw new Error(`IPE-01 manifest fail-closed: byte size mismatch (expected ${parsedManifest.bytes}, got ${Buffer.byteLength(raw, 'utf8')})`);
      }
      if (cli.expectedSha256 !== null && cli.expectedSha256 !== undefined) {
        if (typeof cli.expectedSha256 !== 'string' || !HEX64_RE.test(cli.expectedSha256)) {
          throw new Error('IPE-01 fail-closed: invalid --expected-sha256 format');
        }
        const aBuf = Buffer.from(cli.expectedSha256.toLowerCase(), 'hex');
        const bBuf = Buffer.from(parsedManifest.sha256.toLowerCase(), 'hex');
        if (aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {
          throw new Error('IPE-01 fail-closed: --expected-sha256 does not match manifest sha256');
        }
      }
      expectedSha = parsedManifest.sha256;
    }
    const manifestHasSigFields =
      parsedManifest &&
      (parsedManifest.signature !== undefined || parsedManifest.signature_algorithm !== undefined || parsedManifest.key_id !== undefined);
    if (manifestHasSigFields && !cli.pubkeyFile) {
      throw new Error('IPE-01 fail-closed: manifest contains signature metadata but --pubkey was not provided');
    }
    if (parsedManifest && !cli.pubkeyFile && !cli.allowUnsignedManifest) {
      throw new Error('IPE-01 fail-closed: Ed25519 signature and --pubkey are required for --manifest (pass --allow-unsigned-manifest only for unsigned synthetic fixtures)');
    }
    let signatureVerified = false;
    let pubkeyPinned = false;
    let pubkeySpkiSha256 = null;
    if (cli.pubkeyFile) {
      if (!parsedManifest) {
        throw new Error('IPE-01 fail-closed: --pubkey requires --manifest');
      }
      const pubPem = readSafeCliFile(cli.pubkeyFile, 'Ed25519 public key', 65_536);
      const spkiDer = crypto.createPublicKey(pubPem).export({ type: 'spki', format: 'der' });
      pubkeySpkiSha256 = crypto.createHash('sha256').update(spkiDer).digest('hex');
      if (cli.trustedPubkeySha256 !== undefined && cli.trustedPubkeySha256 !== null) {
        if (typeof cli.trustedPubkeySha256 !== 'string' || !HEX64_RE.test(cli.trustedPubkeySha256)) {
          throw new Error('IPE-01 fail-closed: invalid --trusted-pubkey-sha256 format');
        }
        const aBuf = Buffer.from(cli.trustedPubkeySha256.toLowerCase(), 'hex');
        const bBuf = Buffer.from(pubkeySpkiSha256, 'hex');
        if (aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {
          throw new Error('IPE-01 fail-closed: --pubkey SPKI SHA-256 fingerprint does not match --trusted-pubkey-sha256');
        }
        pubkeyPinned = true;
      }
      if (cli.trustedKeysFile) {
        const keyringRaw = readSafeCliFile(cli.trustedKeysFile, 'trusted keyring', 65_536);
        const keyring = JSON.parse(keyringRaw);
        if (!keyring || typeof keyring !== 'object' || Array.isArray(keyring)) {
          throw new Error('IPE-01 fail-closed: --trusted-keys must be a JSON object mapping key_id -> spki_sha256');
        }
        const kid = parsedManifest.key_id;
        if (!kid || !Object.prototype.hasOwnProperty.call(keyring, kid)) {
          throw new Error(`IPE-01 fail-closed: manifest key_id '${kid ?? ''}' not found in --trusted-keys keyring`);
        }
        const expectedFp = keyring[kid];
        if (typeof expectedFp !== 'string' || !HEX64_RE.test(expectedFp)) {
          throw new Error(`IPE-01 fail-closed: invalid SPKI SHA-256 fingerprint for key_id '${kid}' in --trusted-keys`);
        }
        const aBuf = Buffer.from(expectedFp.toLowerCase(), 'hex');
        const bBuf = Buffer.from(pubkeySpkiSha256, 'hex');
        if (aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {
          throw new Error(`IPE-01 fail-closed: --pubkey SPKI SHA-256 fingerprint does not match --trusted-keys['${kid}']`);
        }
        pubkeyPinned = true;
      }
      if (!pubkeyPinned && !cli.allowUnpinnedPubkey) {
        throw new Error(
          'IPE-01 fail-closed: --pubkey requires --trusted-pubkey-sha256 or --trusted-keys pinning (pass --allow-unpinned-pubkey only for ad-hoc unpinned verification)',
        );
      }
      const sigRes = verifyManifestSignature(parsedManifest, pubPem);
      if (!sigRes.valid) {
        throw new Error(`IPE-01 Ed25519 signature verification failed (${sigRes.reason})`);
      }
      signatureVerified = true;
    }
    if ((expectedSha === null || expectedSha === undefined) && !cli.allowUnverified) {
      throw new Error('IPE-01 fail-closed: --manifest or --expected-sha256 is required (pass --allow-unverified only for ad-hoc local runs)');
    }
    let actualSha256 = null;
    if (expectedSha !== null && expectedSha !== undefined) {
      const check = verifyEventLogIntegrity(raw, expectedSha);
      if (!check.valid) {
        throw new Error(`Event log SHA-256 verification failed (${check.reason})`);
      }
      actualSha256 = check.actual_sha256;
    } else {
      actualSha256 = computeEventLogSha256(raw);
    }
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      throw new Error('IPE-01 event log schema validation failed: raw JSON array rejected (expected canonical dataset object)');
    }
    const schemaCheck = validateEventLogDataset(parsed);
    if (!schemaCheck.valid) {
      throw new Error(`IPE-01 event log schema validation failed: ${schemaCheck.errors.slice(0, 3).join('; ')}`);
    }
    if (parsedManifest && parsed.events.length !== parsedManifest.events_count) {
      throw new Error(`IPE-01 manifest fail-closed: events_count mismatch (expected ${parsedManifest.events_count}, got ${parsed.events.length})`);
    }
    if (parsedManifest) {
      for (const metaField of ['dataset_version', 'seed', 'period_start', 'period_end', 'extracted_at', 'source_system']) {
        if (parsed[metaField] !== parsedManifest[metaField]) {
          throw new Error(
            `IPE-01 manifest fail-closed: ${metaField} mismatch (expected ${JSON.stringify(parsedManifest[metaField])}, got ${JSON.stringify(parsed[metaField])})`,
          );
        }
      }
      if (!parsedManifest.cases_summary || typeof parsedManifest.cases_summary !== 'object' || Array.isArray(parsedManifest.cases_summary) || !parsed.cases_summary) {
        throw new Error('IPE-01 manifest fail-closed: missing cases_summary');
      }
      for (const k of Object.keys(parsedManifest.cases_summary)) {
        if (k !== 'total' && k !== 'CHG-01' && k !== 'INC-01') {
          throw new Error(`IPE-01 manifest fail-closed: unexpected cases_summary property '${k}'`);
        }
      }
      for (const k of ['total', 'CHG-01', 'INC-01']) {
        if (parsed.cases_summary[k] !== parsedManifest.cases_summary[k]) {
          throw new Error(`IPE-01 manifest fail-closed: cases_summary.${k} mismatch (expected ${parsedManifest.cases_summary[k]}, got ${parsed.cases_summary[k]})`);
        }
      }
    }
    const events = parsed.events;
    let ledgerInfo = { performed: false, level: null, delta: null, ledger_cases_count: null, ledger_events_count: null };
    if (cli.reconcileIdsFile) {
      const ledgerRaw = readSafeCliFile(cli.reconcileIdsFile, 'reconciliation ledger', MAX_LOG_BYTES);
      if (parsedManifest?.ledger_sha256 !== undefined) {
        if (typeof parsedManifest.ledger_sha256 !== 'string' || !HEX64_RE.test(parsedManifest.ledger_sha256)) {
          throw new Error('IPE-01 manifest fail-closed: invalid ledger_sha256 format');
        }
        const actualLedgerSha = computeEventLogSha256(ledgerRaw);
        const aBuf = Buffer.from(parsedManifest.ledger_sha256.toLowerCase(), 'hex');
        const bBuf = Buffer.from(actualLedgerSha, 'hex');
        if (aBuf.length !== bBuf.length || !crypto.timingSafeEqual(aBuf, bBuf)) {
          throw new Error('IPE-01 population reconciliation failed: ledger SHA-256 does not match manifest ledger_sha256');
        }
      }
      const ledgerParsed = JSON.parse(ledgerRaw);
      if (
        !ledgerParsed ||
        typeof ledgerParsed !== 'object' ||
        Array.isArray(ledgerParsed) ||
        ledgerParsed.schema_version !== '2.0.0' ||
        !Array.isArray(ledgerParsed.case_ids) ||
        typeof ledgerParsed.events_count !== 'number' ||
        !ledgerParsed.case_digests ||
        typeof ledgerParsed.case_digests !== 'object' ||
        Array.isArray(ledgerParsed.case_digests)
      ) {
        throw new Error('IPE-01 population reconciliation failed: v2.0.0 ledger with events_count and case_digests is required');
      }
      if (ledgerParsed.hash_algorithm !== 'sha256') {
        throw new Error(`IPE-01 population reconciliation failed: ledger hash_algorithm must be 'sha256', got '${ledgerParsed.hash_algorithm}'`);
      }
      if (ledgerParsed.dataset_version !== parsed.dataset_version) {
        throw new Error(
          `IPE-01 population reconciliation failed: ledger dataset_version (${ledgerParsed.dataset_version}) != dataset (${parsed.dataset_version})`,
        );
      }
      if (ledgerParsed.seed !== parsed.seed) {
        throw new Error(`IPE-01 population reconciliation failed: ledger seed (${ledgerParsed.seed}) != dataset (${parsed.seed})`);
      }
      for (const lField of ['period_start', 'period_end', 'source_system']) {
        if (typeof ledgerParsed[lField] !== 'string' || ledgerParsed[lField].length === 0) {
          throw new Error(`IPE-01 population reconciliation failed: v2.0.0 ledger missing required '${lField}'`);
        }
        if (ledgerParsed[lField] !== parsed[lField]) {
          throw new Error(`IPE-01 population reconciliation failed: ledger ${lField} (${ledgerParsed[lField]}) != dataset (${parsed[lField]})`);
        }
      }
      if (ledgerParsed.cases_count !== undefined && ledgerParsed.cases_count !== ledgerParsed.case_ids.length) {
        throw new Error(
          `IPE-01 population reconciliation failed: ledger cases_count (${ledgerParsed.cases_count}) != case_ids.length (${ledgerParsed.case_ids.length})`,
        );
      }
      const rec = reconcileEventLogCaseIds(events, ledgerParsed);
      if (!rec.valid) {
        throw new Error(
          `IPE-01 population reconciliation failed (delta=${rec.delta}, missing=${rec.missing_from_log.length}, extra=${rec.extra_in_log.length}, count_mismatch=${rec.event_count_mismatches.length}, digest_mismatch=${rec.digest_mismatches.length}, extra_digests=${rec.extra_digest_keys.length})`,
        );
      }
      ledgerInfo = {
        performed: true,
        level: rec.reconciliation_level,
        delta: rec.delta,
        ledger_cases_count: rec.ledger_count,
        ledger_events_count: rec.ledger_events_count,
      };
    }
    const srcStr = `${parsed.source_system ?? ''} ${parsed.origin ?? ''} ${parsed.generator ?? ''}`.toLowerCase();
    const isSyntheticDataset =
      (parsed.seed !== null && parsed.seed !== undefined) || /synthetic|prng|generate-synthetic-log/.test(srcStr);
    const report = mineEventLog(events, {
      processId: cli.processId,
      minCases: cli.minCases,
      bpmnPath: cli.bpmnFile ? path.resolve(cli.bpmnFile) : DEFAULT_CHG01_BPMN,
      incBpmnPath: cli.incBpmnFile ? path.resolve(cli.incBpmnFile) : DEFAULT_INC01_BPMN,
      provenance: {
        source_system: parsed.source_system ?? null,
        origin: parsed.origin ?? null,
        is_synthetic: isSyntheticDataset,
        dataset_version: parsed.dataset_version ?? null,
        seed: parsed.seed ?? null,
        period_start: parsed.period_start ?? null,
        period_end: parsed.period_end ?? null,
        extracted_at: parsed.extracted_at ?? null,
        event_log_sha256: actualSha256,
        manifest_verified: Boolean(parsedManifest),
        signature_verified: signatureVerified,
        pubkey_pinned: pubkeyPinned,
        pubkey_spki_sha256: pubkeySpkiSha256,
        signature_key_id: parsedManifest?.key_id ?? null,
        unsigned_manifest_allowed: Boolean(cli.allowUnsignedManifest),
        ledger_reconciliation: ledgerInfo,
        cli_thresholds: {
          max_non_conformant: cli.maxNonConformant,
          max_sod_violations: cli.maxSodViolations,
        },
      },
    });
    if (cli.json) {
      const { case_metrics: _omitted, ...summary } = report;
      console.log(JSON.stringify({ ...summary, case_metrics_count: report.case_metrics.length }, null, 2));
    } else {
      console.log(
        `[${report.status}] cases=${report.cases_count} variants=${report.variants_count} fitness=${report.conformance.overall.avg_fitness} sla_breaches=${report.sla_breaches.total_breaches} chg_inc_links=${report.chg_inc_correlation.linked_incidents_count}`,
      );
    }
    const nonConfCount = report.conformance?.non_conformant_cases?.length ?? 0;
    const sodViolCount = report.sod_audit?.violations_count ?? 0;
    if (cli.maxNonConformant !== null && nonConfCount > cli.maxNonConformant) {
      console.error(JSON.stringify({ status: 'ALERT', reason: 'max_non_conformant_exceeded', actual: nonConfCount, max: cli.maxNonConformant }));
      process.exit(1);
    }
    if (cli.maxSodViolations !== null && sodViolCount > cli.maxSodViolations) {
      console.error(JSON.stringify({ status: 'ALERT', reason: 'max_sod_violations_exceeded', actual: sodViolCount, max: cli.maxSodViolations }));
      process.exit(1);
    }
    process.exit(0);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

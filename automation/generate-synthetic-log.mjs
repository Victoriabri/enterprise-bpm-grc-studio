#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Deterministic Synthetic Event Log Generator (Zero-Dep Node.js ESM, Mulberry32 PRNG)
// Generates 320 dual-timestamp cases (220 CHG-01 + 100 INC-01) with deterministic seeded PRNG,
// zero PII, and bit-for-bit reproducibility.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildEventLogLedger } from './event-log-miner.mjs';

export const DEFAULT_SEED = 20260301;
export const DEFAULT_CHG_COUNT = 220;
export const DEFAULT_INC_COUNT = 100;

const BASE_EPOCH_MS = Date.parse('2026-10-01T08:00:00.000Z');
const MINUTE_MS = 60_000;

/**
 * Deterministic 32-bit Mulberry32 PRNG (zero Math.random).
 */
export function createPrng(seed = DEFAULT_SEED) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng, min, max) {
  return min + Math.floor(rng() * (max - min + 1));
}

function pick(rng, items) {
  return items[Math.floor(rng() * items.length)];
}

function pad4(n) {
  return String(n).padStart(4, '0');
}

function iso(ms) {
  return new Date(ms).toISOString();
}

const DMN_RULE_TO_CANONICAL_INPUTS = Object.freeze({
  'DMN-01 R1': { change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: true, service_tier: 'tier-1' },
  'DMN-01 R2': { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: false, service_tier: 'tier-2' },
  'DMN-01 R3': { change_scope: 'database_schema', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' },
  'DMN-01 R4': { change_scope: 'application_code', touches_regulated_data: true, has_automated_rollback: true, service_tier: 'tier-2' },
  'DMN-01 R5': { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-1' },
  'DMN-01 R6': { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' },
  'DMN-01 R7': { change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-1' },
  'DMN-01 R8': { change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' },
  'DMN-02 R1': { security_or_data_exposure: true, service_outage_tier1: false, recurrence_7d: 0 },
  'DMN-02 R2': { security_or_data_exposure: false, service_outage_tier1: true, recurrence_7d: 0 },
  'DMN-02 R3': { security_or_data_exposure: false, service_outage_tier1: false, recurrence_7d: 3 },
  'DMN-02 R4': { security_or_data_exposure: false, service_outage_tier1: false, recurrence_7d: 0 },
});

function appendStep(events, cursor, step) {
  const startMs = cursor.t + step.waitMin * MINUTE_MS;
  const completeMs = startMs + step.serviceMin * MINUTE_MS;
  const ev = {
    case_id: step.case_id,
    process_id: step.process_id,
    activity: step.activity,
    start_ts: iso(startMs),
    complete_ts: iso(completeMs),
    resource: step.resource,
    dmn_rule: step.dmn_rule ?? null,
    outcome: step.outcome ?? 'ok',
  };
  if (step.linked_change_id) {
    ev.linked_change_id = step.linked_change_id;
  }
  if (step.requester_id) {
    ev.requester_id = step.requester_id;
  }
  if (step.approver_id) {
    ev.approver_id = step.approver_id;
  }
  if (step.secondary_approver_id) {
    ev.secondary_approver_id = step.secondary_approver_id;
  }
  if (step.dmn_inputs) {
    ev.dmn_inputs = step.dmn_inputs;
  } else if (step.dmn_rule && DMN_RULE_TO_CANONICAL_INPUTS[step.dmn_rule]) {
    ev.dmn_inputs = { ...DMN_RULE_TO_CANONICAL_INPUTS[step.dmn_rule] };
  }
  events.push(ev);
  cursor.t = completeMs;
  return completeMs;
}

/**
 * Generate deterministic synthetic enterprise event log.
 */
export function generateSyntheticLog({
  seed = DEFAULT_SEED,
  chgCount = DEFAULT_CHG_COUNT,
  incCount = DEFAULT_INC_COUNT,
} = {}) {
  const rng = createPrng(seed);
  const events = [];
  const rollbackChangeRecords = [];

  const engResources = ['eng-platform-01', 'eng-platform-02', 'eng-payments-01', 'eng-core-01'];
  const cabResources = ['cab-reviewer-01', 'cab-reviewer-02', 'service-owner-01'];
  const sreResources = ['sre-oncall-01', 'sre-oncall-02', 'sec-commander-01'];

  // 1. Generate CHG-01 cases (default 220)
  for (let i = 1; i <= chgCount; i += 1) {
    const caseId = `CHG-2026-${pad4(i)}`;
    const cursor = { t: BASE_EPOCH_MS + (i - 1) * 195 * MINUTE_MS + randInt(rng, 0, 45) * MINUTE_MS };
    const requester = pick(rng, engResources);
    const cab = pick(rng, cabResources);
    const r = rng();

    if (r < 0.44) {
      // Variant A: Auto-standard low risk (conformant, fast, first-pass)
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 2, 6), resource: requester, outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'RISK_EVALUATED', waitMin: randInt(rng, 1, 3), serviceMin: randInt(rng, 1, 2), resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', outcome: 'LOW' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', waitMin: randInt(rng, 1, 4), serviceMin: randInt(rng, 1, 2), resource: 'auto-gate', outcome: 'AUTO_STANDARD' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', waitMin: randInt(rng, 5, 18), serviceMin: randInt(rng, 6, 15), resource: 'release-pipeline', outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 2, 6), serviceMin: randInt(rng, 1, 3), resource: 'auto-gate', outcome: 'success' });
    } else if (r < 0.70) {
      // Variant B: CAB-approved normal/high/critical risk (some intentionally breach 24h SLA due to CAB queue wait)
      const slaBreach = rng() < 0.28;
      const cabWaitMin = slaBreach ? randInt(rng, 1460, 2100) : randInt(rng, 60, 420);
      const dmnRule = pick(rng, ['DMN-01 R1', 'DMN-01 R3', 'DMN-01 R4', 'DMN-01 R5', 'DMN-01 R6', 'DMN-01 R7']);
      const secondaryCab = dmnRule === 'DMN-01 R1' ? pick(rng, cabResources.filter((c) => c !== cab)) : null;
      const riskOutcome = dmnRule === 'DMN-01 R1' ? 'CRITICAL' : (dmnRule === 'DMN-01 R6' || dmnRule === 'DMN-01 R7' ? 'MEDIUM' : 'HIGH');
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 4, 12), resource: requester, outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'RISK_EVALUATED', waitMin: randInt(rng, 2, 5), serviceMin: randInt(rng, 1, 3), resource: 'dmn-engine', dmn_rule: dmnRule, outcome: riskOutcome });
      if (dmnRule === 'DMN-01 R1' && secondaryCab) {
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', waitMin: cabWaitMin, serviceMin: randInt(rng, 12, 30), resource: cab, approver_id: cab, outcome: 'PRIMARY_APPROVED' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', waitMin: 5, serviceMin: 10, resource: secondaryCab, approver_id: secondaryCab, outcome: 'APPROVED' });
      } else {
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', waitMin: cabWaitMin, serviceMin: randInt(rng, 12, 30), resource: cab, approver_id: cab, outcome: 'APPROVED' });
      }
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', waitMin: randInt(rng, 15, 45), serviceMin: randInt(rng, 10, 25), resource: 'release-pipeline', outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 3, 10), serviceMin: randInt(rng, 2, 5), resource: 'auto-gate', outcome: 'success' });
    } else if (r < 0.82) {
      // Variant C: CAB rejected (conformant)
      const dmnRule = pick(rng, ['DMN-01 R1', 'DMN-01 R2', 'DMN-01 R3']);
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 4, 10), resource: requester, outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'RISK_EVALUATED', waitMin: randInt(rng, 2, 6), serviceMin: randInt(rng, 1, 3), resource: 'dmn-engine', dmn_rule: dmnRule, outcome: dmnRule === 'DMN-01 R1' ? 'CRITICAL' : 'HIGH' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', waitMin: randInt(rng, 90, 480), serviceMin: randInt(rng, 10, 25), resource: cab, outcome: 'DEFERRED' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 5, 15), serviceMin: randInt(rng, 2, 5), resource: requester, outcome: 'deferred' });
    } else if (r < 0.92) {
      // Variant D: Deployed -> Post-deploy smoke failure -> Compensated & Escalated (linked to INC-01)
      const dmnRule = pick(rng, ['DMN-01 R2', 'DMN-01 R4', 'DMN-01 R5']);
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 4, 10), resource: requester, outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'RISK_EVALUATED', waitMin: randInt(rng, 2, 5), serviceMin: randInt(rng, 1, 2), resource: 'dmn-engine', dmn_rule: dmnRule, outcome: 'HIGH' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', waitMin: randInt(rng, 75, 300), serviceMin: randInt(rng, 10, 20), resource: cab, approver_id: cab, outcome: 'APPROVED' });
      const deployCompleteMs = appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', waitMin: randInt(rng, 10, 30), serviceMin: randInt(rng, 12, 24), resource: 'release-pipeline', outcome: 'error' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'COMPENSATED_AND_ESCALATED', waitMin: randInt(rng, 2, 8), serviceMin: randInt(rng, 6, 15), resource: pick(rng, sreResources), outcome: 'rolled_back' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 3, 10), serviceMin: randInt(rng, 2, 5), resource: pick(rng, sreResources), outcome: 'rolled_back' });
      rollbackChangeRecords.push({ case_id: caseId, deployCompleteMs });
    } else if (r < 0.95) {
      // Variant E: 24h SLA timeout escalation (conformant in BPMN, breaches 24h SLA)
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 5, 10), resource: requester, outcome: 'ok' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 1450, 1680), serviceMin: randInt(rng, 5, 12), resource: 'release-manager', outcome: 'sla_escalated' });
    } else {
      // Variant F: Non-conformant bypass deviation (skips risk/approval or deploys after rejection)
      if (rng() < 0.6) {
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 3, 8), resource: requester, outcome: 'ok' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', waitMin: randInt(rng, 10, 35), serviceMin: randInt(rng, 8, 18), resource: 'release-pipeline', outcome: 'bypass_detected' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 5, 15), serviceMin: randInt(rng, 2, 5), resource: 'compliance-audit', outcome: 'audit_exception' });
      } else {
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', waitMin: 0, serviceMin: randInt(rng, 3, 8), resource: requester, outcome: 'ok' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'RISK_EVALUATED', waitMin: randInt(rng, 2, 5), serviceMin: randInt(rng, 1, 2), resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', outcome: 'CRITICAL' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', waitMin: randInt(rng, 45, 150), serviceMin: randInt(rng, 8, 15), resource: cab, outcome: 'DEFERRED' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', waitMin: randInt(rng, 15, 40), serviceMin: randInt(rng, 10, 20), resource: 'release-pipeline', outcome: 'bypass_detected' });
        appendStep(events, cursor, { case_id: caseId, process_id: 'CHG-01', activity: 'CLOSED', waitMin: randInt(rng, 5, 12), serviceMin: randInt(rng, 2, 5), resource: 'compliance-audit', outcome: 'audit_exception' });
      }
    }
  }

  // 2. Generate INC-01 cases (default 100)
  // Independent PIR reviewers (disjoint from sreResources; zero extra rng() calls to preserve PRNG stream)
  const pirReviewers = ['grc-pir-reviewer-01', 'grc-pir-reviewer-02'];
  for (let i = 1; i <= incCount; i += 1) {
    const caseId = `INC-2026-${pad4(i)}`;
    const pirReviewer = pirReviewers[(i - 1) % pirReviewers.length];
    const linkedRecord = i <= rollbackChangeRecords.length ? rollbackChangeRecords[i - 1] : null;
    const linkedChangeId = linkedRecord ? linkedRecord.case_id : null;
    const baseMs = linkedRecord
      ? linkedRecord.deployCompleteMs + randInt(rng, 3, 12) * MINUTE_MS
      : BASE_EPOCH_MS + (i - 1) * 420 * MINUTE_MS + randInt(rng, 0, 60) * MINUTE_MS;
    const cursor = { t: baseMs };
    const sre = pick(rng, sreResources);
    const r = rng();

    if (r < 0.22) {
      // Variant I1: SEV-1 containment + mandatory independent PIR (some breach 30m containment SLA)
      const breach = rng() < 0.32;
      const containWait = breach ? randInt(rng, 18, 35) : randInt(rng, 2, 8);
      const containSvc = breach ? randInt(rng, 16, 28) : randInt(rng, 6, 14);
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'ALERT_RECEIVED', waitMin: 0, serviceMin: 1, resource: 'alert-router', outcome: 'ok', linked_change_id: linkedChangeId });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', waitMin: randInt(rng, 1, 3), serviceMin: randInt(rng, 1, 2), resource: 'dmn-engine', dmn_rule: 'DMN-02 R1', outcome: 'SEV-1' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CONTAINED', waitMin: containWait, serviceMin: containSvc, resource: 'sec-commander-01', outcome: 'contained' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'PIR_PUBLISHED', waitMin: randInt(rng, 30, 120), serviceMin: randInt(rng, 20, 45), resource: pirReviewer, approver_id: pirReviewer, outcome: 'pir_published' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CLOSED', waitMin: randInt(rng, 5, 15), serviceMin: randInt(rng, 2, 5), resource: 'sec-commander-01', outcome: 'success' });
    } else if (r < 0.66) {
      // Variant I2: SEV-2 root-cause remediation + independent PIR (some breach 30m response/containment SLA)
      const breach = rng() < 0.40;
      const remWait = breach ? randInt(rng, 12, 30) : randInt(rng, 2, 7);
      const remSvc = breach ? randInt(rng, 22, 48) : randInt(rng, 8, 15);
      const dmnRule = pick(rng, ['DMN-02 R2', 'DMN-02 R3']);
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'ALERT_RECEIVED', waitMin: 0, serviceMin: 1, resource: 'alert-router', outcome: 'ok', linked_change_id: linkedChangeId });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', waitMin: randInt(rng, 1, 3), serviceMin: randInt(rng, 1, 2), resource: 'dmn-engine', dmn_rule: dmnRule, outcome: 'SEV-2' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'REMEDIATED', waitMin: remWait, serviceMin: remSvc, resource: sre, outcome: 'remediated' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'PIR_PUBLISHED', waitMin: randInt(rng, 25, 90), serviceMin: randInt(rng, 15, 35), resource: pirReviewer, approver_id: pirReviewer, outcome: 'pir_published' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CLOSED', waitMin: randInt(rng, 5, 12), serviceMin: randInt(rng, 2, 5), resource: sre, outcome: 'success' });
    } else if (r < 0.76) {
      // Variant I3: SEV-2 escalated via Boundary_SecEscalation_02 to SEV-1 containment + independent PIR
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'ALERT_RECEIVED', waitMin: 0, serviceMin: 1, resource: 'alert-router', outcome: 'ok', linked_change_id: linkedChangeId });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', waitMin: randInt(rng, 1, 3), serviceMin: randInt(rng, 1, 2), resource: 'dmn-engine', dmn_rule: 'DMN-02 R2', outcome: 'SEV-2' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'REMEDIATED', waitMin: randInt(rng, 5, 12), serviceMin: randInt(rng, 10, 20), resource: sre, outcome: 'escalated_sec_exposure' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CONTAINED', waitMin: randInt(rng, 3, 10), serviceMin: randInt(rng, 12, 24), resource: 'sec-commander-01', outcome: 'contained' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'PIR_PUBLISHED', waitMin: randInt(rng, 20, 60), serviceMin: randInt(rng, 20, 40), resource: pirReviewer, approver_id: pirReviewer, outcome: 'pir_published' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CLOSED', waitMin: randInt(rng, 4, 10), serviceMin: randInt(rng, 2, 5), resource: 'sec-commander-01', outcome: 'success' });
    } else if (r < 0.93) {
      // Variant I4: SEV-3 minor logged (conformant, fast)
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'ALERT_RECEIVED', waitMin: 0, serviceMin: 1, resource: 'alert-router', outcome: 'ok', linked_change_id: linkedChangeId });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', waitMin: randInt(rng, 1, 3), serviceMin: 1, resource: 'dmn-engine', dmn_rule: 'DMN-02 R4', outcome: 'SEV-3' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'MINOR_LOGGED', waitMin: randInt(rng, 3, 12), serviceMin: randInt(rng, 3, 8), resource: sre, outcome: 'logged' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CLOSED', waitMin: randInt(rng, 2, 6), serviceMin: randInt(rng, 1, 3), resource: sre, outcome: 'success' });
    } else {
      // Variant I5: Non-conformant INC-01 deviation (skips mandatory PIR_PUBLISHED after CONTAINED)
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'ALERT_RECEIVED', waitMin: 0, serviceMin: 1, resource: 'alert-router', outcome: 'ok', linked_change_id: linkedChangeId });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', waitMin: randInt(rng, 1, 3), serviceMin: 1, resource: 'dmn-engine', dmn_rule: 'DMN-02 R1', outcome: 'SEV-1' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CONTAINED', waitMin: randInt(rng, 4, 12), serviceMin: randInt(rng, 8, 16), resource: 'sec-commander-01', outcome: 'contained' });
      appendStep(events, cursor, { case_id: caseId, process_id: 'INC-01', activity: 'CLOSED', waitMin: randInt(rng, 5, 10), serviceMin: 2, resource: 'sec-commander-01', outcome: 'pir_skipped_violation' });
    }
  }

  let minStartMs = Infinity;
  let maxCompleteMs = -Infinity;
  for (const ev of events) {
    const s = Date.parse(ev.start_ts);
    const c = Date.parse(ev.complete_ts);
    if (s < minStartMs) minStartMs = s;
    if (c > maxCompleteMs) maxCompleteMs = c;
  }
  const periodStart = Number.isFinite(minStartMs) ? iso(minStartMs) : iso(BASE_EPOCH_MS);
  const periodEnd = Number.isFinite(maxCompleteMs) ? iso(maxCompleteMs) : iso(BASE_EPOCH_MS);

  return {
    dataset_version: '2.1.0',
    generator: 'automation/generate-synthetic-log.mjs',
    seed,
    period_start: periodStart,
    period_end: periodEnd,
    extracted_at: periodEnd,
    source_system: 'synthetic-prng-generator:v2.1.0',
    cases_summary: {
      total: chgCount + incCount,
      'CHG-01': chgCount,
      'INC-01': incCount,
    },
    origin: '100% synthetic deterministic enterprise telemetry (zero PII, zero production identifiers)',
    events,
  };
}

/**
 * Compute deterministic SHA-256 hex digest of an event log payload (string, Buffer, or dataset object).
 */
export function computeEventLogSha256(input) {
  const payload =
    typeof input === 'string' || Buffer.isBuffer(input)
      ? input
      : `${JSON.stringify(input, null, 2)}\n`;
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Build an IPE-01 integrity manifest with SHA-256 digest and completeness counts.
 */
export function buildEventLogManifest(dataset, fileName = 'sample-event-log.json', ledger = null) {
  const serialized = `${JSON.stringify(dataset, null, 2)}\n`;
  const manifest = {
    schema_version: '1.1.0',
    schema: 'automation/schemas/event-log.schema.json',
    file: fileName,
    algorithm: 'sha256',
    sha256: computeEventLogSha256(serialized),
    bytes: Buffer.byteLength(serialized, 'utf8'),
    dataset_version: dataset.dataset_version,
    seed: dataset.seed,
    period_start: dataset.period_start,
    period_end: dataset.period_end,
    extracted_at: dataset.extracted_at,
    source_system: dataset.source_system,
    events_count: Array.isArray(dataset.events) ? dataset.events.length : 0,
    cases_summary: dataset.cases_summary,
  };
  if (ledger !== null && ledger !== undefined) {
    manifest.ledger_sha256 = computeEventLogSha256(ledger);
  }
  return manifest;
}

function parseCliArgs(argv) {
  const args = {
    seed: DEFAULT_SEED,
    chgCount: DEFAULT_CHG_COUNT,
    incCount: DEFAULT_INC_COUNT,
    outFile: path.resolve(path.dirname(fileURLToPath(import.meta.url)), 'sample-event-log.json'),
    manifestFile: null,
    stdout: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--seed' && argv[i + 1]) {
      const v = Number(argv[++i]);
      if (!Number.isInteger(v) || v < 0) throw new Error('--seed must be a non-negative integer');
      args.seed = v;
    } else if (token === '--chg' && argv[i + 1]) {
      const v = Number(argv[++i]);
      if (!Number.isInteger(v) || v < 1 || v > 10000) throw new Error('--chg must be an integer in [1..10000]');
      args.chgCount = v;
    } else if (token === '--inc' && argv[i + 1]) {
      const v = Number(argv[++i]);
      if (!Number.isInteger(v) || v < 1 || v > 10000) throw new Error('--inc must be an integer in [1..10000]');
      args.incCount = v;
    } else if (token === '--out' && argv[i + 1]) {
      args.outFile = path.resolve(argv[++i]);
    } else if (token === '--manifest' && argv[i + 1]) {
      args.manifestFile = path.resolve(argv[++i]);
    } else if (token === '--stdout') {
      args.stdout = true;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

function assertSafeOutputPath(targetPath) {
  const resolved = path.resolve(targetPath);
  const parent = path.dirname(resolved);
  const parentStat = fs.lstatSync(parent);
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    throw new Error(`Unsafe or symlinked output parent directory rejected: ${parent}`);
  }
  const realParent = fs.realpathSync(parent);
  if (realParent !== parent) {
    throw new Error(`Symlinked ancestor directory rejected for output path: ${resolved}`);
  }
  try {
    if (fs.lstatSync(resolved).isSymbolicLink()) {
      throw new Error(`Symlink rejected for output path: ${resolved}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  return resolved;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    const cli = parseCliArgs(process.argv.slice(2));
    const dataset = generateSyntheticLog({
      seed: cli.seed,
      chgCount: cli.chgCount,
      incCount: cli.incCount,
    });
    const serialized = `${JSON.stringify(dataset, null, 2)}\n`;
    if (cli.stdout) {
      process.stdout.write(serialized);
    } else {
      const safeOut = assertSafeOutputPath(cli.outFile);
      fs.writeFileSync(safeOut, serialized, 'utf8');
      const ledgerPath = safeOut.replace(/\.json$/i, '.ledger.json');
      const ledger = buildEventLogLedger(dataset);
      fs.writeFileSync(assertSafeOutputPath(ledgerPath), `${JSON.stringify(ledger, null, 2)}\n`, 'utf8');
      const manifest = buildEventLogManifest(dataset, path.basename(safeOut), ledger);
      if (cli.manifestFile) {
        const safeManifest = assertSafeOutputPath(cli.manifestFile);
        fs.writeFileSync(safeManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
      }
      console.log(
        `[OK] Generated ${dataset.cases_summary.total} cases (${dataset.cases_summary['CHG-01']} CHG-01 + ${dataset.cases_summary['INC-01']} INC-01, ${dataset.events.length} events, seed=${dataset.seed}, sha256=${manifest.sha256.slice(0, 12)}...) -> ${safeOut}`,
      );
    }
    process.exit(0);
  } catch (err) {
    console.error(JSON.stringify({ status: 'ERROR', error: err.message }));
    process.exit(2);
  }
}

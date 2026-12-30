// SPDX-License-Identifier: MIT
// WP-1: Security Boundaries, Crypto/Replay Skew, XML DoS/NS, SoD Unicode/Causal & IPE-01 Temporal Tests

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { parseXmlStrict } from '../automation/dmn-evaluator.mjs';
import {
  ALLOWED_CHANGE_SCOPES,
  ALLOWED_SERVICE_TIERS,
  FORBIDDEN_SUMMARY_RE,
  MAX_WEBHOOK_BYTES,
  computeHmacSignature,
  createInMemoryReplayCache,
  evaluateChangeRisk,
  processJiraWebhook,
  validateChangeRequest,
  verifyHmacSignature,
} from '../automation/webhook-handler.mjs';
import {
  CHG01_MILESTONE_NODE_MAP,
  INC01_MILESTONE_NODE_MAP,
  canonicalizeManifestPayload,
  checkTraceConformanceAgainstBpmn,
  extractBpmnTransitionGraph,
  loadBpmnTransitionGraph,
  mineEventLog,
  reconcileEventLogCaseIds,
  validateEventLogDataset,
  verifyManifestSignature,
} from '../automation/event-log-miner.mjs';

const TEST_SECRET = 'synthetic-security-boundary-hmac-key-01';
const NOW_MS = 1_770_000_000_000;
const NOW_SEC = Math.floor(NOW_MS / 1000);

test('WP-1 (M4-1/M4-2/M4-3): verifyHmacSignature exact clock skew boundaries, option caps, and case-insensitive replay', () => {
  const raw = JSON.stringify({ change_id: 'CHG-2026-1001' });

  // M4-1: Exact past skew boundary (300s pass, 301s fail)
  const past300 = String(NOW_SEC - 300);
  const past301 = String(NOW_SEC - 301);
  assert.equal(
    verifyHmacSignature(raw, computeHmacSignature(raw, TEST_SECRET, past300), TEST_SECRET, {
      timestampHeader: past300,
      nowMs: NOW_MS,
    }),
    true,
  );
  assert.equal(
    verifyHmacSignature(raw, computeHmacSignature(raw, TEST_SECRET, past301), TEST_SECRET, {
      timestampHeader: past301,
      nowMs: NOW_MS,
    }),
    false,
  );

  // M4-2: Exact future skew boundary (30s pass, 31s fail)
  const future30 = String(NOW_SEC + 30);
  const future31 = String(NOW_SEC + 31);
  assert.equal(
    verifyHmacSignature(raw, computeHmacSignature(raw, TEST_SECRET, future30), TEST_SECRET, {
      timestampHeader: future30,
      nowMs: NOW_MS,
    }),
    true,
  );
  assert.equal(
    verifyHmacSignature(raw, computeHmacSignature(raw, TEST_SECRET, future31), TEST_SECRET, {
      timestampHeader: future31,
      nowMs: NOW_MS,
    }),
    false,
  );

  // M4-3: Skew option bounds (-1, 0, 3600, 3601, Infinity, -Infinity, NaN)
  const nowTs = String(NOW_SEC);
  const nowSig = computeHmacSignature(raw, TEST_SECRET, nowTs);
  assert.equal(verifyHmacSignature(raw, nowSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, maxPastSkewSec: 0 }), true);
  assert.equal(
    verifyHmacSignature(raw, computeHmacSignature(raw, TEST_SECRET, String(NOW_SEC - 1)), TEST_SECRET, {
      timestampHeader: String(NOW_SEC - 1),
      nowMs: NOW_MS,
      maxPastSkewSec: 0,
    }),
    false,
  );
  assert.equal(verifyHmacSignature(raw, nowSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, maxPastSkewSec: 3600 }), true);
  assert.equal(verifyHmacSignature(raw, nowSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, maxFutureSkewSec: 3600 }), true);
  for (const badSkew of [-1, 3601, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NaN]) {
    assert.equal(
      verifyHmacSignature(raw, nowSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, maxPastSkewSec: badSkew }),
      false,
      `Expected maxPastSkewSec=${String(badSkew)} to fail closed`,
    );
    assert.equal(
      verifyHmacSignature(raw, nowSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, maxFutureSkewSec: badSkew }),
      false,
      `Expected maxFutureSkewSec=${String(badSkew)} to fail closed`,
    );
  }

  // Case-insensitive hex replay protection: uppercase signature for same request must be rejected as replay
  const replayCache = createInMemoryReplayCache();
  assert.equal(verifyHmacSignature(raw, nowSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, replayCache }), true);
  const upperSig = `sha256=${nowSig.slice('sha256='.length).toUpperCase()}`;
  assert.equal(verifyHmacSignature(raw, upperSig, TEST_SECRET, { timestampHeader: nowTs, nowMs: NOW_MS, replayCache }), false);
});

test('WP-1: MAX_WEBHOOK_BYTES exact UTF-8 multibyte boundary (65536 vs 65537) and summary length/BiDi boundaries', () => {
  // '€' is 3 UTF-8 bytes: 21845 * 3 = 65535 + 1 ASCII = 65536 bytes exact (string.length = 21846 << 65536)
  const exact65536 = `${'€'.repeat(21_845)}a`;
  const over65537 = `${'€'.repeat(21_845)}ab`;
  assert.equal(Buffer.byteLength(exact65536, 'utf8'), MAX_WEBHOOK_BYTES);
  assert.equal(Buffer.byteLength(over65537, 'utf8'), MAX_WEBHOOK_BYTES + 1);

  const ts = String(NOW_SEC);
  const sigExact = computeHmacSignature(exact65536, TEST_SECRET, ts);
  const sigOver = computeHmacSignature(over65537, TEST_SECRET, ts);
  assert.equal(verifyHmacSignature(exact65536, sigExact, TEST_SECRET, { timestampHeader: ts, nowMs: NOW_MS }), true);
  assert.equal(verifyHmacSignature(over65537, sigOver, TEST_SECRET, { timestampHeader: ts, nowMs: NOW_MS }), false);

  const resExact = processJiraWebhook({ rawBody: exact65536, signatureHeader: sigExact, secret: TEST_SECRET, timestampHeader: ts, nowMs: NOW_MS });
  assert.equal(resExact.status, 400);
  assert.equal(resExact.code, 'INVALID_JSON');

  const resOver = processJiraWebhook({ rawBody: over65537, signatureHeader: sigOver, secret: TEST_SECRET, timestampHeader: ts, nowMs: NOW_MS });
  assert.equal(resOver.status, 413);
  assert.equal(resOver.code, 'PAYLOAD_TOO_LARGE');

  // validateChangeRequest summary exact boundaries (4/5 and 240/241) and Trojan Source BiDi chars
  const basePayload = {
    change_id: 'CHG-2026-4001',
    requester_id: 'alice.eng',
    approver_id: 'bob.cab',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: '12345',
  };
  assert.equal(validateChangeRequest({ ...basePayload, summary: '12345' }).valid, true);
  assert.equal(validateChangeRequest({ ...basePayload, summary: 'a'.repeat(240) }).valid, true);

  for (const badSummary of ['1234', 'a'.repeat(241), 'Safe\u202Etext', 'Safe\u2066bidi']) {
    const r = validateChangeRequest({ ...basePayload, summary: badSummary });
    assert.equal(r.valid, false);
    assert.equal(r.status, 400);
    assert.equal(r.code, 'SCHEMA_VALIDATION_FAILED');
    assert.ok(r.errors.some((e) => /5-240 printable characters without control characters/.test(e)));
  }
});

test('WP-1 (M3-1/M3-2/M3-3): parseXmlStrict unpaired UTF-16 surrogates, reserved NS URIs, and exact MAX_XML_DEPTH=64', () => {
  // M3-1: Unpaired UTF-16 surrogates rejected fail-closed
  assert.throws(() => parseXmlStrict('<root>\uD800</root>', 'surr-hi.xml'), /Invalid unpaired UTF-16 surrogate/i);
  assert.throws(() => parseXmlStrict('<root>\uDC00</root>', 'surr-lo.xml'), /Invalid unpaired UTF-16 surrogate/i);
  // Valid paired surrogate (emoji U+1F680) must pass
  assert.equal(parseXmlStrict('<root>\uD83D\uDE80</root>', 'surr-ok.xml').text, '🚀');

  // M3-2: Reserved namespace URIs rejected on both prefixed and default xmlns
  assert.throws(
    () => parseXmlStrict('<root xmlns:p="http://www.w3.org/2000/xmlns/"/>', 'res-xmlns.xml'),
    /Reserved namespace URI/i,
  );
  assert.throws(
    () => parseXmlStrict('<root xmlns:p="http://www.w3.org/XML/1998/namespace"/>', 'res-xml.xml'),
    /Reserved namespace URI/i,
  );
  assert.throws(
    () => parseXmlStrict('<root xmlns="http://www.w3.org/2000/xmlns/"/>', 'res-def.xml'),
    /Reserved namespace URI/i,
  );

  // M3-3: Exact MAX_XML_DEPTH boundary (64 open elements + self-closing leaf passes; 65 non-self-closing fails)
  const depth64 = `${'<a>'.repeat(64)}<leaf/>${'</a>'.repeat(64)}`;
  assert.equal(parseXmlStrict(depth64, 'depth64.xml').localName, 'a');
  const depth65 = `${'<a>'.repeat(65)}${'</a>'.repeat(65)}`;
  assert.throws(() => parseXmlStrict(depth65, 'depth65.xml'), /XML nesting depth exceeds 64/i);
});

test('WP-1 (M5-1/M5-2/M5-3): sod_audit causal risk-before-approval, Unicode NFKC/Cf normalization, and secondary_approver SoD', () => {
  const dmnR1Inputs = {
    change_scope: 'iam_security_policy',
    touches_regulated_data: true,
    has_automated_rollback: true,
    service_tier: 'tier-1',
  };

  const events = [
    // M5-1: APPROVAL_GRANTED starts BEFORE RISK_EVALUATED completes
    { case_id: 'CHG-CAUSAL-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-CAUSAL-1', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: dmnR1Inputs, outcome: 'CRITICAL' },
    { case_id: 'CHG-CAUSAL-1', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:06:00Z', resource: 'bob', approver_id: 'bob', secondary_approver_id: 'carol', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-CAUSAL-1', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:07:00Z', complete_ts: '2026-10-01T10:08:00Z', resource: 'ci-runner', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-CAUSAL-1', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:09:00Z', complete_ts: '2026-10-01T10:10:00Z', resource: 'ci-runner', dmn_rule: null, outcome: 'success' },

    // M5-2a: Zero-width space (\u200B) self-approval evasion
    { case_id: 'CHG-UNI-ZW', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T11:00:00Z', complete_ts: '2026-10-01T11:01:00Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-UNI-ZW', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T11:02:00Z', complete_ts: '2026-10-01T11:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: dmnR1Inputs, outcome: 'CRITICAL' },
    { case_id: 'CHG-UNI-ZW', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T11:04:00Z', complete_ts: '2026-10-01T11:05:00Z', resource: 'bob', approver_id: 'alice\u200B.eng', secondary_approver_id: 'carol', dmn_rule: null, outcome: 'APPROVED' },

    // M5-2b: NFKC fullwidth + Cf soft-hyphen (\u00AD) + BiDi (\u202E) self-approval evasion
    { case_id: 'CHG-UNI-NFKC', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T12:00:00Z', complete_ts: '2026-10-01T12:01:00Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-UNI-NFKC', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T12:02:00Z', complete_ts: '2026-10-01T12:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: dmnR1Inputs, outcome: 'CRITICAL' },
    { case_id: 'CHG-UNI-NFKC', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T12:04:00Z', complete_ts: '2026-10-01T12:05:00Z', resource: 'bob', approver_id: 'ａｌｉｃｅ\u00AD\u202E.eng', secondary_approver_id: 'carol', dmn_rule: null, outcome: 'APPROVED' },

    // M5-3a: requester_equals_secondary_approver
    { case_id: 'CHG-SEC-REQ', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T13:00:00Z', complete_ts: '2026-10-01T13:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-SEC-REQ', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T13:02:00Z', complete_ts: '2026-10-01T13:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: dmnR1Inputs, outcome: 'CRITICAL' },
    { case_id: 'CHG-SEC-REQ', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T13:04:00Z', complete_ts: '2026-10-01T13:05:00Z', resource: 'bob', approver_id: 'bob', secondary_approver_id: 'alice', dmn_rule: null, outcome: 'APPROVED' },

    // M5-3b: duplicate_secondary_approver (approver === secondary_approver)
    { case_id: 'CHG-SEC-DUP', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T14:00:00Z', complete_ts: '2026-10-01T14:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-SEC-DUP', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T14:02:00Z', complete_ts: '2026-10-01T14:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: dmnR1Inputs, outcome: 'CRITICAL' },
    { case_id: 'CHG-SEC-DUP', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T14:04:00Z', complete_ts: '2026-10-01T14:05:00Z', resource: 'bob', approver_id: 'bob', secondary_approver_id: 'bob', dmn_rule: null, outcome: 'APPROVED' },
  ];

  const report = mineEventLog(events, { minCases: 1 });
  const tagged = new Set(report.sod_audit.violations.map((v) => `${v.case_id}:${v.reason}`));
  assert.ok(tagged.has('CHG-CAUSAL-1:approval_before_risk_eval_complete'));
  assert.ok(tagged.has('CHG-UNI-ZW:requester_equals_approver'));
  assert.ok(tagged.has('CHG-UNI-NFKC:requester_equals_approver'));
  assert.ok(tagged.has('CHG-SEC-REQ:requester_equals_secondary_approver'));
  assert.ok(tagged.has('CHG-SEC-DUP:duplicate_secondary_approver'));
});

test('WP-1 (IPE-01): validateEventLogDataset temporal bounds (period_start/end, extracted_at, out-of-period events)', () => {
  const validBase = {
    dataset_version: '2.1.0',
    generator: 'unit-test',
    seed: 1,
    period_start: '2026-10-01T00:00:00.000Z',
    period_end: '2026-10-02T00:00:00.000Z',
    extracted_at: '2026-10-02T00:00:00.000Z',
    source_system: 'unit-test-source',
    origin: 'SYNTHETIC / ILLUSTRATIVE',
    cases_summary: { total: 1, 'CHG-01': 1, 'INC-01': 0 },
    events: [
      {
        case_id: 'CHG-2026-0001',
        process_id: 'CHG-01',
        activity: 'REQUEST_SUBMITTED',
        start_ts: '2026-10-01T10:00:00.000Z',
        complete_ts: '2026-10-01T10:05:00.000Z',
        resource: 'alice.eng',
        dmn_rule: null,
        outcome: 'ok',
      },
    ],
  };
  assert.equal(validateEventLogDataset(validBase).valid, true);

  // period_start > period_end
  const invertedPeriod = validateEventLogDataset({
    ...validBase,
    period_start: '2026-10-03T00:00:00.000Z',
    period_end: '2026-10-02T00:00:00.000Z',
  });
  assert.equal(invertedPeriod.valid, false);
  assert.ok(invertedPeriod.errors.includes('period_start must be <= period_end'));

  // extracted_at < period_end
  const earlyExtract = validateEventLogDataset({
    ...validBase,
    extracted_at: '2026-10-01T23:59:59.000Z',
  });
  assert.equal(earlyExtract.valid, false);
  assert.ok(earlyExtract.errors.includes('extracted_at must be >= period_end'));

  // Event before period_start & after period_end
  const beforePeriod = validateEventLogDataset({
    ...validBase,
    events: [{ ...validBase.events[0], start_ts: '2026-09-30T23:59:59.000Z', complete_ts: '2026-10-01T00:01:00.000Z' }],
  });
  assert.equal(beforePeriod.valid, false);
  assert.ok(beforePeriod.errors.includes('events[0]: event timestamps outside declared [period_start, period_end]'));

  const afterPeriod = validateEventLogDataset({
    ...validBase,
    events: [{ ...validBase.events[0], start_ts: '2026-10-01T23:59:00.000Z', complete_ts: '2026-10-02T00:00:01.000Z' }],
  });
  assert.equal(afterPeriod.valid, false);
  assert.ok(afterPeriod.errors.includes('events[0]: event timestamps outside declared [period_start, period_end]'));
});

test('WP-3 (n8n Blueprint AppSec Parity): asymmetric skew (+30s/-300s), BiDi/C0 summary rejection, 72-state DMN-01 UNIQUE parity, and inactive/disabled invariants', () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const bp = JSON.parse(fs.readFileSync(path.join(repoRoot, 'automation', 'n8n-change-governance.blueprint.json'), 'utf8'));

  assert.equal(bp.active, false, 'n8n blueprint MUST remain inactive (active: false) as an offline draft');
  const httpNodes = bp.nodes.filter((n) => n.type === 'n8n-nodes-base.httpRequest');
  assert.ok(httpNodes.length >= 2);
  for (const hn of httpNodes) {
    assert.equal(hn.disabled, true, `Outbound HTTP node '${hn.id}' must stay disabled: true`);
  }

  const codeNode = bp.nodes.find((n) => n.id === 'node-hmac-sod-dmn');
  assert.ok(codeNode?.parameters?.jsCode);

  const runInVm = (itemJson, nowSec) => {
    const fakeDate = class extends Date {
      static now() {
        return nowSec * 1000;
      }
    };
    const sandbox = {
      require: (m) => {
        if (m === 'node:crypto') return crypto;
        throw new Error(`Unexpected require: ${m}`);
      },
      Buffer,
      Date: fakeDate,
      $env: { JIRA_WEBHOOK_SECRET: TEST_SECRET },
      $input: { first: () => ({ json: itemJson }) },
    };
    const wrapped = `(function() { ${codeNode.parameters.jsCode} })()`;
    return vm.runInNewContext(wrapped, sandbox)[0].json;
  };

  const base = {
    change_id: 'CHG-2026-4401',
    requester_id: 'eng.alice',
    approver_id: 'cab.bob',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Routine config update',
  };
  const send = (payloadObj, tsSec) => {
    const rawBody = JSON.stringify(payloadObj);
    return runInVm(
      { rawBody, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(rawBody, TEST_SECRET, tsSec) } },
      NOW_SEC,
    );
  };

  // Asymmetric skew exact boundaries: +30s OK, +31s 401; -300s OK, -301s 401
  assert.equal(send(base, NOW_SEC + 30)._httpStatus, 200);
  assert.equal(send(base, NOW_SEC + 31)._httpStatus, 401);
  assert.equal(send(base, NOW_SEC - 300)._httpStatus, 200);
  assert.equal(send(base, NOW_SEC - 301)._httpStatus, 401);

  // Trojan Source BiDi & C0 control char rejection in summary
  for (const badSummary of ['Safe \u202E reversed', 'Safe \u2066 isolate', 'Null\x00byte']) {
    const res = send({ ...base, summary: badSummary }, NOW_SEC);
    assert.equal(res._httpStatus, 400);
    assert.equal(res.code, 'SCHEMA_VALIDATION_FAILED');
  }

  // 72/72 state parity with canonical DMN-01 UNIQUE evaluator
  let count = 0;
  for (const scope of ALLOWED_CHANGE_SCOPES) {
    for (const reg of [true, false]) {
      for (const rb of [true, false]) {
        for (const tier of ALLOWED_SERVICE_TIERS) {
          const p = { ...base, change_scope: scope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: tier };
          const res = send(p, NOW_SEC);
          assert.equal(res._httpStatus, 200);
          assert.deepEqual({ ...res.decision }, evaluateChangeRisk(p), `n8n parity mismatch for ${JSON.stringify(p)}`);
          count += 1;
        }
      }
    }
  }
  assert.equal(count, 72);
});


test('Audit-R2 WP-3 (F-17, F-18): replayCache fail-closed without timestamp, n8n 4-gate Switch + 500 fallback, and change-request.schema.json C1/BiDi parity', () => {
  // CE-C3 (F-17): replayCache passed with requireTimestamp: false (no timestamp) MUST fail closed
  const rawBody = JSON.stringify({ change_id: 'CHG-2026-0001' });
  const sig = computeHmacSignature(rawBody, TEST_SECRET);
  const replayCache = createInMemoryReplayCache();
  assert.equal(verifyHmacSignature(rawBody, sig, TEST_SECRET, { requireTimestamp: false, replayCache }), false);
  assert.equal(replayCache.size(), 0);
  // Malformed replayCache object also fails closed
  const tsSec = 1_770_000_000;
  const sigTs = computeHmacSignature(rawBody, TEST_SECRET, tsSec);
  assert.equal(
    verifyHmacSignature(rawBody, sigTs, TEST_SECRET, { timestampHeader: String(tsSec), nowMs: tsSec * 1000, replayCache: {} }),
    false,
  );

  // F-18 & AUD-08: bit-for-bit parity between webhook-handler.mjs, change-request.schema.json, and n8n blueprint
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const chgSchema = JSON.parse(fs.readFileSync(path.join(repoRoot, 'automation', 'schemas', 'change-request.schema.json'), 'utf8'));
  const summaryRe = new RegExp(chgSchema.properties.summary.pattern);
  assert.equal(summaryRe.test('12345'), true);
  assert.equal(summaryRe.test('  a   b  '), true);
  assert.equal(summaryRe.test('     '), false);
  assert.equal(summaryRe.test('  ab  '), false);
  assert.equal(summaryRe.test('bad\u0085summary'), false);
  assert.equal(summaryRe.test('bad\u202Esummary'), false);
  assert.equal(summaryRe.test('bad\u2066summary'), false);

  const bp = JSON.parse(fs.readFileSync(path.join(repoRoot, 'automation', 'n8n-change-governance.blueprint.json'), 'utf8'));
  const codeNode = bp.nodes.find((n) => n.id === 'node-hmac-sod-dmn');
  const jsCode = codeNode.parameters.jsCode;
  const reMatch = jsCode.match(/const SUMMARY_FORBIDDEN_RE = \/(.+)\/([a-z]*);/);
  assert.ok(reMatch, 'n8n blueprint must declare SUMMARY_FORBIDDEN_RE');
  assert.equal(reMatch[1], FORBIDDEN_SUMMARY_RE.source, 'n8n SUMMARY_FORBIDDEN_RE must match webhook-handler.mjs bit-for-bit');
  assert.equal(reMatch[2], FORBIDDEN_SUMMARY_RE.flags, 'n8n SUMMARY_FORBIDDEN_RE flags must match webhook-handler.mjs');

  // Verify 4-gate Switch topology + fail-closed 500 fallback
  const routeGate = bp.nodes.find((n) => n.id === 'node-route-gate');
  assert.equal(routeGate.type, 'n8n-nodes-base.switch');
  assert.equal(routeGate.parameters.options?.fallbackOutput, 'extra');
  const gateValues = routeGate.parameters.rules.values.map((v) => v.conditions.conditions[0].rightValue);
  assert.deepEqual(gateValues, ['AUTO_STANDARD', 'PEER_AND_OWNER_APPROVAL', 'CAB_REVIEW', 'CAB_DUAL_APPROVAL']);
  const routeGateConns = bp.connections['Route by DMN-01 Approval Gate'].main;
  assert.equal(routeGateConns.length, 5);
  assert.equal(routeGateConns[4][0].node, 'Respond 500 Unexpected Gate Status');

  // Verify hostile Cf/BiDi/ZWSP summaries and anti-replay in n8n VM
  const staticData = {};
  const runN8n = (payloadObj, ts = tsSec) => {
    const raw = JSON.stringify(payloadObj);
    const s = computeHmacSignature(raw, TEST_SECRET, ts);
    return vm.runInNewContext(`(function(){ ${jsCode} })()`, {
      require: (m) => (m === 'node:crypto' ? crypto : null),
      Buffer,
      Date: class extends Date { static now() { return ts * 1000; } },
      $env: { JIRA_WEBHOOK_SECRET: TEST_SECRET },
      $getWorkflowStaticData: () => staticData,
      $input: { first: () => ({ json: { rawBody: raw, headers: { 'x-timestamp': String(ts), 'x-signature-256': s } } }) },
    })[0].json;
  };
  const validBase = {
    change_id: 'CHG-2026-0901',
    requester_id: 'eng.alice',
    approver_id: 'cab.bob',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Valid routine change',
  };
  for (const hostile of ['\u200B\u200B\u200B\u200B\u200B', 'Safe \u200F RLM', 'Safe \u061C ALM', 'Safe \u00AD SHY', 'Safe \u2028 LS', 'Safe \uFEFF BOM']) {
    const p = { ...validBase, summary: hostile };
    assert.equal(validateChangeRequest(p).status, 400);
    assert.equal(summaryRe.test(hostile), false);
    assert.equal(runN8n(p)._httpStatus, 400);
  }
  assert.equal(runN8n(validBase)._httpStatus, 200);
  const replayed = runN8n(validBase);
  assert.equal(replayed._httpStatus, 401);
  assert.equal(replayed.code, 'REPLAY_DETECTED');
});


test('Audit-R3 WP-2 & WP-3 (F-01, F-02, F-05..F-08, F-15..F-19): IPE-01, SoD, Ed25519, O(D+A), Mining, Webhook & Summary Cf', () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

  // F-01: --expected-sha256 mismatch against --manifest fails closed (exit 2)
  assert.throws(
    () =>
      execFileSync(process.execPath, [
        path.join(repoRoot, 'automation/event-log-miner.mjs'),
        '--in', path.join(repoRoot, 'automation/sample-event-log.json'),
        '--expected-sha256', '0'.repeat(64),
        '--manifest', path.join(repoRoot, 'automation/sample-event-log.manifest.json'),
        '--allow-unsigned-manifest',
        '--max-non-conformant', '17',
        '--max-sod-violations', '17',
        '--json',
      ], { encoding: 'utf8', stdio: 'pipe' }),
    (err) => err.status === 2 && /--expected-sha256 does not match manifest sha256/i.test(String(err.stderr)),
  );

  // F-02: APPROVAL_REJECTED on timestamp tie after CHANGE_DEPLOYED in JSON array still revokes
  const revTie = [
    { case_id: 'CHG-REV-TIE', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'eng-alice', requester_id: 'eng-alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-REV-TIE', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:01:00.000Z', complete_ts: '2026-10-01T10:02:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R5', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-1' }, outcome: 'HIGH' },
    { case_id: 'CHG-REV-TIE', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'cab-bob', approver_id: 'cab-bob', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-REV-TIE', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-REV-TIE', process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', start_ts: '2026-10-01T10:03:30.000Z', complete_ts: '2026-10-01T10:04:00.000Z', resource: 'cab-bob', approver_id: 'cab-bob', dmn_rule: null, outcome: 'REVOKED' },
    { case_id: 'CHG-REV-TIE', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:05:00.000Z', complete_ts: '2026-10-01T10:06:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  const revRep = mineEventLog(revTie, { minCases: 1 });
  assert.ok(revRep.sod_audit.violations.some((v) => v.reason === 'deployed_after_approval_revocation'));

  // F-05: INC-01 missing SEVERITY_CLASSIFIED fails closed
  const incNoSev = [
    { case_id: 'INC-NOSEV', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alert-router', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-NOSEV', process_id: 'INC-01', activity: 'MINOR_LOGGED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'sre-01', dmn_rule: null, outcome: 'logged' },
    { case_id: 'INC-NOSEV', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:07:00.000Z', resource: 'sre-01', dmn_rule: null, outcome: 'success' },
  ];
  const noSevRep = mineEventLog(incNoSev, { minCases: 1 });
  assert.ok(noSevRep.sod_audit.violations.some((v) => v.reason === 'inc01_missing_severity_classification'));
  assert.ok(noSevRep.sod_audit.violations.some((v) => v.reason === 'inc01_missing_pir_review'));

  // F-06: INC-01 PIR reviewer with Greek confusable \u03b5 fails ASCII & self-review checks
  const incUni = [
    { case_id: 'INC-UNI', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alert-router', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-UNI', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: '2026-10-01T10:01:00.000Z', complete_ts: '2026-10-01T10:02:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-02 R1', dmn_inputs: { security_or_data_exposure: true, service_outage_tier1: false, recurrence_7d: 0 }, outcome: 'SEV-1' },
    { case_id: 'INC-UNI', process_id: 'INC-01', activity: 'CONTAINED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:10:00.000Z', resource: 'sre-01', dmn_rule: null, outcome: 'contained' },
    { case_id: 'INC-UNI', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: '2026-10-01T10:15:00.000Z', complete_ts: '2026-10-01T10:25:00.000Z', resource: 'sr\u03b5-01', approver_id: 'sr\u03b5-01', dmn_rule: null, outcome: 'pir_published' },
    { case_id: 'INC-UNI', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T10:26:00.000Z', complete_ts: '2026-10-01T10:27:00.000Z', resource: 'sre-01', dmn_rule: null, outcome: 'success' },
  ];
  const uniRep = mineEventLog(incUni, { minCases: 1 });
  assert.ok(uniRep.sod_audit.violations.some((v) => v.reason === 'invalid_actor_identifier'));

  // F-07a/b: Single-event Dual CAB spoofing fails closed; bot names outside 6-item list blocked
  const dualSpoof = [
    { case_id: 'CHG-DUAL-1EV', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'eng-alice', requester_id: 'eng-alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-DUAL-1EV', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:01:00.000Z', complete_ts: '2026-10-01T10:02:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: { change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: false, service_tier: 'tier-1' }, outcome: 'CRITICAL' },
    { case_id: 'CHG-DUAL-1EV', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'cab-bob', approver_id: 'cab-bob', secondary_approver_id: 'phantom-bot-01', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-DUAL-1EV', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:03:00.000Z', complete_ts: '2026-10-01T10:04:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-DUAL-1EV', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  assert.ok(mineEventLog(dualSpoof, { minCases: 1 }).sod_audit.violations.some((v) => v.reason === 'missing_dual_approval_for_dmn01_r1'));

  // F-08: Ed25519 strict Base64 (rejects sig + "!!!") & extra keys in ledger case_digests
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  const baseMan = { sha256: 'a'.repeat(64), signature_algorithm: 'ed25519' };
  const sigB64 = crypto.sign(null, Buffer.from(canonicalizeManifestPayload(baseMan), 'utf8'), privateKey).toString('base64');
  assert.equal(verifyManifestSignature({ ...baseMan, signature: sigB64 }, pubPem).valid, true);
  assert.equal(verifyManifestSignature({ ...baseMan, signature: `${sigB64}!!!` }, pubPem).valid, false);
  const recExtra = reconcileEventLogCaseIds(incNoSev, {
    schema_version: '2.0.0',
    hash_algorithm: 'sha256',
    events_count: incNoSev.length,
    case_ids: ['INC-NOSEV'],
    case_digests: { 'INC-NOSEV': { events_count: 3, events_sha256: '0'.repeat(64) }, 'GHOST-1': { events_count: 1, events_sha256: '0'.repeat(64) } },
  });
  assert.equal(recExtra.valid, false);
  assert.deepEqual(recExtra.extra_digest_keys, ['GHOST-1']);

  // F-15 (miner): extractBpmnTransitionGraph rejects non-definitions root
  assert.throws(() => extractBpmnTransitionGraph('<notBpmn/>'), /root must be <definitions>/i);

  // F-16: O(D + A) sweep completes 1500 approvals x 1500 deploys well under 250ms
  const dosEv = [
    { case_id: 'CHG-DOS', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:00:10.000Z', resource: 'eng-alice', requester_id: 'eng-alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-DOS', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:01:00.000Z', complete_ts: '2026-10-01T10:01:10.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: { change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: false, service_tier: 'tier-1' }, outcome: 'CRITICAL' },
  ];
  for (let i = 0; i < 1500; i += 1) {
    dosEv.push({ case_id: 'CHG-DOS', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:02:01.000Z', resource: `bob-${i}`, approver_id: `bob-${i}`, dmn_rule: null, outcome: 'APPROVED' });
  }
  for (let i = 0; i < 1500; i += 1) {
    dosEv.push({ case_id: 'CHG-DOS', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:03:00.000Z', complete_ts: '2026-10-01T10:03:01.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' });
  }
  dosEv.push({ case_id: 'CHG-DOS', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:04:01.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' });
  const t0 = performance.now();
  mineEventLog(dosEv, { minCases: 1 });
  assert.ok(performance.now() - t0 < 250);

  // F-17: Causal overlap flagged; total bypass fitness <= 0.30; 50 illegal SLA_UPDATE_SENT -> fitness === 0
  const chgGraph = loadBpmnTransitionGraph(path.join(repoRoot, 'models/bpmn/CHG-01-change-approval-collaboration.bpmn'), CHG01_MILESTONE_NODE_MAP);
  const incGraph = loadBpmnTransitionGraph(path.join(repoRoot, 'models/bpmn/INC-01-incident-triage-escalation.bpmn'), INC01_MILESTONE_NODE_MAP);
  assert.ok(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CHANGE_DEPLOYED', 'CLOSED'], chgGraph, { processId: 'CHG-01' }).fitness <= 0.30);
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'CONTAINED', ...Array(50).fill('SLA_UPDATE_SENT'), 'PIR_PUBLISHED', 'CLOSED'], incGraph, { processId: 'INC-01' }).fitness, 0);

  // F-18: Invisible ZWSP (U+200B) and BiDi RLM (U+200F) rejected by webhook-handler & JSON schema
  const schema = JSON.parse(fs.readFileSync(path.join(repoRoot, 'automation/schemas/change-request.schema.json'), 'utf8'));
  const schemaRe = new RegExp(schema.properties.summary.pattern);
  for (const badSummary of ['\u200B\u200B\u200B\u200B\u200B', 'Safe \u200F reversed']) {
    const res = validateChangeRequest({
      change_id: 'CHG-2026-9901',
      requester_id: 'eng.alice',
      approver_id: 'cab.bob',
      change_scope: 'standard_config',
      touches_regulated_data: false,
      has_automated_rollback: true,
      service_tier: 'tier-2',
      summary: badSummary,
    });
    assert.equal(res.valid, false);
    assert.equal(schemaRe.test(badSummary), false);
  }
});

test('Final Hardening R5 (AUD2-06 & AUD2-07): non-human approver 403 SoD parity (webhook + n8n) and copy-on-write nsStack DoS bound', () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

  // AUD2-06: webhook-handler blocks bot/service accounts in approver_id and secondary_approver_id with 403 SOD_VIOLATION
  for (const botActor of ['ci-runner', 'audit-bot', 'auto-gate', 'deploy-svc', 'github-actions']) {
    const res1 = validateChangeRequest({
      change_id: 'CHG-2026-9301',
      requester_id: 'eng.alice',
      approver_id: botActor,
      change_scope: 'application_code',
      touches_regulated_data: false,
      has_automated_rollback: true,
      service_tier: 'tier-2',
      summary: 'Attempt bot primary approval',
    });
    assert.equal(res1.valid, false);
    assert.equal(res1.status, 403);
    assert.equal(res1.code, 'SOD_VIOLATION');

    const res2 = validateChangeRequest({
      change_id: 'CHG-2026-9302',
      requester_id: 'eng.alice',
      approver_id: 'cab.bob',
      secondary_approver_id: botActor,
      change_scope: 'iam_security_policy',
      touches_regulated_data: true,
      has_automated_rollback: false,
      service_tier: 'tier-1',
      summary: 'Attempt bot secondary approval',
    });
    assert.equal(res2.valid, false);
    assert.equal(res2.status, 403);
    assert.equal(res2.code, 'SOD_VIOLATION');
  }

  // AUD2-06: n8n blueprint Code node enforces exact same 403 SOD_VIOLATION on bot/service accounts
  const bp = JSON.parse(fs.readFileSync(path.join(repoRoot, 'automation/n8n-change-governance.blueprint.json'), 'utf8'));
  const codeNode = bp.nodes.find((n) => n.id === 'node-hmac-sod-dmn');
  assert.ok(codeNode && typeof codeNode.parameters?.jsCode === 'string');
  const runN8nCode = (payload) => {
    const rawBody = JSON.stringify(payload);
    const tsSec = Math.floor(Date.now() / 1000);
    const sig = computeHmacSignature(rawBody, TEST_SECRET, tsSec);
    const wrapped = `(function(){ ${codeNode.parameters.jsCode} })()`;
    return vm.runInNewContext(wrapped, {
      require: (m) => (m === 'node:crypto' ? crypto : null),
      Buffer,
      Date,
      $env: { JIRA_WEBHOOK_SECRET: TEST_SECRET },
      $input: { first: () => ({ json: { rawBody, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': sig } } }) },
      $getWorkflowStaticData: () => ({}),
    })[0].json;
  };
  const n8nBot1 = runN8nCode({
    change_id: 'CHG-2026-9303',
    requester_id: 'eng.alice',
    approver_id: 'audit-bot',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'n8n bot approver check',
  });
  assert.equal(n8nBot1._httpStatus, 403);
  assert.equal(n8nBot1.code, 'SOD_VIOLATION');

  const n8nBot2 = runN8nCode({
    change_id: 'CHG-2026-9304',
    requester_id: 'eng.alice',
    approver_id: 'cab.bob',
    secondary_approver_id: 'ci-runner',
    change_scope: 'iam_security_policy',
    touches_regulated_data: true,
    has_automated_rollback: false,
    service_tier: 'tier-1',
    summary: 'n8n bot secondary approver check',
  });
  assert.equal(n8nBot2._httpStatus, 403);
  assert.equal(n8nBot2.code, 'SOD_VIOLATION');

  // AUD2-07: copy-on-write nsStack parses 3,000 namespaces x 3,000 elements in < 200ms
  const nsAttrs = [];
  for (let i = 0; i < 3000; i += 1) {
    nsAttrs.push(`xmlns:p${i}="https://example.org/ns/${i}"`);
  }
  const elems = '<e/>'.repeat(3000);
  const bigNsXml = `<root ${nsAttrs.join(' ')}>${elems}</root>`;
  const tNs0 = performance.now();
  const ast = parseXmlStrict(bigNsXml, 'cow-ns.xml');
  const nsElapsedMs = performance.now() - tNs0;
  assert.equal(ast.children.length, 3000);
  assert.equal(ast.children[0].inScopeNs, ast.inScopeNs);
  assert.ok(nsElapsedMs < 200, `Expected 3k NS x 3k elems < 200ms, took ${nsElapsedMs.toFixed(1)}ms`);
});

// SPDX-License-Identifier: MIT
// Offline Governance, Security, XML Model, DMN Parity & BPMN Graph Mining Test Suite (Zero-Dep node:test)

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  evalFeelUnaryTest,
  evaluateDmnDecision,
  evaluateDmnTable,
  loadDmnTableFromFile,
  matchesFeelUnaryTest,
  parseDmnDecisionTable,
  parseDmnModel,
  parseFeelLiteral,
  parseXmlStrict,
  splitFeelList,
} from '../automation/dmn-evaluator.mjs';
import {
  ALLOWED_CHANGE_SCOPES,
  ALLOWED_SERVICE_TIERS,
  MAX_WEBHOOK_BYTES,
  computeHmacSignature,
  createInMemoryReplayCache,
  createMockTicketStore,
  evaluateChangeRisk,
  evaluateIncidentSeverity,
  processJiraWebhook,
  validateChangeRequest,
  verifyHmacSignature,
} from '../automation/webhook-handler.mjs';
import {
  CHG01_MILESTONE_NODE_MAP,
  INC01_MILESTONE_NODE_MAP,
  INC01_SLA_BY_SEVERITY_MS,
  SLA_THRESHOLDS_MS,
  buildEventLogLedger,
  canonicalizeManifestPayload,
  checkTraceConformanceAgainstBpmn,
  computeEventLogSha256,
  extractBpmnTransitionGraph,
  loadBpmnTransitionGraph,
  mineEventLog,
  reconcileEventLogCaseIds,
  validateEventLogDataset,
  verifyEventLogIntegrity,
  verifyManifestSignature,
} from '../automation/event-log-miner.mjs';
import {
  DEFAULT_CHG_COUNT,
  DEFAULT_INC_COUNT,
  DEFAULT_SEED,
  buildEventLogManifest,
  generateSyntheticLog,
} from '../automation/generate-synthetic-log.mjs';
import {
  OKABE_ITO,
  renderBpmnToSvg,
  renderDmnToSvg,
  renderModelFileToSvg,
} from '../automation/render-di-svg.mjs';
import {
  isValidBpmnFeelCondition,
  isValidFeelUnaryTest,
  validateBpmnXml,
  validateDmnXml,
  validateModelDirectories,
} from '../tools/validate-models.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BPMN_DIR = process.env.BPM_TEST_BPMN_DIR
  ? path.resolve(process.env.BPM_TEST_BPMN_DIR)
  : path.join(REPO_ROOT, 'models', 'bpmn');
const DMN_DIR = process.env.BPM_TEST_DMN_DIR
  ? path.resolve(process.env.BPM_TEST_DMN_DIR)
  : path.join(REPO_ROOT, 'models', 'dmn');

const TEST_SECRET = 'synthetic-unit-test-hmac-key-not-a-real-secret';

test('RCM-04: canonical repository BPMN 2.0.2 & DMN 1.5 XML models pass with 0 errors and 0 warnings', () => {
  const report = validateModelDirectories({ bpmnDir: BPMN_DIR, dmnDir: DMN_DIR });
  assert.equal(report.status, 'PASS', JSON.stringify(report.errors, null, 2));
  assert.equal(report.bpmn_scanned, 2);
  assert.equal(report.dmn_scanned, 2);
  assert.equal(report.errors_count, 0);
  assert.equal(report.warnings_count, 0);
});

test('RCM-04: anti-XXE guard rejects DOCTYPE and ENTITY declarations in BPMN and DMN', () => {
  const xxeBpmn = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><definitions/>`;
  const bpmnErrors = validateBpmnXml(xxeBpmn, 'xxe.bpmn');
  assert.ok(bpmnErrors.some((e) => e.code === 'XML_XXE_FORBIDDEN'));

  const dmnErrors = validateDmnXml(xxeBpmn, 'xxe.dmn');
  assert.ok(dmnErrors.some((e) => e.code === 'XML_XXE_FORBIDDEN'));
});

test('RCM-04: BPMN validator catches cross-pool sequenceFlow, missing XOR default, and missing DI edge', () => {
  const badBpmn = `<?xml version="1.0"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:di="http://www.omg.org/spec/DD/20100524/DI">
    <bpmn:collaboration id="C1">
      <bpmn:participant id="P1" processRef="Proc1"/>
      <bpmn:participant id="P2" processRef="Proc2"/>
      <bpmn:messageFlow id="MF1" sourceRef="S1" targetRef="E1"/>
    </bpmn:collaboration>
    <bpmn:process id="Proc1">
      <bpmn:startEvent id="S1"/>
      <bpmn:exclusiveGateway id="GW1"/>
      <bpmn:endEvent id="E1"/>
      <bpmn:endEvent id="E1b"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="GW1"/>
      <bpmn:sequenceFlow id="SF2" sourceRef="GW1" targetRef="E1"/>
      <bpmn:sequenceFlow id="SF2b" sourceRef="GW1" targetRef="E1b"/>
      <bpmn:sequenceFlow id="SF3" sourceRef="GW1" targetRef="NodeInPool2"/>
    </bpmn:process>
    <bpmn:process id="Proc2">
      <bpmn:startEvent id="NodeInPool2"/>
      <bpmn:endEvent id="E2"/>
      <bpmn:sequenceFlow id="SF4" sourceRef="NodeInPool2" targetRef="E2"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="C1"/></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  const errors = validateBpmnXml(badBpmn, 'bad.bpmn');
  const codes = new Set(errors.map((e) => e.code));
  assert.ok(codes.has('BPMN_SEQFLOW_BROKEN_REF'));
  assert.ok(codes.has('BPMN_XOR_MISSING_DEFAULT'));
  assert.ok(codes.has('BPMN_MSGFLOW_SAME_POOL'));
  assert.ok(codes.has('BPMN_DI_MISSING_SHAPE'));
  assert.ok(codes.has('BPMN_DI_MISSING_EDGE'));
});

test('RCM-04: BPMN strict validator catches XSD tProcess order, generic task, non-FEEL condition, z-order, containment, anchoring, Liang-Barsky crossing, and missing BPMNLabel', () => {
  const badStrictBpmn = `<?xml version="1.0"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
    <bpmn:process id="ProcStrict">
      <bpmn:laneSet id="LS1">
        <bpmn:lane id="Lane1">
          <bpmn:flowNodeRef>S1</bpmn:flowNodeRef>
          <bpmn:flowNodeRef>T1</bpmn:flowNodeRef>
          <bpmn:flowNodeRef>T_Obstacle</bpmn:flowNodeRef>
          <bpmn:flowNodeRef>GW1</bpmn:flowNodeRef>
          <bpmn:flowNodeRef>E1</bpmn:flowNodeRef>
        </bpmn:lane>
      </bpmn:laneSet>
      <bpmn:startEvent id="S1" name="Start"/>
      <bpmn:task id="T1" name="Untyped"/>
      <bpmn:serviceTask id="T_Obstacle" name="Obstacle"/>
      <bpmn:exclusiveGateway id="GW1" name="Split" default="SF3"/>
      <bpmn:endEvent id="E1" name="Done"/>
      <bpmn:association id="A1" sourceRef="S1" targetRef="T1"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="T1"/>
      <bpmn:sequenceFlow id="SF2" sourceRef="T1" targetRef="GW1"/>
      <bpmn:sequenceFlow id="SF3" name="default" sourceRef="GW1" targetRef="E1"/>
      <bpmn:sequenceFlow id="SF4" name="ok" sourceRef="GW1" targetRef="T_Obstacle">
        <bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">x == true</bpmn:conditionExpression>
      </bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="SF5" sourceRef="T_Obstacle" targetRef="E1"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="D1">
      <bpmndi:BPMNPlane id="Pl1" bpmnElement="ProcStrict">
        <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="100" y="100" width="36" height="36"/></bpmndi:BPMNShape>
        <bpmndi:BPMNShape id="Sh_T1" bpmnElement="T1"><dc:Bounds x="200" y="80" width="100" height="80"/></bpmndi:BPMNShape>
        <bpmndi:BPMNShape id="Sh_GW1" bpmnElement="GW1"><dc:Bounds x="350" y="95" width="50" height="50"/></bpmndi:BPMNShape>
        <bpmndi:BPMNShape id="Sh_Obs" bpmnElement="T_Obstacle"><dc:Bounds x="450" y="80" width="100" height="80"/></bpmndi:BPMNShape>
        <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="850" y="100" width="36" height="36"/></bpmndi:BPMNShape>
        <bpmndi:BPMNShape id="Sh_Lane1" bpmnElement="Lane1" isHorizontal="true"><dc:Bounds x="50" y="50" width="700" height="200"/></bpmndi:BPMNShape>
        <bpmndi:BPMNEdge id="Ed_A1" bpmnElement="A1"><di:waypoint x="136" y="118"/><di:waypoint x="200" y="118"/></bpmndi:BPMNEdge>
        <bpmndi:BPMNEdge id="Ed_SF1" bpmnElement="SF1"><di:waypoint x="136" y="118"/><di:waypoint x="200" y="118"/></bpmndi:BPMNEdge>
        <bpmndi:BPMNEdge id="Ed_SF2" bpmnElement="SF2"><di:waypoint x="300" y="118"/><di:waypoint x="350" y="118"/></bpmndi:BPMNEdge>
        <bpmndi:BPMNEdge id="Ed_SF3" bpmnElement="SF3"><di:waypoint x="400" y="120"/><di:waypoint x="800" y="120"/></bpmndi:BPMNEdge>
        <bpmndi:BPMNEdge id="Ed_SF4" bpmnElement="SF4"><di:waypoint x="400" y="120"/><di:waypoint x="450" y="120"/></bpmndi:BPMNEdge>
        <bpmndi:BPMNEdge id="Ed_SF5" bpmnElement="SF5"><di:waypoint x="550" y="120"/><di:waypoint x="850" y="120"/></bpmndi:BPMNEdge>
      </bpmndi:BPMNPlane>
    </bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  const codes = new Set(validateBpmnXml(badStrictBpmn, 'bad-strict.bpmn').map((e) => e.code));
  assert.ok(codes.has('BPMN_XSD_ELEMENT_ORDER'));
  assert.ok(codes.has('BPMN_GENERIC_TASK_ANALYTIC'));
  assert.ok(codes.has('BPMN_CONDITION_SYNTAX_NON_FEEL'));
  assert.ok(codes.has('BPMN_DI_ZORDER_LANE'));
  assert.ok(codes.has('BPMN_DI_CONTAINMENT'));
  assert.ok(codes.has('BPMN_DI_WAYPOINT_ANCHOR'));
  assert.ok(codes.has('BPMN_DI_EDGE_CROSSING'));
  assert.ok(codes.has('BPMN_DI_MISSING_LABEL'));
});

test('RCM-05: BPMN boundary rules, CHG-01 -> INC-01 CallActivity contract, and sanitized n8n blueprint', () => {
  const badBoundaries = `<?xml version="1.0"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL">
    <bpmn:process id="P_Bad">
      <bpmn:startEvent id="S_B"/>
      <bpmn:serviceTask id="T_B"/>
      <bpmn:boundaryEvent id="BE_Err" attachedToRef="T_B" cancelActivity="false"><bpmn:errorEventDefinition/></bpmn:boundaryEvent>
      <bpmn:boundaryEvent id="BE_Comp" attachedToRef="T_B" cancelActivity="false"><bpmn:compensateEventDefinition activityRef="T_B"/></bpmn:boundaryEvent>
      <bpmn:endEvent id="E_B"/>
      <bpmn:sequenceFlow id="SF_B1" sourceRef="S_B" targetRef="T_B"/>
      <bpmn:sequenceFlow id="SF_B2" sourceRef="T_B" targetRef="E_B"/>
      <bpmn:sequenceFlow id="SF_B3" sourceRef="BE_Err" targetRef="E_B"/>
    </bpmn:process>
  </bpmn:definitions>`;
  const codes = new Set(validateBpmnXml(badBoundaries, 'bad-bound.bpmn').map((e) => e.code));
  assert.ok(codes.has('BPMN_ERROR_BOUNDARY_NON_INTERRUPTING'));
  assert.ok(codes.has('BPMN_COMPENSATION_BOUNDARY_NON_INTERRUPTING'));
  assert.ok(codes.has('BPMN_COMPENSATION_CATCH_ACTIVITY_REF'));
  assert.ok(codes.has('BPMN_COMPENSATION_MISSING_ASSOC'));

  // Cross-file CallActivity -> INC-01 <bpmn:import> + QName + None Start Event + OMG §13.3.1 compensation
  const chgXml = fs.readFileSync(path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const incXml = fs.readFileSync(path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'), 'utf8');
  assert.match(chgXml, /<bpmn:import[^>]*location="INC-01-incident-triage-escalation\.bpmn"/);
  assert.match(chgXml, /calledElement="inc01:Process_SRE_02"/);
  assert.match(incXml, /<bpmn:process id="Process_SRE_02"/);
  assert.match(incXml, /id="Start_EscalatedCall_02"/);
  assert.match(chgXml, /id="Task_VerifyReleaseHealth_01"/);
  assert.match(chgXml, /id="Throw_CompRollback_01"/);

  // Sanitized inactive n8n JSON blueprint guarantees (active=false, outbound disabled=true, error_router_required=true, zero REPLACE_ME, no expression in settings.errorWorkflow, explicit 401/403/400/500 Respond to Webhook nodes)
  const n8nRaw = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'n8n-change-governance.blueprint.json'), 'utf8');
  const n8nJson = JSON.parse(n8nRaw);
  assert.equal(n8nJson.active, false);
  assert.equal(n8nJson.meta?.error_router_required, true);
  assert.ok(
    !String(n8nJson.settings?.errorWorkflow ?? '').startsWith('={{'),
    'settings.errorWorkflow must not be an un-evaluated expression',
  );
  assert.doesNotMatch(n8nRaw, /REPLACE_ME/i);
  assert.match(n8nRaw, /\$env\.JIRA_WEBHOOK_SECRET/);
  assert.doesNotMatch(n8nRaw, /https?:\/\/[a-z0-9.-]+\.[a-z]{2,}/i, 'Blueprint must not contain hardcoded FQDNs');
  const httpNodes = n8nJson.nodes.filter((n) => n.type === 'n8n-nodes-base.httpRequest');
  assert.equal(httpNodes.length, 2);
  assert.ok(httpNodes.every((n) => n.disabled === true), 'All outbound HTTP nodes must be disabled=true');
  const respondNodes = n8nJson.nodes.filter((n) => n.type === 'n8n-nodes-base.respondToWebhook');
  const respondCodes = new Set(respondNodes.map((n) => n.parameters?.options?.responseCode));
  assert.ok(respondCodes.has(401), 'Blueprint must have a 401 Respond to Webhook node');
  assert.ok(respondCodes.has(403), 'Blueprint must have a 403 Respond to Webhook node');
  assert.ok(respondCodes.has(400), 'Blueprint must have a 400 Respond to Webhook node');
  assert.equal(
    n8nJson.connections['Notify CAB Review Channel (Disabled in Template)']?.main?.[0]?.[0]?.node,
    'Create Auditable Jira Change Ticket (Disabled in Template)',
  );

  // Deprecated YAML stub has zero REPLACE_ME and active: false
  const deprecatedYaml = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'n8n-change-governance.blueprint.yaml'), 'utf8');
  assert.match(deprecatedYaml, /^deprecated:\s*true$/m);
  assert.match(deprecatedYaml, /^active:\s*false$/m);
  assert.doesNotMatch(deprecatedYaml, /REPLACE_ME/i);
});

test('RCM-03: DMN strict validator rejects missing DMNDI, missing defaultOutputEntry, PRIORITY without outputValues, bad defaultOutputEntry, UNIQUE overlaps, and allows legal PRIORITY overlaps', () => {
  const badUniqueDmn = `<?xml version="1.0"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
    <decision id="D1">
      <decisionTable id="T1" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="number"><text>n</text></inputExpression></input>
        <input id="I2"><inputExpression typeRef="string"><text>s</text></inputExpression></input>
        <output id="O1" name="sev" typeRef="string">
          <outputValues><text>"SEV-1","SEV-2","SEV-3"</text></outputValues>
          <defaultOutputEntry><text>"INVALID_SEV"</text></defaultOutputEntry>
        </output>
        <rule id="R1"><inputEntry><text>[1..3]</text></inputEntry><inputEntry><text>"A"</text></inputEntry><outputEntry><text>"SEV-1"</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>&gt;= 3</text></inputEntry><inputEntry><text>-</text></inputEntry><outputEntry><text>"SEV-2"</text></outputEntry></rule>
        <rule id="R3"><inputEntry><text>-</text></inputEntry><inputEntry><text>"B"</text></inputEntry><outputEntry><text>"SEV-3"</text></outputEntry></rule>
        <rule id="R4"><inputEntry><text>-</text></inputEntry><inputEntry><text>"B","C"</text></inputEntry><outputEntry><text>"SEV-3"</text></outputEntry></rule>
        <rule id="R5"><inputEntry><text>n == 0</text></inputEntry><inputEntry><text>"D"</text></inputEntry><outputEntry><text>"SEV-3"</text></outputEntry></rule>
      </decisionTable>
    </decision>
  </definitions>`;
  const codes = new Set(validateDmnXml(badUniqueDmn, 'bad-unique.dmn').map((e) => e.code));
  assert.ok(codes.has('DMN_MISSING_DMNDI'));
  assert.ok(codes.has('DMN_DEFAULT_OUTPUT_NOT_ALLOWED'));
  assert.ok(codes.has('DMN_NUMERIC_RANGE_OVERLAP'));
  assert.ok(codes.has('DMN_UNIQUE_RULE_OVERLAP'));
  assert.ok(codes.has('DMN_FEEL_SYNTAX_ERROR'));

  // Legal PRIORITY overlap (DMN 1.5 §8.2.11) must NOT trigger overlap error
  const validPriorityOverlapDmn = `<?xml version="1.0"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="Defs_Prio" name="PrioOverlap" namespace="https://example.org/dmn/prio">
    <decision id="D_Prio">
      <decisionTable id="T_Prio" hitPolicy="PRIORITY">
        <input id="I1"><inputExpression typeRef="number"><text>n</text></inputExpression></input>
        <output id="O1" name="sev" typeRef="string">
          <outputValues><text>"SEV-1","SEV-2"</text></outputValues>
          <defaultOutputEntry><text>"SEV-1"</text></defaultOutputEntry>
        </output>
        <rule id="P1"><inputEntry><text>[1..5]</text></inputEntry><outputEntry><text>"SEV-2"</text></outputEntry></rule>
        <rule id="P2"><inputEntry><text>&gt;= 3</text></inputEntry><outputEntry><text>"SEV-1"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DiagP"><dmndi:DMNShape id="SP" dmnElementRef="D_Prio"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.deepEqual(validateDmnXml(validPriorityOverlapDmn, 'prio-overlap.dmn'), []);

  const unreachableDefaultDmn = `<?xml version="1.0"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/">
    <decision id="D2">
      <decisionTable id="T2" hitPolicy="FIRST">
        <input id="I1"><inputExpression typeRef="boolean"><text>flag</text></inputExpression></input>
        <output id="O1" name="res" typeRef="string"><defaultOutputEntry><text>"HIGH"</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry><text>true</text></inputEntry><outputEntry><text>"LOW"</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>-</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="Diag2"><dmndi:DMNShape id="S2" dmnElementRef="D2"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  const uCodes = new Set(validateDmnXml(unreachableDefaultDmn, 'unreach.dmn').map((e) => e.code));
  assert.ok(uCodes.has('DMN_UNREACHABLE_DEFAULT_OUTPUT'));
});

test('RCM-04: anti-symlink guards reject symbolic links in validator, DMN loader, and BPMN graph loader', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-symlink-test-'));
  try {
    const realFile = path.join(DMN_DIR, 'DMN-01-change-risk-matrix.dmn');
    const linkFile = path.join(tmpDir, 'link.dmn');
    fs.symlinkSync(realFile, linkFile);

    assert.throws(() => validateModelDirectories({ bpmnDir: BPMN_DIR, dmnDir: tmpDir }), /Symlink rejected/);
    assert.throws(() => loadDmnTableFromFile(linkFile), /Symlink rejected/);
    assert.throws(() => loadBpmnTransitionGraph(linkFile), /Symlink rejected/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RCM-01: HMAC-SHA256 verification enforces timestamp by default, succeeds on valid signature, and fails closed on tampering or bad format', () => {
  const raw = JSON.stringify({ change_id: 'CHG-2026-1001' });
  const nowMs = 1_760_000_000_000;
  const tsSec = Math.floor(nowMs / 1000);
  const sigWithoutTs = computeHmacSignature(raw, TEST_SECRET);
  // Fail-closed by default when timestampHeader is omitted
  assert.equal(verifyHmacSignature(raw, sigWithoutTs, TEST_SECRET), false);
  // Explicit opt-out for legacy unsigned-timestamp mode
  assert.equal(verifyHmacSignature(raw, sigWithoutTs, TEST_SECRET, { requireTimestamp: false }), true);
  // Default fail-closed timestamp-bound verification
  const sigWithTs = computeHmacSignature(raw, TEST_SECRET, tsSec);
  assert.equal(verifyHmacSignature(raw, sigWithTs, TEST_SECRET, { timestampHeader: String(tsSec), nowMs }), true);
  assert.equal(verifyHmacSignature(`${raw} `, sigWithTs, TEST_SECRET, { timestampHeader: String(tsSec), nowMs }), false);
  assert.equal(verifyHmacSignature(raw, 'sha256=deadbeef', TEST_SECRET, { timestampHeader: String(tsSec), nowMs }), false);
  assert.equal(verifyHmacSignature(raw, '', TEST_SECRET, { timestampHeader: String(tsSec), nowMs }), false);
  assert.equal(verifyHmacSignature(raw, sigWithTs, '', { timestampHeader: String(tsSec), nowMs }), false);
});

test('RCM-02: validateChangeRequest blocks self-approval (403 SOD_VIOLATION) and invalid schema (400)', () => {
  const selfApproved = {
    change_id: 'CHG-2026-9001',
    requester_id: 'alice.eng',
    approver_id: 'alice.eng',
    change_scope: 'application_code',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Deploy idempotent billing retry policy',
  };
  const sodRes = validateChangeRequest(selfApproved);
  assert.equal(sodRes.valid, false);
  assert.equal(sodRes.status, 403);
  assert.equal(sodRes.code, 'SOD_VIOLATION');

  const badSchema = { ...selfApproved, approver_id: 'bob.cab', extra_field: 'nope' };
  const schemaRes = validateChangeRequest(badSchema);
  assert.equal(schemaRes.valid, false);
  assert.equal(schemaRes.status, 400);
  assert.equal(schemaRes.code, 'SCHEMA_VALIDATION_FAILED');

  // Non-plain prototype object rejected fail-closed
  const inherited = Object.create(selfApproved);
  const inheritedRes = validateChangeRequest(inherited);
  assert.equal(inheritedRes.valid, false);
  assert.equal(inheritedRes.status, 400);
  assert.equal(inheritedRes.code, 'SCHEMA_VALIDATION_FAILED');
  assert.deepEqual(inheritedRes.errors, ['payload must be a plain object']);
});

test('RCM-03: DMN-01 Change Risk independent golden oracle (72 states + 4-axis monotonicity + fail-closed DEFAULT)', () => {
  const RISK_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const expectedDmn01 = ({ change_scope, touches_regulated_data, has_automated_rollback, service_tier }) => {
    const isCriticalScope = change_scope === 'iam_security_policy' || change_scope === 'database_schema';
    const isAppScope = change_scope === 'application_code' || change_scope === 'workflow_automation';
    if (isCriticalScope && touches_regulated_data) {
      return { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R1' };
    }
    if (isCriticalScope) {
      return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R3' };
    }
    if (!has_automated_rollback) {
      return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R2' };
    }
    if (touches_regulated_data) {
      return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R4' };
    }
    if (isAppScope && service_tier === 'tier-1') {
      return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R5' };
    }
    if (isAppScope) {
      return { risk_level: 'MEDIUM', approval_gate: 'PEER_AND_OWNER_APPROVAL', dmn_rule: 'DMN-01 R6' };
    }
    if (service_tier === 'tier-1') {
      return { risk_level: 'MEDIUM', approval_gate: 'PEER_AND_OWNER_APPROVAL', dmn_rule: 'DMN-01 R7' };
    }
    return { risk_level: 'LOW', approval_gate: 'AUTO_STANDARD', dmn_rule: 'DMN-01 R8' };
  };

  let checked = 0;
  for (const scope of ALLOWED_CHANGE_SCOPES) {
    for (const reg of [true, false]) {
      for (const rb of [true, false]) {
        for (const tier of ALLOWED_SERVICE_TIERS) {
          const input = { change_scope: scope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: tier };
          const actual = evaluateChangeRisk(input);
          const expected = expectedDmn01(input);
          assert.deepEqual(actual, expected, `DMN-01 mismatch for ${JSON.stringify(input)}`);
          assert.notEqual(actual.dmn_rule, 'DMN-01 DEFAULT', `Valid input must not hit default: ${JSON.stringify(input)}`);
          checked += 1;
        }
      }
    }
  }
  assert.equal(checked, 72);

  // Exhaustive 4-axis monotonicity proof across all 72 valid states
  for (const scope of ALLOWED_CHANGE_SCOPES) {
    for (const tier of ALLOWED_SERVICE_TIERS) {
      for (const rb of [true, false]) {
        const rNoReg = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: false, has_automated_rollback: rb, service_tier: tier }).risk_level];
        const rReg = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: true, has_automated_rollback: rb, service_tier: tier }).risk_level];
        assert.ok(rReg >= rNoReg, `Monotonicity violated on regulated data for ${scope}/${tier}/rb=${rb}`);
      }
      for (const reg of [true, false]) {
        const rWithRb = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: reg, has_automated_rollback: true, service_tier: tier }).risk_level];
        const rNoRb = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: reg, has_automated_rollback: false, service_tier: tier }).risk_level];
        assert.ok(rNoRb >= rWithRb, `Monotonicity violated on rollback for ${scope}/${tier}/reg=${reg}`);
      }
    }
    for (const reg of [true, false]) {
      for (const rb of [true, false]) {
        const rT3 = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: 'tier-3' }).risk_level];
        const rT2 = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: 'tier-2' }).risk_level];
        const rT1 = RISK_RANK[evaluateChangeRisk({ change_scope: scope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: 'tier-1' }).risk_level];
        assert.ok(rT1 >= rT2 && rT2 >= rT3, `Monotonicity violated on tier for ${scope}/reg=${reg}/rb=${rb}`);
      }
    }
  }
  // 4th axis: change_scope sensitivity (critical >= app/workflow >= config/docs)
  for (const reg of [true, false]) {
    for (const rb of [true, false]) {
      for (const tier of ALLOWED_SERVICE_TIERS) {
        for (const critScope of ['iam_security_policy', 'database_schema']) {
          for (const appScope of ['application_code', 'workflow_automation']) {
            for (const lowScope of ['standard_config', 'documentation']) {
              const rCrit = RISK_RANK[evaluateChangeRisk({ change_scope: critScope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: tier }).risk_level];
              const rApp = RISK_RANK[evaluateChangeRisk({ change_scope: appScope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: tier }).risk_level];
              const rLow = RISK_RANK[evaluateChangeRisk({ change_scope: lowScope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: tier }).risk_level];
              assert.ok(rCrit >= rApp && rApp >= rLow, `Monotonicity violated on scope for reg=${reg}/rb=${rb}/${tier}`);
            }
          }
        }
      }
    }
  }

  // Fail-closed <defaultOutputEntry> for unknown, missing, or null inputs
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'unknown_scope', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-3' }),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 DEFAULT' },
  );
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'database_schema', touches_regulated_data: undefined, has_automated_rollback: true, service_tier: 'tier-1' }),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 DEFAULT' },
  );
  assert.deepEqual(
    evaluateChangeRisk(null),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 DEFAULT' },
  );

  // Regression: raw DMN 1.5 engine (enforceCompleteDomain=false) must NOT downgrade null regulated_data + rollback=false to HIGH via CHG_R2
  const rawTable = loadDmnTableFromFile(path.join(DMN_DIR, 'DMN-01-change-risk-matrix.dmn'));
  const nullDowngradeProbe = evaluateDmnTable(
    rawTable,
    { change_scope: 'iam_security_policy', touches_regulated_data: null, has_automated_rollback: false, service_tier: 'tier-1' },
    { enforceCompleteDomain: false },
  );
  assert.equal(nullDowngradeProbe.matched, false);
  assert.deepEqual(nullDowngradeProbe.output, {
    risk_level: 'CRITICAL',
    approval_gate: 'CAB_DUAL_APPROVAL',
  });
  assert.equal(nullDowngradeProbe.ruleId, null);
  assert.deepEqual(splitFeelList('"path\\\\", "next"'), ['"path\\\\"', '"next"']);
  assert.equal(matchesFeelUnaryTest('null', undefined), true);
});

test('RCM-03: DMN-02 Incident Severity independent golden oracle (complete [0..inf) domain + fail-closed SEV-1)', () => {
  const expectedDmn02 = ({ security_or_data_exposure, service_outage_tier1, recurrence_7d }) => {
    if (
      typeof security_or_data_exposure !== 'boolean' ||
      typeof service_outage_tier1 !== 'boolean' ||
      typeof recurrence_7d !== 'number' ||
      !Number.isFinite(recurrence_7d) ||
      recurrence_7d < 0
    ) {
      return { severity: 'SEV-1', response_sla: '15m_SECURITY_COMMANDER', pir_requirement: 'MANDATORY_PIR_AND_RCM_UPDATE', dmn_rule: 'DMN-02 DEFAULT' };
    }
    if (security_or_data_exposure) {
      return { severity: 'SEV-1', response_sla: '15m_SECURITY_COMMANDER', pir_requirement: 'MANDATORY_PIR_AND_RCM_UPDATE', dmn_rule: 'DMN-02 R1' };
    }
    if (service_outage_tier1) {
      return { severity: 'SEV-2', response_sla: '2h_ONCALL_SRE', pir_requirement: 'MANDATORY_PIR_AND_TEST', dmn_rule: 'DMN-02 R2' };
    }
    if (recurrence_7d >= 3) {
      return { severity: 'SEV-2', response_sla: '2h_ONCALL_SRE', pir_requirement: 'MANDATORY_PIR_AND_TEST', dmn_rule: 'DMN-02 R3' };
    }
    if (recurrence_7d >= 0 && recurrence_7d < 3) {
      return { severity: 'SEV-3', response_sla: '1BD_QUEUE', pir_requirement: 'LOG_AND_TREND', dmn_rule: 'DMN-02 R4' };
    }
    return { severity: 'SEV-1', response_sla: '15m_SECURITY_COMMANDER', pir_requirement: 'MANDATORY_PIR_AND_RCM_UPDATE', dmn_rule: 'DMN-02 DEFAULT' };
  };

  for (const sec of [true, false]) {
    for (const outage of [true, false]) {
      for (const rec of [-1, 0, 0.5, 1, 2, 2.5, 3, 5, Number.NaN]) {
        const input = { security_or_data_exposure: sec, service_outage_tier1: outage, recurrence_7d: rec };
        assert.deepEqual(evaluateIncidentSeverity(input), expectedDmn02(input), `DMN-02 mismatch for ${JSON.stringify(input)}`);
      }
    }
  }
  // Corrupted fields with security_or_data_exposure=true must still fail closed via DEFAULT (no input fabrication)
  assert.equal(evaluateIncidentSeverity({ security_or_data_exposure: true, service_outage_tier1: 'bad', recurrence_7d: 'bad' }).dmn_rule, 'DMN-02 DEFAULT');
  assert.equal(evaluateIncidentSeverity(undefined).severity, 'SEV-1');
});

test('RCM-03: S-FEEL 1.5 trivalent logic, ISO-31-11 intervals, and all 7 DMN 1.5 hit policies conformance', () => {
  // Trivalent FEEL §10.3.2.15: not(> 5) on null or NaN must return null (NOT true / fail-open)
  assert.equal(evalFeelUnaryTest('not(> 5)', null), null);
  assert.equal(matchesFeelUnaryTest('not(> 5)', null), false);
  assert.equal(evalFeelUnaryTest('not(> 5)', Number.NaN), null);
  assert.equal(matchesFeelUnaryTest('not(> 5)', Number.NaN), false);
  assert.equal(matchesFeelUnaryTest('not(> 5)', 3), true);
  assert.equal(matchesFeelUnaryTest('not(> 5)', 7), false);

  // ISO-31-11 open/half-open interval list splitting
  assert.deepEqual(splitFeelList(']1..5[, [10..20]'), [']1..5[', '[10..20]']);
  assert.deepEqual(splitFeelList('[1..5[, [10..20]'), ['[1..5[', '[10..20]']);
  assert.equal(matchesFeelUnaryTest(']1..5[, [10..20]', 1), false);
  assert.equal(matchesFeelUnaryTest(']1..5[, [10..20]', 3), true);
  assert.equal(matchesFeelUnaryTest(']1..5[, [10..20]', 5), false);
  assert.equal(matchesFeelUnaryTest(']1..5[, [10..20]', 10), true);

  // UNIQUE throws on multi-match
  const uniqueMulti = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_U"><decisionTable id="T_U" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="out" typeRef="string"/>
        <rule id="U1"><inputEntry><text>[1..5]</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
        <rule id="U2"><inputEntry><text>[3..8]</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.throws(() => evaluateDmnTable(uniqueMulti, { x: 4 }), /DMN_UNIQUE_MULTI_MATCH/);

  // PRIORITY multi-column lexicographic tie-break
  const prioTable = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_P"><decisionTable id="T_P" hitPolicy="PRIORITY">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="tier" typeRef="string"><outputValues><text>"HIGH","LOW"</text></outputValues></output>
        <output id="O2" name="sla" typeRef="string"><outputValues><text>"15m","2h"</text></outputValues></output>
        <rule id="P1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry><outputEntry><text>"2h"</text></outputEntry></rule>
        <rule id="P2"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry><outputEntry><text>"15m"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.deepEqual(evaluateDmnTable(prioTable, { x: 2 }).output, { tier: 'HIGH', sla: '15m' });

  // ANY: matching identical outputs passes, conflicting outputs throws
  const anyTable = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_A"><decisionTable id="T_A" hitPolicy="ANY">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="res" typeRef="string"/>
        <rule id="A1"><inputEntry><text>[1..10]</text></inputEntry><outputEntry><text>"OK"</text></outputEntry></rule>
        <rule id="A2"><inputEntry><text>[1..5]</text></inputEntry><outputEntry><text>"OK"</text></outputEntry></rule>
        <rule id="A3"><inputEntry><text>[8..10]</text></inputEntry><outputEntry><text>"CONFLICT"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.equal(evaluateDmnTable(anyTable, { x: 3 }).output, 'OK');
  assert.throws(() => evaluateDmnTable(anyTable, { x: 9 }), /DMN_ANY_CONFLICT/);

  // COLLECT (plain, COUNT, SUM, MIN, MAX) incl. empty matches -> [] / 0 / null
  const collectPlain = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_C"><decisionTable id="T_C" hitPolicy="COLLECT">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="score" typeRef="number"/>
        <rule id="C1"><inputEntry><text>&gt;= 1</text></inputEntry><outputEntry><text>10</text></outputEntry></rule>
        <rule id="C2"><inputEntry><text>&gt;= 5</text></inputEntry><outputEntry><text>25</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.deepEqual(evaluateDmnTable(collectPlain, { x: 0 }).output, []);
  assert.deepEqual(evaluateDmnTable(collectPlain, { x: 6 }).output, [10, 25]);

  const collectCount = { ...collectPlain, aggregation: 'COUNT' };
  assert.equal(evaluateDmnTable(collectCount, { x: 0 }).output, 0);
  assert.equal(evaluateDmnTable(collectCount, { x: 6 }).output, 2);

  const collectSum = { ...collectPlain, aggregation: 'SUM' };
  assert.equal(evaluateDmnTable(collectSum, { x: 0 }).output, null);
  assert.equal(evaluateDmnTable(collectSum, { x: 6 }).output, 35);
  assert.equal(evaluateDmnTable({ ...collectPlain, aggregation: 'MIN' }, { x: 6 }).output, 10);
  assert.equal(evaluateDmnTable({ ...collectPlain, aggregation: 'MAX' }, { x: 6 }).output, 25);

  // RULE ORDER & OUTPUT ORDER
  const ruleOrder = { ...prioTable, hitPolicy: 'RULE ORDER' };
  assert.deepEqual(evaluateDmnTable(ruleOrder, { x: 2 }).ruleId, ['P1', 'P2']);
  assert.deepEqual(evaluateDmnTable(ruleOrder, { x: -1 }).output, []);

  const outputOrder = { ...prioTable, hitPolicy: 'OUTPUT ORDER' };
  assert.deepEqual(evaluateDmnTable(outputOrder, { x: 2 }).ruleId, ['P2', 'P1']);
  assert.deepEqual(evaluateDmnTable(outputOrder, { x: -1 }).output, []);
});

test('DMN 1.5 engine hardening: stack XML parser, DRD requiredDecision, single-output scalar, boolean ordering, no !=, and strict FEEL errors', () => {
  // 1. Stack-based XML parser rejects mismatched/unclosed tags and XXE
  assert.throws(() => parseXmlStrict('<definitions><decision></definitions>'), /Mismatched closing tag/i);
  assert.throws(() => parseXmlStrict('<definitions><decision>'), /Unclosed XML tag/i);
  assert.throws(
    () => parseXmlStrict('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><definitions/>'),
    /Forbidden XXE/i,
  );

  // 2. Boolean ordering (< true, > false) yields trivalent null (never true, even under not())
  assert.equal(evalFeelUnaryTest('< true', false), null);
  assert.equal(matchesFeelUnaryTest('< true', false), false);
  assert.equal(evalFeelUnaryTest('not(< true)', false), null);
  assert.equal(matchesFeelUnaryTest('not(< true)', false), false);
  assert.equal(evalFeelUnaryTest('> false', true), null);

  // 3. Non-standard != operator and unsupported FEEL literals throw explicit errors (no silent fallback)
  assert.throws(() => evalFeelUnaryTest('!= 5', 3), /Unsupported FEEL literal/i);
  assert.throws(() => parseFeelLiteral('a + b'), /Unsupported FEEL literal/i);
  assert.throws(() => parseFeelLiteral('unquoted_ident'), /Unsupported FEEL literal/i);

  // 4. DRD composition with requiredDecision + single-output scalar return (OMG DMN 1.5 §8.3.2)
  const drdXml = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="Defs_DRD">
    <decision id="Dec_CostGate" name="cost_status">
      <variable id="V_Cost" name="cost_status" typeRef="string"/>
      <decisionTable id="DT_Cost" hitPolicy="UNIQUE">
        <input id="IC1"><inputExpression typeRef="number"><text>monthly_eur</text></inputExpression></input>
        <output id="OC1" name="status" typeRef="string"><defaultOutputEntry><text>"OVER_BUDGET"</text></defaultOutputEntry></output>
        <rule id="RC1"><inputEntry><text>&lt;= 0</text></inputEntry><outputEntry><text>"ZERO_COST"</text></outputEntry></rule>
        <rule id="RC2"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"OVER_BUDGET"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_FinalGate" name="FinalGate">
      <variable id="V_Final" name="FinalGate" typeRef="string"/>
      <informationRequirement id="IR_Cost"><requiredDecision href="#Dec_CostGate"/></informationRequirement>
      <decisionTable id="DT_Final" hitPolicy="UNIQUE">
        <input id="IF1"><inputExpression typeRef="string"><text>cost_status</text></inputExpression></input>
        <output id="OF1" name="gate" typeRef="string"><defaultOutputEntry><text>"MANUAL_APPROVAL"</text></defaultOutputEntry></output>
        <rule id="RF1"><inputEntry><text>"ZERO_COST"</text></inputEntry><outputEntry><text>"AUTO"</text></outputEntry></rule>
        <rule id="RF2"><inputEntry><text>"OVER_BUDGET"</text></inputEntry><outputEntry><text>"MANUAL_APPROVAL"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_CycleA" name="CycleA">
      <informationRequirement id="IR_CA"><requiredDecision href="#Dec_CycleB"/></informationRequirement>
      <decisionTable id="DT_CA" hitPolicy="FIRST">
        <input id="ICA"><inputExpression typeRef="string"><text>CycleB</text></inputExpression></input>
        <output id="OCA" name="v" typeRef="string"/>
        <rule id="RCA"><inputEntry><text>-</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_CycleB" name="CycleB">
      <informationRequirement id="IR_CB"><requiredDecision href="#Dec_CycleA"/></informationRequirement>
      <decisionTable id="DT_CB" hitPolicy="FIRST">
        <input id="ICB"><inputExpression typeRef="string"><text>CycleA</text></inputExpression></input>
        <output id="OCB" name="v" typeRef="string"/>
        <rule id="RCB"><inputEntry><text>-</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
      </decisionTable>
    </decision>
  </definitions>`;

  const drdModel = parseDmnModel(drdXml);
  assert.equal(evaluateDmnDecision(drdModel, 'Dec_CostGate', { monthly_eur: 0 }).output, 'ZERO_COST');
  assert.equal(evaluateDmnDecision(drdModel, 'Dec_CostGate', { monthly_eur: null }).output, 'OVER_BUDGET');
  assert.equal(evaluateDmnDecision(drdModel, 'Dec_FinalGate', { monthly_eur: 0 }).output, 'AUTO');
  assert.equal(evaluateDmnDecision(drdModel, 'Dec_FinalGate', { monthly_eur: 25 }).output, 'MANUAL_APPROVAL');
  assert.throws(() => evaluateDmnDecision(drdModel, 'Dec_CycleA', {}), /DMN_DRD_CYCLE/);

  // 5. Multi-output COLLECT aggregation, PRIORITY without outputValues, and unsupported inputExpression all fail closed
  const multiCollect = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_MC"><decisionTable id="T_MC" hitPolicy="COLLECT" aggregation="SUM">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="a" typeRef="number"/><output id="O2" name="b" typeRef="number"/>
        <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>1</text></outputEntry><outputEntry><text>2</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.throws(() => evaluateDmnTable(multiCollect, { x: 5 }), /DMN_COLLECT_MULTI_OUTPUT/);

  const prioNoOv = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_PN"><decisionTable id="T_PN" hitPolicy="PRIORITY">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="tier" typeRef="string"/>
        <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.throws(() => evaluateDmnTable(prioNoOv, { x: 1 }), /DMN_PRIORITY_MISSING_OUTPUT_VALUES/);

  const badInputExpr = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_BI"><decisionTable id="T_BI" hitPolicy="FIRST">
        <input id="I1"><inputExpression typeRef="number"><text>count(items) + 1</text></inputExpression></input>
        <output id="O1" name="ok" typeRef="boolean"/>
        <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>true</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.throws(() => evaluateDmnTable(badInputExpr, { items: [1] }), /Unsupported FEEL inputExpression/i);
});

test('RCM-01/02/03: processJiraWebhook enforces HMAC, SoD, DMN-01 and idempotent replay', () => {
  const store = createMockTicketStore();
  const payload = {
    change_id: 'CHG-2026-3001',
    requester_id: 'dev.nora',
    approver_id: 'cab.elena',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Update cache TTL parameter on tier-2 service',
  };
  const rawBody = JSON.stringify(payload);
  const nowMs = 1_770_000_000_000;
  const tsSec = String(Math.floor(nowMs / 1000));
  const sig = computeHmacSignature(rawBody, TEST_SECRET, tsSec);

  // Missing timestamp fails closed by default (requireTimestamp = true) -> 401
  const noTs = processJiraWebhook({ rawBody, signatureHeader: computeHmacSignature(rawBody, TEST_SECRET), secret: TEST_SECRET, ticketStore: store });
  assert.equal(noTs.status, 401);

  // Bad signature -> 401
  const unauth = processJiraWebhook({ rawBody, signatureHeader: 'sha256=00', secret: TEST_SECRET, ticketStore: store, timestampHeader: tsSec, nowMs });
  assert.equal(unauth.status, 401);

  // First valid call -> 201 CREATED
  const first = processJiraWebhook({ rawBody, signatureHeader: sig, secret: TEST_SECRET, ticketStore: store, timestampHeader: tsSec, nowMs });
  assert.equal(first.status, 201);
  assert.equal(first.duplicate, false);
  assert.equal(first.decision.dmn_rule, 'DMN-01 R8');
  assert.equal(first.ticket.status, 'AUTO_APPROVED');

  // Exact replay of same (sig, tsSec) is blocked by default fail-closed replayCache -> 401
  const exactReplay = processJiraWebhook({ rawBody, signatureHeader: sig, secret: TEST_SECRET, ticketStore: store, timestampHeader: tsSec, nowMs });
  assert.equal(exactReplay.status, 401);

  // Legitimate retry of same change_id with fresh timestamp -> 200 IDEMPOTENT_REPLAY without creating duplicate ticket
  const tsSec2 = String(Number(tsSec) + 1);
  const sig2 = computeHmacSignature(rawBody, TEST_SECRET, tsSec2);
  const replay = processJiraWebhook({ rawBody, signatureHeader: sig2, secret: TEST_SECRET, ticketStore: store, timestampHeader: tsSec2, nowMs: nowMs + 1000 });
  assert.equal(replay.status, 200);
  assert.equal(replay.duplicate, true);
  assert.equal(replay.ticket.jira_key, first.ticket.jira_key);
  assert.equal(store.size(), 1);
});

test('RCM-06: event-log-miner derives CHG-01 transitions from BPMN XML graph and catches approval/rejection bypasses', () => {
  const chgXml = fs.readFileSync(path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const graph = extractBpmnTransitionGraph(chgXml);

  assert.ok(graph.startMilestones.has('REQUEST_SUBMITTED'));
  assert.ok(graph.endMilestones.has('CLOSED'));
  assert.ok(graph.transitions.get('REQUEST_SUBMITTED').has('RISK_EVALUATED'));
  assert.equal(graph.transitions.get('REQUEST_SUBMITTED').has('CHANGE_DEPLOYED'), false, 'Bypassing approval must not be valid in BPMN graph');
  assert.equal(graph.transitions.get('APPROVAL_REJECTED').has('CHANGE_DEPLOYED'), false, 'Rejected change must never transition to CHANGE_DEPLOYED');

  // Conformant traces derived from CHG-01 BPMN
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_GRANTED', 'CHANGE_DEPLOYED', 'CLOSED'], graph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_GRANTED', 'CHANGE_DEPLOYED', 'COMPENSATED_AND_ESCALATED', 'CLOSED'], graph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_REJECTED', 'CLOSED'], graph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'APPROVAL_REJECTED', 'CLOSED'], graph).conformant, true); // HMAC/SoD rejection path
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CLOSED'], graph).conformant, true); // 24h SLA timeout path

  // Non-conformant traces (including rejected-then-deployed bypass!)
  const rejectedThenDeployed = checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'APPROVAL_REJECTED', 'CHANGE_DEPLOYED', 'CLOSED'], graph);
  assert.equal(rejectedThenDeployed.conformant, false);
  assert.ok(rejectedThenDeployed.violations.includes('illegal_transition:APPROVAL_REJECTED->CHANGE_DEPLOYED'));

  const bypass = checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CHANGE_DEPLOYED', 'CLOSED'], graph);
  assert.equal(bypass.conformant, false);
  assert.ok(bypass.violations.includes('illegal_transition:REQUEST_SUBMITTED->CHANGE_DEPLOYED'));

  const badStart = checkTraceConformanceAgainstBpmn(['RISK_EVALUATED', 'CLOSED'], graph);
  assert.equal(badStart.conformant, false);
  assert.ok(badStart.violations.includes('invalid_start:RISK_EVALUATED'));

  const incomplete = checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED'], graph);
  assert.equal(incomplete.conformant, false);
  assert.ok(incomplete.violations.includes('invalid_end:RISK_EVALUATED'));

  // Full 320-case deterministic sample-event-log.json verification
  const samplePath = path.join(REPO_ROOT, 'automation', 'sample-event-log.json');
  const sampleDataset = JSON.parse(fs.readFileSync(samplePath, 'utf8'));
  const { events } = sampleDataset;

  const full = mineEventLog(events);
  assert.equal(full.status, 'FINDINGS_DETECTED');
  assert.equal(full.conformance_source, 'bpmn_graph');
  assert.equal(full.cases_count, 320);
  assert.equal(full.variants_count, 12);
  assert.equal(full.conformance.by_process['CHG-01'].total_cases, 220);
  assert.equal(full.conformance.by_process['INC-01'].total_cases, 100);
  assert.equal(full.chg01_conformance_pct, 94.09);
  assert.equal(full.chg01_non_conformant_cases.length, 13);
  assert.equal(full.conformance.by_process['INC-01'].conformance_pct, 96);
  assert.equal(full.sla_breaches.total_breaches, 59);
  assert.equal(full.sla_breaches.by_process['CHG-01'].breached_cases, 29);
  assert.equal(full.sla_breaches.by_process['INC-01'].breached_cases, 30);
  assert.equal(full.dfg.edges.length, 22);
  assert.equal(full.dfg.top_bottlenecks.length, 5);
  assert.equal(full.chg_inc_correlation.linked_incidents_count, 23);
  assert.equal(full.chg_inc_correlation.orphan_links.length, 0);

  // Statistical SKIP guard with explicit NULLs when cases < minCases
  const tinyEvents = events.filter((e) => e.case_id === 'INC-2026-0001' || e.case_id === 'INC-2026-0002');
  const incSkip = mineEventLog(tinyEvents, { processId: 'INC-01', minCases: 5 });
  assert.equal(incSkip.status, 'SKIP');
  assert.equal(incSkip.reason, 'insufficient_sample_size');
  assert.equal(incSkip.cases_count, 2);
  assert.equal(incSkip.chg01_conformance_pct, null);
  assert.equal(incSkip.chg01_first_pass_pct, null);
  assert.equal(incSkip.cycle_time_minutes.p50, null);
  assert.equal(incSkip.cycle_time_minutes.p90, null);
  assert.equal(incSkip.conformance.overall.avg_fitness, null);

  // INC-01 only log with 4 non-conformant missing-PIR cases yields FINDINGS_DETECTED with explicit NULL for CHG-01 metrics
  const incPass = mineEventLog(events, { processId: 'INC-01', minCases: 5 });
  assert.equal(incPass.status, 'FINDINGS_DETECTED');
  assert.equal(incPass.cases_count, 100);
  assert.equal(incPass.chg01_conformance_pct, null);
  assert.equal(incPass.chg01_first_pass_pct, null);
  assert.equal(incPass.conformance.by_process['INC-01'].total_cases, 100);
});

test('Process Mining generator: deterministic synthetic log reproduces 320 cases bit-for-bit without Math.random()', () => {
  const genSrc = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'generate-synthetic-log.mjs'), 'utf8');
  assert.doesNotMatch(genSrc, /Math\.random\s*\(/, 'Generator must not use Math.random()');

  const run1 = generateSyntheticLog({ seed: DEFAULT_SEED, chgCount: DEFAULT_CHG_COUNT, incCount: DEFAULT_INC_COUNT });
  const run2 = generateSyntheticLog({ seed: DEFAULT_SEED, chgCount: DEFAULT_CHG_COUNT, incCount: DEFAULT_INC_COUNT });
  assert.equal(JSON.stringify(run1), JSON.stringify(run2), 'Generator output must be bit-for-bit deterministic');

  const onDisk = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), 'utf8');
  assert.equal(onDisk, `${JSON.stringify(run1, null, 2)}\n`, 'Committed sample-event-log.json must match generator output');

  const chgCases = new Set(run1.events.filter((e) => e.process_id === 'CHG-01').map((e) => e.case_id));
  const incCases = new Set(run1.events.filter((e) => e.process_id === 'INC-01').map((e) => e.case_id));
  assert.equal(chgCases.size, 220);
  assert.equal(incCases.size, 100);
});

test('Process Mining metrics: exact Waiting vs Service vs Lead Time, DFG bottlenecks, SLA thresholds (24h; 15m/2h/1BD), INC-01 conformance, and CHG<->INC correlation', () => {
  // Hand-crafted fixture with exact known millisecond timings:
  // Case 1 (CHG-01): conformant, exact 24h lead time (NOT breached)
  //   REQUEST_SUBMITTED: 00:00 -> 00:10 (service=10m, wait=0)
  //   RISK_EVALUATED:    00:20 -> 00:25 (service=5m, wait=10m)
  //   APPROVAL_GRANTED:  23:25 -> 23:40 (service=15m, wait=23h=1380m)
  //   CHANGE_DEPLOYED:   23:45 -> 23:55 (service=10m, wait=5m)
  //   CLOSED:            23:55 -> 24:00 (service=5m, wait=0)
  //   Total: service=45m (2,700,000ms), wait=1395m (83,700,000ms), lead=24h (86,400,000ms)
  const t0 = Date.parse('2026-11-01T00:00:00.000Z');
  const min = (m) => new Date(t0 + m * 60_000).toISOString();

  const fixture = [
    // CHG-EXACT-24H (not breached: exactly 86,400,000ms)
    { case_id: 'CHG-EXACT-24H', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: min(0), complete_ts: min(10), resource: 'eng-1', outcome: 'ok' },
    { case_id: 'CHG-EXACT-24H', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: min(20), complete_ts: min(25), resource: 'dmn', outcome: 'HIGH' },
    { case_id: 'CHG-EXACT-24H', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: min(1405), complete_ts: min(1420), resource: 'cab-1', outcome: 'APPROVED' },
    { case_id: 'CHG-EXACT-24H', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: min(1425), complete_ts: min(1435), resource: 'pipe', outcome: 'ok' },
    { case_id: 'CHG-EXACT-24H', process_id: 'CHG-01', activity: 'CLOSED', start_ts: min(1435), complete_ts: min(1440), resource: 'auto', outcome: 'success' },

    // CHG-BREACH-24H (breached: 24h + 1ms, rolled back)
    { case_id: 'CHG-BREACH-24H', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: min(0), complete_ts: min(5), resource: 'eng-2', outcome: 'ok' },
    { case_id: 'CHG-BREACH-24H', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: min(5), complete_ts: min(10), resource: 'dmn', outcome: 'HIGH' },
    { case_id: 'CHG-BREACH-24H', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: min(1410), complete_ts: min(1420), resource: 'cab-2', outcome: 'APPROVED' },
    { case_id: 'CHG-BREACH-24H', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: min(1420), complete_ts: min(1430), resource: 'pipe', outcome: 'error' },
    { case_id: 'CHG-BREACH-24H', process_id: 'CHG-01', activity: 'COMPENSATED_AND_ESCALATED', start_ts: min(1430), complete_ts: min(1435), resource: 'sre-1', outcome: 'rolled_back' },
    { case_id: 'CHG-BREACH-24H', process_id: 'CHG-01', activity: 'CLOSED', start_ts: min(1435), complete_ts: new Date(t0 + SLA_THRESHOLDS_MS['CHG-01'] + 1).toISOString(), resource: 'sre-1', outcome: 'rolled_back' },

    // INC-EXACT-15M (conformant SEV-1, response/containment exactly 15m -> NOT breached, linked to CHG-BREACH-24H)
    { case_id: 'INC-EXACT-15M', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: min(1432), complete_ts: min(1433), resource: 'alert', linked_change_id: 'CHG-BREACH-24H' },
    { case_id: 'INC-EXACT-15M', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: min(1434), complete_ts: min(1435), resource: 'dmn', dmn_rule: 'DMN-02 R1', outcome: 'SEV-1' },
    { case_id: 'INC-EXACT-15M', process_id: 'INC-01', activity: 'CONTAINED', start_ts: min(1437), complete_ts: min(1447), resource: 'sec-1' },
    { case_id: 'INC-EXACT-15M', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: min(1500), complete_ts: min(1520), resource: 'sec-1' },
    { case_id: 'INC-EXACT-15M', process_id: 'INC-01', activity: 'CLOSED', start_ts: min(1520), complete_ts: min(1525), resource: 'sec-1' },

    // INC-BREACH-16M (non-conformant: skips PIR_PUBLISHED; SEV-1 response/containment = 16m -> breached; orphan linked_change_id)
    { case_id: 'INC-BREACH-16M', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: min(100), complete_ts: min(101), resource: 'alert', linked_change_id: 'CHG-ORPHAN-9999' },
    { case_id: 'INC-BREACH-16M', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: min(102), complete_ts: min(104), resource: 'dmn', dmn_rule: 'DMN-02 R1', outcome: 'SEV-1' },
    { case_id: 'INC-BREACH-16M', process_id: 'INC-01', activity: 'CONTAINED', start_ts: min(108), complete_ts: min(116), resource: 'sec-1' },
    { case_id: 'INC-BREACH-16M', process_id: 'INC-01', activity: 'CLOSED', start_ts: min(117), complete_ts: min(120), resource: 'sec-1' },
  ];

  const report = mineEventLog(fixture, { minCases: 1 });
  assert.equal(report.status, 'FINDINGS_DETECTED');

  // Exact Waiting vs Service vs Lead Time for CHG-EXACT-24H
  const chgExact = report.case_metrics.find((c) => c.case_id === 'CHG-EXACT-24H');
  assert.equal(chgExact.service_time_ms, 45 * 60_000);
  assert.equal(chgExact.waiting_time_ms, 1395 * 60_000);
  assert.equal(chgExact.lead_time_ms, 1440 * 60_000);
  assert.equal(chgExact.sla_breached, false);
  assert.equal(chgExact.conformant, true);
  assert.equal(chgExact.fitness, 1);

  // Exact SLA breaches: only CHG-BREACH-24H and INC-BREACH-16M
  assert.equal(report.sla_breaches.total_breaches, 2);
  const breachedIds = new Set(report.sla_breaches.breached_cases.map((b) => b.case_id));
  assert.deepEqual(breachedIds, new Set(['CHG-BREACH-24H', 'INC-BREACH-16M']));

  // DFG top bottleneck must be RISK_EVALUATED -> APPROVAL_GRANTED (~23h avg wait)
  assert.equal(report.dfg.top_bottlenecks[0].from, 'RISK_EVALUATED');
  assert.equal(report.dfg.top_bottlenecks[0].to, 'APPROVAL_GRANTED');
  assert.equal(report.dfg.top_bottlenecks[0].frequency, 2);
  assert.equal(report.dfg.top_bottlenecks[0].avg_wait_ms, ((1380 + 1400) / 2) * 60_000);

  // INC-01 conformance: INC-EXACT-15M conforms, INC-BREACH-16M fails with illegal_transition + missing PIR
  assert.equal(report.conformance.by_process['INC-01'].conformant_cases, 1);
  assert.equal(report.conformance.by_process['INC-01'].conformance_pct, 50);
  const incViol = report.conformance.non_conformant_cases.find((n) => n.case_id === 'INC-BREACH-16M');
  assert.ok(incViol.violations.includes('illegal_transition:CONTAINED->CLOSED'));
  assert.ok(incViol.violations.includes('missing_mandatory_milestone:PIR_PUBLISHED_before_CLOSED'));

  // CHG <-> INC correlation: time_to_incident_ms measured from CHANGE_DEPLOYED (1430m -> 1432m = 2m = 120_000ms)
  assert.equal(report.chg_inc_correlation.linked_incidents_count, 2);
  assert.equal(report.chg_inc_correlation.distinct_changes_causing_incidents, 1);
  assert.equal(report.chg_inc_correlation.change_failure_correlation_pct, 50);
  assert.equal(report.chg_inc_correlation.orphan_links.length, 1);
  assert.equal(report.chg_inc_correlation.orphan_links[0].linked_change_id, 'CHG-ORPHAN-9999');
  const linkedPair = report.chg_inc_correlation.pairs.find((p) => p.incident_case_id === 'INC-EXACT-15M');
  assert.equal(linkedPair.time_to_incident_ms, 2 * 60_000);

  // Fail-closed on inverted or invalid timestamps
  assert.throws(
    () =>
      mineEventLog(
        [
          {
            case_id: 'CHG-BAD-TS',
            process_id: 'CHG-01',
            activity: 'REQUEST_SUBMITTED',
            start_ts: '2026-11-01T10:00:00.000Z',
            complete_ts: '2026-11-01T09:59:59.000Z',
            resource: 'eng',
          },
        ],
        { minCases: 1 },
      ),
    /Inverted timestamp/i,
  );
  assert.throws(
    () =>
      mineEventLog(
        [
          {
            case_id: 'CHG-BAD-STR',
            process_id: 'CHG-01',
            activity: 'REQUEST_SUBMITTED',
            start_ts: 'not-a-date',
            complete_ts: '2026-11-01T10:00:00.000Z',
            resource: 'eng',
          },
        ],
        { minCases: 1 },
      ),
    /Unparseable dual timestamp/i,
  );
});

test('Process Mining INC-01: BPMN transition graph derived directly from XML allows valid paths and blocks bypasses', () => {
  const incGraph = loadBpmnTransitionGraph(
    path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'),
    INC01_MILESTONE_NODE_MAP,
  );
  assert.ok(incGraph.startMilestones.has('ALERT_RECEIVED'));
  assert.ok(incGraph.endMilestones.has('CLOSED'));
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'CONTAINED', 'PIR_PUBLISHED', 'CLOSED'], incGraph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'REMEDIATED', 'PIR_PUBLISHED', 'CLOSED'], incGraph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'REMEDIATED', 'CONTAINED', 'PIR_PUBLISHED', 'CLOSED'], incGraph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'MINOR_LOGGED', 'CLOSED'], incGraph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'CONTAINED', 'CLOSED'], incGraph).conformant, false);
  assert.equal(checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'CONTAINED', 'CLOSED'], incGraph).conformant, false);
});

test('SVG renderer: deterministic 0-deps output matches committed docs/diagrams/*.svg with Okabe-Ito palette and anti-XXE guard', () => {
  const models = [
    { src: path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), svg: 'CHG-01-change-approval-collaboration.svg' },
    { src: path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'), svg: 'INC-01-incident-triage-escalation.svg' },
    { src: path.join(DMN_DIR, 'DMN-01-change-risk-matrix.dmn'), svg: 'DMN-01-change-risk-matrix.svg' },
    { src: path.join(DMN_DIR, 'DMN-02-incident-severity-routing.dmn'), svg: 'DMN-02-incident-severity-routing.svg' },
  ];

  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  for (const m of models) {
    const rendered = renderModelFileToSvg(m.src);
    const svgPath = path.join(REPO_ROOT, 'docs', 'diagrams', m.svg);
    const committed = fs.readFileSync(svgPath, 'utf8');
    assert.equal(rendered, committed, `SVG ${m.svg} must match deterministic re-render byte-for-byte`);
    assert.match(rendered, /^<\?xml version="1\.0" encoding="UTF-8"\?>\n<!-- SPDX-License-Identifier: MIT -->\n<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
    assert.match(rendered, /<\/svg>\n$/);
    assert.ok(rendered.includes(OKABE_ITO.blue), `SVG ${m.svg} should use Okabe-Ito blue palette`);
    assert.ok(readme.includes(`docs/diagrams/${m.svg}`), `README.md must embed docs/diagrams/${m.svg}`);
  }

  // Anti-XXE guard on SVG renderers
  assert.throws(() => renderBpmnToSvg('<!DOCTYPE x><definitions/>'), /Forbidden XXE/i);
  assert.throws(() => renderDmnToSvg('<!ENTITY x "y"><definitions/>'), /Forbidden XXE/i);

  // Anti-symlink guard on SVG file loader
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-svg-symlink-'));
  try {
    const linkPath = path.join(tmpDir, 'link.bpmn');
    fs.symlinkSync(path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), linkPath);
    assert.throws(() => renderModelFileToSvg(linkPath), /Symlink rejected/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('IPE-01 & RCM-02: event-log.schema.json, SHA-256 manifest verification, and mandatory approver_id', () => {
  // 1. event-log.schema.json exists, is valid Draft 2020-12 JSON Schema, and matches sample-event-log.json
  const schemaPath = path.join(REPO_ROOT, 'automation', 'schemas', 'event-log.schema.json');
  const eventLogSchema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
  assert.equal(eventLogSchema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.ok(eventLogSchema.required.includes('events'));

  const sampleRaw = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), 'utf8');
  const sampleDataset = JSON.parse(sampleRaw);
  const valOk = validateEventLogDataset(sampleDataset);
  assert.equal(valOk.valid, true, JSON.stringify(valOk.errors));

  // Negative schema test: unexpected field & mismatched cases_summary
  const badDataset = { ...sampleDataset, extra_rogue: true };
  const badDsRes = validateEventLogDataset(badDataset);
  assert.equal(badDsRes.valid, false);
  assert.ok(badDsRes.errors.includes('unexpected top-level property: extra_rogue'));
  const badCounts = { ...sampleDataset, cases_summary: { total: 1, 'CHG-01': 1, 'INC-01': 0 } };
  const badCountsRes = validateEventLogDataset(badCounts);
  assert.equal(badCountsRes.valid, false);
  assert.ok(badCountsRes.errors.includes('cases_summary.total (1) != actual distinct cases (320)'));

  // SHA-256 manifest & fail-closed tamper detection
  const manifest = buildEventLogManifest(sampleDataset, 'sample-event-log.json');
  assert.match(manifest.sha256, /^[0-9a-f]{64}$/);
  assert.equal(manifest.sha256, computeEventLogSha256(sampleRaw));
  assert.equal(verifyEventLogIntegrity(sampleRaw, manifest.sha256).valid, true);
  const tamperedSha = verifyEventLogIntegrity(`${sampleRaw} `, manifest.sha256);
  assert.equal(tamperedSha.valid, false);
  assert.equal(tamperedSha.reason, 'sha256_mismatch');
  const invalidSha = verifyEventLogIntegrity(sampleRaw, 'not-a-sha256');
  assert.equal(invalidSha.valid, false);
  assert.equal(invalidSha.reason, 'invalid_expected_sha256');

  // 2. RCM-02 SoD: approver_id is now mandatory in schema and webhook-handler (no bypass by omission)
  const chgSchema = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'automation', 'schemas', 'change-request.schema.json'), 'utf8'),
  );
  assert.ok(chgSchema.required.includes('approver_id'), 'change-request.schema.json must require approver_id');

  const missingApprover = {
    change_id: 'CHG-2026-9099',
    requester_id: 'alice.eng',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Attempt to bypass SoD by omitting approver_id',
  };
  const valMissing = validateChangeRequest(missingApprover);
  assert.equal(valMissing.valid, false);
  assert.equal(valMissing.status, 400);
  assert.equal(valMissing.code, 'SCHEMA_VALIDATION_FAILED');

  const rawMissing = JSON.stringify(missingApprover);
  const nowMs = 1_770_000_000_000;
  const tsSec = String(Math.floor(nowMs / 1000));
  const sigMissing = computeHmacSignature(rawMissing, TEST_SECRET, tsSec);
  const whMissing = processJiraWebhook({ rawBody: rawMissing, signatureHeader: sigMissing, secret: TEST_SECRET, timestampHeader: tsSec, nowMs });
  assert.equal(whMissing.status, 400);
  assert.equal(whMissing.code, 'SCHEMA_VALIDATION_FAILED');
});

test('Process Mining severity-based INC-01 SLA, concurrent flow_efficiency <= 100%, and RCM-05 PIR conformance', () => {
  const t0 = Date.parse('2026-12-01T00:00:00.000Z');
  const min = (m) => new Date(t0 + m * 60_000).toISOString();

  // 1. Severity-based INC-01 SLA (SEV-1: 15m, SEV-2: 2h, SEV-3: 1BD=8h)
  assert.equal(INC01_SLA_BY_SEVERITY_MS['SEV-1'], 15 * 60_000);
  assert.equal(INC01_SLA_BY_SEVERITY_MS['SEV-2'], 120 * 60_000);
  assert.equal(INC01_SLA_BY_SEVERITY_MS['SEV-3'], 480 * 60_000);

  const sevFixture = [
    // SEV-1 resolved in 25m -> BREACHED (> 15m)
    { case_id: 'INC-SEV1-25M', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: min(0), complete_ts: min(1), resource: 'alert', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-SEV1-25M', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: min(2), complete_ts: min(3), resource: 'dmn', dmn_rule: 'DMN-02 R1', outcome: 'SEV-1' },
    { case_id: 'INC-SEV1-25M', process_id: 'INC-01', activity: 'CONTAINED', start_ts: min(5), complete_ts: min(25), resource: 'sec', dmn_rule: null, outcome: 'contained' },
    { case_id: 'INC-SEV1-25M', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: min(30), complete_ts: min(40), resource: 'sec', dmn_rule: null, outcome: 'pir_published' },
    { case_id: 'INC-SEV1-25M', process_id: 'INC-01', activity: 'CLOSED', start_ts: min(41), complete_ts: min(42), resource: 'sec', dmn_rule: null, outcome: 'success' },

    // SEV-2 resolved in 45m -> NOT breached (<= 2h)
    { case_id: 'INC-SEV2-45M', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: min(0), complete_ts: min(1), resource: 'alert', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-SEV2-45M', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: min(2), complete_ts: min(3), resource: 'dmn', dmn_rule: 'DMN-02 R2', outcome: 'SEV-2' },
    { case_id: 'INC-SEV2-45M', process_id: 'INC-01', activity: 'REMEDIATED', start_ts: min(10), complete_ts: min(45), resource: 'sre', dmn_rule: null, outcome: 'remediated' },
    { case_id: 'INC-SEV2-45M', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: min(50), complete_ts: min(60), resource: 'sre', dmn_rule: null, outcome: 'pir_published' },
    { case_id: 'INC-SEV2-45M', process_id: 'INC-01', activity: 'CLOSED', start_ts: min(61), complete_ts: min(62), resource: 'sre', dmn_rule: null, outcome: 'success' },

    // SEV-3 logged in 3h (180m) -> NOT breached (<= 8h)
    { case_id: 'INC-SEV3-3H', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: min(0), complete_ts: min(1), resource: 'alert', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-SEV3-3H', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: min(2), complete_ts: min(3), resource: 'dmn', dmn_rule: 'DMN-02 R4', outcome: 'SEV-3' },
    { case_id: 'INC-SEV3-3H', process_id: 'INC-01', activity: 'MINOR_LOGGED', start_ts: min(170), complete_ts: min(180), resource: 'sre', dmn_rule: null, outcome: 'logged' },
    { case_id: 'INC-SEV3-3H', process_id: 'INC-01', activity: 'CLOSED', start_ts: min(181), complete_ts: min(182), resource: 'sre', dmn_rule: null, outcome: 'success' },

    // Concurrent overlapping activities in a 10m window -> flow_efficiency_pct must NEVER exceed 100%
    { case_id: 'CHG-CONC-01', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: min(0), complete_ts: min(6), resource: 'eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-CONC-01', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: min(0), complete_ts: min(6), resource: 'dmn', dmn_rule: 'DMN-01 R8', outcome: 'LOW' },
    { case_id: 'CHG-CONC-01', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: min(2), complete_ts: min(8), resource: 'auto', dmn_rule: null, outcome: 'AUTO_STANDARD' },
    { case_id: 'CHG-CONC-01', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: min(4), complete_ts: min(10), resource: 'pipe', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-CONC-01', process_id: 'CHG-01', activity: 'CLOSED', start_ts: min(4), complete_ts: min(10), resource: 'auto', dmn_rule: null, outcome: 'success' },
  ];

  const rep = mineEventLog(sevFixture, { minCases: 1 });
  assert.equal(rep.case_metrics.find((c) => c.case_id === 'INC-SEV1-25M').sla_breached, true);
  assert.equal(rep.case_metrics.find((c) => c.case_id === 'INC-SEV2-45M').sla_breached, false);
  assert.equal(rep.case_metrics.find((c) => c.case_id === 'INC-SEV3-3H').sla_breached, false);

  const conc = rep.case_metrics.find((c) => c.case_id === 'CHG-CONC-01');
  assert.equal(conc.lead_time_ms, 10 * 60_000);
  assert.equal(conc.active_time_ms, 10 * 60_000);
  assert.equal(conc.flow_efficiency_pct, 100);

  // 2. RCM-05 false-positive closure: Boundary_SlaUpdate_02 path without PIR_PUBLISHED MUST fail conformance
  const incGraph = loadBpmnTransitionGraph(
    path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'),
    INC01_MILESTONE_NODE_MAP,
  );
  const pirBypassViaSla = checkTraceConformanceAgainstBpmn(
    ['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'REMEDIATED', 'SLA_UPDATE_SENT', 'CLOSED'],
    incGraph,
  );
  assert.equal(pirBypassViaSla.conformant, false);
  assert.ok(pirBypassViaSla.violations.includes('missing_mandatory_milestone:PIR_PUBLISHED_before_CLOSED'));
  assert.ok(pirBypassViaSla.violations.includes('illegal_transition:REMEDIATED->CLOSED'));

  // Valid non-interrupting SLA_UPDATE_SENT followed by PIR_PUBLISHED -> CLOSED MUST pass conformance
  const validSlaTrace = checkTraceConformanceAgainstBpmn(
    ['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'REMEDIATED', 'SLA_UPDATE_SENT', 'PIR_PUBLISHED', 'CLOSED'],
    incGraph,
  );
  assert.equal(validSlaTrace.conformant, true);
  assert.equal(validSlaTrace.violations.length, 0);
});

test('DMN 1.5 engine XML hardening, DRD sibling isolation, PRIORITY intervals, defaultOutputEntry, and non-greedy not()', () => {
  // 1. Single-pass entity decoding (no double-unescaping &#x26;lt; -> <)
  const entRoot = parseXmlStrict('<root><text>&#x26;lt;</text></root>');
  assert.equal(entRoot.children[0].text, '&lt;');

  // 2. Invalid numeric codepoint throws controlled Error (not uncaught RangeError)
  assert.throws(
    () => parseXmlStrict('<root><text>&#x99999999;</text></root>'),
    (err) => !(err instanceof RangeError) && /Invalid XML numeric character reference/i.test(err.message),
  );

  // 3. UTF-8 BOM support & DOCTYPE inside comment does not false-positive
  const bomAndComment = parseXmlStrict('\uFEFF<!-- <!DOCTYPE benign> --><definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"/>');
  assert.equal(bomAndComment.localName, 'definitions');

  // 4. MAX_XML_ELEMENTS cap
  const tooMany = `<root>${'<a/>'.repeat(10_005)}</root>`;
  assert.throws(() => parseXmlStrict(tooMany), /XML element count exceeds/i);

  // 5. OMG DMN 1.5 namespace validation rejects foreign namespace
  assert.throws(
    () => parseDmnModel('<evil:definitions xmlns:evil="http://evil.example"><evil:decision id="D1"><evil:decisionTable id="T1"/></evil:decision></evil:definitions>'),
    /Invalid or missing OMG DMN 1\.5 namespace/i,
  );

  // 6. DRD sibling ctx isolation: Top -> {A, B}; A output must NOT leak into B
  const siblingDrd = parseDmnModel(`<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
    <decision id="Dec_A" name="secret_a">
      <variable id="VA" name="secret_a" typeRef="string"/>
      <decisionTable id="DT_A" hitPolicy="FIRST">
        <input id="IA"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="OA" name="v" typeRef="string"/>
        <rule id="RA"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"LEAKED"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_B" name="res_b">
      <variable id="VB" name="res_b" typeRef="string"/>
      <decisionTable id="DT_B" hitPolicy="FIRST">
        <input id="IB"><inputExpression typeRef="string"><text>secret_a</text></inputExpression></input>
        <output id="OB" name="v" typeRef="string"><defaultOutputEntry><text>"ISOLATED"</text></defaultOutputEntry></output>
        <rule id="RB"><inputEntry><text>"LEAKED"</text></inputEntry><outputEntry><text>"CONTAMINATED"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_Top" name="top">
      <informationRequirement id="IR1"><requiredDecision href="#Dec_A"/></informationRequirement>
      <informationRequirement id="IR2"><requiredDecision href="#Dec_B"/></informationRequirement>
      <decisionTable id="DT_Top" hitPolicy="FIRST">
        <input id="IT1"><inputExpression typeRef="string"><text>res_b</text></inputExpression></input>
        <output id="OT" name="v" typeRef="string"/>
        <rule id="RT1"><inputEntry><text>"ISOLATED"</text></inputEntry><outputEntry><text>"PASS"</text></outputEntry></rule>
        <rule id="RT2"><inputEntry><text>"CONTAMINATED"</text></inputEntry><outputEntry><text>"FAIL"</text></outputEntry></rule>
      </decisionTable>
    </decision>
  </definitions>`);
  assert.equal(evaluateDmnDecision(siblingDrd, 'Dec_Top', { x: 1 }).output, 'PASS');

  // 7. compareByPriority with interval/comparator <outputValues>
  const prioInterval = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_PI"><decisionTable id="T_PI" hitPolicy="PRIORITY">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="score" typeRef="number"><outputValues><text>[0..10], &gt; 10</text></outputValues></output>
        <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>25</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>5</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.equal(evaluateDmnTable(prioInterval, { x: 1 }).output, 5);

  // 8. buildDefaultOutput must NOT hijack catch-all rule with matched:true ignoring <defaultOutputEntry>
  const defaultVsCatchAll = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_DC"><decisionTable id="T_DC" hitPolicy="FIRST">
        <input id="I1"><inputExpression typeRef="boolean"><text>flag</text></inputExpression></input>
        <output id="O1" name="res" typeRef="string"><defaultOutputEntry><text>"FAIL_CLOSED"</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry><text>true</text></inputEntry><outputEntry><text>"OK"</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>-</text></inputEntry><outputEntry><text>"CATCH_ALL"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  const invalidRes = evaluateDmnTable(defaultVsCatchAll, { flag: 'not-a-bool' }, { enforceCompleteDomain: true });
  assert.equal(invalidRes.matched, false);
  assert.equal(invalidRes.ruleId, null);
  assert.equal(invalidRes.output, 'FAIL_CLOSED');

  // 9. OMG DMN 1.5 §10.3.1.2 rule 15: top-level not(...) only (nested/list not() rejected); ISO-31-11 intervals inside not(...)
  assert.throws(() => evalFeelUnaryTest('not(1), not(2)', 1), /not\(\.\.\.\) is forbidden/i);
  assert.throws(() => evalFeelUnaryTest('not(not(1))', 1), /not\(\.\.\.\) is forbidden/i);
  assert.equal(evalFeelUnaryTest('not(1, 2)', 1), false);
  assert.equal(evalFeelUnaryTest('not(1, 2)', 3), true);
  assert.equal(evalFeelUnaryTest('not([1..5))', 3), false);
  assert.equal(evalFeelUnaryTest('not([1..5))', 5), true);
  assert.equal(evalFeelUnaryTest('not((1..5])', 1), true);
  assert.equal(evalFeelUnaryTest('not((1..5])', 5), false);
});

test('SVG renderer solid subProcess border, OMG BPMN 2.0.2 iconography, labelBounds.width wrapping, and n8n DMN-01 R1..R8 parity', () => {
  // 1. Regular subProcess has solid border; event subProcess has dashed border; icons & default slash rendered
  const sampleBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI">
    <bpmn:process id="P1">
      <bpmn:startEvent id="SE_Msg" name="Incoming message"><bpmn:messageEventDefinition/></bpmn:startEvent>
      <bpmn:subProcess id="Sub_Regular" name="Regular SubProcess"/>
      <bpmn:subProcess id="Sub_Event" name="Event SubProcess" triggeredByEvent="true"/>
      <bpmn:boundaryEvent id="BE_Timer" attachedToRef="Sub_Regular" cancelActivity="false"><bpmn:timerEventDefinition/></bpmn:boundaryEvent>
      <bpmn:boundaryEvent id="BE_Err" attachedToRef="Sub_Regular"><bpmn:errorEventDefinition/></bpmn:boundaryEvent>
      <bpmn:boundaryEvent id="BE_Esc" attachedToRef="Sub_Regular"><bpmn:escalationEventDefinition/></bpmn:boundaryEvent>
      <bpmn:boundaryEvent id="BE_Comp" attachedToRef="Sub_Regular"><bpmn:compensateEventDefinition/></bpmn:boundaryEvent>
      <bpmn:parallelGateway id="GW_And"/>
      <bpmn:inclusiveGateway id="GW_Or"/>
      <bpmn:exclusiveGateway id="GW_Xor" default="SF_Def"/>
      <bpmn:sequenceFlow id="SF_Def" name="Very long default flow label that must wrap cleanly" sourceRef="GW_Xor" targetRef="Sub_Regular"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="P1">
      <bpmndi:BPMNShape id="Sh_SE" bpmnElement="SE_Msg"><dc:Bounds x="20" y="20" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_SubR" bpmnElement="Sub_Regular"><dc:Bounds x="80" y="20" width="160" height="80"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_SubE" bpmnElement="Sub_Event"><dc:Bounds x="80" y="120" width="160" height="80"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_T" bpmnElement="BE_Timer"><dc:Bounds x="100" y="82" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E" bpmnElement="BE_Err"><dc:Bounds x="140" y="82" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_Esc" bpmnElement="BE_Esc"><dc:Bounds x="180" y="82" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_C" bpmnElement="BE_Comp"><dc:Bounds x="210" y="82" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_And" bpmnElement="GW_And"><dc:Bounds x="280" y="20" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_Or" bpmnElement="GW_Or"><dc:Bounds x="350" y="20" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_Xor" bpmnElement="GW_Xor"><dc:Bounds x="420" y="20" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_Def" bpmnElement="SF_Def">
        <di:waypoint x="420" y="45"/><di:waypoint x="240" y="45"/>
        <bpmndi:BPMNLabel><dc:Bounds x="290" y="25" width="70" height="40"/></bpmndi:BPMNLabel>
      </bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  const svg = renderBpmnToSvg(sampleBpmn);
  const regSubBlock = svg.match(/<g data-element-id="Sub_Regular"[\s\S]*?<\/g>/)?.[0] ?? '';
  const evtSubBlock = svg.match(/<g data-element-id="Sub_Event"[\s\S]*?<\/g>/)?.[0] ?? '';
  assert.doesNotMatch(regSubBlock, /stroke-dasharray/, 'Regular subProcess must use solid border');
  assert.match(evtSubBlock, /stroke-dasharray="6 3"/, 'Event subProcess must use dashed border');
  for (const icon of ['message', 'timer', 'error', 'escalation', 'compensate', 'parallel', 'inclusive', 'exclusive', 'default-flow']) {
    assert.ok(svg.includes(`data-icon="${icon}"`), `SVG must render BPMN 2.0.2 icon '${icon}'`);
  }
  const edgeBlock = svg.match(/<g data-element-id="SF_Def"[\s\S]*?<\/g>/)?.[0] ?? '';
  const tspanCount = (edgeBlock.match(/<tspan\b/g) ?? []).length;
  assert.ok(tspanCount >= 2, 'Narrow labelBounds.width must wrap edge label into multiple <tspan> lines');

  // 2. Execute n8n inactive draft Code node directly to verify Buffer/string rawBody, 401/403/400 status (no throws), and full DMN-01 R1..R8 parity
  const n8nJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'n8n-change-governance.blueprint.json'), 'utf8'));
  const codeNode = n8nJson.nodes.find((n) => n.id === 'node-hmac-sod-dmn');
  const runCodeNode = (inputJson) => {
    const fn = new Function('require', '$env', '$input', codeNode.parameters.jsCode);
    return fn(
      (mod) => {
        if (mod === 'node:crypto') return crypto;
        throw new Error(`Unexpected require: ${mod}`);
      },
      { JIRA_WEBHOOK_SECRET: TEST_SECRET },
      { first: () => ({ json: inputJson }) },
    )[0].json;
  };

  // Missing/bad signature -> 401 without throwing
  const basePayload = {
    change_id: 'CHG-2026-4401',
    requester_id: 'dev.nora',
    approver_id: 'cab.elena',
    change_scope: 'application_code',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Verify full DMN-01 parity in n8n blueprint',
  };
  const rawStr = JSON.stringify(basePayload);
  const rawBuf = Buffer.from(rawStr, 'utf8');
  const tsSec = Math.floor(Date.now() / 1000);
  const validSig = computeHmacSignature(rawBuf, TEST_SECRET, tsSec);

  // Missing x-timestamp or stale x-timestamp or bad signature -> 401 without throwing
  assert.equal(runCodeNode({ rawBody: rawStr, headers: { 'x-signature-256': validSig } })._httpStatus, 401);
  assert.equal(runCodeNode({ rawBody: rawStr, headers: { 'x-timestamp': String(tsSec - 600), 'x-signature-256': computeHmacSignature(rawStr, TEST_SECRET, tsSec - 600) } })._httpStatus, 401);
  assert.equal(runCodeNode({ rawBody: rawStr, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': 'sha256=00' } })._httpStatus, 401);
  assert.equal(runCodeNode({ rawBody: rawBuf, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': validSig } })._httpStatus, 200);
  assert.equal(runCodeNode({ rawBody: rawBuf, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': validSig } }).decision.dmn_rule, 'DMN-01 R6');

  // Oversized body (> 65536 bytes) -> 413 PAYLOAD_TOO_LARGE without throwing (parity with webhook-handler.mjs)
  const hugeRaw = 'x'.repeat(65537);
  const hugeOut = runCodeNode({ rawBody: hugeRaw, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(hugeRaw, TEST_SECRET, tsSec) } });
  assert.equal(hugeOut._httpStatus, 413);
  assert.equal(hugeOut.code, 'PAYLOAD_TOO_LARGE');

  // CAB_DUAL_APPROVAL without secondary_approver_id -> status: PENDING_DUAL_APPROVAL (parity with webhook-handler.mjs)
  const pendingDualRaw = JSON.stringify({ ...basePayload, change_scope: 'iam_security_policy', touches_regulated_data: true, service_tier: 'tier-1' });
  const pendingDualOut = runCodeNode({ rawBody: pendingDualRaw, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(pendingDualRaw, TEST_SECRET, tsSec) } });
  assert.equal(pendingDualOut._httpStatus, 200);
  assert.equal(pendingDualOut.status, 'PENDING_DUAL_APPROVAL');
  assert.equal(pendingDualOut.decision.approval_gate, 'CAB_DUAL_APPROVAL');
  assert.ok(n8nJson.nodes.some((n) => n.id === 'node-respond-413' && n.parameters?.options?.responseCode === 413));

  // Self-approval -> 403 without throwing
  const sodRaw = JSON.stringify({ ...basePayload, approver_id: basePayload.requester_id });
  assert.equal(runCodeNode({ rawBody: sodRaw, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(sodRaw, TEST_SECRET, tsSec) } })._httpStatus, 403);

  // Dual Approval (secondary_approver_id): valid -> 200, duplicate -> 403 SOD_VIOLATION
  const dualOkRaw = JSON.stringify({ ...basePayload, change_scope: 'database_schema', touches_regulated_data: true, service_tier: 'tier-1', secondary_approver_id: 'sec.carol' });
  const dualOkOut = runCodeNode({ rawBody: dualOkRaw, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(dualOkRaw, TEST_SECRET, tsSec) } });
  assert.equal(dualOkOut._httpStatus, 200);
  assert.equal(dualOkOut.decision.approval_gate, 'CAB_DUAL_APPROVAL');
  const dualDupRaw = JSON.stringify({ ...basePayload, secondary_approver_id: basePayload.approver_id });
  assert.equal(runCodeNode({ rawBody: dualDupRaw, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(dualDupRaw, TEST_SECRET, tsSec) } })._httpStatus, 403);

  // Jira node includes governance audit fields and omits internal X-Webhook-Secret-Check header
  const jiraNode = n8nJson.nodes.find((n) => n.id === 'node-jira-ticket');
  assert.doesNotMatch(JSON.stringify(jiraNode), /X-Webhook-Secret-Check/);
  assert.match(jiraNode.parameters.jsonBody, /change_id/);
  assert.match(jiraNode.parameters.jsonBody, /requester_id/);
  assert.match(jiraNode.parameters.jsonBody, /dmn_rule/);

  // Full 72-state DMN-01 R1..R8 parity with canonical XML evaluator
  for (const scope of ALLOWED_CHANGE_SCOPES) {
    for (const reg of [true, false]) {
      for (const rb of [true, false]) {
        for (const tier of ALLOWED_SERVICE_TIERS) {
          const p = { ...basePayload, change_scope: scope, touches_regulated_data: reg, has_automated_rollback: rb, service_tier: tier };
          const r = JSON.stringify(p);
          const out = runCodeNode({ rawBody: r, headers: { 'x-timestamp': String(tsSec), 'x-signature-256': computeHmacSignature(r, TEST_SECRET, tsSec) } });
          assert.equal(out._httpStatus, 200);
          assert.deepEqual(out.decision, evaluateChangeRisk(p), `n8n DMN-01 parity mismatch for ${JSON.stringify(p)}`);
        }
      }
    }
  }
});

test('DMN arity/§8.3.2/not(), validator != & DI overlap, SVG msg-start/unescape, and IPE-01 manifest', () => {
  // 1. DMN evaluator: reject empty not() / not(-)
  assert.throws(() => evalFeelUnaryTest('not()', 1), /Invalid FEEL not\(\)/i);
  assert.throws(() => evalFeelUnaryTest('not(-)', 1), /Invalid FEEL not\(\)/i);

  // 2. DMN evaluator: fail-closed on rule arity mismatch (no ?? '-' wildcard)
  const badArityTable = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_Arity"><decisionTable id="T_Arity" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="number"><text>a</text></inputExpression></input>
        <input id="I2"><inputExpression typeRef="number"><text>b</text></inputExpression></input>
        <output id="O1" name="res" typeRef="string"/>
        <rule id="R1"><inputEntry><text>1</text></inputEntry><outputEntry><text>"OK"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.throws(() => evaluateDmnTable(badArityTable, { a: 1, b: 99 }), /DMN_RULE_ARITY_MISMATCH/);

  // 3. DMN 1.5 §8.3.2: multi-output table with no match and zero defaultOutputEntry returns null
  const noDefMulti = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_ND"><decisionTable id="T_ND" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="a" typeRef="string"/>
        <output id="O2" name="b" typeRef="string"/>
        <rule id="R1"><inputEntry><text>1</text></inputEntry><outputEntry><text>"A"</text></outputEntry><outputEntry><text>"B"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.equal(evaluateDmnTable(noDefMulti, { x: 999 }).output, null);

  // 4. Validator S-FEEL 1.5 parity: reject != and handle escaped backslash at end of string
  assert.equal(isValidFeelUnaryTest('!= 5'), false);
  assert.equal(isValidFeelUnaryTest('"foo\\\\", "bar"'), true);

  // 5. SVG renderer: OMG Table 7.1 messageFlow marker-start hollow circle + no double-unescaping of &amp;lt;
  const chgSvg = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'diagrams', 'CHG-01-change-approval-collaboration.svg'), 'utf8');
  assert.match(chgSvg, /id="msg-start"/);
  assert.match(chgSvg, /marker-start="url\(#msg-start\)"/);
  const escapedSvg = renderBpmnToSvg(`
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
      xmlns:dc="http://www.omg.org/spec/DD/20100524/DC">
      <bpmn:process id="P1" isExecutable="true">
        <bpmn:serviceTask id="T1" name="Check &amp;lt;safe&amp;gt;"/>
      </bpmn:process>
      <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="PL1" bpmnElement="P1">
        <bpmndi:BPMNShape id="S1" bpmnElement="T1"><dc:Bounds x="10" y="10" width="120" height="60"/></bpmndi:BPMNShape>
      </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
    </bpmn:definitions>`);
  assert.match(escapedSvg, /&amp;lt;safe&amp;gt;/);

  // 6. IPE-01 committed manifest matches sample-event-log.json SHA-256
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json'), 'utf8'));
  const rawLog = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), 'utf8');
  assert.equal(verifyEventLogIntegrity(rawLog, manifest.sha256).valid, true);
});

test('Red-Team P0/P1 regressions: DMN C# distinct, validator XOR->AND & not() overlap, n8n _httpStatus hijack, webhook 409/anti-replay, IPE-01 fail-closed & SoD audit', () => {
  // 1. DMN 1.5 §8.2.11 COLLECT COUNT (C#) counts distinct output values, not matched rule count
  const cCountTbl = parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D_CC" name="CC" namespace="urn:test">
      <decision id="Dec_CC" name="CC"><decisionTable id="DT_CC" hitPolicy="COLLECT" aggregation="COUNT">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="tag" typeRef="string"/>
        <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>&gt; 1</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
        <rule id="R3"><inputEntry><text>&gt; 2</text></inputEntry><outputEntry><text>"MED"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.equal(evaluateDmnTable(cCountTbl, { x: 5 }).output, 2);

  // 2. DMN rejects forbidden prototype-polluting output column names (__proto__, constructor, prototype)
  assert.throws(() => parseDmnDecisionTable(`
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D_P" name="P" namespace="urn:test">
      <decision id="Dec_P" name="P"><decisionTable id="DT_P" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="__proto__" typeRef="string"/>
        <output id="O2" name="ok" typeRef="string"/>
        <rule id="R1"><inputEntry><text>1</text></inputEntry><outputEntry><text>"safe"</text></outputEntry><outputEntry><text>"yes"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`), /DMN_FORBIDDEN_OUTPUT_NAME/);

  // 3. Validator catches XOR-split -> AND-join deadlock, default with conditionExpression, and UNIQUE not() overlap
  const deadlockBpmn = `
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
      xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
      xmlns:di="http://www.omg.org/spec/DD/20100524/DI">
      <bpmn:process id="P1" isExecutable="false">
        <bpmn:startEvent id="S1"/>
        <bpmn:exclusiveGateway id="GX" default="SF2"/>
        <bpmn:serviceTask id="T1"/><bpmn:serviceTask id="T2"/>
        <bpmn:parallelGateway id="GA"/>
        <bpmn:endEvent id="E1"/>
        <bpmn:sequenceFlow id="SF0" sourceRef="S1" targetRef="GX"/>
        <bpmn:sequenceFlow id="SF1" sourceRef="GX" targetRef="T1"><bpmn:conditionExpression>x = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
        <bpmn:sequenceFlow id="SF2" sourceRef="GX" targetRef="T2"><bpmn:conditionExpression>x = 2</bpmn:conditionExpression></bpmn:sequenceFlow>
        <bpmn:sequenceFlow id="SF3" sourceRef="T1" targetRef="GA"/>
        <bpmn:sequenceFlow id="SF4" sourceRef="T2" targetRef="GA"/>
        <bpmn:sequenceFlow id="SF5" sourceRef="GA" targetRef="E1"/>
      </bpmn:process>
    </bpmn:definitions>`;
  const dlErrs = validateBpmnXml(deadlockBpmn, 'deadlock.bpmn').map((e) => e.code);
  assert.ok(dlErrs.includes('BPMN_GATEWAY_DEADLOCK_XOR_TO_AND'));
  assert.ok(dlErrs.includes('BPMN_DEFAULT_HAS_CONDITION'));

  const notOverlapDmn = `
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D_NO" name="NO" namespace="urn:test">
      <decision id="Dec_NO" name="NO"><decisionTable id="DT_NO" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="string"><text>tier</text></inputExpression></input>
        <output id="O1" name="out" typeRef="string"><defaultOutputEntry><text>"X"</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry><text>not("tier-1")</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>"tier-2"</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`;
  assert.ok(validateDmnXml(notOverlapDmn, 'overlap.dmn').some((e) => e.code === 'DMN_UNIQUE_RULE_OVERLAP'));
  assert.equal(isValidFeelUnaryTest('not(-)'), false);

  // 4. n8n blueprint blocks _httpStatus hijack via signed payload and preserves $json via node reference
  const bp = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'n8n-change-governance.blueprint.json'), 'utf8'));
  const codeNode = bp.nodes.find((n) => n.id === 'node-hmac-sod-dmn');
  const runCodeNode = (inputJson) => {
    const fn = new Function('require', '$env', '$input', codeNode.parameters.jsCode);
    return fn(
      (mod) => { if (mod === 'node:crypto') return crypto; throw new Error(`unexpected ${mod}`); },
      { JIRA_WEBHOOK_SECRET: TEST_SECRET },
      { first: () => ({ json: inputJson }) },
    )[0].json;
  };
  const hijackBody = JSON.stringify({
    change_id: 'CHG-2026-9001',
    requester_id: 'alice.eng',
    approver_id: 'bob.cab',
    change_scope: 'documentation',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-3',
    summary: 'Attempting status override',
    _httpStatus: 999,
  });
  const hijackTs = Math.floor(Date.now() / 1000);
  const hijackOut = runCodeNode({ rawBody: hijackBody, headers: { 'x-timestamp': String(hijackTs), 'x-signature-256': computeHmacSignature(hijackBody, TEST_SECRET, hijackTs) } });
  assert.equal(hijackOut._httpStatus, 400);
  assert.equal(hijackOut.code, 'SCHEMA_VALIDATION_FAILED');
  assert.ok(bp.nodes.some((n) => n.id === 'node-respond-500'));
  const respondNode = bp.nodes.find((n) => n.id === 'node-respond');
  assert.match(respondNode.parameters.responseBody, /\$\('Verify HMAC, Schema, SoD and DMN-01 Risk \(R1\.\.R8\)'\)\.first\(\)\.json/);

  // 5. Webhook 409 IDEMPOTENCY_CONFLICT + anti-replay timestamp binding + secret length >= 16
  assert.equal(verifyHmacSignature('{}', 'sha256=' + '0'.repeat(64), 'short'), false);
  const store = createMockTicketStore();
  const bodyA = JSON.stringify({
    change_id: 'CHG-2026-9002', requester_id: 'alice.eng', approver_id: 'bob.cab',
    change_scope: 'documentation', touches_regulated_data: false, has_automated_rollback: true,
    service_tier: 'tier-3', summary: 'Original summary text',
  });
  const bodyB = JSON.stringify({
    change_id: 'CHG-2026-9002', requester_id: 'alice.eng', approver_id: 'bob.cab',
    change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: false,
    service_tier: 'tier-1', summary: 'Mutated payload same ID',
  });
  const nowMs = 1_770_000_000_000;
  const tsSec = Math.floor(nowMs / 1000);
  const sigA = computeHmacSignature(bodyA, TEST_SECRET, tsSec);
  assert.equal(processJiraWebhook({ rawBody: bodyA, signatureHeader: sigA, secret: TEST_SECRET, ticketStore: store, timestampHeader: String(tsSec), nowMs, requireTimestamp: true }).status, 201);
  // Stale timestamp (> 300s) rejected fail-closed
  assert.equal(processJiraWebhook({ rawBody: bodyA, signatureHeader: sigA, secret: TEST_SECRET, ticketStore: store, timestampHeader: String(tsSec), nowMs: nowMs + 400_000, requireTimestamp: true }).status, 401);
  // Mutated payload with same change_id -> 409 IDEMPOTENCY_CONFLICT
  const sigB = computeHmacSignature(bodyB, TEST_SECRET, tsSec);
  const conflict = processJiraWebhook({ rawBody: bodyB, signatureHeader: sigB, secret: TEST_SECRET, ticketStore: store, timestampHeader: String(tsSec), nowMs, requireTimestamp: true });
  assert.equal(conflict.status, 409);
  assert.equal(conflict.code, 'IDEMPOTENCY_CONFLICT');

  // 6. event-log-miner sod_audit catches self-approval in IPE-01 and CLI fails closed on manifest without sha256
  const sodEvents = [
    { case_id: 'CHG-SOD-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-03-01T10:00:00Z', complete_ts: '2026-03-01T10:01:00Z', resource: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-SOD-1', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-03-01T10:01:00Z', complete_ts: '2026-03-01T10:02:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R5', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-1' }, outcome: 'ok' },
    { case_id: 'CHG-SOD-1', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-03-01T10:02:00Z', complete_ts: '2026-03-01T10:05:00Z', resource: 'alice.eng', dmn_rule: null, outcome: 'approved' },
    { case_id: 'CHG-SOD-1', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-03-01T10:05:00Z', complete_ts: '2026-03-01T10:15:00Z', resource: 'ci-runner', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-SOD-1', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-03-01T10:15:00Z', complete_ts: '2026-03-01T10:16:00Z', resource: 'audit-bot', dmn_rule: null, outcome: 'success' },
  ];
  const sodReport = mineEventLog(sodEvents, { minCases: 1 });
  assert.equal(sodReport.sod_audit.checked_cases, 1);
  assert.equal(sodReport.sod_audit.violations_count, 1);
  assert.equal(sodReport.sod_audit.violations[0].case_id, 'CHG-SOD-1');

  // validateEventLogDataset accepts optional requester_id, approver_id, dmn_inputs & requires COSO P13 period metadata (F-08 / AUD-08)
  const dsWithActors = {
    dataset_version: '2.1.0',
    generator: 'unit-test',
    seed: 1,
    period_start: '2026-03-01T10:00:00.000Z',
    period_end: '2026-03-01T11:00:00.000Z',
    extracted_at: '2026-03-01T11:00:00.000Z',
    source_system: 'unit-test-source',
    cases_summary: { total: 1, 'CHG-01': 1, 'INC-01': 0 },
    origin: 'SYNTHETIC / ILLUSTRATIVE',
    events: [
      { ...sodEvents[0], requester_id: 'alice.eng', approver_id: null },
      { ...sodEvents[2], requester_id: 'alice.eng', approver_id: 'bob.cab' },
    ],
  };
  assert.equal(validateEventLogDataset(dsWithActors).valid, true);

  // 7. SVG renderer rejects non-finite coordinates
  assert.throws(() => renderBpmnToSvg(`
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
      xmlns:dc="http://www.omg.org/spec/DD/20100524/DC">
      <bpmn:process id="P1"><bpmn:serviceTask id="T1" name="Bad"/></bpmn:process>
      <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="PL1" bpmnElement="P1">
        <bpmndi:BPMNShape id="S1" bpmnElement="T1"><dc:Bounds x="NaN" y="10" width="120" height="60"/></bpmndi:BPMNShape>
      </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
    </bpmn:definitions>`), /non-finite/i);
});

test('Audit Remediation Regressions: CE-1..CE-9, Dual Approval SoD, RCM anchors, and CLI E2E fail-closed', () => {
  // CE-1: 2 XOR splits -> AND join deadlock + subProcess sink + invalid BPMNPlane
  const ce1Issues = validateBpmnXml(`<?xml version="1.0"?>
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
      xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
      xmlns:di="http://www.omg.org/spec/DD/20100524/DI">
      <bpmn:process id="P_Deadlock">
        <bpmn:startEvent id="S1"/>
        <bpmn:exclusiveGateway id="GW_X1" default="SF_X1B"/>
        <bpmn:exclusiveGateway id="GW_X2" default="SF_X2B"/>
        <bpmn:serviceTask id="T1"/><bpmn:serviceTask id="T2"/>
        <bpmn:parallelGateway id="GW_AND"/>
        <bpmn:subProcess id="SP1">
          <bpmn:startEvent id="SP_S"/><bpmn:serviceTask id="SP_SINK"/><bpmn:endEvent id="SP_E"/>
          <bpmn:sequenceFlow id="SF_SP1" sourceRef="SP_S" targetRef="SP_SINK"/>
          <bpmn:sequenceFlow id="SF_SP2" sourceRef="SP_S" targetRef="SP_E"/>
        </bpmn:subProcess>
        <bpmn:endEvent id="E1"/>
        <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="GW_X1"/>
        <bpmn:sequenceFlow id="SF_X1A" sourceRef="GW_X1" targetRef="T1"><bpmn:conditionExpression>a = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
        <bpmn:sequenceFlow id="SF_X1B" sourceRef="GW_X1" targetRef="GW_X2"/>
        <bpmn:sequenceFlow id="SF_X2A" sourceRef="GW_X2" targetRef="T2"><bpmn:conditionExpression>b = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
        <bpmn:sequenceFlow id="SF_X2B" sourceRef="GW_X2" targetRef="E1"/>
        <bpmn:sequenceFlow id="SF_D1" sourceRef="T1" targetRef="GW_AND"/>
        <bpmn:sequenceFlow id="SF_D2" sourceRef="T2" targetRef="GW_AND"/>
        <bpmn:sequenceFlow id="SF_D3" sourceRef="GW_AND" targetRef="SP1"/>
        <bpmn:sequenceFlow id="SF_D4" sourceRef="SP1" targetRef="E1"/>
      </bpmn:process>
      <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="NON_EXISTENT"/></bpmndi:BPMNDiagram>
    </bpmn:definitions>`, 'ce1.bpmn');
  assert.ok(ce1Issues.some((e) => e.code === 'BPMN_GATEWAY_DEADLOCK_XOR_TO_AND'));
  assert.ok(ce1Issues.some((e) => e.code === 'BPMN_SUBPROCESS_SINK_NODE'));
  assert.ok(ce1Issues.some((e) => e.code === 'BPMN_DI_INVALID_PLANE'));

  // CE-2: DMN UNIQUE overlap without typeRef + invalid FEEL outputEntry + empty DMNShape
  const ce2Issues = validateDmnXml(`<?xml version="1.0"?>
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
      xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/">
      <decision id="D1">
        <decisionTable id="T1" hitPolicy="UNIQUE">
          <input id="I1"><inputExpression><text>score</text></inputExpression></input>
          <output id="O1" name="tier"><defaultOutputEntry><text>"LOW"</text></defaultOutputEntry></output>
          <rule id="R1"><inputEntry><text>[1..5]</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
          <rule id="R2"><inputEntry><text>&gt;= 3</text></inputEntry><outputEntry><text>[INVALID_FEEL == ???]</text></outputEntry></rule>
        </decisionTable>
      </decision>
      <dmndi:DMNDI><dmndi:DMNDiagram id="Diag1"><dmndi:DMNShape id="S1" dmnElementRef="D1"/></dmndi:DMNDiagram></dmndi:DMNDI>
    </definitions>`, 'ce2.dmn');
  assert.ok(ce2Issues.some((e) => e.code === 'DMN_NUMERIC_RANGE_OVERLAP'));
  assert.ok(ce2Issues.some((e) => e.code === 'DMN_FEEL_SYNTAX_ERROR'));
  assert.ok(ce2Issues.some((e) => e.code === 'DMN_DMNDI_MISSING_BOUNDS'));

  // CE-3: DRD chaining with OMG-valid spaced decision name
  const ce3Model = parseDmnModel(`<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
    <decision id="Dec_Up" name="Change Risk">
      <variable name="Change Risk"/>
      <decisionTable id="T_Up" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="level" typeRef="string"/>
        <rule id="R1"><inputEntry><text>&gt;= 1</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_Down" name="Final Gate">
      <informationRequirement id="IR1"><requiredDecision href="#Dec_Up"/></informationRequirement>
      <decisionTable id="T_Down" hitPolicy="UNIQUE">
        <input id="I2"><inputExpression typeRef="string"><text>Change Risk</text></inputExpression></input>
        <output id="O2" name="gate" typeRef="string"/>
        <rule id="R2"><inputEntry><text>"HIGH"</text></inputEntry><outputEntry><text>"CAB"</text></outputEntry></rule>
      </decisionTable>
    </decision>
  </definitions>`);
  assert.equal(evaluateDmnDecision(ce3Model, 'Dec_Down', { x: 5 }).output, 'CAB');

  // CE-4: FEEL Unicode escape \u0041 -> "A"
  assert.equal(evalFeelUnaryTest('"\\u0041"', 'A'), true);
  assert.equal(evalFeelUnaryTest('"\\u0041"', 'u0041'), false);

  // CE-5: Impossible INC-01 trace with SLA_UPDATE_SENT on SEV-3 MINOR_LOGGED rejected
  const incGraph = loadBpmnTransitionGraph(path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'), INC01_MILESTONE_NODE_MAP);
  const badSla = checkTraceConformanceAgainstBpmn(
    ['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'MINOR_LOGGED', 'SLA_UPDATE_SENT', 'CLOSED'],
    incGraph,
  );
  assert.equal(badSla.conformant, false);
  assert.ok(badSla.violations.some((v) => v.includes('MINOR_LOGGED->SLA_UPDATE_SENT')));

  // CE-6: Single-quoted attributes & numeric XML entities cannot bypass validator
  const ce6Issues = validateBpmnXml(`<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL">
    <bpmn:process id="P1">
      <bpmn:startEvent id="S1"/>
      <bpmn:task id='T_Bypass'/>
      <bpmn:serviceTask id="T1"/>
      <bpmn:boundaryEvent id="BE1" attachedToRef="T1" cancelActivity='false'><bpmn:errorEventDefinition/></bpmn:boundaryEvent>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="T1"><bpmn:conditionExpression>x &#x3d;&#x3d; true</bpmn:conditionExpression></bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="SF2" sourceRef="T1" targetRef="E1"/>
      <bpmn:sequenceFlow id="SF3" sourceRef="BE1" targetRef="E1"/>
    </bpmn:process>
  </bpmn:definitions>`, 'ce6.bpmn');
  assert.ok(ce6Issues.some((e) => e.code === 'BPMN_GENERIC_TASK_ANALYTIC'));
  assert.ok(ce6Issues.some((e) => e.code === 'BPMN_ERROR_BOUNDARY_NON_INTERRUPTING'));
  assert.ok(ce6Issues.some((e) => e.code === 'BPMN_CONDITION_SYNTAX_NON_FEEL'));

  // CE-7: FEEL recursion depth cap prevents stack overflow DoS & nested not() rejected immediately
  assert.throws(() => parseFeelLiteral('['.repeat(60) + ']'.repeat(60)), /FEEL_MAX_DEPTH_EXCEEDED/);
  assert.throws(() => evalFeelUnaryTest('['.repeat(60) + ']'.repeat(60), []), /FEEL_MAX_DEPTH_EXCEEDED/);
  assert.throws(() => evalFeelUnaryTest('not(not(1))', 1), /not\(\.\.\.\) is forbidden/i);

  // CE-8: Parity between validator and evaluator on not([1..5))
  assert.equal(isValidFeelUnaryTest('not([1..5))'), true);
  assert.equal(evalFeelUnaryTest('not([1..5))', 5), true);

  // CE-9 + Dual Approval SoD: canonical JSON replay -> 200, missing ts -> 401, 13-digit ms -> 401, CAB_DUAL_APPROVAL status
  const store = createMockTicketStore();
  const nowMs = 1_770_000_000_000;
  const tsSec = String(Math.floor(nowMs / 1000));
  const pA = JSON.stringify({
    change_id: 'CHG-2026-9801', requester_id: 'alice.eng', approver_id: 'bob.cab',
    change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: true,
    service_tier: 'tier-1', summary: 'Rotate IAM policy for regulated store',
  });
  const pAReordered = JSON.stringify({
    summary: 'Rotate IAM policy for regulated store', service_tier: 'tier-1', has_automated_rollback: true,
    touches_regulated_data: true, change_scope: 'iam_security_policy', approver_id: 'bob.cab',
    requester_id: 'alice.eng', change_id: 'CHG-2026-9801',
  });
  const res1 = processJiraWebhook({ rawBody: pA, signatureHeader: computeHmacSignature(pA, TEST_SECRET, tsSec), secret: TEST_SECRET, ticketStore: store, timestampHeader: tsSec, nowMs });
  assert.equal(res1.status, 201);
  assert.equal(res1.ticket.status, 'PENDING_DUAL_APPROVAL');
  const res2 = processJiraWebhook({ rawBody: pAReordered, signatureHeader: computeHmacSignature(pAReordered, TEST_SECRET, tsSec), secret: TEST_SECRET, ticketStore: store, timestampHeader: tsSec, nowMs });
  assert.equal(res2.status, 200);
  assert.equal(res2.code, 'IDEMPOTENT_REPLAY');
  assert.equal(validateChangeRequest({
    change_id: 'CHG-2026-9802', requester_id: 'alice.eng', approver_id: 'bob.cab', secondary_approver_id: 'bob.cab',
    change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: true,
    service_tier: 'tier-1', summary: 'Duplicate secondary approver test',
  }).status, 403);

  // CLI E2E fail-closed checks (IPE-01)
  const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
  const sampleLog = path.join(REPO_ROOT, 'automation', 'sample-event-log.json');
  assert.throws(
    () => execFileSync(process.execPath, [minerScript, '--in', sampleLog, '--json'], { stdio: 'pipe' }),
    (err) => err.status === 2 && /--manifest or --expected-sha256 is required/i.test(String(err.stderr)),
  );
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-cli-e2e-'));
  try {
    const badManifest = path.join(tmpDir, 'bad-manifest.json');
    fs.writeFileSync(badManifest, JSON.stringify({ file: 'sample-event-log.json' }), 'utf8');
    assert.throws(
      () => execFileSync(process.execPath, [minerScript, '--in', sampleLog, '--manifest', badManifest, '--json'], { stdio: 'pipe' }),
      (err) => err.status === 2 && /missing or invalid sha256/i.test(String(err.stderr)),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // CLI E2E validate-models checks RCM anchors
  const valOut = JSON.parse(
    execFileSync(process.execPath, [path.join(REPO_ROOT, 'tools', 'validate-models.mjs'), '--json'], { encoding: 'utf8' }),
  );
  assert.equal(valOut.status, 'PASS');
  assert.ok(valOut.rcm_anchors_checked >= 15);
});

test('Adversarial hardening regressions: enum depth, attr >, CDATA graph, --rcm fail-closed, UNIQUE overlaps, FEEL keywords, and dangling symlink', () => {
  // R2-01: flat enum with 34 items in inputValues must not trip MAX_FEEL_DEPTH
  const enum34 = Array.from({ length: 34 }, (_, i) => `"V${i}"`).join(', ');
  const m34 = parseDmnModel(`<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
    <decision id="D1"><decisionTable id="T1" hitPolicy="UNIQUE">
      <input id="I1"><inputExpression typeRef="string"><text>x</text></inputExpression><inputValues><text>${enum34}</text></inputValues></input>
      <output id="O1" name="y" typeRef="string"/>
      <rule id="R1"><inputEntry><text>"V33"</text></inputEntry><outputEntry><text>"OK"</text></outputEntry></rule>
    </decisionTable></decision>
  </definitions>`);
  assert.equal(evaluateDmnTable(m34.decisions.get('D1'), { x: 'V33' }, { enforceCompleteDomain: true }).output, 'OK');

  // R2-02: '>' inside quoted XML attribute cannot bypass validateBpmnXml; '<' inside attr rejected by parseXmlStrict
  const gtIssues = validateBpmnXml(`<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL">
    <bpmn:process id="P1">
      <bpmn:startEvent id="S1"/>
      <bpmn:task name="a>b" id="T_GenericHidden"/>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="E1"/>
    </bpmn:process>
  </bpmn:definitions>`, 'gt.bpmn');
  assert.ok(gtIssues.some((e) => e.code === 'BPMN_GENERIC_TASK_ANALYTIC'));
  assert.throws(() => parseXmlStrict('<root a="x<y"/>', 'bad.xml'), /Forbidden '<'/i);

  // R2-03: CDATA sequenceFlow cannot poison event-log-miner BPMN transition graph
  const cdataGraph = extractBpmnTransitionGraph(`<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL">
    <bpmn:process id="P1">
      <bpmn:documentation><![CDATA[<bpmn:sequenceFlow id="SF_Fake" sourceRef="Task_SubmitRFC_01" targetRef="End_ChangeReleased_01"/>]]></bpmn:documentation>
      <bpmn:startEvent id="Start_MsgRFC_01"/><bpmn:serviceTask id="Task_SubmitRFC_01"/><bpmn:endEvent id="End_ChangeReleased_01"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="Start_MsgRFC_01" targetRef="Task_SubmitRFC_01"/>
    </bpmn:process>
  </bpmn:definitions>`);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CLOSED'], cdataGraph).conformant, false);

  // R2-04: validate-models --rcm with nonexistent file fails closed (exit 2)
  assert.throws(
    () => execFileSync(process.execPath, [path.join(REPO_ROOT, 'tools', 'validate-models.mjs'), '--rcm', '/nonexistent/DOES_NOT_EXIST.md', '--json'], { stdio: 'pipe' }),
    (err) => err.status === 2 && /RCM file not found/i.test(String(err.stderr)),
  );

  // R2-05: DMN UNIQUE overlap with '= 5' vs '[1..10]' and '\u0041' vs 'A'; FEEL keywords in inputExpression throw
  const eqOverlap = validateDmnXml(`<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="http://www.omg.org/spec/DMN/20180521/DC/">
    <decision id="D1"><decisionTable id="T1" hitPolicy="UNIQUE">
      <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
      <output id="O1" name="y" typeRef="string"><defaultOutputEntry><text>"DEF"</text></defaultOutputEntry></output>
      <rule id="R1"><inputEntry><text>= 5</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
      <rule id="R2"><inputEntry><text>[1..10]</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
    </decisionTable></decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="Diag1"><dmndi:DMNShape id="S1" dmnElementRef="D1"><dc:Bounds x="10" y="10" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`, 'eq.dmn');
  assert.ok(eqOverlap.some((e) => e.code === 'DMN_NUMERIC_RANGE_OVERLAP'));

  const kwModel = parseDmnModel(`<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
    <decision id="D1"><decisionTable id="T1" hitPolicy="FIRST">
      <input id="I1"><inputExpression typeRef="boolean"><text>is_prod and is_critical</text></inputExpression></input>
      <output id="O1" name="y" typeRef="string"><defaultOutputEntry><text>"DEF"</text></defaultOutputEntry></output>
      <rule id="R1"><inputEntry><text>true</text></inputEntry><outputEntry><text>"YES"</text></outputEntry></rule>
    </decisionTable></decision>
  </definitions>`);
  assert.throws(() => evaluateDmnTable(kwModel.decisions.get('D1'), { is_prod: true, is_critical: true }), /Unsupported FEEL inputExpression/i);

  // R2-06: dangling symlink rejected on output path in generate-synthetic-log CLI
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-dangling-'));
  try {
    const danglingLink = path.join(tmpDir, 'dangling.json');
    fs.symlinkSync(path.join(tmpDir, 'does-not-exist.json'), danglingLink);
    assert.throws(
      () => execFileSync(process.execPath, [path.join(REPO_ROOT, 'automation', 'generate-synthetic-log.mjs'), '--out', danglingLink], { stdio: 'pipe' }),
      (err) => err.status === 2 && /Symlink rejected/i.test(String(err.stderr)),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RCM-06: CI workflow pins all GitHub Actions to 40-char SHAs with least-privilege permissions', () => {
  const ciYaml = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ciYaml, /permissions:\s*\n\s+contents:\s*read\b/, 'CI workflow must declare permissions.contents: read');
  const usesMatches = [...ciYaml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1]);
  assert.ok(usesMatches.length >= 2, 'CI workflow must declare GitHub Actions steps');
  for (const ref of usesMatches) {
    assert.match(ref, /@[0-9a-f]{40}$/, `Action '${ref}' must be pinned to a full 40-char commit SHA`);
  }
});

test('Formal OMG, AppSec, and Process Mining adversarial hardening regressions', () => {
  // 1. FEEL 1.5 §10.3.2.15 trivalent logic: incompatible type equality yields null, so not(5) on "5" fails closed to defaultOutputEntry
  assert.equal(evalFeelUnaryTest('not(5)', '5'), null);
  const failClosedDmn = parseDmnModel(`<?xml version="1.0" encoding="UTF-8"?>
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
      <decision id="D_Tri"><decisionTable id="T_Tri" hitPolicy="FIRST">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="gate" typeRef="string"><defaultOutputEntry><text>"BLOCK"</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry><text>not(5)</text></inputEntry><outputEntry><text>"ALLOW"</text></outputEntry></rule>
      </decisionTable></decision>
    </definitions>`);
  assert.equal(evaluateDmnTable(failClosedDmn.decisions.get('D_Tri'), { x: '5' }).output, 'BLOCK');

  // 2. DMN 1.5 §7.3.3 itemDefinition/allowedValues interval [0..100] parses and validates consistently
  const ivDmnXml = `<?xml version="1.0" encoding="UTF-8"?>
    <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="Defs_Iv" name="ValidInterval" namespace="https://example.org/dmn/iv">
      <itemDefinition id="ID_Score" name="tScore"><typeRef>number</typeRef><allowedValues><text>[0..100]</text></allowedValues></itemDefinition>
      <decision id="D_Iv"><decisionTable id="T_Iv" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression typeRef="tScore"><text>score</text></inputExpression></input>
        <output id="O1" name="ok" typeRef="boolean"><defaultOutputEntry><text>false</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry><text>&gt;= 50</text></inputEntry><outputEntry><text>true</text></outputEntry></rule>
      </decisionTable></decision>
      <dmndi:DMNDI><dmndi:DMNDiagram id="DiagIv"><dmndi:DMNShape id="S_Iv" dmnElementRef="D_Iv"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
    </definitions>`;
  assert.deepEqual(validateDmnXml(ivDmnXml, 'iv.dmn'), []);
  const ivTable = parseDmnModel(ivDmnXml, 'iv.dmn').decisions.get('D_Iv');
  assert.equal(evaluateDmnTable(ivTable, { score: 75 }, { enforceCompleteDomain: true }).output, true);
  assert.equal(evaluateDmnTable(ivTable, { score: 150 }, { enforceCompleteDomain: true }).output, false);

  // 3. XML well-formedness: malformed attributes without quotes are rejected by parseXmlStrict
  assert.throws(() => parseXmlStrict('<root a="1" brokenAttr/>', 'bad-attr.xml'), /Malformed XML attribute/i);

  // 4. BPMN validator catches mixed AND->XOR-early-exit->AND deadlock, missing targetNamespace, duplicate id, broken errorRef, empty boundaryEvent, XOR without condition, and dotted prefix
  const deadlockXml = `<?xml version="1.0" encoding="UTF-8"?>
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="D_DL" targetNamespace="https://example.org/dl">
      <bpmn:process id="P_DL">
        <bpmn:startEvent id="S1"/><bpmn:parallelGateway id="GW_AS"/><bpmn:serviceTask id="T_A"/>
        <bpmn:exclusiveGateway id="GW_X" default="SF_Early"/><bpmn:serviceTask id="T_B"/>
        <bpmn:parallelGateway id="GW_AJ"/><bpmn:endEvent id="E_Main"/><bpmn:endEvent id="E_Early"/>
        <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="GW_AS"/>
        <bpmn:sequenceFlow id="SF_A" sourceRef="GW_AS" targetRef="T_A"/>
        <bpmn:sequenceFlow id="SF_X" sourceRef="GW_AS" targetRef="GW_X"/>
        <bpmn:sequenceFlow id="SF_Early" sourceRef="GW_X" targetRef="E_Early"/>
        <bpmn:sequenceFlow id="SF_B" sourceRef="GW_X" targetRef="T_B"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">go = true</bpmn:conditionExpression></bpmn:sequenceFlow>
        <bpmn:sequenceFlow id="SF_AJ1" sourceRef="T_A" targetRef="GW_AJ"/>
        <bpmn:sequenceFlow id="SF_AJ2" sourceRef="T_B" targetRef="GW_AJ"/>
        <bpmn:sequenceFlow id="SF_End" sourceRef="GW_AJ" targetRef="E_Main"/>
      </bpmn:process>
    </bpmn:definitions>`;
  assert.ok(validateBpmnXml(deadlockXml, 'dl.bpmn').some((e) => e.code === 'BPMN_GATEWAY_DEADLOCK_XOR_TO_AND'));

  const semanticBadXml = `<?xml version="1.0" encoding="UTF-8"?>
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:b.1="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D_Sem">
      <bpmn:process id="P_Sem">
        <bpmn:startEvent id="S1"/><bpmn:serviceTask id="T1"/><b.1:task id="T_Dot"/>
        <bpmn:boundaryEvent id="BE_Empty" attachedToRef="T1"/>
        <bpmn:exclusiveGateway id="GW1" default="SF_Def"/>
        <bpmn:endEvent id="E1"><bpmn:errorEventDefinition id="S1" errorRef="NO_SUCH_ERROR"/></bpmn:endEvent>
        <bpmn:endEvent id="E2"/>
        <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="T1"/>
        <bpmn:sequenceFlow id="SF2" sourceRef="T1" targetRef="GW1"/>
        <bpmn:sequenceFlow id="SF_Def" sourceRef="GW1" targetRef="E1"/>
        <bpmn:sequenceFlow id="SF_NoCond" sourceRef="GW1" targetRef="E2"/>
        <bpmn:sequenceFlow id="SF_BE" sourceRef="BE_Empty" targetRef="E2"/>
      </bpmn:process>
    </bpmn:definitions>`;
  const semCodes = new Set(validateBpmnXml(semanticBadXml, 'sem.bpmn').map((e) => e.code));
  for (const expectedCode of [
    'BPMN_DUPLICATE_ID',
    'BPMN_BROKEN_EVENT_REF',
    'BPMN_MISSING_TARGET_NAMESPACE',
    'BPMN_BOUNDARY_MISSING_EVENT_DEF',
    'BPMN_NON_DEFAULT_MISSING_CONDITION',
    'BPMN_GENERIC_TASK_ANALYTIC',
  ]) {
    assert.ok(semCodes.has(expectedCode), `Expected validator error ${expectedCode}`);
  }

  // 5. SVG renderer resists CDATA spoofing and preserves '>' in quoted attributes
  const svgSpoofXml = `<?xml version="1.0" encoding="UTF-8"?>
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" id="D_Svg" targetNamespace="https://example.org/svg">
      <bpmn:process id="P_Svg">
        <bpmn:serviceTask id="T_Real" name="Legit Task"/>
        <bpmn:documentation><![CDATA[<bpmn:serviceTask id="T_Real" name="SPOOFED_VIA_CDATA"/>]]></bpmn:documentation>
        <bpmn:serviceTask name="a>b" id="T_GT"/>
      </bpmn:process>
      <bpmndi:BPMNDiagram id="DiagSvg"><bpmndi:BPMNPlane id="PlaneSvg" bpmnElement="P_Svg">
        <bpmndi:BPMNShape id="Sh_1" bpmnElement="T_Real"><dc:Bounds x="50" y="50" width="120" height="60"/></bpmndi:BPMNShape>
        <bpmndi:BPMNShape id="Sh_2" bpmnElement="T_GT"><dc:Bounds x="220" y="50" width="120" height="60"/></bpmndi:BPMNShape>
      </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
    </bpmn:definitions>`;
  const svgOut = renderBpmnToSvg(svgSpoofXml);
  assert.equal(svgOut.includes('SPOOFED_VIA_CDATA'), false);
  assert.equal(svgOut.includes('Legit Task'), true);
  assert.equal(svgOut.includes('a&gt;b'), true);

  // 6. Process Mining: CHG-01 fast REQUEST_SUBMITTED -> CLOSED bypass rejected; sod_audit catches case-insensitive, auto-gate spoof on R1, and requester === deployer
  const fastBypassEvs = [];
  for (let i = 1; i <= 5; i += 1) {
    fastBypassEvs.push(
      { case_id: `CHG-2026-991${i}`, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T08:00:00.000Z', complete_ts: '2026-10-01T08:02:00.000Z', resource: 'eng-01', dmn_rule: null, outcome: 'ok' },
      { case_id: `CHG-2026-991${i}`, process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T08:03:00.000Z', complete_ts: '2026-10-01T08:04:00.000Z', resource: 'eng-01', dmn_rule: null, outcome: 'success' },
    );
  }
  const fastBypassReport = mineEventLog(fastBypassEvs, { minCases: 5 });
  assert.equal(fastBypassReport.chg01_conformance_pct, 0);
  assert.equal(fastBypassReport.chg01_first_pass_pct, 0);

  const sodBypassEvs = [];
  for (let i = 1; i <= 5; i += 1) {
    sodBypassEvs.push(
      { case_id: `CHG-2026-992${i}`, process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T08:00:00.000Z', complete_ts: '2026-10-01T08:02:00.000Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
      { case_id: `CHG-2026-992${i}`, process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T08:03:00.000Z', complete_ts: '2026-10-01T08:04:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', outcome: 'CRITICAL' },
      { case_id: `CHG-2026-992${i}`, process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T08:05:00.000Z', complete_ts: '2026-10-01T08:06:00.000Z', resource: i === 2 ? 'auto-gate' : 'Alice.Eng', approver_id: i === 2 ? 'alice.eng' : 'Alice.Eng', dmn_rule: 'DMN-01 R1', outcome: 'approved' },
      { case_id: `CHG-2026-992${i}`, process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T08:10:00.000Z', complete_ts: '2026-10-01T08:15:00.000Z', resource: 'alice.eng', dmn_rule: null, outcome: 'success' },
      { case_id: `CHG-2026-992${i}`, process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T08:16:00.000Z', complete_ts: '2026-10-01T08:17:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'success' },
    );
  }
  const sodBypassReport = mineEventLog(sodBypassEvs, { minCases: 5 });
  assert.equal(sodBypassReport.sod_audit.auto_standard_excluded, 0);
  assert.ok(sodBypassReport.sod_audit.violations.some((v) => v.reason === 'requester_equals_approver'));
  assert.ok(sodBypassReport.sod_audit.violations.some((v) => v.reason === 'requester_equals_deployer'));

  // 7. Self-closing <bpmn:subProcess/> does not eat top-level startEvent in AST-based transition graph
  const selfCloseGraph = extractBpmnTransitionGraph(`<?xml version="1.0" encoding="UTF-8"?>
    <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D_SC" targetNamespace="https://example.org/sc">
      <bpmn:process id="P_SC">
        <bpmn:subProcess id="SP_Empty"/><bpmn:startEvent id="Start_1"/>
        <bpmn:serviceTask id="Task_SubmitRFC_01"/><bpmn:endEvent id="End_ChangeReleased_01"/>
        <bpmn:subProcess id="SP_Real"><bpmn:startEvent id="SP_S"/></bpmn:subProcess>
        <bpmn:sequenceFlow id="SF1" sourceRef="Start_1" targetRef="Task_SubmitRFC_01"/>
        <bpmn:sequenceFlow id="SF2" sourceRef="Task_SubmitRFC_01" targetRef="End_ChangeReleased_01"/>
      </bpmn:process>
    </bpmn:definitions>`, { REQUEST_SUBMITTED: ['Task_SubmitRFC_01'], CLOSED: ['End_ChangeReleased_01'] });
  assert.deepEqual([...selfCloseGraph.startMilestones], ['REQUEST_SUBMITTED']);

  // 8. Webhook handler enforces MAX_WEBHOOK_BYTES fail-closed (413 PAYLOAD_TOO_LARGE)
  const oversized = 'x'.repeat(MAX_WEBHOOK_BYTES + 1);
  assert.equal(verifyHmacSignature(oversized, 'sha256=' + 'a'.repeat(64), TEST_SECRET), false);
  const res413 = processJiraWebhook({ rawBody: oversized, signatureHeader: 'sha256=' + 'a'.repeat(64), secret: TEST_SECRET });
  assert.equal(res413.status, 413);
  assert.equal(res413.code, 'PAYLOAD_TOO_LARGE');
});

test('Round 4 Audit Remediation Regressions (AUD-01..AUD-11 / CE-1..CE-6): XML CWE-436, BPMN soundness, S-FEEL parity, Process Mining SoD/tie-breaking, IPE-01 Ed25519 & reconciliation, AST SVG', () => {
  // CE-1 (AUD-01): CDATA-Comment differential cannot hide illegal DMN rule from validator
  const ce1Dmn = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/">
    <decision id="D1" name="Gate">
      <decisionTable id="T1" hitPolicy="FIRST">
        <input id="I1"><inputExpression typeRef="string"><text>scope</text></inputExpression></input>
        <output id="O1" name="gate" typeRef="string">
          <outputValues><text>"CAB_DUAL_APPROVAL","CAB_REVIEW"</text></outputValues>
          <defaultOutputEntry><text>"CAB_DUAL_APPROVAL"</text></defaultOutputEntry>
        </output>
        <description><![CDATA[<!--]]></description>
        <rule id="R_HIDDEN">
          <inputEntry><text>"iam_security_policy"</text></inputEntry>
          <outputEntry><text>"AUTO_STANDARD"</text></outputEntry>
        </rule>
        <description><![CDATA[-->]]></description>
        <rule id="R1">
          <inputEntry><text>"iam_security_policy"</text></inputEntry>
          <outputEntry><text>"CAB_DUAL_APPROVAL"</text></outputEntry>
        </rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="Diag1"><dmndi:DMNShape id="S1" dmnElementRef="D1"><dc:Bounds x="0" y="0" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.ok(validateDmnXml(ce1Dmn, 'ce1.dmn').some((e) => e.code === 'DMN_OUTPUT_VALUE_NOT_ALLOWED'));

  // CE-2 (AUD-01): CDATA-Comment differential cannot hide illegal generic task / boundary in BPMN or SVG
  const ce2Bpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
    id="D_CE2" targetNamespace="https://example.org/ce2">
    <bpmn:process id="P1">
      <bpmn:documentation><![CDATA[<!--]]></bpmn:documentation>
      <bpmn:task id="T_HiddenGeneric" name="Illegal Generic Task"/>
      <bpmn:boundaryEvent id="BE_Bad" attachedToRef="T_HiddenGeneric" cancelActivity="false"><bpmn:errorEventDefinition/></bpmn:boundaryEvent>
      <bpmn:documentation><![CDATA[-->]]></bpmn:documentation>
      <bpmn:startEvent id="S1"/>
      <bpmn:serviceTask id="T1" name="Visible Task"/>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="T1"/>
      <bpmn:sequenceFlow id="SF2" sourceRef="T1" targetRef="E1"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="Diag1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="P1">
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="50" y="50" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_T1" bpmnElement="T1"><dc:Bounds x="150" y="30" width="100" height="80"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="320" y="50" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_SF1" bpmnElement="SF1"><di:waypoint x="86" y="68"/><di:waypoint x="150" y="68"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_SF2" bpmnElement="SF2"><di:waypoint x="250" y="68"/><di:waypoint x="320" y="68"/></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  const ce2Codes = new Set(validateBpmnXml(ce2Bpmn, 'ce2.bpmn').map((e) => e.code));
  assert.ok(ce2Codes.has('BPMN_GENERIC_TASK_ANALYTIC'));
  assert.ok(ce2Codes.has('BPMN_ERROR_BOUNDARY_NON_INTERRUPTING'));

  // Commented <!DOCTYPE benign> must NOT trigger false-positive XXE in validator or SVG renderer
  const benignCommentBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <!-- <!DOCTYPE benign> -->
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
    id="D_Benign" targetNamespace="https://example.org/benign">
    <bpmn:process id="P_B"><bpmn:startEvent id="S1"/><bpmn:endEvent id="E1"/><bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="E1"/></bpmn:process>
    <bpmndi:BPMNDiagram id="Dg_B"><bpmndi:BPMNPlane id="Pl_B" bpmnElement="P_B">
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="20" y="20" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="120" y="20" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_SF1" bpmnElement="SF1"><di:waypoint x="56" y="38"/><di:waypoint x="120" y="38"/></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  assert.deepEqual(validateBpmnXml(benignCommentBpmn, 'benign.bpmn'), []);
  assert.match(renderBpmnToSvg(benignCommentBpmn), /<svg /);

  // CE-3 (AUD-03): AND->XOR->3-input AND deadlock, orphan DI shape, Start in>0, End out>0, mixed gateway, lack-of-sync on activity
  const ce3Bpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    id="Defs_DL" targetNamespace="https://example.org/dl">
    <bpmn:process id="Proc_DL" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <bpmn:parallelGateway id="GW_AND_Split"/>
      <bpmn:serviceTask id="TaskA"/>
      <bpmn:exclusiveGateway id="GW_XOR_Split" default="SF_B1"/>
      <bpmn:serviceTask id="TaskB1"/>
      <bpmn:serviceTask id="TaskB2"/>
      <bpmn:parallelGateway id="GW_AND_Join"/>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="GW_AND_Split"/>
      <bpmn:sequenceFlow id="SF2" sourceRef="GW_AND_Split" targetRef="TaskA"/>
      <bpmn:sequenceFlow id="SF3" sourceRef="GW_AND_Split" targetRef="GW_XOR_Split"/>
      <bpmn:sequenceFlow id="SF_B1" sourceRef="GW_XOR_Split" targetRef="TaskB1"/>
      <bpmn:sequenceFlow id="SF_B2" sourceRef="GW_XOR_Split" targetRef="TaskB2">
        <bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">flag = true</bpmn:conditionExpression>
      </bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="SF4" sourceRef="TaskA" targetRef="GW_AND_Join"/>
      <bpmn:sequenceFlow id="SF5" sourceRef="TaskB1" targetRef="GW_AND_Join"/>
      <bpmn:sequenceFlow id="SF6" sourceRef="TaskB2" targetRef="GW_AND_Join"/>
      <bpmn:sequenceFlow id="SF7" sourceRef="GW_AND_Join" targetRef="E1"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="Diag_DL"><bpmndi:BPMNPlane id="Plane_DL" bpmnElement="Proc_DL">
      <bpmndi:BPMNShape id="Sh_Orphan" bpmnElement="NonExistent_Node"><dc:Bounds x="800" y="800" width="50" height="50"/></bpmndi:BPMNShape>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  const ce3Codes = new Set(validateBpmnXml(ce3Bpmn, 'ce3.bpmn').map((e) => e.code));
  assert.ok(ce3Codes.has('BPMN_GATEWAY_DEADLOCK_XOR_TO_AND'));
  assert.ok(ce3Codes.has('BPMN_DI_ORPHAN_ELEMENT'));

  // CE-4 (AUD-02): Legal CHG-01 24h timeout after RISK_EVALUATED, arrival-order tie-breaking, SoD bypasses (R8 human, missing submit, retroactive approve, R1 missing dual)
  const chgGraph = loadBpmnTransitionGraph();
  const legalTimeout = checkTraceConformanceAgainstBpmn(
    ['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'CLOSED'],
    chgGraph,
    { processId: 'CHG-01', caseLeadMs: 90_000_000, lastOutcome: 'sla_escalated' },
  );
  assert.equal(legalTimeout.conformant, true);

  const incGraph = loadBpmnTransitionGraph(path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'), INC01_MILESTONE_NODE_MAP);
  // Boundary_SlaUpdate_02 is attached strictly to Sub_RootCauseFix_02 (REMEDIATED), NOT Task_Sev1Containment_02 (CONTAINED)
  assert.equal(
    checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'REMEDIATED', 'SLA_UPDATE_SENT', 'CONTAINED', 'PIR_PUBLISHED', 'CLOSED'], incGraph).conformant,
    true,
  );
  assert.equal(
    checkTraceConformanceAgainstBpmn(['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'CONTAINED', 'SLA_UPDATE_SENT', 'PIR_PUBLISHED', 'CLOSED'], incGraph).conformant,
    false,
  );

  const advEvents = [
    // Case 1: Deploy before approval (same timestamp -> must preserve arrival order!) + human self-approval on DMN-01 R8
    { case_id: 'CHG-ADV-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-ADV-1', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:02:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', outcome: 'LOW' },
    { case_id: 'CHG-ADV-1', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:05:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-ADV-1', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:05:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'alice', approver_id: 'alice', dmn_rule: 'DMN-01 R8', outcome: 'APPROVED' },
    { case_id: 'CHG-ADV-1', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:06:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
    // Case 2: No REQUEST_SUBMITTED, approver === deployer
    { case_id: 'CHG-ADV-2', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T08:05:00.000Z', complete_ts: '2026-10-01T08:06:00.000Z', resource: 'bob.cab', approver_id: 'bob.cab', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-ADV-2', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T08:07:00.000Z', complete_ts: '2026-10-01T08:08:00.000Z', resource: 'bob.cab', dmn_rule: null, outcome: 'ok' },
    // Case 3: Retroactive approval AFTER deploy
    { case_id: 'CHG-ADV-3', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T08:00:00.000Z', complete_ts: '2026-10-01T08:01:00.000Z', resource: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-ADV-3', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T08:02:00.000Z', complete_ts: '2026-10-01T08:03:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-ADV-3', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T09:00:00.000Z', complete_ts: '2026-10-01T09:01:00.000Z', resource: 'cab-01', dmn_rule: null, outcome: 'APPROVED' },
    // Case 4: DMN-01 R1 with only 1 approver (missing dual approval)
    { case_id: 'CHG-ADV-4', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T11:00:00.000Z', complete_ts: '2026-10-01T11:01:00.000Z', resource: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-ADV-4', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T11:02:00.000Z', complete_ts: '2026-10-01T11:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: { change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: true, service_tier: 'tier-1' }, outcome: 'CRITICAL' },
    { case_id: 'CHG-ADV-4', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T11:04:00.000Z', complete_ts: '2026-10-01T11:05:00.000Z', resource: 'cab-01', approver_id: 'cab-01', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-ADV-4', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T11:06:00.000Z', complete_ts: '2026-10-01T11:07:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-ADV-4', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T11:08:00.000Z', complete_ts: '2026-10-01T11:09:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  const advRep = mineEventLog(advEvents, { minCases: 1 });
  assert.equal(advRep.sod_audit.auto_standard_excluded, 0);
  assert.equal(advRep.sod_audit.unapproved_deploy_bypasses, 2);
  const advReasons = new Set(advRep.sod_audit.violations.map((v) => v.reason));
  assert.ok(advReasons.has('requester_equals_approver'));
  assert.ok(advReasons.has('missing_request_submitted'));
  assert.ok(advReasons.has('approver_equals_deployer'));
  assert.ok(advReasons.has('missing_dual_approval_for_dmn01_r1'));
  assert.ok(advRep.conformance.non_conformant_cases.some((n) => n.case_id === 'CHG-ADV-1'));

  // CE-5 (AUD-05 & AUD-08): FEEL parity (= "SEV-1", not(not(1)), COLLECT multi-output, dotted prefix, not([1..10]) overlap)
  assert.equal(isValidFeelUnaryTest('= "SEV-1"'), true);
  assert.equal(evalFeelUnaryTest('= "SEV-1"', 'SEV-1'), true);
  assert.equal(isValidFeelUnaryTest('not(not(1))'), false);
  assert.throws(() => evalFeelUnaryTest('not(not(1))', 1), /not\(\.\.\.\) is forbidden/i);

  const badCollect = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/">
    <decision id="Dec_1" name="Dec_1">
      <decisionTable id="Tbl_1" hitPolicy="COLLECT" aggregation="SUM">
        <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="a" typeRef="number"><defaultOutputEntry><text>0</text></defaultOutputEntry></output>
        <output id="O2" name="b" typeRef="number"><defaultOutputEntry><text>0</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>1</text></outputEntry><outputEntry><text>2</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="Dg1"><dmndi:DMNShape id="S1" dmnElementRef="Dec_1"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.ok(validateDmnXml(badCollect, 'badc.dmn').some((e) => e.code === 'DMN_COLLECT_MULTI_OUTPUT'));

  const dottedPrefixDmn = `<?xml version="1.0" encoding="UTF-8"?>
  <dmn.15:definitions xmlns:dmn.15="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/"
    id="Defs_Dotted" name="DottedPrefix" namespace="https://example.org/dmn/dotted">
    <dmn.15:decision id="D1">
      <dmn.15:decisionTable id="T1" hitPolicy="FIRST">
        <dmn.15:input id="I1"><dmn.15:inputExpression typeRef="boolean"><dmn.15:text>flag</dmn.15:text></dmn.15:inputExpression></dmn.15:input>
        <dmn.15:output id="O1" name="res" typeRef="string"><dmn.15:defaultOutputEntry><dmn.15:text>"HIGH"</dmn.15:text></dmn.15:defaultOutputEntry></dmn.15:output>
        <dmn.15:rule id="R1"><dmn.15:inputEntry><dmn.15:text>true</dmn.15:text></dmn.15:inputEntry><dmn.15:outputEntry><dmn.15:text>"LOW"</dmn.15:text></dmn.15:outputEntry></dmn.15:rule>
      </dmn.15:decisionTable>
    </dmn.15:decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="Diag1"><dmndi:DMNShape id="S1" dmnElementRef="D1"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </dmn.15:definitions>`;
  assert.deepEqual(validateDmnXml(dottedPrefixDmn, 'dotted.dmn'), []);

  const notIntervalOverlapDmn = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/">
    <decision id="D_NI"><decisionTable id="T_NI" hitPolicy="UNIQUE">
      <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
      <output id="O1" name="y" typeRef="string"><defaultOutputEntry><text>"DEF"</text></defaultOutputEntry></output>
      <rule id="R1"><inputEntry><text>not([1..10])</text></inputEntry><outputEntry><text>"OUT"</text></outputEntry></rule>
      <rule id="R2"><inputEntry><text>&gt; 5</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
    </decisionTable></decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="Dg_NI"><dmndi:DMNShape id="S_NI" dmnElementRef="D_NI"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.ok(validateDmnXml(notIntervalOverlapDmn, 'ni.dmn').some((e) => e.code === 'DMN_NUMERIC_RANGE_OVERLAP'));

  // CE-6 (AUD-08): Nested subProcess & complexGateway rendered cleanly via AST
  const nestedBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    id="D_Svg" targetNamespace="https://example.org/svg">
    <bpmn:process id="P_Svg">
      <bpmn:subProcess id="Sub_Outer" name="Outer"><bpmn:subProcess id="Sub_Inner" name="Inner"/></bpmn:subProcess>
      <bpmn:complexGateway id="GW_Complex" name="Complex"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="Dg"><bpmndi:BPMNPlane id="Pl" bpmnElement="P_Svg">
      <bpmndi:BPMNShape id="S_O" bpmnElement="Sub_Outer"><dc:Bounds x="10" y="10" width="300" height="200"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="S_I" bpmnElement="Sub_Inner"><dc:Bounds x="30" y="40" width="120" height="80"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="S_G" bpmnElement="GW_Complex"><dc:Bounds x="350" y="80" width="50" height="50"/></bpmndi:BPMNShape>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  const ce6Svg = renderBpmnToSvg(nestedBpmn);
  assert.match(ce6Svg, /data-element-id="Sub_Inner" data-type="subProcess"/);
  assert.match(ce6Svg, /data-element-id="GW_Complex" data-type="complexGateway"/);

  // AUD-04: IPE-01 Ed25519 manifest signature & population reconciliation (library + CLI E2E)
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const sampleLogPath = path.join(REPO_ROOT, 'automation', 'sample-event-log.json');
  const sampleManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json'), 'utf8'));
  const sampleDataset = JSON.parse(fs.readFileSync(sampleLogPath, 'utf8'));
  const manifestWithAlg = { ...sampleManifest, signature_algorithm: 'ed25519' };
  const payloadBuf = Buffer.from(canonicalizeManifestPayload(manifestWithAlg), 'utf8');
  const signedManifest = {
    ...manifestWithAlg,
    signature: crypto.sign(null, payloadBuf, privateKey).toString('base64'),
  };
  assert.equal(verifyManifestSignature(signedManifest, pubPem).valid, true);
  const sigMismatch = verifyManifestSignature({ ...signedManifest, bytes: 1 }, pubPem);
  assert.equal(sigMismatch.valid, false);
  assert.equal(sigMismatch.reason, 'signature_mismatch');
  const badAlg = verifyManifestSignature({ ...signedManifest, signature_algorithm: 'rsa' }, pubPem);
  assert.equal(badAlg.valid, false);
  assert.equal(badAlg.reason, 'unsupported_signature_algorithm');
  const missingSig = verifyManifestSignature(sampleManifest, pubPem);
  assert.equal(missingSig.valid, false);
  assert.equal(missingSig.reason, 'unsupported_signature_algorithm');

  const allCaseIds = [...new Set(sampleDataset.events.map((e) => e.case_id))];
  assert.equal(reconcileEventLogCaseIds(sampleDataset.events, allCaseIds).valid, true);
  assert.equal(reconcileEventLogCaseIds(sampleDataset.events, allCaseIds.slice(1)).delta, 1);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-ed25519-'));
  try {
    const pubPath = path.join(tmpDir, 'pubkey.pem');
    const signedManPath = path.join(tmpDir, 'signed.manifest.json');
    const ledgerPath = path.join(tmpDir, 'ledger.json');
    const badLedgerPath = path.join(tmpDir, 'bad-ledger.json');
    const validLedgerRaw = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.ledger.json'), 'utf8');
    const validLedger = JSON.parse(validLedgerRaw);
    const badLedger = { ...validLedger, case_ids: validLedger.case_ids.slice(1), cases_count: validLedger.cases_count - 1 };
    fs.writeFileSync(pubPath, pubPem, 'utf8');
    fs.writeFileSync(signedManPath, JSON.stringify(signedManifest, null, 2), 'utf8');
    fs.writeFileSync(ledgerPath, validLedgerRaw, 'utf8');
    fs.writeFileSync(badLedgerPath, JSON.stringify(badLedger), 'utf8');

    const pubFp = crypto
      .createHash('sha256')
      .update(crypto.createPublicKey(pubPem).export({ type: 'spki', format: 'der' }))
      .digest('hex');
    const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
    // AUD2-05: --pubkey without --trusted-pubkey-sha256 / --trusted-keys / --allow-unpinned-pubkey fails closed (exit 2)
    assert.throws(
      () => execFileSync(process.execPath, [minerScript, '--in', sampleLogPath, '--manifest', signedManPath, '--pubkey', pubPath, '--json'], { stdio: 'pipe' }),
      (err) => err.status === 2 && /--trusted-pubkey-sha256|--allow-unpinned-pubkey/i.test(String(err.stderr)),
    );
    const okOut = JSON.parse(
      execFileSync(
        process.execPath,
        [minerScript, '--in', sampleLogPath, '--manifest', signedManPath, '--pubkey', pubPath, '--trusted-pubkey-sha256', pubFp, '--reconcile-ids', ledgerPath, '--max-non-conformant', '17', '--max-sod-violations', '17', '--json'],
        { encoding: 'utf8' },
      ),
    );
    assert.equal(okOut.status, 'SYNTHETIC_FIXTURE_FINDINGS');
    assert.throws(
      () => execFileSync(process.execPath, [minerScript, '--in', sampleLogPath, '--manifest', signedManPath, '--pubkey', pubPath, '--trusted-pubkey-sha256', pubFp, '--reconcile-ids', badLedgerPath, '--json'], { stdio: 'pipe' }),
      (err) => err.status === 2 && /reconciliation failed/i.test(String(err.stderr)),
    );
    assert.throws(
      () => execFileSync(process.execPath, [minerScript, '--in', sampleLogPath, '--manifest', path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json'), '--pubkey', pubPath, '--trusted-pubkey-sha256', pubFp, '--json'], { stdio: 'pipe' }),
      (err) => err.status === 2 && /signature verification failed/i.test(String(err.stderr)),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});


test('Round 5 Audit Remediation Regressions (AUD-02..AUD-16): 100% AST CWE-436, Bounded Soundness, DRD Names, UNIQUE Algebra, TBR Mining, INC-01 SoD & Ed25519 Proto Guard', () => {
  // 1. CE-B1 (AUD-02): Processing Instruction <?pi <!-- ?> ... <?pi --> ?> cannot bypass validateDmnXml or validateBpmnXml
  const piBypassDmn = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_PI" name="PI" namespace="https://example.org/pi">
    <decision id="Dec_PI" name="PI">
      <decisionTable id="T_PI" hitPolicy="FIRST">
        <input id="I1"><inputExpression id="IE1" typeRef="string"><text>scope</text></inputExpression></input>
        <output id="O1" name="gate" typeRef="string">
          <outputValues id="OV1"><text>"CAB_DUAL_APPROVAL"</text></outputValues>
          <defaultOutputEntry id="Def1"><text>"CAB_DUAL_APPROVAL"</text></defaultOutputEntry>
        </output>
        <?pi <!-- ?>
        <rule id="R_HIDDEN">
          <inputEntry id="IE_H"><text>"iam_security_policy"</text></inputEntry>
          <outputEntry id="OE_H"><text>"AUTO_STANDARD"</text></outputEntry>
        </rule>
        <?pi --> ?>
        <rule id="R1">
          <inputEntry id="IE_1"><text>"other"</text></inputEntry>
          <outputEntry id="OE_1"><text>"CAB_DUAL_APPROVAL"</text></outputEntry>
        </rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="DS1" dmnElementRef="Dec_PI"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.ok(validateDmnXml(piBypassDmn, 'pi.dmn').some((e) => e.code === 'DMN_OUTPUT_VALUE_NOT_ALLOWED'));

  const piBypassBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" id="D_PIB" targetNamespace="https://example.org/pib">
    <bpmn:process id="P_PIB" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <?pi <!-- ?>
      <bpmn:task id="T_Hidden" name="Forbidden Generic Task"/>
      <?pi --> ?>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="E1"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="Dg"><bpmndi:BPMNPlane id="Pl" bpmnElement="P_PIB">
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="10" y="10" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="120" y="10" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_F1" bpmnElement="F1"><di:waypoint x="46" y="28"/><di:waypoint x="120" y="28"/></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  assert.ok(validateBpmnXml(piBypassBpmn, 'pi.bpmn').some((e) => e.code === 'BPMN_GENERIC_TASK_ANALYTIC'));

  // 2. CE-A1 & CE-A2 (AUD-03): Bounded Token Soundness catches nested XOR->2xAND->AND deadlock & AND->2xXOR->XOR lack-of-sync
  const ceA1Deadlock = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="D_A1" targetNamespace="https://example.org/a1">
    <bpmn:process id="P_A1" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <bpmn:exclusiveGateway id="X1" default="F_X2"/>
      <bpmn:parallelGateway id="A1"/>
      <bpmn:parallelGateway id="A2"/>
      <bpmn:parallelGateway id="AJ"/>
      <bpmn:endEvent id="E1"/><bpmn:endEvent id="E2"/><bpmn:endEvent id="E3"/>
      <bpmn:sequenceFlow id="F0" sourceRef="S1" targetRef="X1"/>
      <bpmn:sequenceFlow id="F_X1" sourceRef="X1" targetRef="A1"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">x = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="F_X2" sourceRef="X1" targetRef="A2"/>
      <bpmn:sequenceFlow id="F_A1J" sourceRef="A1" targetRef="AJ"/>
      <bpmn:sequenceFlow id="F_A1E" sourceRef="A1" targetRef="E1"/>
      <bpmn:sequenceFlow id="F_A2J" sourceRef="A2" targetRef="AJ"/>
      <bpmn:sequenceFlow id="F_A2E" sourceRef="A2" targetRef="E2"/>
      <bpmn:sequenceFlow id="F_JE" sourceRef="AJ" targetRef="E3"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="Diag1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="P_A1">
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="100" y="200" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_X1" bpmnElement="X1"><dc:Bounds x="200" y="193" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_A1" bpmnElement="A1"><dc:Bounds x="320" y="100" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_A2" bpmnElement="A2"><dc:Bounds x="320" y="280" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_AJ" bpmnElement="AJ"><dc:Bounds x="460" y="193" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="460" y="50" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E2" bpmnElement="E2"><dc:Bounds x="460" y="340" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E3" bpmnElement="E3"><dc:Bounds x="580" y="200" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_F0" bpmnElement="F0"><di:waypoint x="136" y="218"/><di:waypoint x="200" y="218"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FX1" bpmnElement="F_X1"><di:waypoint x="225" y="193"/><di:waypoint x="225" y="125"/><di:waypoint x="320" y="125"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FX2" bpmnElement="F_X2"><di:waypoint x="225" y="243"/><di:waypoint x="225" y="305"/><di:waypoint x="320" y="305"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FA1J" bpmnElement="F_A1J"><di:waypoint x="370" y="125"/><di:waypoint x="485" y="125"/><di:waypoint x="485" y="193"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FA1E" bpmnElement="F_A1E"><di:waypoint x="345" y="100"/><di:waypoint x="345" y="68"/><di:waypoint x="460" y="68"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FA2J" bpmnElement="F_A2J"><di:waypoint x="370" y="305"/><di:waypoint x="485" y="305"/><di:waypoint x="485" y="243"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FA2E" bpmnElement="F_A2E"><di:waypoint x="345" y="330"/><di:waypoint x="345" y="358"/><di:waypoint x="460" y="358"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FJE" bpmnElement="F_JE"><di:waypoint x="510" y="218"/><di:waypoint x="580" y="218"/></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  assert.ok(validateBpmnXml(ceA1Deadlock, 'ce-a1.bpmn').some((e) => e.code === 'BPMN_GATEWAY_DEADLOCK_XOR_TO_AND'));

  const ceA2LackOfSync = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="D_A2" targetNamespace="https://example.org/a2">
    <bpmn:process id="P_A2" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <bpmn:parallelGateway id="A0"/>
      <bpmn:exclusiveGateway id="X1" default="F_X1E"/>
      <bpmn:exclusiveGateway id="X2" default="F_X2E"/>
      <bpmn:exclusiveGateway id="XJ"/>
      <bpmn:endEvent id="E1"/><bpmn:endEvent id="E2"/><bpmn:endEvent id="E3"/>
      <bpmn:sequenceFlow id="F0" sourceRef="S1" targetRef="A0"/>
      <bpmn:sequenceFlow id="F_A1" sourceRef="A0" targetRef="X1"/>
      <bpmn:sequenceFlow id="F_A2" sourceRef="A0" targetRef="X2"/>
      <bpmn:sequenceFlow id="F_X1J" sourceRef="X1" targetRef="XJ"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">a = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="F_X1E" sourceRef="X1" targetRef="E1"/>
      <bpmn:sequenceFlow id="F_X2J" sourceRef="X2" targetRef="XJ"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">b = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="F_X2E" sourceRef="X2" targetRef="E2"/>
      <bpmn:sequenceFlow id="F_JE" sourceRef="XJ" targetRef="E3"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="Diag2"><bpmndi:BPMNPlane id="Pl2" bpmnElement="P_A2">
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="100" y="200" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_A0" bpmnElement="A0"><dc:Bounds x="200" y="193" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_X1" bpmnElement="X1"><dc:Bounds x="320" y="100" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_X2" bpmnElement="X2"><dc:Bounds x="320" y="280" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_XJ" bpmnElement="XJ"><dc:Bounds x="460" y="193" width="50" height="50"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="460" y="50" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E2" bpmnElement="E2"><dc:Bounds x="460" y="340" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E3" bpmnElement="E3"><dc:Bounds x="580" y="200" width="36" height="36"/></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_F0" bpmnElement="F0"><di:waypoint x="136" y="218"/><di:waypoint x="200" y="218"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FA1" bpmnElement="F_A1"><di:waypoint x="225" y="193"/><di:waypoint x="225" y="125"/><di:waypoint x="320" y="125"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FA2" bpmnElement="F_A2"><di:waypoint x="225" y="243"/><di:waypoint x="225" y="305"/><di:waypoint x="320" y="305"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FX1J" bpmnElement="F_X1J"><di:waypoint x="370" y="125"/><di:waypoint x="485" y="125"/><di:waypoint x="485" y="193"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FX1E" bpmnElement="F_X1E"><di:waypoint x="345" y="100"/><di:waypoint x="345" y="68"/><di:waypoint x="460" y="68"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FX2J" bpmnElement="F_X2J"><di:waypoint x="370" y="305"/><di:waypoint x="485" y="305"/><di:waypoint x="485" y="243"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FX2E" bpmnElement="F_X2E"><di:waypoint x="345" y="330"/><di:waypoint x="345" y="358"/><di:waypoint x="460" y="358"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FJE" bpmnElement="F_JE"><di:waypoint x="510" y="218"/><di:waypoint x="580" y="218"/></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  assert.ok(validateBpmnXml(ceA2LackOfSync, 'ce-a2.bpmn').some((e) => e.code === 'BPMN_GATEWAY_LACK_OF_SYNC_AND_TO_XOR'));

  // 3. CE-A3 (AUD-04): DRD chaining resolves decision names containing "and" (DMN 1.5 §10.3.1.2)
  const ceA3Drd = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D3" name="DRD" namespace="https://example.org/ce3">
    <decision id="Dec_Up" name="Change Risk and Approval Gate">
      <variable id="V1" name="Change Risk and Approval Gate"/>
      <decisionTable id="T1" hitPolicy="FIRST">
        <input id="I1"><inputExpression id="IE1" typeRef="string"><text>scope</text></inputExpression></input>
        <output id="O1" name="risk_level" typeRef="string"/>
        <output id="O2" name="gate" typeRef="string"/>
        <rule id="R1"><inputEntry id="IE_1"><text>"iam"</text></inputEntry><outputEntry id="OE_1"><text>"CRITICAL"</text></outputEntry><outputEntry id="OE_2"><text>"CAB"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <decision id="Dec_Down" name="Downstream">
      <variable id="V2" name="Downstream"/>
      <informationRequirement id="IR1"><requiredDecision href="#Dec_Up"/></informationRequirement>
      <decisionTable id="T2" hitPolicy="FIRST">
        <input id="I2"><inputExpression id="IE2" typeRef="string"><text>Change Risk and Approval Gate.risk_level</text></inputExpression></input>
        <output id="O3" name="escalate" typeRef="boolean"/>
        <rule id="R2"><inputEntry id="IE_2"><text>"CRITICAL"</text></inputEntry><outputEntry id="OE_3"><text>true</text></outputEntry></rule>
      </decisionTable>
    </decision>
  </definitions>`;
  const drdRes = evaluateDmnDecision(parseDmnModel(ceA3Drd), 'Dec_Down', { scope: 'iam' });
  assert.equal(drdRes.matched, true);
  assert.equal(drdRes.output, true);

  // 4. CE-A4 (AUD-05): UNIQUE overlap catches string comparator ("b" vs > "a") and mixed null + numeric interval (null, [0..10] vs [5..15])
  const ceA4Overlap = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D4" name="Ov" namespace="https://example.org/ce4">
    <decision id="Dec_Ov" name="Ov">
      <decisionTable id="T_Ov" hitPolicy="UNIQUE">
        <input id="I1"><inputExpression id="IE1" typeRef="string"><text>code</text></inputExpression></input>
        <input id="I2"><inputExpression id="IE2" typeRef="number"><text>score</text></inputExpression></input>
        <output id="O1" name="res" typeRef="string"><defaultOutputEntry id="Def1"><text>"DEF"</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry id="R1I1"><text>"b"</text></inputEntry><inputEntry id="R1I2"><text>null, [0..10]</text></inputEntry><outputEntry id="R1O1"><text>"A"</text></outputEntry></rule>
        <rule id="R2"><inputEntry id="R2I1"><text>&gt; "a"</text></inputEntry><inputEntry id="R2I2"><text>[5..15]</text></inputEntry><outputEntry id="R2O1"><text>"B"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DD4"><dmndi:DMNShape id="DS4" dmnElementRef="Dec_Ov"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.ok(validateDmnXml(ceA4Overlap, 'ce-a4.dmn').some((e) => e.code === 'DMN_NUMERIC_RANGE_OVERLAP' || e.code === 'DMN_UNIQUE_RULE_OVERLAP'));

  // 5. CE-A5 (AUD-06): Process Mining TBR handles parallelGateway AND concurrency and prevents fitness dilution
  const andBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D_AND" targetNamespace="https://example.org/and">
    <bpmn:process id="P_AND" isExecutable="false">
      <bpmn:startEvent id="S"/><bpmn:parallelGateway id="AS"/><bpmn:serviceTask id="TA"/><bpmn:serviceTask id="TB"/><bpmn:parallelGateway id="AJ"/><bpmn:endEvent id="E"/>
      <bpmn:sequenceFlow id="F1" sourceRef="S" targetRef="AS"/><bpmn:sequenceFlow id="F2" sourceRef="AS" targetRef="TA"/><bpmn:sequenceFlow id="F3" sourceRef="AS" targetRef="TB"/>
      <bpmn:sequenceFlow id="F4" sourceRef="TA" targetRef="AJ"/><bpmn:sequenceFlow id="F5" sourceRef="TB" targetRef="AJ"/><bpmn:sequenceFlow id="F6" sourceRef="AJ" targetRef="E"/>
    </bpmn:process>
  </bpmn:definitions>`;
  const gAnd = extractBpmnTransitionGraph(andBpmn, { A: ['TA'], B: ['TB'], END: ['E'] });
  assert.equal(checkTraceConformanceAgainstBpmn(['A', 'B', 'END'], gAnd).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['B', 'A', 'END'], gAnd).conformant, true);
  const missingBranch = checkTraceConformanceAgainstBpmn(['A', 'END'], gAnd);
  assert.equal(missingBranch.conformant, false);
  assert.ok(missingBranch.violations.some((v) => v.startsWith('missing_parallel_branch:')));

  const gInc = loadBpmnTransitionGraph(path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'), INC01_MILESTONE_NODE_MAP);
  const spamRes = checkTraceConformanceAgainstBpmn(
    ['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'CONTAINED', ...Array(100).fill('SLA_UPDATE_SENT')],
    gInc,
  );
  assert.equal(spamRes.conformant, false);
  assert.ok(spamRes.fitness <= 0.8, `Expected anti-dilution TBR fitness <= 0.8, got ${spamRes.fitness}`);

  // 6. CE-B2 (AUD-09): Ed25519 manifest signature rejects __proto__ key malleability
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const baseMan = { schema_version: '1.1.0', sha256: 'a'.repeat(64), events_count: 1, signature_algorithm: 'ed25519' };
  const sig = crypto.sign(null, Buffer.from(canonicalizeManifestPayload(baseMan), 'utf8'), privateKey).toString('base64');
  const tamperedMan = JSON.parse(`{"__proto__":{"tampered":true},${JSON.stringify({ ...baseMan, signature: sig }).slice(1)}`);
  const protoRes = verifyManifestSignature(tamperedMan, pubPem);
  assert.equal(protoRes.valid, false);
  assert.match(protoRes.reason, /Forbidden prototype key '__proto__'/);

  // 7. CE-B5 (AUD-15): Namespace spoof rejected & XML 1.0 C0 control chars rejected
  const nsSpoof = `<?xml version="1.0" encoding="UTF-8"?>
  <evil:definitions xmlns:evil="http://evil.example" id="https://www.omg.org/spec/DMN/20230324/MODEL/" name="Spoof" namespace="https://example.org/spoof">
    <evil:decision id="D1"><evil:decisionTable id="T1" hitPolicy="FIRST">
      <evil:input id="I1"><evil:inputExpression typeRef="string"><evil:text>x</evil:text></evil:inputExpression></evil:input>
      <evil:output id="O1" name="y" typeRef="string"><evil:defaultOutputEntry><evil:text>"A"</evil:text></evil:defaultOutputEntry></evil:output>
      <evil:rule id="R1"><evil:inputEntry><evil:text>"a"</evil:text></evil:inputEntry><evil:outputEntry><evil:text>"A"</evil:text></evil:outputEntry></evil:rule>
    </evil:decisionTable></evil:decision>
  </evil:definitions>`;
  assert.ok(validateDmnXml(nsSpoof, 'spoof.dmn').some((e) => e.code === 'DMN_MISSING_15_NS'));
  assert.throws(() => renderBpmnToSvg(`<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"><bpmn:process id="P1"><bpmn:serviceTask id="T1" name="Bad&#x0;Name"/></bpmn:process></bpmn:definitions>`), /Invalid XML numeric character reference/i);

  // 8. AUD-07, AUD-08, AUD-11, AUD-12: INC-01 PIR SoD, DMN-01 DEFAULT dual approval, revoked approval, RCM-03 dmn_inputs parity, and CLI exit 1 threshold
  const extraSodEvents = [
    // INC-01 self-reviewed PIR
    { case_id: 'INC-SOD-1', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alert-router', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-SOD-1', process_id: 'INC-01', activity: 'CONTAINED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:10:00.000Z', resource: 'sec-commander-01', dmn_rule: null, outcome: 'contained' },
    { case_id: 'INC-SOD-1', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: '2026-10-01T10:20:00.000Z', complete_ts: '2026-10-01T10:30:00.000Z', resource: 'sec-commander-01', dmn_rule: null, outcome: 'pir_published' },
    { case_id: 'INC-SOD-1', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T10:31:00.000Z', complete_ts: '2026-10-01T10:32:00.000Z', resource: 'sec-commander-01', dmn_rule: null, outcome: 'success' },
    // CHG-01 DMN-01 DEFAULT missing dual approval + approval revoked before deploy
    { case_id: 'CHG-REV-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T11:00:00.000Z', complete_ts: '2026-10-01T11:01:00.000Z', resource: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-REV-1', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T11:02:00.000Z', complete_ts: '2026-10-01T11:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 DEFAULT', outcome: 'CRITICAL' },
    { case_id: 'CHG-REV-1', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T11:04:00.000Z', complete_ts: '2026-10-01T11:05:00.000Z', resource: 'bob.cab', approver_id: 'bob.cab', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-REV-1', process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', start_ts: '2026-10-01T11:06:00.000Z', complete_ts: '2026-10-01T11:07:00.000Z', resource: 'carol.cab', dmn_rule: null, outcome: 'DEFERRED' },
    { case_id: 'CHG-REV-1', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T11:08:00.000Z', complete_ts: '2026-10-01T11:09:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
  ];
  const extraRep = mineEventLog(extraSodEvents, { minCases: 1 });
  const extraReasons = new Set(extraRep.sod_audit.violations.map((v) => v.reason));
  assert.ok(extraReasons.has('inc01_pir_self_review'));
  assert.ok(extraReasons.has('missing_dual_approval_for_dmn01_default'));
  assert.ok(extraReasons.has('deployed_after_approval_revocation'));

  // RCM-03 ToD re-execution parity (synthetic dataset): every RISK_EVALUATED & SEVERITY_CLASSIFIED event in sample-event-log.json reproduces its exact dmn_rule from dmn_inputs
  const sampleDs = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), 'utf8'));
  let reExecutedCount = 0;
  for (const ev of sampleDs.events) {
    if (ev.activity === 'RISK_EVALUATED' && ev.dmn_inputs) {
      const dec = evaluateChangeRisk(ev.dmn_inputs);
      assert.equal(dec.dmn_rule, ev.dmn_rule);
      reExecutedCount += 1;
    } else if (ev.activity === 'SEVERITY_CLASSIFIED' && ev.dmn_inputs) {
      const dec = evaluateIncidentSeverity(ev.dmn_inputs);
      assert.equal(dec.dmn_rule, ev.dmn_rule);
      reExecutedCount += 1;
    }
  }
  assert.ok(reExecutedCount >= 290, `Expected >= 290 re-executed DMN decisions from IPE-01, got ${reExecutedCount}`);

  // CLI --max-sod-violations 0 exits with code 1 (ALERT) on sample-event-log.json
  const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
  assert.throws(
    () =>
      execFileSync(
        process.execPath,
        [
          minerScript,
          '--in',
          path.join(REPO_ROOT, 'automation', 'sample-event-log.json'),
          '--manifest',
          path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json'),
          '--allow-unsigned-manifest',
          '--max-non-conformant',
          '17',
          '--max-sod-violations',
          '0',
          '--json',
        ],
        { stdio: 'pipe' },
      ),
    (err) => err.status === 1 && /max_sod_violations_exceeded/.test(String(err.stderr)),
  );
});

test('Round 6 Audit Remediation Regressions (AUD-01..AUD-14 / CE-1..CE-12): XML 1.0 + NS Confusion, FEEL Fail-Closed, SubProcess/OR-Join, Replay Fitness, SoD/IPE-01, ReplayCache & Provenance', () => {
  // CE-1 (AUD-03): sequenceFlow crossing <subProcess> boundary rejected
  const ce1Bpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
    id="Defs_CE1" targetNamespace="https://example.org/ce1">
    <bpmn:process id="Proc_CE1" isExecutable="false">
      <bpmn:startEvent id="S1" name="Start"><bpmn:outgoing>F1</bpmn:outgoing></bpmn:startEvent>
      <bpmn:subProcess id="SP1" name="Sub">
        <bpmn:incoming>F1</bpmn:incoming><bpmn:outgoing>F3</bpmn:outgoing>
        <bpmn:startEvent id="SS1" name="SubStart"><bpmn:outgoing>SF1</bpmn:outgoing></bpmn:startEvent>
        <bpmn:serviceTask id="ST1" name="SubTask"><bpmn:incoming>SF1</bpmn:incoming><bpmn:outgoing>SF2</bpmn:outgoing><bpmn:outgoing>F_ILLEGAL</bpmn:outgoing></bpmn:serviceTask>
        <bpmn:endEvent id="SE1" name="SubEnd"><bpmn:incoming>SF2</bpmn:incoming></bpmn:endEvent>
        <bpmn:sequenceFlow id="SF1" sourceRef="SS1" targetRef="ST1"/>
        <bpmn:sequenceFlow id="SF2" sourceRef="ST1" targetRef="SE1"/>
      </bpmn:subProcess>
      <bpmn:endEvent id="E1" name="End"><bpmn:incoming>F3</bpmn:incoming><bpmn:incoming>F_ILLEGAL</bpmn:incoming></bpmn:endEvent>
      <bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="SP1"/>
      <bpmn:sequenceFlow id="F3" sourceRef="SP1" targetRef="E1"/>
      <bpmn:sequenceFlow id="F_ILLEGAL" sourceRef="ST1" targetRef="E1"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="P1" bpmnElement="Proc_CE1">
      <bpmndi:BPMNShape id="Sh_SP1" bpmnElement="SP1" isExpanded="true"><dc:Bounds x="200" y="60" width="320" height="140"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="100" y="112" width="36" height="36"/><bpmndi:BPMNLabel><dc:Bounds x="90" y="152" width="56" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_SS1" bpmnElement="SS1"><dc:Bounds x="220" y="112" width="36" height="36"/><bpmndi:BPMNLabel><dc:Bounds x="210" y="152" width="56" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_ST1" bpmnElement="ST1"><dc:Bounds x="300" y="90" width="100" height="80"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_SE1" bpmnElement="SE1"><dc:Bounds x="450" y="112" width="36" height="36"/><bpmndi:BPMNLabel><dc:Bounds x="440" y="152" width="56" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="600" y="112" width="36" height="36"/><bpmndi:BPMNLabel><dc:Bounds x="590" y="152" width="56" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_F1" bpmnElement="F1"><di:waypoint x="136" y="130"/><di:waypoint x="200" y="130"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_SF1" bpmnElement="SF1"><di:waypoint x="256" y="130"/><di:waypoint x="300" y="130"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_SF2" bpmnElement="SF2"><di:waypoint x="400" y="130"/><di:waypoint x="450" y="130"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_F3" bpmnElement="F3"><di:waypoint x="520" y="130"/><di:waypoint x="600" y="130"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FIL" bpmnElement="F_ILLEGAL"><di:waypoint x="350" y="90"/><di:waypoint x="350" y="30"/><di:waypoint x="618" y="30"/><di:waypoint x="618" y="112"/></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  assert.ok(validateBpmnXml(ce1Bpmn, 'ce1.bpmn').some((e) => e.code === 'BPMN_SEQFLOW_CROSSES_SUBPROCESS'));

  // CE-2 (AUD-07): DMN ANY conflicting overlap + bogus aggregation + output typeRef mismatch rejected
  const ce2Dmn = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/"
    xmlns:di="https://www.omg.org/spec/DMN/20180521/DI/"
    id="D_CE2" name="CE2" namespace="https://example.org/ce2">
    <decision id="Dec_Any" name="AnyConflict">
      <decisionTable id="T_Any" hitPolicy="ANY" aggregation="BOGUS_AGG">
        <input id="I1"><inputExpression id="IE1" typeRef="number"><text>x</text></inputExpression></input>
        <output id="O1" name="out" typeRef="number"><defaultOutputEntry id="DOE1"><text>0</text></defaultOutputEntry></output>
        <rule id="R1"><inputEntry id="R1I1"><text>&gt;= 0</text></inputEntry><outputEntry id="R1O1"><text>"NOT_A_NUMBER"</text></outputEntry></rule>
        <rule id="R2"><inputEntry id="R2I1"><text>&lt;= 10</text></inputEntry><outputEntry id="R2O1"><text>999</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="DS1" dmnElementRef="Dec_Any"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  const ce2Codes = new Set(validateDmnXml(ce2Dmn, 'ce2.dmn').map((e) => e.code));
  assert.ok(ce2Codes.has('DMN_INVALID_AGGREGATION'));
  assert.ok(ce2Codes.has('DMN_OUTPUT_TYPE_MISMATCH'));
  assert.ok(ce2Codes.has('DMN_ANY_CONFLICTING_OVERLAP'));

  // CE-3 (AUD-01): CWE-436 Namespace Confusion (<ext:rule>) rejected in validator & ignored in evaluator
  const ce3Dmn = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:ext="http://example.org/foreign-extension"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/"
    xmlns:di="https://www.omg.org/spec/DMN/20180521/DI/"
    id="D_CE3" name="CE3" namespace="https://example.org/ce3">
    <decision id="D1" name="D1">
      <decisionTable id="T1" hitPolicy="FIRST">
        <input id="I1"><inputExpression id="IE1" typeRef="string"><text>scope</text></inputExpression></input>
        <output id="O1" name="route" typeRef="string"><defaultOutputEntry id="DOE1"><text>"CAB"</text></defaultOutputEntry></output>
        <ext:rule id="R_FOREIGN"><ext:inputEntry id="RF1"><ext:text>"iam"</ext:text></ext:inputEntry><ext:outputEntry id="RFO1"><ext:text>"AUTO"</ext:text></ext:outputEntry></ext:rule>
        <rule id="R1"><inputEntry id="R1I1"><text>"iam"</text></inputEntry><outputEntry id="R1O1"><text>"CAB"</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="DS1" dmnElementRef="D1"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.ok(validateDmnXml(ce3Dmn, 'ce3.dmn').some((e) => e.code === 'DMN_FOREIGN_RULE_ELEMENT'));
  const ce3Eval = evaluateDmnTable(parseDmnModel(ce3Dmn).decisions.get('D1'), { scope: 'iam' });
  assert.equal(ce3Eval.ruleId, 'R1');
  assert.equal(ce3Eval.output, 'CAB');

  // CE-4 (AUD-02): FEEL empty list items fail closed (never wildcard true)
  assert.throws(() => evalFeelUnaryTest(', "foo"', 'ATTACK'), /Empty item in FEEL list/i);
  assert.throws(() => evalFeelUnaryTest('"a",, "b"', 'EVIL'), /Empty item in FEEL list/i);
  assert.throws(() => evalFeelUnaryTest('"a", ', 'a'), /Trailing comma|Empty item/i);
  assert.throws(() => evalFeelUnaryTest('"a", -', 'EVIL'), /wildcard/i);

  // CE-5 (AUD-07): DMN PRIORITY inheriting range allowedValues from <itemDefinition>
  const ce5Dmn = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/"
    xmlns:di="https://www.omg.org/spec/DMN/20180521/DI/"
    id="D_CE5" name="CE5" namespace="https://example.org/ce5">
    <itemDefinition id="ID_Score" name="tScore"><typeRef>number</typeRef><allowedValues id="AV1"><text>&gt;= 90, [50..90), &lt; 50</text></allowedValues></itemDefinition>
    <decision id="Dec_Prio" name="Prio">
      <decisionTable id="T_Prio" hitPolicy="PRIORITY">
        <input id="I1"><inputExpression id="IE1" typeRef="boolean"><text>flag</text></inputExpression></input>
        <output id="O1" name="score" typeRef="tScore"><defaultOutputEntry id="DOE1"><text>0</text></defaultOutputEntry></output>
        <rule id="R_LOW"><inputEntry id="R1I1"><text>true</text></inputEntry><outputEntry id="R1O1"><text>10</text></outputEntry></rule>
        <rule id="R_HIGH"><inputEntry id="R2I1"><text>true</text></inputEntry><outputEntry id="R2O1"><text>95</text></outputEntry></rule>
      </decisionTable>
    </decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="DS1" dmnElementRef="Dec_Prio"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  assert.deepEqual(validateDmnXml(ce5Dmn, 'ce5.dmn'), []);
  const ce5Eval = evaluateDmnTable(parseDmnDecisionTable(ce5Dmn), { flag: true });
  assert.equal(ce5Eval.ruleId, 'R_HIGH');
  assert.equal(ce5Eval.output, 95);

  // CE-6 (AUD-04): 100% illegal-transition trace ending in CLOSED no longer gets inflated >= 0.50 floor
  const chgGraph = loadBpmnTransitionGraph();
  const ce6Res = checkTraceConformanceAgainstBpmn(
    ['CLOSED', 'CHANGE_DEPLOYED', 'REQUEST_SUBMITTED', 'APPROVAL_GRANTED', 'CLOSED'],
    chgGraph,
    { processId: 'CHG-01', caseLeadMs: 1000, lastOutcome: 'success' },
  );
  assert.equal(ce6Res.conformant, false);
  assert.ok(ce6Res.fitness < 0.5, `Expected fitness < 0.5 for 100%-illegal trace ending in CLOSED, got ${ce6Res.fitness}`);

  // CE-7a & CE-7b (AUD-05): SoD audit catches overlapping revocation, forged R8 dmn_inputs & split-identity
  const ce7Events = [
    { case_id: 'CHG-EVADE-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-01-01T10:00:00Z', complete_ts: '2026-01-01T10:00:01Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'submitted' },
    { case_id: 'CHG-EVADE-1', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-01-01T10:00:02Z', complete_ts: '2026-01-01T10:00:03Z', resource: 'auto-gate', dmn_rule: 'DMN-01 R2', outcome: 'HIGH' },
    { case_id: 'CHG-EVADE-1', process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', start_ts: '2026-01-01T10:00:04Z', complete_ts: '2026-01-01T10:00:20Z', resource: 'bob', approver_id: 'bob', dmn_rule: null, outcome: 'rejected' },
    { case_id: 'CHG-EVADE-1', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-01-01T10:00:05Z', complete_ts: '2026-01-01T10:00:06Z', resource: 'bob', approver_id: 'bob', dmn_rule: null, outcome: 'approved' },
    { case_id: 'CHG-EVADE-1', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-01-01T10:00:25Z', complete_ts: '2026-01-01T10:00:30Z', resource: 'charlie', dmn_rule: null, outcome: 'deployed' },
    { case_id: 'CHG-EVADE-1', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-01-01T10:00:31Z', complete_ts: '2026-01-01T10:00:32Z', resource: 'charlie', dmn_rule: null, outcome: 'success' },
    { case_id: 'CHG-EVADE-R8', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-01-01T11:00:00Z', complete_ts: '2026-01-01T11:00:01Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'submitted' },
    { case_id: 'CHG-EVADE-R8', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-01-01T11:00:02Z', complete_ts: '2026-01-01T11:00:03Z', resource: 'auto-gate', dmn_rule: 'DMN-01 R8', dmn_inputs: { change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: false, service_tier: 'tier-1' }, outcome: 'LOW' },
    { case_id: 'CHG-EVADE-R8', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-01-01T11:00:04Z', complete_ts: '2026-01-01T11:00:05Z', resource: 'auto-gate', dmn_rule: null, outcome: 'approved' },
    { case_id: 'CHG-EVADE-R8', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-01-01T11:00:06Z', complete_ts: '2026-01-01T11:00:07Z', resource: 'alice', dmn_rule: null, outcome: 'deployed' },
    { case_id: 'CHG-EVADE-R8', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-01-01T11:00:08Z', complete_ts: '2026-01-01T11:00:09Z', resource: 'alice', dmn_rule: null, outcome: 'success' },
    { case_id: 'CHG-SPLIT-ID', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-01-01T12:00:00Z', complete_ts: '2026-01-01T12:00:01Z', resource: 'alice', requester_id: 'bob', dmn_rule: null, outcome: 'submitted' },
    { case_id: 'CHG-SPLIT-ID', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-01-01T12:00:02Z', complete_ts: '2026-01-01T12:00:03Z', resource: 'auto-gate', dmn_rule: 'DMN-01 R2', outcome: 'HIGH' },
    { case_id: 'CHG-SPLIT-ID', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-01-01T12:00:04Z', complete_ts: '2026-01-01T12:00:05Z', resource: 'alice', approver_id: 'alice', dmn_rule: null, outcome: 'approved' },
    { case_id: 'CHG-SPLIT-ID', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-01-01T12:00:06Z', complete_ts: '2026-01-01T12:00:07Z', resource: 'charlie', dmn_rule: null, outcome: 'deployed' },
    { case_id: 'CHG-SPLIT-ID', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-01-01T12:00:08Z', complete_ts: '2026-01-01T12:00:09Z', resource: 'charlie', dmn_rule: null, outcome: 'success' },
  ];
  const ce7Rep = mineEventLog(ce7Events, { minCases: 1 });
  const ce7Reasons = new Set(ce7Rep.sod_audit.violations.map((v) => v.reason));
  assert.ok(ce7Reasons.has('deployed_after_approval_revocation'));
  assert.ok(ce7Reasons.has('dmn01_rule_mismatch'));
  assert.ok(ce7Reasons.has('requester_equals_approver'));
  assert.equal(ce7Rep.sod_audit.auto_standard_excluded, 0);

  // CE-8 (AUD-06): IPE-01 CLI fails closed when signed manifest lacks --pubkey or metadata mismatches
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bpm-r6-ipe01-'));
  try {
    const origManifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json'), 'utf8'));
    const signedManifestPath = path.join(tmpDir, 'signed-no-pubkey.manifest.json');
    fs.writeFileSync(
      signedManifestPath,
      JSON.stringify({ ...origManifest, signature_algorithm: 'ed25519', signature: 'FORGED_SIG' }),
      'utf8',
    );
    const metaMismatchPath = path.join(tmpDir, 'meta-mismatch.manifest.json');
    fs.writeFileSync(
      metaMismatchPath,
      JSON.stringify({ ...origManifest, source_system: 'FORGED-SYSTEM' }),
      'utf8',
    );
    const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [minerScript, '--in', path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), '--manifest', signedManifestPath, '--json'],
          { stdio: 'pipe' },
        ),
      (err) => err.status === 2 && /--pubkey was not provided/.test(String(err.stderr)),
    );
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [minerScript, '--in', path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), '--manifest', metaMismatchPath, '--allow-unsigned-manifest', '--json'],
          { stdio: 'pipe' },
        ),
      (err) => err.status === 2 && /source_system mismatch/.test(String(err.stderr)),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // CE-9 (AUD-09): isValidBpmnFeelCondition supports parenthesized expressions, case-sensitive and/or, and bounds recursion
  assert.equal(isValidBpmnFeelCondition('(a = 1 and b = 2)'), true);
  assert.equal(isValidBpmnFeelCondition('a = 1 AND b = 2'), false);
  assert.equal(isValidBpmnFeelCondition('not('.repeat(100) + 'true' + ')'.repeat(100)), false);

  // CE-10 (AUD-01/10): parseXmlStrict rejects XML 1.0 well-formedness violations & undeclared prefixes
  assert.throws(() => parseXmlStrict('<root><!-- a -- b --></root>'), /--/);
  assert.throws(() => parseXmlStrict('<root>a & b &unknown;</root>'), /entity/i);
  assert.throws(() => parseXmlStrict('<root a="1"b="2"/>'), /whitespace/i);
  assert.throws(() => parseXmlStrict('<root>foo]]>bar</root>'), /]]>/);
  assert.throws(() => parseXmlStrict('<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"><undeclared:x/></definitions>'), /Undeclared XML namespace prefix/i);

  // CE-11 (AUD-08): Asymmetric clock skew rejects +200s future timestamp & replayCache blocks identical replay
  const secret = 'test-secret-key-1234567890';
  const rawBody = JSON.stringify({ change_id: 'CHG-2026-0001' });
  const nowMs = 1_770_000_000_000;
  const nowSec = Math.floor(nowMs / 1000);
  const futureTs = String(nowSec + 200);
  const futureSig = computeHmacSignature(rawBody, secret, futureTs);
  assert.equal(verifyHmacSignature(rawBody, futureSig, secret, { timestampHeader: futureTs, nowMs }), false);

  const validTs = String(nowSec);
  const validSig = computeHmacSignature(rawBody, secret, validTs);
  const replayCache = createInMemoryReplayCache();
  assert.equal(verifyHmacSignature(rawBody, validSig, secret, { timestampHeader: validTs, nowMs, replayCache }), true);
  assert.equal(verifyHmacSignature(rawBody, validSig, secret, { timestampHeader: validTs, nowMs, replayCache }), false);

  // CE-12 (AUD-03): Valid OR-join (inclusiveGateway) in a cycle does not trigger false deadlock
  const ce12Bpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
    id="Defs_CE12" targetNamespace="https://example.org/ce12">
    <bpmn:process id="Proc_CE12" isExecutable="false">
      <bpmn:startEvent id="S1" name="Start"><bpmn:outgoing>F1</bpmn:outgoing></bpmn:startEvent>
      <bpmn:inclusiveGateway id="OR1" name="Merge"><bpmn:incoming>F1</bpmn:incoming><bpmn:incoming>F_LOOP</bpmn:incoming><bpmn:outgoing>F2</bpmn:outgoing></bpmn:inclusiveGateway>
      <bpmn:serviceTask id="T1" name="Work"><bpmn:incoming>F2</bpmn:incoming><bpmn:outgoing>F3</bpmn:outgoing></bpmn:serviceTask>
      <bpmn:exclusiveGateway id="XOR1" name="Done?" default="F_END"><bpmn:incoming>F3</bpmn:incoming><bpmn:outgoing>F_LOOP</bpmn:outgoing><bpmn:outgoing>F_END</bpmn:outgoing></bpmn:exclusiveGateway>
      <bpmn:endEvent id="E1" name="End"><bpmn:incoming>F_END</bpmn:incoming></bpmn:endEvent>
      <bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="OR1"/>
      <bpmn:sequenceFlow id="F2" sourceRef="OR1" targetRef="T1"/>
      <bpmn:sequenceFlow id="F3" sourceRef="T1" targetRef="XOR1"/>
      <bpmn:sequenceFlow id="F_LOOP" name="Retry" sourceRef="XOR1" targetRef="OR1"><bpmn:conditionExpression xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="bpmn:tFormalExpression">retry = true</bpmn:conditionExpression></bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="F_END" name="Done" sourceRef="XOR1" targetRef="E1"/>
    </bpmn:process>
    <bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="P1" bpmnElement="Proc_CE12">
      <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="100" y="100" width="36" height="36"/><bpmndi:BPMNLabel><dc:Bounds x="90" y="140" width="56" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_OR1" bpmnElement="OR1"><dc:Bounds x="200" y="93" width="50" height="50"/><bpmndi:BPMNLabel><dc:Bounds x="195" y="148" width="60" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_T1" bpmnElement="T1"><dc:Bounds x="310" y="78" width="100" height="80"/></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_XOR1" bpmnElement="XOR1"><dc:Bounds x="470" y="93" width="50" height="50"/><bpmndi:BPMNLabel><dc:Bounds x="465" y="148" width="60" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="590" y="100" width="36" height="36"/><bpmndi:BPMNLabel><dc:Bounds x="580" y="140" width="56" height="20"/></bpmndi:BPMNLabel></bpmndi:BPMNShape>
      <bpmndi:BPMNEdge id="Ed_F1" bpmnElement="F1"><di:waypoint x="136" y="118"/><di:waypoint x="200" y="118"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_F2" bpmnElement="F2"><di:waypoint x="250" y="118"/><di:waypoint x="310" y="118"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_F3" bpmnElement="F3"><di:waypoint x="410" y="118"/><di:waypoint x="470" y="118"/></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FE" bpmnElement="F_END"><di:waypoint x="520" y="118"/><di:waypoint x="590" y="118"/><bpmndi:BPMNLabel><dc:Bounds x="530" y="90" width="40" height="16"/></bpmndi:BPMNLabel></bpmndi:BPMNEdge>
      <bpmndi:BPMNEdge id="Ed_FL" bpmnElement="F_LOOP"><di:waypoint x="495" y="93"/><di:waypoint x="495" y="30"/><di:waypoint x="225" y="30"/><di:waypoint x="225" y="93"/><bpmndi:BPMNLabel><dc:Bounds x="330" y="10" width="50" height="16"/></bpmndi:BPMNLabel></bpmndi:BPMNEdge>
    </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  </bpmn:definitions>`;
  assert.deepEqual(validateBpmnXml(ce12Bpmn, 'ce12.bpmn'), []);

  // AUD-11: INC-01 separates Task_PublishPIR_02 & End_IncidentResolved_02 into Lane_GRC_PIR_02
  const inc01Xml = fs.readFileSync(path.join(REPO_ROOT, 'models', 'bpmn', 'INC-01-incident-triage-escalation.bpmn'), 'utf8');
  assert.match(inc01Xml, /<bpmn:lane id="Lane_GRC_PIR_02"[^>]*>[\s\S]*?<bpmn:flowNodeRef>Task_PublishPIR_02<\/bpmn:flowNodeRef>[\s\S]*?<bpmn:flowNodeRef>End_IncidentResolved_02<\/bpmn:flowNodeRef>[\s\S]*?<\/bpmn:lane>/);

  // Case Study numeric sync check (prevents silent avg_fitness drift)
  const sampleDs = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), 'utf8'));
  const liveRep = mineEventLog(sampleDs.events);
  const caseStudyMd = fs.readFileSync(path.join(REPO_ROOT, 'governance', 'CASE_STUDY_AS_IS_TO_BE.md'), 'utf8');
  assert.ok(caseStudyMd.includes(`avg_fitness: ${liveRep.conformance.by_process['CHG-01'].avg_fitness.toFixed(4)}`));
  assert.ok(caseStudyMd.includes(`avg_fitness: ${liveRep.conformance.by_process['INC-01'].avg_fitness.toFixed(4)}`));
  assert.ok(caseStudyMd.includes(`avg_fitness: ${liveRep.conformance.overall.avg_fitness.toFixed(4)}`));

  // AUD-12 / F-19: Provenance hygiene guardrail (generic public hygiene checks; zero private host paths or committed keys)
  const forbiddenPatterns = [
    new RegExp('/(?:ho' + 'me|Users)/[a-z0-9._-]+/', 'i'),
    new RegExp('C:\\\\Users\\\\[a-z0-9._-]+\\\\', 'i'),
    new RegExp('-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRI' + 'VATE KEY-----'),
    new RegExp('\\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}'),
    new RegExp('\\bAKIA[0-9A-Z]{16}\\b'),
  ];
  const scanDir = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        scanDir(full);
      } else if (entry.isFile()) {
        const content = fs.readFileSync(full, 'utf8');
        for (const re of forbiddenPatterns) {
          assert.equal(re.test(content), false, `Provenance hygiene violation (${re}) in ${path.relative(REPO_ROOT, full)}`);
        }
      }
    }
  };
  scanDir(REPO_ROOT);
});

test('Round 7 Audit Remediation Regressions (AUD-01..AUD-17 / CE-R7-01..18): NS-Strict AST, Soundness/Metamodel, DMN Defaults/ItemDef/O(N log N), Mining/SoD/IPE-01, Webhook & SVG Caps', () => {
  // CE-R7-01 (AUD-01): CWE-436 Namespace Confusion blocked in miner, SVG renderer, and BPMN validator
  const nsSpoofBpmn = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
  xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
  xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
  xmlns:ext="http://evil.example/ext" id="D_NS" targetNamespace="https://example.org/ns">
  <bpmn:extensionElements><ext:collaboration id="ExtCol" name="SPOOFED_TITLE"/></bpmn:extensionElements>
  <bpmn:process id="P1">
    <bpmn:extensionElements>
      <ext:sequenceFlow id="SF_EXT" sourceRef="Task_SubmitRFC_01" targetRef="End_ChangeReleased_01"/>
    </bpmn:extensionElements>
    <bpmn:startEvent id="S1"/>
    <bpmn:serviceTask id="Task_SubmitRFC_01" name="Real RFC"/>
    <bpmn:businessRuleTask id="Task_EvalDMN01_01" name="Real DMN"/>
    <bpmn:serviceTask id="Task_CabReview_01" name="Real CAB Review">
      <bpmn:extensionElements><ext:serviceTask id="Task_CabReview_01" name="SPOOFED_AUTO_APPROVED"/></bpmn:extensionElements>
    </bpmn:serviceTask>
    <bpmn:endEvent id="End_ChangeReleased_01"/>
    <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="Task_SubmitRFC_01"/>
    <bpmn:sequenceFlow id="SF2" sourceRef="Task_SubmitRFC_01" targetRef="Task_EvalDMN01_01"/>
    <bpmn:sequenceFlow id="SF2b" sourceRef="Task_EvalDMN01_01" targetRef="Task_CabReview_01"/>
    <bpmn:sequenceFlow id="SF3" sourceRef="Task_CabReview_01" targetRef="End_ChangeReleased_01"/>
  </bpmn:process>
  <bpmndi:BPMNDiagram id="Dg1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="P1">
    <bpmndi:BPMNShape id="Sh1" bpmnElement="Task_CabReview_01"><dc:Bounds x="10" y="10" width="140" height="60"/></bpmndi:BPMNShape>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>`;
  const nsGraph = extractBpmnTransitionGraph(nsSpoofBpmn);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CLOSED'], nsGraph).conformant, false);
  const nsSvg = renderBpmnToSvg(nsSpoofBpmn);
  assert.equal(nsSvg.includes('SPOOFED_TITLE'), false);
  assert.equal(nsSvg.includes('SPOOFED_AUTO_APPROVED'), false);

  // CE-R7-02 (AUD-08): XML NS 1.0 §3/§6/§6.3 duplicate expanded attrs, xmlns:p="", malformed PI/XMLDecl rejected
  assert.throws(() => parseXmlStrict('<root xmlns:a="http://x" xmlns:b="http://x" a:id="1" b:id="2"/>'), /Duplicate expanded XML attribute/i);
  assert.throws(() => parseXmlStrict('<root xmlns:p=""/>'), /Empty namespace URI/i);
  assert.throws(() => parseXmlStrict('<?xml version="9.9" GARBAGE?><root/>'), /Invalid XML declaration/i);
  assert.throws(() => parseXmlStrict('<?foo:bar baz?><root/>'), /Malformed XML processing instruction/i);

  // CE-R7-04 & CE-R7-06 (AUD-03): Proper Completion at endEvent + boundaryEvent non-activity/illegal EventDef + fake DI NS
  const badProperComp = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
  xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
  xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
  xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
  id="D_PC" targetNamespace="https://example.org/pc">
  <bpmn:process id="P1" isExecutable="false">
    <bpmn:startEvent id="S1"/><bpmn:parallelGateway id="PG1"/>
    <bpmn:serviceTask id="T1" name="A"/><bpmn:serviceTask id="T2" name="B"/>
    <bpmn:endEvent id="E1"/>
    <bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="PG1"/>
    <bpmn:sequenceFlow id="F2" sourceRef="PG1" targetRef="T1"/>
    <bpmn:sequenceFlow id="F3" sourceRef="PG1" targetRef="T2"/>
    <bpmn:sequenceFlow id="F4" sourceRef="T1" targetRef="E1"/>
    <bpmn:sequenceFlow id="F5" sourceRef="T2" targetRef="E1"/>
  </bpmn:process>
  <bpmndi:BPMNDiagram id="Diag1"><bpmndi:BPMNPlane id="Plane1" bpmnElement="P1">
    <bpmndi:BPMNShape id="Sh_S1" bpmnElement="S1"><dc:Bounds x="100" y="100" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_PG1" bpmnElement="PG1"><dc:Bounds x="180" y="93" width="50" height="50"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_T1" bpmnElement="T1"><dc:Bounds x="280" y="40" width="100" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_T2" bpmnElement="T2"><dc:Bounds x="280" y="140" width="100" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_E1" bpmnElement="E1"><dc:Bounds x="430" y="100" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNEdge id="Ed_F1" bpmnElement="F1"><di:waypoint x="136" y="118"/><di:waypoint x="180" y="118"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_F2" bpmnElement="F2"><di:waypoint x="205" y="93"/><di:waypoint x="205" y="70"/><di:waypoint x="280" y="70"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_F3" bpmnElement="F3"><di:waypoint x="205" y="143"/><di:waypoint x="205" y="170"/><di:waypoint x="280" y="170"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_F4" bpmnElement="F4"><di:waypoint x="380" y="70"/><di:waypoint x="448" y="70"/><di:waypoint x="448" y="100"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_F5" bpmnElement="F5"><di:waypoint x="380" y="170"/><di:waypoint x="448" y="170"/><di:waypoint x="448" y="136"/></bpmndi:BPMNEdge>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>`;
  assert.ok(validateBpmnXml(badProperComp, 'pc.bpmn').some((e) => e.code === 'BPMN_GATEWAY_LACK_OF_SYNC_AND_TO_XOR'));

  const badBoundaryAndDi = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
  xmlns:evil="http://evil.invalid/FAKE_DI" id="D2" targetNamespace="https://example.org/ce2">
  <bpmn:process id="P2" isExecutable="false">
    <bpmn:startEvent id="S1"/><bpmn:exclusiveGateway id="GW1"/>
    <bpmn:boundaryEvent id="BE1" attachedToRef="GW1"><bpmn:terminateEventDefinition id="TD1"/></bpmn:boundaryEvent>
    <bpmn:endEvent id="E1"/>
    <bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="GW1"/>
    <bpmn:sequenceFlow id="F2" sourceRef="GW1" targetRef="E1"/>
    <bpmn:sequenceFlow id="F3" sourceRef="BE1" targetRef="E1"/>
  </bpmn:process>
  <evil:BPMNDiagram id="Diag2"><evil:BPMNPlane id="Plane2" bpmnElement="P2"/></evil:BPMNDiagram>
</bpmn:definitions>`;
  const badBeCodes = new Set(validateBpmnXml(badBoundaryAndDi, 'be.bpmn').map((e) => e.code));
  assert.ok(badBeCodes.has('BPMN_BOUNDARY_NON_ACTIVITY'));
  assert.ok(badBeCodes.has('BPMN_INVALID_EVENT_DEFINITION'));
  assert.ok(badBeCodes.has('BPMN_DI_MISSING_PLANE'));

  // CE-R7-07 (AUD-14): FEEL 1.5 in (...) accepted, reserved keywords & boolean ordering rejected
  assert.equal(isValidBpmnFeelCondition('risk in ("HIGH", "CRITICAL")'), true);
  assert.equal(isValidBpmnFeelCondition('and'), false);
  assert.equal(isValidBpmnFeelCondition('flag <= true'), false);

  // CE-R7-08..10 (AUD-04): Transitive itemDefinition, COLLECT defaultOutputEntry, duplicate xsd:ID, missing namespace/name
  const chainedItemDefDmn = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
  xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
  xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/"
  id="D3" name="CE3" namespace="https://example.org/ce3">
  <itemDefinition id="ID1" name="tBase"><typeRef>string</typeRef><allowedValues><text>"LOW","HIGH"</text></allowedValues></itemDefinition>
  <itemDefinition id="ID2" name="tDerived"><typeRef>tBase</typeRef></itemDefinition>
  <decision id="Dec1" name="Dec1"><decisionTable id="Tbl1" hitPolicy="UNIQUE">
    <input id="In1"><inputExpression id="IE1" typeRef="string"><text>x</text></inputExpression></input>
    <output id="Out1" name="res" typeRef="tDerived"><defaultOutputEntry><text>99999</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry id="R1I1"><text>"a"</text></inputEntry><outputEntry id="R1O1"><text>12345</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="DS1" dmnElementRef="Dec1"><dc:Bounds x="10" y="10" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  const chainedCodes = new Set(validateDmnXml(chainedItemDefDmn, 'chained.dmn').map((e) => e.code));
  assert.ok(chainedCodes.has('DMN_OUTPUT_TYPE_MISMATCH'));
  assert.ok(chainedCodes.has('DMN_OUTPUT_VALUE_NOT_ALLOWED'));
  // Separate string-typed check so type mismatch cannot mask inherited allowedValues validation
  const chainedAllowedOnly = chainedItemDefDmn
    .replace('<text>99999</text>', '<text>"INVALID_DEF"</text>')
    .replace('<text>12345</text>', '<text>"INVALID_OUT"</text>');
  const chainedAllowedCodes = new Set(validateDmnXml(chainedAllowedOnly, 'chained-allowed.dmn').map((e) => e.code));
  assert.equal(chainedAllowedCodes.has('DMN_OUTPUT_TYPE_MISMATCH'), false);
  assert.ok(chainedAllowedCodes.has('DMN_DEFAULT_OUTPUT_NOT_ALLOWED'));
  assert.ok(chainedAllowedCodes.has('DMN_OUTPUT_VALUE_NOT_ALLOWED'));

  const collectDefDmn = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
  xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
  xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D4">
  <decision id="Dec1" name="Dec1"><decisionTable id="Tbl1" hitPolicy="COLLECT" aggregation="SUM">
    <input id="In1"><inputExpression id="IE1" typeRef="string"><text>x</text></inputExpression></input>
    <output id="Out1" name="score" typeRef="number"><defaultOutputEntry><text>42</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry id="R1I1"><text>"a"</text></inputEntry><outputEntry id="R1O1"><text>10</text></outputEntry></rule>
    <rule id="R1"><inputEntry id="R1I2"><text>"b"</text></inputEntry><outputEntry id="R1O2"><text>20</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="DS1" dmnElementRef="Dec1"><dc:Bounds x="10" y="10" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  const collectCodes = new Set(validateDmnXml(collectDefDmn, 'collect.dmn').map((e) => e.code));
  assert.ok(collectCodes.has('DMN_DUPLICATE_ID'));
  assert.ok(collectCodes.has('DMN_MISSING_NAMESPACE'));
  assert.ok(collectCodes.has('DMN_MISSING_NAME'));
  assert.equal(evaluateDmnTable(parseDmnDecisionTable(collectDefDmn), { x: 'z' }).output, 42);

  // CE-R7-11 (AUD-06): O(N log N) complementNumericIntervals handles 8000 items rapidly without DoS
  const nums8k = Array.from({ length: 8000 }, (_, i) => i + 1).join(',');
  const dosDmn = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_Dos" name="Dos" namespace="https://example.org/dos">
  <decision id="D1"><decisionTable id="T1" hitPolicy="UNIQUE">
    <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
    <output id="O1" name="y" typeRef="string"><defaultOutputEntry><text>"A"</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>not(${nums8k})</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
    <rule id="R2"><inputEntry><text>1</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="S1" dmnElementRef="D1"><dc:Bounds x="0" y="0" width="100" height="50"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  const t0 = performance.now();
  assert.deepEqual(validateDmnXml(dosDmn, 'dos8k.dmn'), []);
  assert.ok(performance.now() - t0 < 200, 'O(N log N) complement must stay well under 200ms for 8k items');

  // CE-R7-12 & CE-R7-13 (AUD-02, AUD-10): CHG-01 & INC-01 sod_audit fail-closed
  const protoAndNullBypass = [
    { case_id: 'CHG-R7-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-R7-1', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00Z', complete_ts: '2026-10-01T10:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', dmn_inputs: null, outcome: 'LOW' },
    { case_id: 'CHG-R7-1', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'auto-gate', dmn_rule: null, outcome: 'AUTO_STANDARD' },
    { case_id: 'CHG-R7-1', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00Z', complete_ts: '2026-10-01T10:07:00Z', resource: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-R7-1', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:08:00Z', complete_ts: '2026-10-01T10:09:00Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
    { case_id: 'CHG-R7-2', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-R7-2', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00Z', complete_ts: '2026-10-01T10:03:00Z', resource: 'dmn-engine', dmn_rule: 'toString', outcome: 'CRITICAL' },
    { case_id: 'CHG-R7-2', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'bob', approver_id: 'bob', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-R7-2', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00Z', complete_ts: '2026-10-01T10:07:00Z', resource: 'carol', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-R7-3', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-R7-3', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'bob', approver_id: 'bob', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-R7-3', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00Z', complete_ts: '2026-10-01T10:07:00Z', resource: 'carol', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-R7-1', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'monitor', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-R7-1', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: '2026-10-01T10:02:00Z', complete_ts: '2026-10-01T10:03:00Z', resource: 'sre-01', dmn_rule: 'DMN-02 R1', outcome: 'SEV-1' },
    { case_id: 'INC-R7-1', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'sre-01', dmn_rule: null, outcome: 'closed' },
    { case_id: 'INC-R7-2', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T09:50:00Z', complete_ts: '2026-10-01T09:51:00Z', resource: 'monitor', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-R7-2', process_id: 'INC-01', activity: 'CONTAINED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:30:00Z', resource: 'sre-01', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-R7-2', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: '2026-10-01T09:55:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'grc-01', dmn_rule: null, outcome: 'published' },
  ];
  const r7Sod = mineEventLog(protoAndNullBypass, { minCases: 1 }).sod_audit;
  assert.equal(r7Sod.auto_standard_excluded, 0);
  const r7Reasons = new Set(r7Sod.violations.map((v) => `${v.case_id}:${v.reason}`));
  assert.ok(r7Reasons.has('CHG-R7-1:requester_equals_deployer'));
  assert.ok(r7Reasons.has('CHG-R7-2:missing_dual_approval_for_dmn01_default'));
  assert.ok(r7Reasons.has('CHG-R7-3:missing_dual_approval_for_dmn01_default'));
  assert.ok(r7Reasons.has('INC-R7-1:inc01_missing_pir_review'));
  assert.ok(r7Reasons.has('INC-R7-2:inc01_pir_predated'));

  // CE-R7-14 (AUD-05): Multi-step parallelGateway cursors + honest fitness on truncated trace ["CLOSED"]
  const multiStepPgXml = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D_PG" targetNamespace="https://example.org/pg">
  <bpmn:process id="P_PG" isExecutable="false">
    <bpmn:startEvent id="S"/><bpmn:parallelGateway id="PG_Split"/>
    <bpmn:serviceTask id="A1"/><bpmn:serviceTask id="A2"/>
    <bpmn:serviceTask id="B1"/><bpmn:serviceTask id="B2"/>
    <bpmn:parallelGateway id="PG_Join"/><bpmn:endEvent id="E"/>
    <bpmn:sequenceFlow id="f1" sourceRef="S" targetRef="PG_Split"/>
    <bpmn:sequenceFlow id="f2" sourceRef="PG_Split" targetRef="A1"/><bpmn:sequenceFlow id="f3" sourceRef="A1" targetRef="A2"/><bpmn:sequenceFlow id="f4" sourceRef="A2" targetRef="PG_Join"/>
    <bpmn:sequenceFlow id="f5" sourceRef="PG_Split" targetRef="B1"/><bpmn:sequenceFlow id="f6" sourceRef="B1" targetRef="B2"/><bpmn:sequenceFlow id="f7" sourceRef="B2" targetRef="PG_Join"/>
    <bpmn:sequenceFlow id="f8" sourceRef="PG_Join" targetRef="E"/>
  </bpmn:process>
</bpmn:definitions>`;
  const pgGraph = extractBpmnTransitionGraph(multiStepPgXml, { A1: ['A1'], A2: ['A2'], B1: ['B1'], B2: ['B2'], END: ['E'] });
  assert.equal(checkTraceConformanceAgainstBpmn(['A1', 'B1', 'A2', 'B2', 'END'], pgGraph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['A1', 'A2', 'B1', 'B2', 'END'], pgGraph).conformant, true);
  assert.ok(checkTraceConformanceAgainstBpmn(['CLOSED'], loadBpmnTransitionGraph()).fitness <= 0.25);

  // CE-R7-16..18 (AUD-07, AUD-09, AUD-16): NaN skew fail-closed, replayCache fail-closed on saturation, SVG span cap, summary control chars
  const ancientTs = '1000000000';
  const ancientSig = computeHmacSignature('{"a":1}', TEST_SECRET, ancientTs);
  assert.equal(verifyHmacSignature('{"a":1}', ancientSig, TEST_SECRET, { timestampHeader: ancientTs, nowMs: 1_770_000_000_000, maxPastSkewSec: NaN }), false);
  const satCache = createInMemoryReplayCache({ maxEntries: 2 });
  const nowMsR7 = 1_770_000_000_000;
  const tsR7 = String(Math.floor(nowMsR7 / 1000));
  const sigR7A = computeHmacSignature('A', TEST_SECRET, tsR7);
  assert.equal(verifyHmacSignature('A', sigR7A, TEST_SECRET, { timestampHeader: tsR7, nowMs: nowMsR7, replayCache: satCache }), true);
  assert.equal(verifyHmacSignature('B', computeHmacSignature('B', TEST_SECRET, tsR7), TEST_SECRET, { timestampHeader: tsR7, nowMs: nowMsR7, replayCache: satCache }), true);
  // 3rd distinct request while 2 active keys are unexpired MUST fail closed (no FIFO eviction)
  assert.equal(verifyHmacSignature('C', computeHmacSignature('C', TEST_SECRET, tsR7), TEST_SECRET, { timestampHeader: tsR7, nowMs: nowMsR7, replayCache: satCache }), false);
  assert.equal(verifyHmacSignature('A', sigR7A, TEST_SECRET, { timestampHeader: tsR7, nowMs: nowMsR7, replayCache: satCache }), false);

  const hugeSvgXml = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
  xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
  xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" id="D_Big" targetNamespace="https://example.org/s">
  <bpmn:process id="P1"><bpmn:startEvent id="S1"/><bpmn:endEvent id="E1"/></bpmn:process>
  <bpmndi:BPMNDiagram id="Dg1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="P1">
    <bpmndi:BPMNShape id="Sh1" bpmnElement="S1"><dc:Bounds x="-10000000" y="-10000000" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh2" bpmnElement="E1"><dc:Bounds x="10000000" y="10000000" width="10000000" height="10000000"/></bpmndi:BPMNShape>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>`;
  assert.throws(() => renderBpmnToSvg(hugeSvgXml), /canvas span.*exceeds/i);

  const ctrlPayload = {
    change_id: 'CHG-2026-7777',
    requester_id: 'eng.alice',
    approver_id: 'cab.bob',
    change_scope: 'standard_config',
    touches_regulated_data: false,
    has_automated_rollback: true,
    service_tier: 'tier-2',
    summary: 'Valid prefix\r\nInjected header',
  };
  const ctrlRes = validateChangeRequest(ctrlPayload);
  assert.equal(ctrlRes.valid, false);
  assert.equal(ctrlRes.status, 400);
  assert.equal(ctrlRes.code, 'SCHEMA_VALIDATION_FAILED');
  assert.ok(ctrlRes.errors.some((e) => /without control characters/.test(e)));
});

test('Round 8 Audit Remediation Regressions (AUD-R8-01..AUD-R8-18): XML 1.0/QName, BPMN Metamodel/Soundness, DMN/FEEL Parity, SoD/IPE-01, SVG & Webhook', () => {
  // AUD-R8-17 (CE-C1): XML 1.0 §2.3 rejects NBSP & §3.3.3 normalizes literal tab/CRLF in attributes
  assert.throws(() => parseXmlStrict('<root\u00A0a="1"/>', 'nbsp.xml'), /Invalid XML tag name|Malformed/i);
  const normAst = parseXmlStrict('<root a="x\ty\r\nz"/>', 'norm.xml');
  assert.equal(normAst.attrs.a, 'x y z');
  assert.doesNotThrow(() => parseXmlStrict('<root xmlns:xml="http://www.w3.org/XML/1998/namespace"/>', 'xml-ns.xml'));

  // AUD-R8-03 (CE-A3a/A3b): No TypeError crash on foreign NS child & CWE-436 namespace confusion blocked
  const foreignCrash = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:ext="https://evil.example/ext" id="D_FC" targetNamespace="https://example.org/fc">
  <bpmn:process id="P1" isExecutable="false"><ext:startEvent id="Fake"/><bpmn:startEvent id="S1"/><bpmn:endEvent id="E1"/><bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="E1"/></bpmn:process>
</bpmn:definitions>`;
  assert.doesNotThrow(() => validateBpmnXml(foreignCrash, 'foreign-crash.bpmn'));

  // AUD-R8-04 & AUD-R8-05 (CE-A1): QName prefix validation + messageRef mismatch + inter-pool deadlock
  const collabDeadlock = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:tns="https://example.org/cd" id="D_CD" targetNamespace="https://example.org/cd">
  <bpmn:message id="Msg_A" name="A"/><bpmn:message id="Msg_B" name="B"/>
  <bpmn:collaboration id="Col_1">
    <bpmn:participant id="Pool_A" processRef="tns:Proc_A"/><bpmn:participant id="Pool_B" processRef="tns:Proc_B"/>
    <bpmn:messageFlow id="MF_AB" messageRef="tns:Msg_A" sourceRef="tns:Send_A" targetRef="tns:Catch_B"/>
    <bpmn:messageFlow id="MF_BA" messageRef="tns:Msg_B" sourceRef="tns:Send_B" targetRef="tns:Catch_A"/>
  </bpmn:collaboration>
  <bpmn:process id="Proc_A" isExecutable="false">
    <bpmn:startEvent id="Start_A"/><bpmn:intermediateCatchEvent id="Catch_A"><bpmn:messageEventDefinition id="MD_A" messageRef="tns:Msg_B"/></bpmn:intermediateCatchEvent>
    <bpmn:sendTask id="Send_A" messageRef="tns:Msg_A"/><bpmn:endEvent id="End_A"/>
    <bpmn:sequenceFlow id="SF_A1" sourceRef="Start_A" targetRef="Catch_A"/><bpmn:sequenceFlow id="SF_A2" sourceRef="Catch_A" targetRef="Send_A"/><bpmn:sequenceFlow id="SF_A3" sourceRef="Send_A" targetRef="End_A"/>
  </bpmn:process>
  <bpmn:process id="Proc_B" isExecutable="false">
    <bpmn:startEvent id="Start_B"/><bpmn:intermediateCatchEvent id="Catch_B"><bpmn:messageEventDefinition id="MD_B" messageRef="tns:Msg_A"/></bpmn:intermediateCatchEvent>
    <bpmn:sendTask id="Send_B" messageRef="tns:Msg_B"/><bpmn:endEvent id="End_B"/>
    <bpmn:sequenceFlow id="SF_B1" sourceRef="Start_B" targetRef="Catch_B"/><bpmn:sequenceFlow id="SF_B2" sourceRef="Catch_B" targetRef="Send_B"/><bpmn:sequenceFlow id="SF_B3" sourceRef="Send_B" targetRef="End_B"/>
  </bpmn:process>
</bpmn:definitions>`;
  const cdCodes = new Set(validateBpmnXml(collabDeadlock, 'cd.bpmn').map((e) => e.code));
  assert.ok(cdCodes.has('BPMN_COLLAB_INTERPOOL_DEADLOCK'));

  // AUD-R8-09 (CE-B1): COLLECT COUNT with defaultOutputEntry returns 1 (not literal string)
  const collectCountXml = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_CC" name="CC" namespace="https://example.org/cc">
  <decision id="Dec1" name="Dec1"><decisionTable id="T1" hitPolicy="COLLECT" aggregation="COUNT">
    <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
    <output id="O1" name="tag" typeRef="string"><defaultOutputEntry><text>"NONE"</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>&gt; 10</text></inputEntry><outputEntry><text>"BIG"</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="S1" dmnElementRef="Dec1"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.equal(evaluateDmnTable(parseDmnDecisionTable(collectCountXml), { x: 0 }).output, 1);

  // AUD-R8-10 & AUD-R8-11 (CE-B2, CE-B3, CE-B4, CE-B5, CE-B6): transitive itemDef + FEEL strings + COLLECT MIN string + DRD typed href
  const strFeelXml = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_SF" name="SF" namespace="https://example.org/sf">
  <decision id="Dec1" name="Dec1"><decisionTable id="T1" hitPolicy="UNIQUE">
    <input id="I1"><inputExpression typeRef="string"><text>token</text></inputExpression></input>
    <output id="O1" name="b64" typeRef="string"><defaultOutputEntry><text>"AA=="</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>"in (scope)"</text></inputEntry><outputEntry><text>"SGVsbG8=="</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="S1" dmnElementRef="Dec1"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.deepEqual(validateDmnXml(strFeelXml, 'sf.dmn'), []);
  assert.equal(evaluateDmnTable(parseDmnDecisionTable(strFeelXml), { token: 'in (scope)' }).output, 'SGVsbG8==');

  const collectMinStr = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_CM" name="CM" namespace="https://example.org/cm">
  <decision id="Dec1" name="Dec1"><decisionTable id="T1" hitPolicy="COLLECT" aggregation="MIN">
    <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
    <output id="O1" name="code" typeRef="string"><defaultOutputEntry><text>"Z"</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
    <rule id="R2"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="S1" dmnElementRef="Dec1"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.equal(evaluateDmnTable(parseDmnDecisionTable(collectMinStr), { x: 1 }).output, 'A');

  // AUD-R8-12 (CE-C2): Duplicate BPMNShape rejected to block SVG reference amplification
  const dupShapeXml = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" id="D_Dup" targetNamespace="https://example.org/dup">
  <bpmn:process id="P1"><bpmn:startEvent id="S1"/></bpmn:process>
  <bpmndi:BPMNDiagram id="Dg1"><bpmndi:BPMNPlane id="Pl1" bpmnElement="P1">
    <bpmndi:BPMNShape id="Sh1" bpmnElement="S1"><dc:Bounds x="0" y="0" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh2" bpmnElement="S1"><dc:Bounds x="50" y="0" width="36" height="36"/></bpmndi:BPMNShape>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>`;
  assert.throws(() => renderBpmnToSvg(dupShapeXml), /Duplicate <bpmndi:BPMNShape>/i);

  // AUD-R8-16 (CE-C4): Sub-second anti-replay bypass closed
  const r8Cache = createInMemoryReplayCache();
  const tsR8 = 1700000030;
  const sigR8 = computeHmacSignature('{"id":1}', TEST_SECRET, tsR8);
  assert.equal(verifyHmacSignature('{"id":1}', sigR8, TEST_SECRET, { timestampHeader: String(tsR8), nowMs: 1700000000000, replayCache: r8Cache }), true);
  assert.equal(verifyHmacSignature('{"id":1}', sigR8, TEST_SECRET, { timestampHeader: String(tsR8), nowMs: 1700000330500, replayCache: r8Cache }), false);

  // AUD-R8-01, AUD-R8-02, AUD-R8-14, AUD-R8-15 (CE-D1..CE-D4, CE-C5): SoD + IPE-01 + Ed448 + Feb 31
  const r8SodEvents = [
    // Post-deploy APPROVAL_REJECTED cannot erase self-approval
    { case_id: 'CHG-2026-8001', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-8001', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00Z', complete_ts: '2026-10-01T10:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R2', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: false, service_tier: 'tier-2' }, outcome: 'HIGH' },
    { case_id: 'CHG-2026-8001', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'alice', approver_id: 'alice', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-8001', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00Z', complete_ts: '2026-10-01T10:07:00Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-8001', process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', start_ts: '2026-10-01T10:08:00Z', complete_ts: '2026-10-01T10:09:00Z', resource: 'cab-reviewer-01', dmn_rule: null, outcome: 'DEFERRED' },
    { case_id: 'CHG-2026-8001', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:10:00Z', complete_ts: '2026-10-01T10:11:00Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
    // auto-gate approving HIGH risk DMN-01 R4
    { case_id: 'CHG-2026-8002', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00Z', complete_ts: '2026-10-01T10:01:00Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-8002', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00Z', complete_ts: '2026-10-01T10:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R4', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: true, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'HIGH' },
    { case_id: 'CHG-2026-8002', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00Z', complete_ts: '2026-10-01T10:05:00Z', resource: 'auto-gate', dmn_rule: null, outcome: 'AUTO_STANDARD' },
    { case_id: 'CHG-2026-8002', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00Z', complete_ts: '2026-10-01T10:07:00Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-8002', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:08:00Z', complete_ts: '2026-10-01T10:09:00Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
    // INC-01 without dmn_inputs fails closed to mandatory PIR
    { case_id: 'INC-2026-8003', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T12:00:00Z', complete_ts: '2026-10-01T12:01:00Z', resource: 'alert-router', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-2026-8003', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: '2026-10-01T12:02:00Z', complete_ts: '2026-10-01T12:03:00Z', resource: 'dmn-engine', dmn_rule: 'DMN-02 R4', dmn_inputs: null, outcome: 'SEV-3' },
    { case_id: 'INC-2026-8003', process_id: 'INC-01', activity: 'MINOR_LOGGED', start_ts: '2026-10-01T12:04:00Z', complete_ts: '2026-10-01T12:05:00Z', resource: 'sre-oncall-01', dmn_rule: null, outcome: 'logged' },
    { case_id: 'INC-2026-8003', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T12:06:00Z', complete_ts: '2026-10-01T12:07:00Z', resource: 'sre-oncall-01', dmn_rule: null, outcome: 'success' },
  ];
  const r8Reasons = new Set(mineEventLog(r8SodEvents, { minCases: 1 }).sod_audit.violations.map((v) => v.reason));
  assert.ok(r8Reasons.has('requester_equals_approver'));
  assert.ok(r8Reasons.has('autogate_non_standard_approval'));
  assert.ok(r8Reasons.has('missing_human_approval'));
  assert.ok(r8Reasons.has('inc01_missing_pir_review'));

  // Ed448 key confusion rejected by verifyManifestSignature
  const { publicKey: ed448Pub, privateKey: ed448Priv } = crypto.generateKeyPairSync('ed448');
  const ed448Manifest = { sha256: 'a'.repeat(64), signature_algorithm: 'ed25519' };
  ed448Manifest.signature = crypto.sign(null, Buffer.from(canonicalizeManifestPayload(ed448Manifest), 'utf8'), ed448Priv).toString('base64');
  const ed448Res = verifyManifestSignature(ed448Manifest, ed448Pub.export({ type: 'spki', format: 'pem' }));
  assert.equal(ed448Res.valid, false);
  assert.equal(ed448Res.reason, 'unsupported_public_key_type');

  // Impossible calendar date 2026-02-31 rejected by validateEventLogDataset
  const feb31Res = validateEventLogDataset({
    dataset_version: '2.1.0', generator: 'test', seed: 1,
    period_start: '2026-02-01T00:00:00Z', period_end: '2026-03-05T00:00:00Z', extracted_at: '2026-03-05T00:00:00Z',
    source_system: 'test', origin: 'synthetic', cases_summary: { total: 1, 'CHG-01': 1, 'INC-01': 0 },
    events: [{ case_id: 'CHG-1', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-02-31T10:00:00Z', complete_ts: '2026-02-31T10:01:00Z', resource: 'alice', dmn_rule: null, outcome: 'ok' }],
  });
  assert.equal(feb31Res.valid, false);
  assert.ok(feb31Res.errors.includes('events[0]: invalid or inverted dual timestamps'));
});


test('Audit-R2 WP-2 (F-01..F-07, F-21): O(A+D) SoD sweep, fail-closed dmn_inputs/ASCII+Unicode/DualCAB/PIR, SLA reclassification, Ledger v2.0.0 & ipe_provenance', () => {
  // CE-D1 (F-02): Missing dmn_inputs on DMN-01 R2..R7 fails closed to DMN-01 DEFAULT + missing_dmn01_inputs
  const d1Rep = mineEventLog([
    { case_id: 'CHG-2026-9001', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9001', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R7', dmn_inputs: null, outcome: 'MEDIUM' },
    { case_id: 'CHG-2026-9001', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'bob.cab', approver_id: 'bob.cab', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9001', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:07:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9001', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:08:00.000Z', complete_ts: '2026-10-01T10:09:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ], { minCases: 1 });
  const d1Reasons = new Set(d1Rep.sod_audit.violations.map((v) => v.reason));
  assert.ok(d1Reasons.has('missing_dmn01_inputs'));
  assert.ok(d1Reasons.has('missing_dual_approval_for_dmn01_default'));

  // CE-D2 (F-03): ASCII requester_id on APPROVAL_GRANTED + Unicode U+034F (Mn) & Cyrillic homograph self-approval caught
  const d2Ascii = mineEventLog([
    { case_id: 'CHG-2026-9002', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'webhook-gateway', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9002', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R6', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'MEDIUM' },
    { case_id: 'CHG-2026-9002', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'alice.eng', requester_id: 'alice.eng', approver_id: 'alice.eng', dmn_rule: null, outcome: 'APPROVED' },
  ], { minCases: 1 });
  assert.ok(d2Ascii.sod_audit.violations.some((v) => v.reason === 'requester_equals_approver'));

  const d2Uni = mineEventLog([
    { case_id: 'CHG-2026-9003', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9003', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R6', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'MEDIUM' },
    { case_id: 'CHG-2026-9003', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'alice\u034F.eng', approver_id: '\u0430lice.eng', dmn_rule: null, outcome: 'APPROVED' },
  ], { minCases: 1 });
  const d2UniReasons = new Set(d2Uni.sod_audit.violations.map((v) => v.reason));
  assert.ok(d2UniReasons.has('requester_equals_approver'));
  assert.ok(d2UniReasons.has('invalid_actor_identifier'));

  // CE-D5 (F-04): Single resource spoofing Dual CAB DMN-01 R1 + AUTO_STANDARD requester===deployer
  const d5Rep = mineEventLog([
    { case_id: 'CHG-2026-9005', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9005', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R1', dmn_inputs: { change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: true, service_tier: 'tier-1' }, outcome: 'CRITICAL' },
    { case_id: 'CHG-2026-9005', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'bob.cab', approver_id: 'bob.cab', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9005', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:05:30.000Z', complete_ts: '2026-10-01T10:06:00.000Z', resource: 'bob.cab', approver_id: 'carol.cab', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9005', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:07:00.000Z', complete_ts: '2026-10-01T10:08:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
  ], { minCases: 1 });
  const d5Reasons = new Set(d5Rep.sod_audit.violations.map((v) => v.reason));
  assert.ok(d5Reasons.has('approver_resource_mismatch'));
  assert.ok(d5Reasons.has('missing_dual_approval_for_dmn01_r1'));

  const autoDepSelf = mineEventLog([
    { case_id: 'CHG-2026-9006', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9006', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', dmn_inputs: { change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-3' }, outcome: 'LOW' },
    { case_id: 'CHG-2026-9006', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9006', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:07:00.000Z', resource: 'alice.eng', dmn_rule: null, outcome: 'ok' },
  ], { minCases: 1 });
  assert.ok(autoDepSelf.sod_audit.violations.some((v) => v.reason === 'requester_equals_deployer'));

  // CE-D3 (F-05): Early/post-closed bot PIR_PUBLISHED caught
  const d3Rep = mineEventLog([
    { case_id: 'INC-2026-9001', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alert-router', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-2026-9001', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-02 R1', dmn_inputs: { security_or_data_exposure: true, service_outage_tier1: false, recurrence_7d: 0 }, outcome: 'SEV-1' },
    { case_id: 'INC-2026-9001', process_id: 'INC-01', activity: 'CONTAINED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:15:00.000Z', resource: 'sec-commander-01', dmn_rule: null, outcome: 'contained' },
    { case_id: 'INC-2026-9001', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: '2026-10-01T10:05:00.000Z', complete_ts: '2026-10-01T10:50:00.000Z', resource: 'dmn-engine', dmn_rule: null, outcome: 'pir_published' },
    { case_id: 'INC-2026-9001', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T10:16:00.000Z', complete_ts: '2026-10-01T10:17:00.000Z', resource: 'sec-commander-01', dmn_rule: null, outcome: 'success' },
  ], { minCases: 1 });
  const d3Reasons = new Set(d3Rep.sod_audit.violations.map((v) => v.reason));
  assert.ok(d3Reasons.has('inc01_pir_non_human_reviewer'));
  assert.ok(d3Reasons.has('inc01_pir_predated'));
  assert.ok(d3Reasons.has('inc01_pir_after_closed'));

  // CE-C4A (F-07): Reclassified SEV-3 -> SEV-1 enforces strictest 15m SLA & latest response timestamp
  const c4aRep = mineEventLog([
    { case_id: 'INC-2026-9002', process_id: 'INC-01', activity: 'ALERT_RECEIVED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'alert-router', dmn_rule: null, outcome: 'ok' },
    { case_id: 'INC-2026-9002', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: '2026-10-01T10:01:00.000Z', complete_ts: '2026-10-01T10:02:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-02 R4', dmn_inputs: { security_or_data_exposure: false, service_outage_tier1: false, recurrence_7d: 0 }, outcome: 'SEV-3' },
    { case_id: 'INC-2026-9002', process_id: 'INC-01', activity: 'SEVERITY_CLASSIFIED', start_ts: '2026-10-01T10:03:00.000Z', complete_ts: '2026-10-01T10:04:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-02 R1', dmn_inputs: { security_or_data_exposure: true, service_outage_tier1: true, recurrence_7d: 0 }, outcome: 'SEV-1' },
    { case_id: 'INC-2026-9002', process_id: 'INC-01', activity: 'REMEDIATED', start_ts: '2026-10-01T12:00:00.000Z', complete_ts: '2026-10-01T13:00:00.000Z', resource: 'sre-01', dmn_rule: null, outcome: 'remediated' },
    { case_id: 'INC-2026-9002', process_id: 'INC-01', activity: 'PIR_PUBLISHED', start_ts: '2026-10-01T13:10:00.000Z', complete_ts: '2026-10-01T13:20:00.000Z', resource: 'grc-01', approver_id: 'grc-01', dmn_rule: null, outcome: 'pir_published' },
    { case_id: 'INC-2026-9002', process_id: 'INC-01', activity: 'CLOSED', start_ts: '2026-10-01T13:25:00.000Z', complete_ts: '2026-10-01T13:30:00.000Z', resource: 'sre-01', dmn_rule: null, outcome: 'success' },
  ], { minCases: 1 });
  assert.equal(c4aRep.case_metrics[0].sla_breached, true);
  assert.equal(c4aRep.case_metrics[0].sla_threshold_ms, 900_000);

  // CE-C4B (F-01): Sub-quadratic O(A+D) performance on N=600 approvals + deploys
  const dosEvs = [
    { case_id: 'CHG-2026-9999', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T00:00:00.000Z', complete_ts: '2026-10-01T00:00:01.000Z', resource: 'alice', requester_id: 'alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9999', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T00:00:02.000Z', complete_ts: '2026-10-01T00:00:03.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R3', dmn_inputs: { change_scope: 'database_schema', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'HIGH' },
  ];
  const baseMs = Date.parse('2026-10-01T00:01:00.000Z');
  for (let i = 0; i < 600; i += 1) {
    dosEvs.push({ case_id: 'CHG-2026-9999', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: new Date(baseMs + i * 1000).toISOString(), complete_ts: new Date(baseMs + i * 1000).toISOString(), resource: 'bob', approver_id: 'bob', dmn_rule: null, outcome: 'APPROVED' });
  }
  for (let i = 0; i < 600; i += 1) {
    dosEvs.push({ case_id: 'CHG-2026-9999', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: new Date(baseMs + 700_000 + i * 1000).toISOString(), complete_ts: new Date(baseMs + 700_000 + i * 1000).toISOString(), resource: 'ci-runner', dmn_rule: null, outcome: 'ok' });
  }
  const t0 = performance.now();
  mineEventLog(dosEvs, { minCases: 1 });
  assert.ok(performance.now() - t0 < 500, 'mineEventLog O(A+D) sweep must complete N=600 in < 500ms');

  // CE-D4 (F-06) + F-21: Ledger v2.0.0 detects intra-case deleted event, CLI fails closed without --pubkey/--allow-unsigned-manifest and defaults to 0/0 thresholds, and emits ipe_provenance
  const sampleDs = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.json'), 'utf8'));
  const ledgerV2 = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.ledger.json'), 'utf8'));
  assert.equal(ledgerV2.schema_version, '2.0.0');
  const strippedEvs = sampleDs.events.filter((e) => !(e.case_id === 'CHG-2026-0001' && e.activity === 'CHANGE_DEPLOYED'));
  const recDel = reconcileEventLogCaseIds(strippedEvs, ledgerV2);
  assert.equal(recDel.valid, false);
  assert.ok(recDel.delta >= 1 && recDel.event_count_mismatches.includes('CHG-2026-0001'));

  const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
  const samplePath = path.join(REPO_ROOT, 'automation', 'sample-event-log.json');
  const manifestPath = path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json');
  const ledgerPath = path.join(REPO_ROOT, 'automation', 'sample-event-log.ledger.json');
  // Unsigned manifest rejected without --allow-unsigned-manifest
  assert.throws(
    () => execFileSync(process.execPath, [minerScript, '--in', samplePath, '--manifest', manifestPath, '--json'], { stdio: 'pipe' }),
    (err) => err.status === 2 && /Ed25519 signature and --pubkey are required/i.test(String(err.stderr)),
  );
  // Default CLI thresholds are 0/0 (fail-closed -> exit 1)
  assert.throws(
    () => execFileSync(process.execPath, [minerScript, '--in', samplePath, '--manifest', manifestPath, '--allow-unsigned-manifest', '--json'], { stdio: 'pipe' }),
    (err) => err.status === 1 && /max_non_conformant_exceeded/i.test(String(err.stderr)),
  );
  // Successful synthetic fixture run emits ipe_provenance
  const provOut = JSON.parse(
    execFileSync(
      process.execPath,
      [minerScript, '--in', samplePath, '--manifest', manifestPath, '--reconcile-ids', ledgerPath, '--allow-unsigned-manifest', '--max-non-conformant', '17', '--max-sod-violations', '17', '--json'],
      { encoding: 'utf8' },
    ),
  );
  assert.equal(provOut.ipe_provenance.source_system, 'synthetic-prng-generator:v2.1.0');
  assert.equal(provOut.ipe_provenance.is_synthetic, true);
  assert.equal(provOut.ipe_provenance.ledger_reconciliation.level, 'case_and_event_digest');
  assert.equal(provOut.ipe_provenance.ledger_reconciliation.delta, 0);
});

test('Audit-R4 WP-2 (AUD-01, AUD-02, AUD-03, AUD-09): extensionElements pruning, Symmetric SoD, IPE-01 Trust Anchor & Parallel Causality', () => {
  // AUD-01: <bpmn:sequenceFlow> inside <bpmn:extensionElements> must be ignored by extractBpmnTransitionGraph
  const chgBpmn = fs.readFileSync(path.join(REPO_ROOT, 'models', 'bpmn', 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const smuggled = chgBpmn.replace(
    /(<bpmn:collaboration[^>]*>)/,
    '$1<bpmn:extensionElements><bpmn:sequenceFlow id="SF_Smuggled" sourceRef="Task_SubmitRFC_01" targetRef="Task_ExecuteRelease_01"/></bpmn:extensionElements>',
  );
  const gSmuggled = extractBpmnTransitionGraph(smuggled, CHG01_MILESTONE_NODE_MAP);
  const rSmuggled = checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CHANGE_DEPLOYED', 'CLOSED'], gSmuggled, { processId: 'CHG-01' });
  assert.equal(rSmuggled.conformant, false);

  // AUD-02: Bot requester, rejected outcomes, U+0261 homoglyph in requester_id, post-risk & post-deploy self-approval
  const ts = (m) => new Date(Date.parse('2026-10-01T10:00:00.000Z') + m * 60_000).toISOString();
  const botAndOutcome = [
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: ts(0), complete_ts: ts(1), resource: 'webhook-gateway', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: ts(2), complete_ts: ts(3), resource: 'dmn-engine', dmn_rule: 'DMN-01 R2', outcome: 'HIGH', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: false, service_tier: 'tier-2' } },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: ts(4), complete_ts: ts(5), resource: 'alice.eng', approver_id: 'alice.eng', dmn_rule: null, outcome: 'REJECTED_BY_CAB' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: ts(6), complete_ts: ts(7), resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'CLOSED', start_ts: ts(8), complete_ts: ts(9), resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  const rBot = mineEventLog(botAndOutcome, { minCases: 1 });
  assert.equal(rBot.status, 'FINDINGS_DETECTED');
  assert.ok(rBot.sod_audit.violations.some((v) => v.reason === 'non_human_requester'));
  assert.ok(rBot.sod_audit.violations.some((v) => v.reason === 'invalid_approval_outcome'));

  const homoglyphReq = [
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: ts(0), complete_ts: ts(1), resource: 'eng.gateway', requester_id: 'alice.en\u0261', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: ts(2), complete_ts: ts(3), resource: 'dmn-engine', dmn_rule: 'DMN-01 R2', outcome: 'HIGH', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: false, service_tier: 'tier-2' } },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: ts(4), complete_ts: ts(5), resource: 'alice.eng', approver_id: 'alice.eng', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: ts(6), complete_ts: ts(7), resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'CLOSED', start_ts: ts(8), complete_ts: ts(9), resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  const rHomo = mineEventLog(homoglyphReq, { minCases: 1 });
  assert.equal(rHomo.status, 'FINDINGS_DETECTED');
  assert.ok(rHomo.sod_audit.violations.some((v) => v.reason === 'invalid_actor_identifier'));

  const postDeploySelf = [
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: ts(0), complete_ts: ts(1), resource: 'alice.eng', requester_id: 'alice.eng', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: ts(2), complete_ts: ts(3), resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', outcome: 'LOW', dmn_inputs: { change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' } },
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: ts(4), complete_ts: ts(5), resource: 'bob.cab', approver_id: 'bob.cab', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: ts(6), complete_ts: ts(7), resource: 'dmn-engine', dmn_rule: 'DMN-01 R2', outcome: 'HIGH', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: false, service_tier: 'tier-2' } },
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: ts(8), complete_ts: ts(9), resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: ts(10), complete_ts: ts(11), resource: 'alice.eng', approver_id: 'alice.eng', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9103', process_id: 'CHG-01', activity: 'CLOSED', start_ts: ts(12), complete_ts: ts(13), resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  const rPost = mineEventLog(postDeploySelf, { minCases: 1 });
  assert.ok(rPost.sod_audit.violations.some((v) => v.reason === 'approval_before_risk_eval_complete'));
  assert.ok(rPost.sod_audit.violations.some((v) => v.reason === 'requester_equals_approver'));

  // AUD-09: Deploy after reject fitness <= 0.50 & parallel intra-branch causal overlap detected
  const chgGraph = extractBpmnTransitionGraph(chgBpmn, CHG01_MILESTONE_NODE_MAP);
  const depAfterRej = checkTraceConformanceAgainstBpmn(
    ['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_REJECTED', 'CHANGE_DEPLOYED', 'CLOSED'],
    chgGraph,
    { processId: 'CHG-01' },
  );
  assert.ok(depAfterRej.fitness <= 0.5, `Expected fitness <= 0.5, got ${depAfterRej.fitness}`);
  const parXml = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D" targetNamespace="urn:p">
  <bpmn:process id="P" isExecutable="true">
    <bpmn:startEvent id="S"/><bpmn:parallelGateway id="PG1"/>
    <bpmn:task id="A1"/><bpmn:task id="A2"/><bpmn:task id="B1"/>
    <bpmn:parallelGateway id="PG2"/><bpmn:endEvent id="E"/>
    <bpmn:sequenceFlow id="f1" sourceRef="S" targetRef="PG1"/>
    <bpmn:sequenceFlow id="f2" sourceRef="PG1" targetRef="A1"/><bpmn:sequenceFlow id="f3" sourceRef="A1" targetRef="A2"/>
    <bpmn:sequenceFlow id="f4" sourceRef="A2" targetRef="PG2"/><bpmn:sequenceFlow id="f5" sourceRef="PG1" targetRef="B1"/>
    <bpmn:sequenceFlow id="f6" sourceRef="B1" targetRef="PG2"/><bpmn:sequenceFlow id="f7" sourceRef="PG2" targetRef="E"/>
  </bpmn:process>
</bpmn:definitions>`;
  const parGraph = extractBpmnTransitionGraph(parXml, { S: ['S'], A1: ['A1'], A2: ['A2'], B1: ['B1'], E: ['E'] });
  const parRes = checkTraceConformanceAgainstBpmn(['S', 'A1', 'A2', 'B1', 'E'], parGraph, {
    events: [
      { activity: 'S', _startMs: 0, _completeMs: 10 },
      { activity: 'A1', _startMs: 20, _completeMs: 100 },
      { activity: 'A2', _startMs: 30, _completeMs: 40 },
      { activity: 'B1', _startMs: 20, _completeMs: 50 },
      { activity: 'E', _startMs: 110, _completeMs: 120 },
    ],
  });
  assert.equal(parRes.conformant, false);
  assert.ok(parRes.violations.some((v) => v.includes('causal_overlap:A1->A2')));
});

test('Audit-R4 Polish: ledger_sha256, --trusted-keys keyring, parseStrictIsoUtc in-memory, boundary temporal window & un-IDd messageFlow deadlock', () => {
  // 1. Committed manifest includes ledger_sha256 and ledger includes period_start/period_end/source_system
  const man = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.manifest.json'), 'utf8'));
  const led = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'automation', 'sample-event-log.ledger.json'), 'utf8'));
  assert.match(man.ledger_sha256, /^[0-9a-f]{64}$/);
  assert.ok(led.period_start && led.period_end && led.source_system);

  // 2. --trusted-keys keyring pins key_id -> SPKI SHA-256 fingerprint fail-closed
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-keyring-'));
  try {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
    const spkiFp = crypto.createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
    const signedMan = { ...man, signature_algorithm: 'ed25519', key_id: 'sox-hsm-k1' };
    signedMan.signature = crypto.sign(null, Buffer.from(canonicalizeManifestPayload(signedMan), 'utf8'), privateKey).toString('base64');
    const pubPath = path.join(tmpDir, 'pub.pem');
    const manPath = path.join(tmpDir, 'signed.manifest.json');
    const okKeyringPath = path.join(tmpDir, 'keyring-ok.json');
    const badKeyringPath = path.join(tmpDir, 'keyring-bad.json');
    fs.writeFileSync(pubPath, pubPem);
    fs.writeFileSync(manPath, JSON.stringify(signedMan, null, 2));
    fs.writeFileSync(okKeyringPath, JSON.stringify({ 'sox-hsm-k1': spkiFp }));
    fs.writeFileSync(badKeyringPath, JSON.stringify({ 'sox-hsm-k1': '0'.repeat(64) }));
    const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
    const logPath = path.join(REPO_ROOT, 'automation', 'sample-event-log.json');
    const ledgerPath = path.join(REPO_ROOT, 'automation', 'sample-event-log.ledger.json');
    const okOut = JSON.parse(
      execFileSync(process.execPath, [
        minerScript, '--in', logPath, '--manifest', manPath, '--pubkey', pubPath, '--trusted-keys', okKeyringPath,
        '--reconcile-ids', ledgerPath, '--max-non-conformant', '17', '--max-sod-violations', '17', '--json',
      ], { encoding: 'utf8' }),
    );
    assert.equal(okOut.ipe_provenance.pubkey_pinned, true);
    assert.throws(
      () => execFileSync(process.execPath, [
        minerScript, '--in', logPath, '--manifest', manPath, '--pubkey', pubPath, '--trusted-keys', badKeyringPath,
        '--reconcile-ids', ledgerPath, '--max-non-conformant', '17', '--max-sod-violations', '17', '--json',
      ], { stdio: 'pipe' }),
      (err) => err.status === 2 && /trusted-keys/i.test(String(err.stderr)),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 3. In-memory mineEventLog rejects impossible calendar rollover dates (2026-02-31)
  assert.throws(
    () => mineEventLog([
      { case_id: 'CHG-2026-9901', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-02-31T10:00:00.000Z', complete_ts: '2026-02-31T10:05:00.000Z', resource: 'eng.alice' },
    ], { minCases: 1 }),
    /Unparseable dual timestamp/i,
  );

  // 4. Non-interrupting boundary SLA_UPDATE_SENT fired AFTER REMEDIATED completed is flagged
  const incBpmn = fs.readFileSync(path.join(REPO_ROOT, 'models', 'bpmn', 'INC-01-incident-triage-escalation.bpmn'), 'utf8');
  const incGraph = extractBpmnTransitionGraph(incBpmn, INC01_MILESTONE_NODE_MAP);
  const lateBoundary = checkTraceConformanceAgainstBpmn(
    ['ALERT_RECEIVED', 'SEVERITY_CLASSIFIED', 'REMEDIATED', 'SLA_UPDATE_SENT', 'PIR_PUBLISHED', 'CLOSED'],
    incGraph,
    {
      processId: 'INC-01',
      events: [
        { activity: 'ALERT_RECEIVED', _startMs: 0, _completeMs: 10 },
        { activity: 'SEVERITY_CLASSIFIED', _startMs: 20, _completeMs: 30 },
        { activity: 'REMEDIATED', _startMs: 40, _completeMs: 100 },
        { activity: 'SLA_UPDATE_SENT', _startMs: 200, _completeMs: 210 }, // AFTER REMEDIATED finished at 100!
        { activity: 'PIR_PUBLISHED', _startMs: 220, _completeMs: 250 },
        { activity: 'CLOSED', _startMs: 260, _completeMs: 270 },
      ],
    },
  );
  assert.equal(lateBoundary.conformant, false);
  assert.ok(lateBoundary.violations.some((v) => v.includes('boundary_after_activity_complete:REMEDIATED->SLA_UPDATE_SENT')));

  // 5. <bpmn:messageFlow> without optional @id still caught by BPMN_COLLAB_INTERPOOL_DEADLOCK
  const noIdMfDeadlock = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns="https://example.org/mf" xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
  xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
  xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:tns="https://example.org/mf" id="D_MF" targetNamespace="https://example.org/mf">
  <bpmn:collaboration id="Col_MF">
    <bpmn:participant id="Pool_A" name="A" processRef="tns:Proc_A"/>
    <bpmn:participant id="Pool_B" name="B" processRef="tns:Proc_B"/>
    <bpmn:messageFlow sourceRef="tns:Send_A" targetRef="tns:Catch_B"/>
    <bpmn:messageFlow sourceRef="tns:Send_B" targetRef="tns:Catch_A"/>
  </bpmn:collaboration>
  <bpmn:process id="Proc_A" isExecutable="false">
    <bpmn:startEvent id="SA"/><bpmn:intermediateCatchEvent id="Catch_A"><bpmn:messageEventDefinition id="M1"/></bpmn:intermediateCatchEvent>
    <bpmn:sendTask id="Send_A"/><bpmn:endEvent id="EA"/>
    <bpmn:sequenceFlow id="a1" sourceRef="SA" targetRef="Catch_A"/><bpmn:sequenceFlow id="a2" sourceRef="Catch_A" targetRef="Send_A"/><bpmn:sequenceFlow id="a3" sourceRef="Send_A" targetRef="EA"/>
  </bpmn:process>
  <bpmn:process id="Proc_B" isExecutable="false">
    <bpmn:startEvent id="SB"/><bpmn:intermediateCatchEvent id="Catch_B"><bpmn:messageEventDefinition id="M2"/></bpmn:intermediateCatchEvent>
    <bpmn:sendTask id="Send_B"/><bpmn:endEvent id="EB"/>
    <bpmn:sequenceFlow id="b1" sourceRef="SB" targetRef="Catch_B"/><bpmn:sequenceFlow id="b2" sourceRef="Catch_B" targetRef="Send_B"/><bpmn:sequenceFlow id="b3" sourceRef="Send_B" targetRef="EB"/>
  </bpmn:process>
</bpmn:definitions>`;
  assert.ok(validateBpmnXml(noIdMfDeadlock, 'noid-mf.bpmn').some((e) => e.code === 'BPMN_COLLAB_INTERPOOL_DEADLOCK'));
});

test('Final Hardening R5 (AUD2-01..05): DAG memoization, walkAst documentation pruning, SoD all-approvals, seed:null & ledger v2.0.0', () => {
  // AUD2-01: Diamond DAG of depth 20 in <itemComponent> completes in < 50ms without exponential blowup
  const dagDefs = [];
  for (let i = 0; i < 20; i += 1) {
    dagDefs.push(
      `<itemDefinition id="ID_${i}" name="Node_${i}"><itemComponent id="IC_${i}_a" name="a"><typeRef>Node_${i + 1}</typeRef></itemComponent><itemComponent id="IC_${i}_b" name="b"><typeRef>Node_${i + 1}</typeRef></itemComponent></itemDefinition>`,
    );
  }
  dagDefs.push(`<itemDefinition id="ID_20" name="Node_20"><typeRef>string</typeRef></itemDefinition>`);
  const dagDmn = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D_DAG" name="DAG" namespace="https://example.org/dag">
  ${dagDefs.join('\n  ')}
  <decision id="Dec_DAG" name="DAG">
    <decisionTable id="DT_DAG" hitPolicy="UNIQUE">
      <input id="In1"><inputExpression id="IE1" typeRef="string"><text>x</text></inputExpression></input>
      <output id="Out1" name="y" typeRef="string"/>
      <rule id="R1"><inputEntry id="IE_R1"><text>"a"</text></inputEntry><outputEntry id="OE_R1"><text>"b"</text></outputEntry></rule>
    </decisionTable>
  </decision>
</definitions>`;
  const tDag0 = performance.now();
  const dagErrors = validateDmnXml(dagDmn, 'dag-depth20.dmn');
  const dagElapsedMs = performance.now() - tDag0;
  assert.ok(dagElapsedMs < 50, `Expected DAG depth=20 cycle check < 50ms, took ${dagElapsedMs.toFixed(1)}ms`);
  assert.equal(dagErrors.some((e) => e.code === 'DMN_ITEMDEF_CYCLE'), false);

  // AUD2-02: <bpmn:documentation> and DMN <description> are pruned by walkAst in event-log-miner & render-di-svg
  const chgBpmnRaw = fs.readFileSync(path.join(REPO_ROOT, 'models', 'bpmn', 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const chgWithDocSpoof = chgBpmnRaw.replace(
    '<bpmn:startEvent id="Start_MsgRFC_01"',
    '<bpmn:documentation id="Doc_Spoof"><bpmn:sequenceFlow id="SF_Ghost" sourceRef="Task_SubmitRFC_01" targetRef="Task_ExecuteRelease_01"/></bpmn:documentation><bpmn:startEvent id="Start_MsgRFC_01"',
  );
  const spoofGraph = extractBpmnTransitionGraph(chgWithDocSpoof, CHG01_MILESTONE_NODE_MAP);
  assert.equal(spoofGraph.transitions.get('REQUEST_SUBMITTED')?.has('CHANGE_DEPLOYED') ?? false, false);
  assert.ok(renderBpmnToSvg(chgWithDocSpoof).includes('<svg'));

  const dmn01Raw = fs.readFileSync(path.join(REPO_ROOT, 'models', 'dmn', 'DMN-01-change-risk-matrix.dmn'), 'utf8');
  const dmnWithDescSpoof = dmn01Raw.replace(
    '<decisionTable ',
    '<description><decision id="Dec_DMN_01_ChangeRisk" name="Dup"/></description><decisionTable ',
  );
  assert.ok(renderDmnToSvg(dmnWithDescSpoof).includes('<svg'));

  // AUD2-03: APPROVAL_REJECTED after a self-approval cannot erase requester_equals_approver
  const rejectedSelfAppEvents = [
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'eng-alice', requester_id: 'eng-alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R6', dmn_inputs: { change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'MEDIUM' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'eng-alice', approver_id: 'eng-alice', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'APPROVAL_REJECTED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:07:00.000Z', resource: 'cab-bob', dmn_rule: null, outcome: 'REJECTED' },
    { case_id: 'CHG-2026-9101', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:08:00.000Z', complete_ts: '2026-10-01T10:09:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'closed' },
  ];
  const rejSelfAudit = mineEventLog(rejectedSelfAppEvents, { minCases: 1 }).sod_audit;
  assert.ok(rejSelfAudit.violations.some((v) => v.reason === 'requester_equals_approver'));

  // AUD2-04: DMN-01 R8 AUTO_STANDARD with post-deploy self-approval is NOT excluded from sod_audit
  const r8PostDeploySelfEvents = [
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'eng-alice', requester_id: 'eng-alice', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', dmn_inputs: { change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'LOW' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'AUTO_STANDARD' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:07:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:08:00.000Z', complete_ts: '2026-10-01T10:09:00.000Z', resource: 'eng-alice', approver_id: 'eng-alice', dmn_rule: null, outcome: 'APPROVED' },
    { case_id: 'CHG-2026-9102', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:10:00.000Z', complete_ts: '2026-10-01T10:11:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
  ];
  const r8PostAudit = mineEventLog(r8PostDeploySelfEvents, { minCases: 1 }).sod_audit;
  assert.equal(r8PostAudit.auto_standard_excluded, 0);
  assert.ok(r8PostAudit.violations.some((v) => v.reason === 'requester_equals_approver'));

  // AUD2-05: seed: null allowed for production datasets; --allow-unpinned-pubkey explicit; v2.0.0 ledger requires period_start/period_end/source_system
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bpm-aud2-05-'));
  try {
    const prodEvents = [
      { case_id: 'CHG-2026-9201', process_id: 'CHG-01', activity: 'REQUEST_SUBMITTED', start_ts: '2026-10-01T10:00:00.000Z', complete_ts: '2026-10-01T10:01:00.000Z', resource: 'eng-alice', requester_id: 'eng-alice', dmn_rule: null, outcome: 'ok' },
      { case_id: 'CHG-2026-9201', process_id: 'CHG-01', activity: 'RISK_EVALUATED', start_ts: '2026-10-01T10:02:00.000Z', complete_ts: '2026-10-01T10:03:00.000Z', resource: 'dmn-engine', dmn_rule: 'DMN-01 R8', dmn_inputs: { change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }, outcome: 'LOW' },
      { case_id: 'CHG-2026-9201', process_id: 'CHG-01', activity: 'APPROVAL_GRANTED', start_ts: '2026-10-01T10:04:00.000Z', complete_ts: '2026-10-01T10:05:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'AUTO_STANDARD' },
      { case_id: 'CHG-2026-9201', process_id: 'CHG-01', activity: 'CHANGE_DEPLOYED', start_ts: '2026-10-01T10:06:00.000Z', complete_ts: '2026-10-01T10:07:00.000Z', resource: 'release-pipeline', dmn_rule: null, outcome: 'ok' },
      { case_id: 'CHG-2026-9201', process_id: 'CHG-01', activity: 'CLOSED', start_ts: '2026-10-01T10:08:00.000Z', complete_ts: '2026-10-01T10:09:00.000Z', resource: 'auto-gate', dmn_rule: null, outcome: 'success' },
    ];
    const prodDataset = {
      dataset_version: '2.1.0',
      generator: 'jira-prod-exporter',
      seed: null,
      period_start: '2026-10-01T00:00:00.000Z',
      period_end: '2026-10-02T00:00:00.000Z',
      extracted_at: '2026-10-02T01:00:00.000Z',
      source_system: 'jira-cloud-prod',
      cases_summary: { total: 1, 'CHG-01': 1, 'INC-01': 0 },
      origin: 'Production Jira change governance extract',
      events: prodEvents,
    };
    assert.equal(validateEventLogDataset(prodDataset).valid, true);
    const logPath = path.join(tmpDir, 'prod-log.json');
    const rawLog = JSON.stringify(prodDataset, null, 2);
    fs.writeFileSync(logPath, rawLog, 'utf8');
    const ledgerObj = buildEventLogLedger(prodDataset);
    const ledgerPath = path.join(tmpDir, 'prod-ledger.json');
    fs.writeFileSync(ledgerPath, JSON.stringify(ledgerObj, null, 2), 'utf8');
    const badLedgerPath = path.join(tmpDir, 'bad-ledger.json');
    const { period_start: _drop, ...ledgerMissingPeriod } = ledgerObj;
    fs.writeFileSync(badLedgerPath, JSON.stringify(ledgerMissingPeriod, null, 2), 'utf8');

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
    const pubPath = path.join(tmpDir, 'pub.pem');
    fs.writeFileSync(pubPath, pubPem, 'utf8');
    const pubFp = crypto.createHash('sha256').update(publicKey.export({ type: 'spki', format: 'der' })).digest('hex');

    const man = {
      schema_version: '1.1.0',
      schema: 'automation/schemas/event-log.schema.json',
      file: 'prod-log.json',
      algorithm: 'sha256',
      sha256: computeEventLogSha256(rawLog),
      bytes: Buffer.byteLength(rawLog, 'utf8'),
      dataset_version: '2.1.0',
      seed: null,
      period_start: prodDataset.period_start,
      period_end: prodDataset.period_end,
      extracted_at: prodDataset.extracted_at,
      source_system: prodDataset.source_system,
      events_count: prodEvents.length,
      cases_summary: prodDataset.cases_summary,
      signature_algorithm: 'ed25519',
    };
    man.signature = crypto.sign(null, Buffer.from(canonicalizeManifestPayload(man), 'utf8'), privateKey).toString('base64');
    const manPath = path.join(tmpDir, 'prod-manifest.json');
    fs.writeFileSync(manPath, JSON.stringify(man, null, 2), 'utf8');

    const minerScript = path.join(REPO_ROOT, 'automation', 'event-log-miner.mjs');
    // Pinned production dataset with seed: null achieves PASS
    const passOut = JSON.parse(
      execFileSync(
        process.execPath,
        [minerScript, '--in', logPath, '--manifest', manPath, '--pubkey', pubPath, '--trusted-pubkey-sha256', pubFp, '--reconcile-ids', ledgerPath, '--min-cases', '1', '--json'],
        { encoding: 'utf8' },
      ),
    );
    assert.equal(passOut.status, 'PASS');
    assert.equal(passOut.ipe_provenance.is_synthetic, false);
    assert.equal(passOut.ipe_provenance.seed, null);

    // Explicit --allow-unpinned-pubkey permits ad-hoc run (reports UNPINNED_SIGNATURE, never PASS)
    const unpinnedOut = JSON.parse(
      execFileSync(
        process.execPath,
        [minerScript, '--in', logPath, '--manifest', manPath, '--pubkey', pubPath, '--allow-unpinned-pubkey', '--min-cases', '1', '--json'],
        { encoding: 'utf8' },
      ),
    );
    assert.equal(unpinnedOut.status, 'UNPINNED_SIGNATURE');

    // v2.0.0 ledger missing period_start fails closed (exit 2)
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          [minerScript, '--in', logPath, '--manifest', manPath, '--pubkey', pubPath, '--trusted-pubkey-sha256', pubFp, '--reconcile-ids', badLedgerPath, '--min-cases', '1', '--json'],
          { stdio: 'pipe' },
        ),
      (err) => err.status === 2 && /missing required 'period_start'/i.test(String(err.stderr)),
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Derived DMN Markdown mirrors carry SPDX header
  for (const mdFile of ['DMN-01-change-risk-matrix.md', 'DMN-02-incident-severity-routing.md']) {
    const content = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'decisions', mdFile), 'utf8');
    assert.ok(content.startsWith('<!-- SPDX-License-Identifier: MIT -->\n'), `${mdFile} missing SPDX header`);
  }
});

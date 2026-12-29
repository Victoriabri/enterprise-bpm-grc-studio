// SPDX-License-Identifier: MIT
// Offline Governance, Security, XML Model, DMN Parity & BPMN Graph Mining Test Suite (Zero-Dep node:test)

import assert from 'node:assert/strict';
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
  computeHmacSignature,
  createMockTicketStore,
  evaluateChangeRisk,
  evaluateIncidentSeverity,
  processJiraWebhook,
  validateChangeRequest,
  verifyHmacSignature,
} from '../automation/webhook-handler.mjs';
import {
  checkTraceConformanceAgainstBpmn,
  extractBpmnTransitionGraph,
  loadBpmnTransitionGraph,
  mineEventLog,
} from '../automation/event-log-miner.mjs';
import {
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

  // Sanitized n8n blueprint guarantees (including Jira ticket creation for both AUTO_STANDARD and CAB paths)
  const n8nYaml = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'n8n-change-governance.blueprint.yaml'), 'utf8');
  assert.match(n8nYaml, /^active:\s*false$/m);
  assert.match(n8nYaml, /errorWorkflow:\s*REPLACE_ME_/);
  assert.match(n8nYaml, /throw new Error\('REPLACE_ME_IMPLEMENT_HMAC_SOD_DMN_BEFORE_ACTIVATION'\)/);
  assert.equal((n8nYaml.match(/type:\s*n8n-nodes-base\.httpRequest/g) ?? []).length, 2);
  assert.equal((n8nYaml.match(/disabled:\s*true/g) ?? []).length, 2);
  assert.match(n8nYaml, /Notify CAB Review Channel \(Disabled in Template\):\n\s+main:\n\s+- - node: Create Auditable Jira Change Ticket/);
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
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/">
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

test('RCM-01: HMAC-SHA256 verification succeeds on valid signature and fails closed on tampering or bad format', () => {
  const raw = JSON.stringify({ change_id: 'CHG-2026-1001' });
  const sig = computeHmacSignature(raw, TEST_SECRET);
  assert.equal(verifyHmacSignature(raw, sig, TEST_SECRET), true);
  assert.equal(verifyHmacSignature(`${raw} `, sig, TEST_SECRET), false);
  assert.equal(verifyHmacSignature(raw, 'sha256=deadbeef', TEST_SECRET), false);
  assert.equal(verifyHmacSignature(raw, '', TEST_SECRET), false);
  assert.equal(verifyHmacSignature(raw, sig, ''), false);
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
  assert.equal(validateChangeRequest(inherited).status, 400);
});

test('RCM-03: DMN-01 Change Risk independent golden oracle (72 states + 4-axis monotonicity + fail-closed DEFAULT)', () => {
  const RISK_RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const expectedDmn01 = ({ change_scope, touches_regulated_data, has_automated_rollback, service_tier }) => {
    const isCriticalScope = change_scope === 'iam_security_policy' || change_scope === 'database_schema';
    const isAppScope = change_scope === 'application_code' || change_scope === 'workflow_automation';
    if (isCriticalScope && touches_regulated_data) {
      return { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R1' };
    }
    if (!has_automated_rollback) {
      return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R2' };
    }
    if (isCriticalScope) {
      return { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R3' };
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
    dmn_rule: 'DMN-01 DEFAULT',
  });
  assert.deepEqual(splitFeelList('"path\\\\", "next"'), ['"path\\\\"', '"next"']);
  assert.equal(matchesFeelUnaryTest('null', undefined), true);
});

test('RCM-03: DMN-02 Incident Severity independent golden oracle (complete [0..inf) domain + fail-closed SEV-1)', () => {
  const expectedDmn02 = ({ security_or_data_exposure, service_outage_tier1, recurrence_7d }) => {
    if (
      typeof security_or_data_exposure !== 'boolean' ||
      typeof service_outage_tier1 !== 'boolean' ||
      typeof recurrence_7d !== 'number' ||
      !Number.isFinite(recurrence_7d)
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

test('Ola 2a DMN 1.5 engine hardening: stack XML parser, DRD requiredDecision, single-output scalar, boolean ordering, no !=, and strict FEEL errors', () => {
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
        <output id="OF1" name="gate" typeRef="string"><defaultOutputEntry><text>"H3"</text></defaultOutputEntry></output>
        <rule id="RF1"><inputEntry><text>"ZERO_COST"</text></inputEntry><outputEntry><text>"H1"</text></outputEntry></rule>
        <rule id="RF2"><inputEntry><text>"OVER_BUDGET"</text></inputEntry><outputEntry><text>"H3"</text></outputEntry></rule>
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
  assert.equal(evaluateDmnDecision(drdModel, 'Dec_FinalGate', { monthly_eur: 0 }).output, 'H1');
  assert.equal(evaluateDmnDecision(drdModel, 'Dec_FinalGate', { monthly_eur: 25 }).output, 'H3');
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
  const sig = computeHmacSignature(rawBody, TEST_SECRET);

  // Bad signature -> 401
  const unauth = processJiraWebhook({ rawBody, signatureHeader: 'sha256=00', secret: TEST_SECRET, ticketStore: store });
  assert.equal(unauth.status, 401);

  // First valid call -> 201 CREATED
  const first = processJiraWebhook({ rawBody, signatureHeader: sig, secret: TEST_SECRET, ticketStore: store });
  assert.equal(first.status, 201);
  assert.equal(first.duplicate, false);
  assert.equal(first.decision.dmn_rule, 'DMN-01 R8');
  assert.equal(first.ticket.status, 'AUTO_APPROVED');

  // Replay same change_id -> 200 IDEMPOTENT_REPLAY without creating duplicate ticket
  const replay = processJiraWebhook({ rawBody, signatureHeader: sig, secret: TEST_SECRET, ticketStore: store });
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

  // Full sample-event-log.json verification
  const samplePath = path.join(REPO_ROOT, 'automation', 'sample-event-log.json');
  const { events } = JSON.parse(fs.readFileSync(samplePath, 'utf8'));

  const full = mineEventLog(events);
  assert.equal(full.status, 'PASS');
  assert.equal(full.conformance_source, 'bpmn_graph');
  assert.equal(full.cases_count, 8);
  assert.equal(full.variants_count, 6);
  // 5 of 6 CHG-01 cases conform (CHG-2026-1006 bypassed risk & approval!)
  assert.equal(full.chg01_conformance_pct, 83.33);
  assert.equal(full.chg01_non_conformant_cases.length, 1);
  assert.equal(full.chg01_non_conformant_cases[0].case_id, 'CHG-2026-1006');
  // 3 of 6 CHG-01 cases succeeded first-pass (1001, 1002, 1005)
  assert.equal(full.chg01_first_pass_pct, 50);
  assert.equal(full.cycle_time_minutes.p50, 60);
  assert.equal(full.cycle_time_minutes.p90, 140);
  assert.equal(full.dmn_rule_distribution['DMN-01 R8'], 2);

  // Process filter for INC-01 (only 2 cases) triggers statistical SKIP guard with explicit NULLs
  const incOnly = mineEventLog(events, { processId: 'INC-01', minCases: 5 });
  assert.equal(incOnly.status, 'SKIP');
  assert.equal(incOnly.reason, 'insufficient_sample_size');
  assert.equal(incOnly.cases_count, 2);
  assert.equal(incOnly.chg01_conformance_pct, null);
  assert.equal(incOnly.chg01_first_pass_pct, null);
  assert.equal(incOnly.cycle_time_minutes.p50, null);
  assert.equal(incOnly.cycle_time_minutes.p90, null);

  // Non-CHG-01 log with minCases=1 yields PASS with explicit NULL for CHG-01 conformance metrics
  const incPass = mineEventLog(events, { processId: 'INC-01', minCases: 1 });
  assert.equal(incPass.status, 'PASS');
  assert.equal(incPass.chg01_conformance_pct, null);
  assert.equal(incPass.chg01_first_pass_pct, null);
});

// SPDX-License-Identifier: MIT
// Offline Governance, Security, XML Model, DMN Parity & BPMN Graph Mining Test Suite (Zero-Dep node:test)

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  evaluateDmnTable,
  loadDmnTableFromFile,
  parseDmnDecisionTable,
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

test('RCM-05: BPMN boundary rules, CHG-01 -> INC-01 CallActivity link, and sanitized n8n blueprint', () => {
  const badBoundaries = `<?xml version="1.0"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL">
    <bpmn:process id="P_Bad">
      <bpmn:startEvent id="S_B"/>
      <bpmn:serviceTask id="T_B"/>
      <bpmn:boundaryEvent id="BE_Err" attachedToRef="T_B" cancelActivity="false"><bpmn:errorEventDefinition/></bpmn:boundaryEvent>
      <bpmn:boundaryEvent id="BE_Comp" attachedToRef="T_B" cancelActivity="true"><bpmn:compensateEventDefinition/></bpmn:boundaryEvent>
      <bpmn:endEvent id="E_B"/>
      <bpmn:sequenceFlow id="SF_B1" sourceRef="S_B" targetRef="T_B"/>
      <bpmn:sequenceFlow id="SF_B2" sourceRef="T_B" targetRef="E_B"/>
      <bpmn:sequenceFlow id="SF_B3" sourceRef="BE_Err" targetRef="E_B"/>
    </bpmn:process>
  </bpmn:definitions>`;
  const codes = new Set(validateBpmnXml(badBoundaries, 'bad-bound.bpmn').map((e) => e.code));
  assert.ok(codes.has('BPMN_ERROR_BOUNDARY_NON_INTERRUPTING'));
  assert.ok(codes.has('BPMN_COMPENSATION_BOUNDARY_INTERRUPTING'));
  assert.ok(codes.has('BPMN_COMPENSATION_MISSING_ASSOC'));

  // Cross-file CallActivity -> INC-01 process ID integrity
  const chgXml = fs.readFileSync(path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const incXml = fs.readFileSync(path.join(BPMN_DIR, 'INC-01-incident-triage-escalation.bpmn'), 'utf8');
  assert.match(chgXml, /calledElement="Process_SRE_02"/);
  assert.match(incXml, /<bpmn:process id="Process_SRE_02"/);
  assert.match(chgXml, /id="Throw_CompRollback_01"/);

  // Sanitized n8n blueprint guarantees
  const n8nYaml = fs.readFileSync(path.join(REPO_ROOT, 'automation', 'n8n-change-governance.blueprint.yaml'), 'utf8');
  assert.match(n8nYaml, /^active:\s*false$/m);
  assert.match(n8nYaml, /errorWorkflow:\s*REPLACE_ME_/);
  assert.match(n8nYaml, /throw new Error\('REPLACE_ME_IMPLEMENT_HMAC_SOD_DMN_BEFORE_ACTIVATION'\)/);
  assert.equal((n8nYaml.match(/type:\s*n8n-nodes-base\.httpRequest/g) ?? []).length, 2);
  assert.equal((n8nYaml.match(/disabled:\s*true/g) ?? []).length, 2);
});

test('RCM-03: DMN strict validator rejects missing DMNDI, missing defaultOutputEntry, PRIORITY without outputValues, unreachable default, bad FEEL, and numeric range overlap', () => {
  const badDmn = `<?xml version="1.0"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/">
    <decision id="D1">
      <decisionTable id="T1" hitPolicy="PRIORITY">
        <input id="I1"><inputExpression typeRef="number"><text>n</text></inputExpression></input>
        <output id="O1" name="sev" typeRef="string"/>
        <rule id="R1"><inputEntry><text>[1..3]</text></inputEntry><outputEntry><text>"SEV-1"</text></outputEntry></rule>
        <rule id="R2"><inputEntry><text>&gt;= 3</text></inputEntry><outputEntry><text>"SEV-2"</text></outputEntry></rule>
        <rule id="R3"><inputEntry><text>n == 0</text></inputEntry><outputEntry><text>"SEV-3"</text></outputEntry></rule>
      </decisionTable>
    </decision>
  </definitions>`;
  const codes = new Set(validateDmnXml(badDmn, 'bad.dmn').map((e) => e.code));
  assert.ok(codes.has('DMN_MISSING_DMNDI'));
  assert.ok(codes.has('DMN_MISSING_DEFAULT_OUTPUT'));
  assert.ok(codes.has('DMN_PRIORITY_MISSING_OUTPUT_VALUES'));
  assert.ok(codes.has('DMN_NUMERIC_RANGE_OVERLAP'));
  assert.ok(codes.has('DMN_FEEL_SYNTAX_ERROR'));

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

test('RCM-03: DMN-01 Change Risk evaluator matches all 6 rules + fail-closed unknown input', () => {
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'iam_security_policy', touches_regulated_data: true, has_automated_rollback: true, service_tier: 'tier-2' }),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R1' },
  );
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'documentation', touches_regulated_data: false, has_automated_rollback: false, service_tier: 'tier-3' }),
    { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R2' },
  );
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'application_code', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-1' }),
    { risk_level: 'HIGH', approval_gate: 'CAB_REVIEW', dmn_rule: 'DMN-01 R3' },
  );
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'workflow_automation', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-2' }),
    { risk_level: 'MEDIUM', approval_gate: 'PEER_AND_OWNER_APPROVAL', dmn_rule: 'DMN-01 R4' },
  );
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'standard_config', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-3' }),
    { risk_level: 'LOW', approval_gate: 'AUTO_STANDARD', dmn_rule: 'DMN-01 R5' },
  );
  // Fail-closed R6 for unknown or incomplete standalone inputs
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'unknown_scope', touches_regulated_data: false, has_automated_rollback: true, service_tier: 'tier-3' }),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R6' },
  );
  assert.deepEqual(
    evaluateChangeRisk({ change_scope: 'database_schema', touches_regulated_data: undefined, has_automated_rollback: true, service_tier: 'tier-1' }),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R6' },
  );
  assert.deepEqual(
    evaluateChangeRisk(null),
    { risk_level: 'CRITICAL', approval_gate: 'CAB_DUAL_APPROVAL', dmn_rule: 'DMN-01 R6' },
  );
});

test('RCM-03: DMN-02 Incident Severity evaluator matches R1..R4 + fail-closed SEV-1 default', () => {
  assert.equal(evaluateIncidentSeverity({ security_or_data_exposure: true, service_outage_tier1: false, recurrence_7d: 1 }).severity, 'SEV-1');
  assert.equal(evaluateIncidentSeverity({ security_or_data_exposure: false, service_outage_tier1: true, recurrence_7d: 1 }).severity, 'SEV-2');
  assert.equal(evaluateIncidentSeverity({ security_or_data_exposure: false, service_outage_tier1: false, recurrence_7d: 4 }).severity, 'SEV-2');
  assert.equal(evaluateIncidentSeverity({ security_or_data_exposure: false, service_outage_tier1: false, recurrence_7d: 1 }).severity, 'SEV-3');
  // Fail-closed on missing or invalid recurrence
  assert.equal(evaluateIncidentSeverity({ security_or_data_exposure: false, service_outage_tier1: false, recurrence_7d: 0 }).severity, 'SEV-1');
  assert.equal(evaluateIncidentSeverity(undefined).severity, 'SEV-1');
});

test('RCM-03 (F-11): 100% exhaustive 1:1 XML parity between canonical DMN-01/DMN-02 files and webhook-handler', () => {
  const dmn01Xml = fs.readFileSync(path.join(DMN_DIR, 'DMN-01-change-risk-matrix.dmn'), 'utf8');
  const dmn02Xml = fs.readFileSync(path.join(DMN_DIR, 'DMN-02-incident-severity-routing.dmn'), 'utf8');
  const table01 = parseDmnDecisionTable(dmn01Xml, 'DMN-01');
  const table02 = parseDmnDecisionTable(dmn02Xml, 'DMN-02');

  let checked01 = 0;
  for (const scope of ALLOWED_CHANGE_SCOPES) {
    for (const reg of [true, false]) {
      for (const rb of [true, false]) {
        for (const tier of ALLOWED_SERVICE_TIERS) {
          const input = {
            change_scope: scope,
            touches_regulated_data: reg,
            has_automated_rollback: rb,
            service_tier: tier,
          };
          const xmlRes = evaluateDmnTable(table01, input, { enforceCompleteDomain: true }).output;
          const handlerRes = evaluateChangeRisk(input);
          assert.deepEqual(handlerRes, xmlRes, `DMN-01 drift for ${JSON.stringify(input)}`);
          checked01 += 1;
        }
      }
    }
  }
  assert.equal(checked01, 72);

  let checked02 = 0;
  for (const sec of [true, false]) {
    for (const outage of [true, false]) {
      for (const rec of [-1, 0, 1, 2, 3, 5]) {
        const input = {
          security_or_data_exposure: sec,
          service_outage_tier1: outage,
          recurrence_7d: rec,
        };
        const xmlRes = evaluateDmnTable(table02, input, { enforceCompleteDomain: true }).output;
        const handlerRes = evaluateIncidentSeverity(input);
        assert.equal(handlerRes.severity, xmlRes.severity, `DMN-02 severity drift for ${JSON.stringify(input)}`);
        assert.equal(handlerRes.response_sla, xmlRes.response_sla);
        assert.equal(handlerRes.pir_requirement, xmlRes.pir_requirement);
        checked02 += 1;
      }
    }
  }
  assert.equal(checked02, 24);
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
  assert.equal(first.decision.dmn_rule, 'DMN-01 R5');
  assert.equal(first.ticket.status, 'AUTO_APPROVED');

  // Replay same change_id -> 200 IDEMPOTENT_REPLAY without creating duplicate ticket
  const replay = processJiraWebhook({ rawBody, signatureHeader: sig, secret: TEST_SECRET, ticketStore: store });
  assert.equal(replay.status, 200);
  assert.equal(replay.duplicate, true);
  assert.equal(replay.ticket.jira_key, first.ticket.jira_key);
  assert.equal(store.size(), 1);
});

test('RCM-06 (F-20): event-log-miner derives CHG-01 transitions from BPMN XML graph and handles conformant, non-conformant, and explicit NULL cases', () => {
  const chgXml = fs.readFileSync(path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');
  const graph = extractBpmnTransitionGraph(chgXml);

  assert.ok(graph.startMilestones.has('REQUEST_SUBMITTED'));
  assert.ok(graph.endMilestones.has('CLOSED'));
  assert.ok(graph.transitions.get('REQUEST_SUBMITTED').has('RISK_EVALUATED'));
  assert.equal(graph.transitions.get('REQUEST_SUBMITTED').has('CHANGE_DEPLOYED'), false, 'Bypassing approval must not be valid in BPMN graph');

  // Conformant traces derived from CHG-01 BPMN
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_DECIDED', 'CHANGE_DEPLOYED', 'CLOSED'], graph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_DECIDED', 'CHANGE_DEPLOYED', 'COMPENSATED_AND_ESCALATED', 'CLOSED'], graph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'RISK_EVALUATED', 'APPROVAL_DECIDED', 'CLOSED'], graph).conformant, true);
  assert.equal(checkTraceConformanceAgainstBpmn(['REQUEST_SUBMITTED', 'CLOSED'], graph).conformant, true); // 24h SLA timeout path

  // Non-conformant traces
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
  assert.equal(full.dmn_rule_distribution['DMN-01 R5'], 2);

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

// SPDX-License-Identifier: MIT
// WP-2: BPMN Soundness/Metamodel (Dead Transition, Multi-Instance, EventBasedGateway),
// DMN/FEEL Hit Policies & Numeric Boundaries, and RCM Traceability Negative Tests

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  evalFeelUnaryTest,
  evaluateDmnTable,
  matchesFeelUnaryTest,
  parseDmnDecisionTable,
  parseDmnModel,
  parseXmlStrict,
} from '../automation/dmn-evaluator.mjs';
import { renderBpmnToSvg, renderDmnToSvg } from '../automation/render-di-svg.mjs';
import {
  validateBpmnXml,
  validateDmnXml,
  validateModelDirectories,
} from '../tools/validate-models.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BPMN_DIR = path.join(REPO_ROOT, 'models', 'bpmn');
const DMN_DIR = path.join(REPO_ROOT, 'models', 'dmn');

test('WP-2 (M1-1): BPMN bounded soundness catches BPMN_DEAD_TRANSITION masked by terminateEndEvent', () => {
  // AND_Split fires TaskA (leading to TerminateEnd) and XOR_Split (leading to AND_Join that waits for missing branch)
  // Because TerminateEnd empties all tokens, option-to-complete passes, but DeadTask after AND_Join can NEVER fire!
  const deadTransitionBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI"
    xmlns:dc="http://www.omg.org/spec/DD/20100524/DC"
    xmlns:di="http://www.omg.org/spec/DD/20100524/DI"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    id="D_Dead" targetNamespace="https://example.org/dead">
    <bpmn:process id="P_Dead" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <bpmn:parallelGateway id="PG_Split"/>
      <bpmn:endEvent id="E_Term"><bpmn:terminateEventDefinition id="TD1"/></bpmn:endEvent>
      <bpmn:exclusiveGateway id="GW_X" default="SF_X2"/>
      <bpmn:serviceTask id="T_B1"/>
      <bpmn:serviceTask id="T_B2"/>
      <bpmn:parallelGateway id="PG_Join"/>
      <bpmn:serviceTask id="T_Dead"/>
      <bpmn:endEvent id="E_Dead"/>
      <bpmn:sequenceFlow id="SF0" sourceRef="S1" targetRef="PG_Split"/>
      <bpmn:sequenceFlow id="SF_T" sourceRef="PG_Split" targetRef="E_Term"/>
      <bpmn:sequenceFlow id="SF_X" sourceRef="PG_Split" targetRef="GW_X"/>
      <bpmn:sequenceFlow id="SF_X1" sourceRef="GW_X" targetRef="T_B1"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">a = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="SF_X2" sourceRef="GW_X" targetRef="T_B2"/>
      <bpmn:sequenceFlow id="SF_J1" sourceRef="T_B1" targetRef="PG_Join"/>
      <bpmn:sequenceFlow id="SF_J2" sourceRef="T_B2" targetRef="PG_Join"/>
      <bpmn:sequenceFlow id="SF_D" sourceRef="PG_Join" targetRef="T_Dead"/>
      <bpmn:sequenceFlow id="SF_E" sourceRef="T_Dead" targetRef="E_Dead"/>
    </bpmn:process>
  </bpmn:definitions>`;
  const codes = new Set(validateBpmnXml(deadTransitionBpmn, 'dead.bpmn').map((e) => e.code));
  assert.ok(codes.has('BPMN_DEAD_TRANSITION'), `Expected BPMN_DEAD_TRANSITION, got: ${[...codes].join(', ')}`);
});

test('WP-2 (M1-2): BPMN multiInstanceLoopCharacteristics loopCardinality exact boundary (0, -1, 1.5, empty fail; 1 passes)', () => {
  const mkMi = (card) => `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D_MI" targetNamespace="https://example.org/mi">
    <bpmn:process id="P_MI" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <bpmn:serviceTask id="T1">
        <bpmn:multiInstanceLoopCharacteristics id="MI1">
          <bpmn:loopCardinality>${card}</bpmn:loopCardinality>
        </bpmn:multiInstanceLoopCharacteristics>
      </bpmn:serviceTask>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="T1"/>
      <bpmn:sequenceFlow id="SF2" sourceRef="T1" targetRef="E1"/>
    </bpmn:process>
  </bpmn:definitions>`;

  for (const invalidCard of ['0', '-1', '1.5', '']) {
    const codes = new Set(validateBpmnXml(mkMi(invalidCard), `mi-${invalidCard}.bpmn`).map((e) => e.code));
    assert.ok(codes.has('BPMN_INVALID_MULTI_INSTANCE'), `Expected BPMN_INVALID_MULTI_INSTANCE for loopCardinality='${invalidCard}'`);
  }
  const okCodes = new Set(validateBpmnXml(mkMi('1'), 'mi-1.bpmn').map((e) => e.code));
  assert.equal(okCodes.has('BPMN_INVALID_MULTI_INSTANCE'), false);
});

test('WP-2 (M1-3): BPMN EventBasedGateway (§10.5.5) rules reject insufficient outgoing, condition, invalid target, and mixed receive+message', () => {
  const badEbgBpmn = `<?xml version="1.0" encoding="UTF-8"?>
  <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    id="D_EBG" targetNamespace="https://example.org/ebg">
    <bpmn:process id="P_EBG" isExecutable="false">
      <bpmn:startEvent id="S1"/>
      <bpmn:eventBasedGateway id="EBG_OneOut"/>
      <bpmn:serviceTask id="T_BadTarget"/>
      <bpmn:eventBasedGateway id="EBG_Mixed"/>
      <bpmn:receiveTask id="RT_1"/>
      <bpmn:intermediateCatchEvent id="ICE_Msg"><bpmn:messageEventDefinition id="MED1"/></bpmn:intermediateCatchEvent>
      <bpmn:endEvent id="E1"/>
      <bpmn:sequenceFlow id="F1" sourceRef="S1" targetRef="EBG_OneOut"/>
      <bpmn:sequenceFlow id="F2" sourceRef="EBG_OneOut" targetRef="T_BadTarget">
        <bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">x = 1</bpmn:conditionExpression>
      </bpmn:sequenceFlow>
      <bpmn:sequenceFlow id="F3" sourceRef="T_BadTarget" targetRef="EBG_Mixed"/>
      <bpmn:sequenceFlow id="F4" sourceRef="EBG_Mixed" targetRef="RT_1"/>
      <bpmn:sequenceFlow id="F5" sourceRef="EBG_Mixed" targetRef="ICE_Msg"/>
      <bpmn:sequenceFlow id="F6" sourceRef="RT_1" targetRef="E1"/>
      <bpmn:sequenceFlow id="F7" sourceRef="ICE_Msg" targetRef="E1"/>
    </bpmn:process>
  </bpmn:definitions>`;
  const codes = new Set(validateBpmnXml(badEbgBpmn, 'bad-ebg.bpmn').map((e) => e.code));
  assert.ok(codes.has('BPMN_EBG_INSUFFICIENT_OUTGOING'));
  assert.ok(codes.has('BPMN_EBG_CONDITION_FORBIDDEN'));
  assert.ok(codes.has('BPMN_EBG_INVALID_TARGET'));
  assert.ok(codes.has('BPMN_EBG_MIXED_RECEIVE_AND_MESSAGE'));
});

test('WP-2 (M2-1/M2-2 + FEEL boundaries): COLLECT MAX on strings, RULE/OUTPUT ORDER defaultOutputEntry, and FEEL -0/Infinity/inverted intervals', () => {
  // M2-1: COLLECT MAX on strings returns lexicographically maximum string ('Z' > 'B' > 'A')
  const collectMaxStr = parseDmnDecisionTable(`<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D_CMX" name="CMX" namespace="https://example.org/cmx">
    <decision id="Dec1" name="Dec1"><decisionTable id="T1" hitPolicy="COLLECT" aggregation="MAX">
      <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
      <output id="O1" name="code" typeRef="string"><defaultOutputEntry><text>"A"</text></defaultOutputEntry></output>
      <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"B"</text></outputEntry></rule>
      <rule id="R2"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"A"</text></outputEntry></rule>
      <rule id="R3"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>"Z"</text></outputEntry></rule>
    </decisionTable></decision>
  </definitions>`);
  assert.equal(evaluateDmnTable(collectMaxStr, { x: 1 }).output, 'Z');

  // M2-2: RULE ORDER & OUTPUT ORDER honor <defaultOutputEntry> when no rule matches (OMG DMN 1.5 §8.3.2)
  const orderWithDefault = parseDmnDecisionTable(`<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" id="D_ORD" name="ORD" namespace="https://example.org/ord">
    <decision id="Dec1" name="Dec1"><decisionTable id="T1" hitPolicy="RULE ORDER">
      <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
      <output id="O1" name="tier" typeRef="string">
        <outputValues><text>"HIGH","LOW","FALLBACK"</text></outputValues>
        <defaultOutputEntry><text>"FALLBACK"</text></defaultOutputEntry>
      </output>
      <rule id="R1"><inputEntry><text>&gt; 10</text></inputEntry><outputEntry><text>"HIGH"</text></outputEntry></rule>
    </decisionTable></decision>
  </definitions>`);
  const roMiss = evaluateDmnTable(orderWithDefault, { x: 0 });
  assert.equal(roMiss.matched, false);
  assert.deepEqual(roMiss.output, ['FALLBACK']);

  const ooMiss = evaluateDmnTable({ ...orderWithDefault, hitPolicy: 'OUTPUT ORDER' }, { x: 0 });
  assert.equal(ooMiss.matched, false);
  assert.deepEqual(ooMiss.output, ['FALLBACK']);

  // FEEL numeric boundaries: -0 equals 0, Infinity / -Infinity yield trivalent null (never match), inverted interval throws
  assert.equal(matchesFeelUnaryTest('0', -0), true);
  assert.equal(matchesFeelUnaryTest('[0..10]', -0), true);
  assert.equal(evalFeelUnaryTest('[0..10]', Number.POSITIVE_INFINITY), null);
  assert.equal(evalFeelUnaryTest('[0..10]', Number.NEGATIVE_INFINITY), null);
  assert.equal(evalFeelUnaryTest('> 0', Number.POSITIVE_INFINITY), null);
  assert.equal(evalFeelUnaryTest('< 0', Number.NEGATIVE_INFINITY), null);
  assert.throws(() => evalFeelUnaryTest('[5..1]', 3), /Invalid empty\/inverted FEEL interval/i);
  assert.throws(() => evalFeelUnaryTest('(5..5)', 5), /Invalid empty\/inverted FEEL interval/i);
});

test('WP-2 (Orphan Validator Codes): DMN itemDefinition cycle/unknown typeRef/COLLECT non-numeric, BPMN CallActivity, and RCM anchor errors', () => {
  // DMN_ITEMDEF_CYCLE, DMN_UNKNOWN_TYPE_REF, DMN_COLLECT_NON_NUMERIC
  const badDmnMeta = `<?xml version="1.0" encoding="UTF-8"?>
  <definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/"
    xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/"
    xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/"
    id="D_Meta" name="Meta" namespace="https://example.org/meta">
    <itemDefinition id="ID_A" name="tCycleA"><typeRef>tCycleB</typeRef></itemDefinition>
    <itemDefinition id="ID_B" name="tCycleB"><typeRef>tCycleA</typeRef></itemDefinition>
    <decision id="Dec1" name="Dec1"><decisionTable id="T1" hitPolicy="COLLECT" aggregation="SUM">
      <input id="I1"><inputExpression typeRef="tCycleA"><text>a</text></inputExpression></input>
      <input id="I2"><inputExpression typeRef="tDoesNotExist"><text>b</text></inputExpression></input>
      <output id="O1" name="label" typeRef="string"><defaultOutputEntry><text>"X"</text></defaultOutputEntry></output>
      <rule id="R1"><inputEntry><text>"a"</text></inputEntry><inputEntry><text>"b"</text></inputEntry><outputEntry><text>"Y"</text></outputEntry></rule>
    </decisionTable></decision>
    <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="S1" dmnElementRef="Dec1"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
  </definitions>`;
  const dmnCodes = new Set(validateDmnXml(badDmnMeta, 'bad-meta.dmn').map((e) => e.code));
  assert.ok(dmnCodes.has('DMN_ITEMDEF_CYCLE'));
  assert.ok(dmnCodes.has('DMN_UNKNOWN_TYPE_REF'));
  assert.ok(dmnCodes.has('DMN_COLLECT_NON_NUMERIC'));

  // Cross-file CallActivity missing import & no None Start Event + RCM_ANCHOR_MISSING & RCM_ROW_NO_ANCHORS
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-wp2-rcm-'));
  try {
    const tmpBpmnDir = path.join(tmpDir, 'bpmn');
    fs.mkdirSync(tmpBpmnDir);
    fs.writeFileSync(
      path.join(tmpBpmnDir, 'CALLEE.bpmn'),
      `<?xml version="1.0" encoding="UTF-8"?>
      <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" id="D_Callee" targetNamespace="https://example.org/callee">
        <bpmn:process id="Proc_TypedStart" isExecutable="false">
          <bpmn:startEvent id="S_Msg"><bpmn:messageEventDefinition id="M1"/></bpmn:startEvent>
          <bpmn:endEvent id="E_Callee"/>
          <bpmn:sequenceFlow id="F1" sourceRef="S_Msg" targetRef="E_Callee"/>
        </bpmn:process>
      </bpmn:definitions>`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(tmpBpmnDir, 'CALLER.bpmn'),
      `<?xml version="1.0" encoding="UTF-8"?>
      <bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:cal="https://example.org/callee" id="D_Caller" targetNamespace="https://example.org/caller">
        <bpmn:process id="Proc_Caller" isExecutable="false">
          <bpmn:startEvent id="S_Caller"/>
          <bpmn:callActivity id="CA_NoImport" calledElement="cal:Proc_TypedStart"/>
          <bpmn:endEvent id="E_Caller"/>
          <bpmn:sequenceFlow id="F_C1" sourceRef="S_Caller" targetRef="CA_NoImport"/>
          <bpmn:sequenceFlow id="F_C2" sourceRef="CA_NoImport" targetRef="E_Caller"/>
        </bpmn:process>
      </bpmn:definitions>`,
      'utf8',
    );
    const badRcmPath = path.join(tmpDir, 'RCM_Bad.md');
    fs.writeFileSync(
      badRcmPath,
      [
        '| Control ID | BPMN / DMN Anchor |',
        '| :--- | :--- |',
        '| **`RCM-98`** | `CHG-01` `Task_NonExistent_99` |',
        '| **`RCM-99`** | no anchors here |',
      ].join('\n'),
      'utf8',
    );

    const callRep = validateModelDirectories({ bpmnDir: tmpBpmnDir, dmnDir: DMN_DIR });
    const callCodes = new Set(callRep.errors.map((e) => e.code));
    assert.ok(callCodes.has('BPMN_CALLACTIVITY_MISSING_IMPORT'));
    assert.ok(callCodes.has('BPMN_CALLACTIVITY_NO_NONE_START'));

    const rcmRep = validateModelDirectories({ bpmnDir: BPMN_DIR, dmnDir: DMN_DIR, rcmPath: badRcmPath });
    const rcmCodes = new Set(rcmRep.errors.map((e) => e.code));
    assert.ok(rcmCodes.has('RCM_ANCHOR_MISSING'));
    assert.ok(rcmCodes.has('RCM_ROW_NO_ANCHORS'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('WP-1 (BPMN Method & Style + DI SVG): 4-gate DMN-01 routing, multi-instance ||| marker, and DataObject/DataStore associations render cleanly', () => {
  const chgSvg = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'diagrams', 'CHG-01-change-approval-collaboration.svg'), 'utf8');
  const incSvg = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'diagrams', 'INC-01-incident-triage-escalation.svg'), 'utf8');
  const chgXml = fs.readFileSync(path.join(BPMN_DIR, 'CHG-01-change-approval-collaboration.bpmn'), 'utf8');

  // Parallel multi-instance marker ||| rendered on Task_CabReview_01
  assert.ok(chgSvg.includes('data-icon="multi-instance-parallel"'), 'CHG-01 SVG must render parallel multi-instance ||| marker');
  // DataInputAssociation & DataOutputAssociation rendered with dotted blue data-association marker
  assert.ok(chgSvg.includes('data-element-id="DIA_RfcPayload_01" data-type="dataInputAssociation"'), 'CHG-01 SVG must render DIA_RfcPayload_01');
  assert.ok(chgSvg.includes('data-element-id="DOA_ApproveAudit_01" data-type="dataOutputAssociation"'), 'CHG-01 SVG must render DOA_ApproveAudit_01');
  assert.ok(incSvg.includes('data-element-id="DOA_PirReport_02" data-type="dataOutputAssociation"'), 'INC-01 SVG must render DOA_PirReport_02');
  assert.ok(incSvg.includes('data-element-id="DOA_Ipe03Register_02" data-type="dataOutputAssociation"'), 'INC-01 SVG must render DOA_Ipe03Register_02');
  // 4-gate DMN-01 parity & split Security/SoD vs CAB rejection ends in CHG-01
  assert.ok(chgXml.includes('approval_gate = "PEER_AND_OWNER_APPROVAL"'));
  assert.ok(chgXml.includes('approval_gate = "CAB_REVIEW"'));
  assert.ok(chgXml.includes('id="End_GovRejectedSod_01"'));
  assert.ok(chgXml.includes('id="Lane_ReleasePipeline_01"'));
});


test('Audit-R2 WP-1 (F-08..F-16, F-20): BPMN 2.0.2 soundness/metamodel/XSD, DMN 1.5 Kleene/collection/COUNT, XML NS & SVG CWE-436 regressions', () => {
  // CE-A1 (F-12): Cascaded Völzer OR-joins must pass with 0 errors
  const ceA1 = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns="https://example.org/ce1" xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:tns="https://example.org/ce1" id="Defs_CE1" targetNamespace="https://example.org/ce1">
  <bpmn:process id="P_CE1" isExecutable="false">
    <bpmn:startEvent id="S1"/>
    <bpmn:inclusiveGateway id="OR_Split" default="SF_3"/>
    <bpmn:serviceTask id="T1"/>
    <bpmn:serviceTask id="T2a"/>
    <bpmn:serviceTask id="T2b"/>
    <bpmn:serviceTask id="T3"/>
    <bpmn:inclusiveGateway id="OR_Join_Inner"/>
    <bpmn:inclusiveGateway id="OR_Join_Outer"/>
    <bpmn:endEvent id="E1"/>
    <bpmn:sequenceFlow id="SF_0" sourceRef="S1" targetRef="OR_Split"/>
    <bpmn:sequenceFlow id="SF_1" sourceRef="OR_Split" targetRef="T1"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">a = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
    <bpmn:sequenceFlow id="SF_2" sourceRef="OR_Split" targetRef="T2a"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">b = 1</bpmn:conditionExpression></bpmn:sequenceFlow>
    <bpmn:sequenceFlow id="SF_3" sourceRef="OR_Split" targetRef="T3"/>
    <bpmn:sequenceFlow id="SF_1j" sourceRef="T1" targetRef="OR_Join_Inner"/>
    <bpmn:sequenceFlow id="SF_2ab" sourceRef="T2a" targetRef="T2b"/>
    <bpmn:sequenceFlow id="SF_2j" sourceRef="T2b" targetRef="OR_Join_Inner"/>
    <bpmn:sequenceFlow id="SF_in_out" sourceRef="OR_Join_Inner" targetRef="OR_Join_Outer"/>
    <bpmn:sequenceFlow id="SF_3j" sourceRef="T3" targetRef="OR_Join_Outer"/>
    <bpmn:sequenceFlow id="SF_end" sourceRef="OR_Join_Outer" targetRef="E1"/>
  </bpmn:process>
  <bpmndi:BPMNDiagram id="Diag_CE1"><bpmndi:BPMNPlane id="Plane_CE1" bpmnElement="tns:P_CE1">
    <bpmndi:BPMNShape id="Sh_S1" bpmnElement="tns:S1"><dc:Bounds x="100" y="200" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_ORS" bpmnElement="tns:OR_Split"><dc:Bounds x="180" y="193" width="50" height="50"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_T1" bpmnElement="tns:T1"><dc:Bounds x="280" y="60" width="100" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_T2a" bpmnElement="tns:T2a"><dc:Bounds x="280" y="188" width="100" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_T2b" bpmnElement="tns:T2b"><dc:Bounds x="420" y="188" width="100" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_T3" bpmnElement="tns:T3"><dc:Bounds x="280" y="320" width="100" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_ORJI" bpmnElement="tns:OR_Join_Inner"><dc:Bounds x="580" y="130" width="50" height="50"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_ORJO" bpmnElement="tns:OR_Join_Outer"><dc:Bounds x="700" y="230" width="50" height="50"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_E1" bpmnElement="tns:E1"><dc:Bounds x="810" y="237" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNEdge id="Ed_0" bpmnElement="tns:SF_0"><di:waypoint x="136" y="218"/><di:waypoint x="180" y="218"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_1" bpmnElement="tns:SF_1"><di:waypoint x="205" y="193"/><di:waypoint x="205" y="90"/><di:waypoint x="280" y="90"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_2" bpmnElement="tns:SF_2"><di:waypoint x="230" y="218"/><di:waypoint x="280" y="218"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_3" bpmnElement="tns:SF_3"><di:waypoint x="205" y="243"/><di:waypoint x="205" y="350"/><di:waypoint x="280" y="350"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_1j" bpmnElement="tns:SF_1j"><di:waypoint x="380" y="90"/><di:waypoint x="605" y="90"/><di:waypoint x="605" y="130"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_2ab" bpmnElement="tns:SF_2ab"><di:waypoint x="380" y="218"/><di:waypoint x="420" y="218"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_2j" bpmnElement="tns:SF_2j"><di:waypoint x="520" y="218"/><di:waypoint x="605" y="218"/><di:waypoint x="605" y="180"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_io" bpmnElement="tns:SF_in_out"><di:waypoint x="630" y="155"/><di:waypoint x="725" y="155"/><di:waypoint x="725" y="230"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_3j" bpmnElement="tns:SF_3j"><di:waypoint x="380" y="350"/><di:waypoint x="725" y="350"/><di:waypoint x="725" y="280"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_end" bpmnElement="tns:SF_end"><di:waypoint x="750" y="255"/><di:waypoint x="810" y="255"/></bpmndi:BPMNEdge>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>`;
  assert.deepEqual(validateBpmnXml(ceA1, 'ce-a1.bpmn'), []);

  // CE-A2 (F-10): Mutual Message Start Event deadlock must be flagged
  const ceA2 = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:tns="https://example.org/ce2" id="Defs_CE2" targetNamespace="https://example.org/ce2">
  <bpmn:message id="Msg_A2B" name="A to B"/><bpmn:message id="Msg_B2A" name="B to A"/>
  <bpmn:collaboration id="Collab_CE2">
    <bpmn:participant id="Pool_A" processRef="tns:Proc_A"/><bpmn:participant id="Pool_B" processRef="tns:Proc_B"/>
    <bpmn:messageFlow id="MF_A2B" messageRef="tns:Msg_A2B" sourceRef="tns:Send_A" targetRef="tns:Start_B"/>
    <bpmn:messageFlow id="MF_B2A" messageRef="tns:Msg_B2A" sourceRef="tns:Send_B" targetRef="tns:Start_A"/>
  </bpmn:collaboration>
  <bpmn:process id="Proc_A" isExecutable="false">
    <bpmn:startEvent id="Start_A"><bpmn:messageEventDefinition id="MED_A" messageRef="tns:Msg_B2A"/></bpmn:startEvent>
    <bpmn:sendTask id="Send_A" messageRef="tns:Msg_A2B"/><bpmn:endEvent id="End_A"/>
    <bpmn:sequenceFlow id="SF_A1" sourceRef="Start_A" targetRef="Send_A"/><bpmn:sequenceFlow id="SF_A2" sourceRef="Send_A" targetRef="End_A"/>
  </bpmn:process>
  <bpmn:process id="Proc_B" isExecutable="false">
    <bpmn:startEvent id="Start_B"><bpmn:messageEventDefinition id="MED_B" messageRef="tns:Msg_A2B"/></bpmn:startEvent>
    <bpmn:sendTask id="Send_B" messageRef="tns:Msg_B2A"/><bpmn:endEvent id="End_B"/>
    <bpmn:sequenceFlow id="SF_B1" sourceRef="Start_B" targetRef="Send_B"/><bpmn:sequenceFlow id="SF_B2" sourceRef="Send_B" targetRef="End_B"/>
  </bpmn:process>
</bpmn:definitions>`;
  assert.ok(validateBpmnXml(ceA2, 'ce-a2.bpmn').some((e) => e.code === 'BPMN_COLLAB_INTERPOOL_DEADLOCK'));

  // CE-A3 (F-11): 4 metamodel violations caught
  const ceA3 = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:tns="https://example.org/ce3" id="Defs_CE3" targetNamespace="https://example.org/ce3">
  <bpmn:process id="P_CE3" isExecutable="false">
    <bpmn:startEvent id="S1"/><bpmn:exclusiveGateway id="GW1" default="SF_ToT1"/><bpmn:serviceTask id="T1"/>
    <bpmn:boundaryEvent id="BE_Cancel" attachedToRef="tns:T1" cancelActivity="false"><bpmn:cancelEventDefinition id="CD_1"/></bpmn:boundaryEvent>
    <bpmn:endEvent id="E_Cancel"><bpmn:cancelEventDefinition id="CD_2"/></bpmn:endEvent>
    <bpmn:endEvent id="E_BE"/>
    <bpmn:subProcess id="ESP_1" triggeredByEvent="true">
      <bpmn:startEvent id="S_ESP"><bpmn:terminateEventDefinition id="TD_Illegal"/></bpmn:startEvent>
      <bpmn:endEvent id="E_ESP"/><bpmn:sequenceFlow id="SF_ESP" sourceRef="S_ESP" targetRef="E_ESP"/>
    </bpmn:subProcess>
    <bpmn:sequenceFlow id="SF_0" sourceRef="S1" targetRef="GW1"/><bpmn:sequenceFlow id="SF_ToT1" sourceRef="GW1" targetRef="T1"/>
    <bpmn:sequenceFlow id="SF_ToBE" sourceRef="GW1" targetRef="BE_Cancel"/><bpmn:sequenceFlow id="SF_T1End" sourceRef="T1" targetRef="E_Cancel"/>
    <bpmn:sequenceFlow id="SF_BEEnd" sourceRef="BE_Cancel" targetRef="E_BE"/>
  </bpmn:process>
</bpmn:definitions>`;
  const ceA3Codes = new Set(validateBpmnXml(ceA3, 'ce-a3.bpmn').map((e) => e.code));
  assert.ok(ceA3Codes.has('BPMN_BOUNDARY_HAS_INCOMING'));
  assert.ok(ceA3Codes.has('BPMN_CANCEL_BOUNDARY_NON_INTERRUPTING'));
  assert.ok(ceA3Codes.has('BPMN_CANCEL_BOUNDARY_NON_TRANSACTION'));
  assert.ok(ceA3Codes.has('BPMN_CANCEL_END_OUTSIDE_TRANSACTION'));
  assert.ok(ceA3Codes.has('BPMN_INVALID_EVENT_DEFINITION'));

  // CE-A4 (F-13): <bpmn:relationship> after <bpmndi:BPMNDiagram> is valid XSD order
  const ceA4 = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:tns="https://example.org/ce4" id="Defs_CE4" targetNamespace="https://example.org/ce4">
  <bpmn:process id="P_CE4" isExecutable="false"><bpmn:startEvent id="S1"/><bpmn:endEvent id="E1"/><bpmn:sequenceFlow id="SF1" sourceRef="S1" targetRef="E1"/></bpmn:process>
  <bpmndi:BPMNDiagram id="Diag_CE4"><bpmndi:BPMNPlane id="Plane_CE4" bpmnElement="tns:P_CE4">
    <bpmndi:BPMNShape id="Sh_S1" bpmnElement="tns:S1"><dc:Bounds x="100" y="100" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_E1" bpmnElement="tns:E1"><dc:Bounds x="220" y="100" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNEdge id="Ed_SF1" bpmnElement="tns:SF1"><di:waypoint x="136" y="118"/><di:waypoint x="220" y="118"/></bpmndi:BPMNEdge>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
  <bpmn:relationship id="Rel_1" type="trace"/>
</bpmn:definitions>`;
  assert.deepEqual(validateBpmnXml(ceA4, 'ce-a4.bpmn'), []);

  // CE-A5 (F-12): Non-interrupting timer in retry loop must pass with 0 errors
  const ceA5 = `<?xml version="1.0" encoding="UTF-8"?>
<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:tns="https://example.org/ce5" id="Defs_CE5" targetNamespace="https://example.org/ce5">
  <bpmn:process id="P_CE5" isExecutable="false">
    <bpmn:startEvent id="S1"/><bpmn:exclusiveGateway id="GW_Join"/><bpmn:userTask id="T_Work"/>
    <bpmn:boundaryEvent id="BE_Remind" attachedToRef="tns:T_Work" cancelActivity="false"><bpmn:timerEventDefinition id="TD_1"><bpmn:timeDuration xsi:type="bpmn:tFormalExpression">duration("PT1H")</bpmn:timeDuration></bpmn:timerEventDefinition></bpmn:boundaryEvent>
    <bpmn:serviceTask id="T_Remind"/><bpmn:endEvent id="E_Remind"/><bpmn:exclusiveGateway id="GW_Check" default="SF_Retry"/><bpmn:endEvent id="E_Done"/>
    <bpmn:sequenceFlow id="SF_1" sourceRef="S1" targetRef="GW_Join"/><bpmn:sequenceFlow id="SF_2" sourceRef="GW_Join" targetRef="T_Work"/>
    <bpmn:sequenceFlow id="SF_3" sourceRef="T_Work" targetRef="GW_Check"/>
    <bpmn:sequenceFlow id="SF_Done" sourceRef="GW_Check" targetRef="E_Done"><bpmn:conditionExpression xsi:type="bpmn:tFormalExpression">done = true</bpmn:conditionExpression></bpmn:sequenceFlow>
    <bpmn:sequenceFlow id="SF_Retry" sourceRef="GW_Check" targetRef="GW_Join"/>
    <bpmn:sequenceFlow id="SF_Rem1" sourceRef="BE_Remind" targetRef="T_Remind"/><bpmn:sequenceFlow id="SF_Rem2" sourceRef="T_Remind" targetRef="E_Remind"/>
  </bpmn:process>
  <bpmndi:BPMNDiagram id="Diag_CE5"><bpmndi:BPMNPlane id="Plane_CE5" bpmnElement="tns:P_CE5">
    <bpmndi:BPMNShape id="Sh_S1" bpmnElement="tns:S1"><dc:Bounds x="80" y="122" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_GWJ" bpmnElement="tns:GW_Join"><dc:Bounds x="160" y="115" width="50" height="50"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_TW" bpmnElement="tns:T_Work"><dc:Bounds x="260" y="100" width="120" height="80"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_BER" bpmnElement="tns:BE_Remind"><dc:Bounds x="302" y="162" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_TR" bpmnElement="tns:T_Remind"><dc:Bounds x="260" y="240" width="120" height="60"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_ER" bpmnElement="tns:E_Remind"><dc:Bounds x="440" y="252" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_GWC" bpmnElement="tns:GW_Check"><dc:Bounds x="440" y="115" width="50" height="50"/></bpmndi:BPMNShape>
    <bpmndi:BPMNShape id="Sh_ED" bpmnElement="tns:E_Done"><dc:Bounds x="550" y="122" width="36" height="36"/></bpmndi:BPMNShape>
    <bpmndi:BPMNEdge id="Ed_1" bpmnElement="tns:SF_1"><di:waypoint x="116" y="140"/><di:waypoint x="160" y="140"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_2" bpmnElement="tns:SF_2"><di:waypoint x="210" y="140"/><di:waypoint x="260" y="140"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_3" bpmnElement="tns:SF_3"><di:waypoint x="380" y="140"/><di:waypoint x="440" y="140"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_Done" bpmnElement="tns:SF_Done"><di:waypoint x="490" y="140"/><di:waypoint x="550" y="140"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_Retry" bpmnElement="tns:SF_Retry"><di:waypoint x="465" y="115"/><di:waypoint x="465" y="60"/><di:waypoint x="185" y="60"/><di:waypoint x="185" y="115"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_Rem1" bpmnElement="tns:SF_Rem1"><di:waypoint x="320" y="198"/><di:waypoint x="320" y="240"/></bpmndi:BPMNEdge>
    <bpmndi:BPMNEdge id="Ed_Rem2" bpmnElement="tns:SF_Rem2"><di:waypoint x="380" y="270"/><di:waypoint x="440" y="270"/></bpmndi:BPMNEdge>
  </bpmndi:BPMNPlane></bpmndi:BPMNDiagram>
</bpmn:definitions>`;
  assert.deepEqual(validateBpmnXml(ceA5, 'ce-a5.bpmn'), []);

  // CE-A6 (F-13): default xmlns != targetNamespace, standardLoopCharacteristics, trailing documentation, missing dataInputAssociation targetRef
  const ceA6 = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" id="Defs_CE6" targetNamespace="https://example.org/ce6">
  <error id="Err1" name="E1" errorCode="E1"/>
  <process id="P_CE6" isExecutable="false">
    <startEvent id="S1"/>
    <serviceTask id="T1">
      <standardLoopCharacteristics id="SL1" loopMaximum="-5"><loopCondition xsi:type="tFormalExpression">x == 1 &amp;&amp; ;;;</loopCondition></standardLoopCharacteristics>
      <dataInputAssociation id="DIA1"><sourceRef>DataObj1</sourceRef></dataInputAssociation>
    </serviceTask>
    <endEvent id="E1"><errorEventDefinition id="EED1" errorRef="Err1"/></endEvent>
    <sequenceFlow id="SF1" sourceRef="S1" targetRef="T1"/><sequenceFlow id="SF2" sourceRef="T1" targetRef="E1"/>
    <documentation>Illegal trailing documentation</documentation>
  </process>
</definitions>`;
  const ceA6Codes = new Set(validateBpmnXml(ceA6, 'ce-a6.bpmn').map((e) => e.code));
  assert.ok(ceA6Codes.has('BPMN_BROKEN_EVENT_REF'));
  assert.ok(ceA6Codes.has('BPMN_XSD_ELEMENT_ORDER'));
  assert.ok(ceA6Codes.has('BPMN_INVALID_STANDARD_LOOP'));
  assert.ok(ceA6Codes.has('BPMN_DATA_ASSOC_MISSING_TARGET'));

  // CE-B1 (F-08): isCollection + not(null) vs ["a"] overlap caught statically
  const ceB1 = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_B1" name="B1" namespace="https://example.org/b1">
  <itemDefinition id="ID_Tags" name="tTags" isCollection="true"><typeRef>string</typeRef></itemDefinition>
  <decision id="Dec1" name="Dec1"><decisionTable id="DT1" hitPolicy="UNIQUE">
    <input id="I1"><inputExpression typeRef="tTags"><text>tags</text></inputExpression></input>
    <output id="O1" name="res" typeRef="string"><defaultOutputEntry><text>"DEF"</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>not(null)</text></inputEntry><outputEntry><text>"NON_NULL"</text></outputEntry></rule>
    <rule id="R2"><inputEntry><text>["a"]</text></inputEntry><outputEntry><text>"EXACT"</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD1"><dmndi:DMNShape id="S1" dmnElementRef="Dec1"><dc:Bounds x="0" y="0" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.ok(validateDmnXml(ceB1, 'ce-b1.dmn').some((e) => e.code === 'DMN_UNIQUE_RULE_OVERLAP'));

  // CE-B2 (F-09): Kleene trivalent not("a") vs 5 in typeRef="Any" are disjoint (0 errors)
  const ceB2 = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_B2" name="B2" namespace="https://example.org/b2">
  <decision id="Dec1" name="Dec1"><decisionTable id="DT1" hitPolicy="UNIQUE">
    <input id="I1"><inputExpression typeRef="Any"><text>v</text></inputExpression></input>
    <output id="O1" name="out" typeRef="string"><defaultOutputEntry><text>"DEF"</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>not("a")</text></inputEntry><outputEntry><text>"NOT_A"</text></outputEntry></rule>
    <rule id="R2"><inputEntry><text>5</text></inputEntry><outputEntry><text>"FIVE"</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD2"><dmndi:DMNShape id="S2" dmnElementRef="Dec1"><dc:Bounds x="0" y="0" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.deepEqual(validateDmnXml(ceB2, 'ce-b2.dmn'), []);
  assert.equal(evaluateDmnTable(parseDmnDecisionTable(ceB2), { v: 5 }).ruleId, 'R2');

  // CE-B3 (F-14): COLLECT COUNT numeric defaultOutputEntry returns 0 (not 1)
  const ceB3 = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_B3" name="B3" namespace="https://example.org/b3">
  <decision id="Dec1" name="Dec1"><decisionTable id="DT1" hitPolicy="COLLECT" aggregation="COUNT">
    <input id="I1"><inputExpression typeRef="number"><text>x</text></inputExpression></input>
    <output id="O1" name="cnt" typeRef="number"><defaultOutputEntry><text>0</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>&gt; 10</text></inputEntry><outputEntry><text>1</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD3"><dmndi:DMNShape id="S3" dmnElementRef="Dec1"><dc:Bounds x="0" y="0" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.equal(evaluateDmnTable(parseDmnDecisionTable(ceB3), { x: 0 }).output, 0);

  // CE-B4 (F-15): Static validator catches unsupported inputExpression, inverted inputValues, and COLLECT MIN on boolean
  const ceB4 = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_B4" name="B4" namespace="https://example.org/b4">
  <decision id="Dec1" name="Dec1"><decisionTable id="DT1" hitPolicy="COLLECT" aggregation="MIN">
    <input id="I1"><inputExpression typeRef="number"><text>count(items) + 1</text></inputExpression><inputValues><text>[5..1]</text></inputValues></input>
    <output id="O1" name="flag" typeRef="boolean"><defaultOutputEntry><text>false</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>&gt; 0</text></inputEntry><outputEntry><text>true</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD4"><dmndi:DMNShape id="S4" dmnElementRef="Dec1"><dc:Bounds x="0" y="0" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  const ceB4Codes = new Set(validateDmnXml(ceB4, 'ce-b4.dmn').map((e) => e.code));
  assert.ok(ceB4Codes.has('DMN_UNSUPPORTED_INPUT_EXPRESSION'));
  assert.ok(ceB4Codes.has('DMN_FEEL_SYNTAX_ERROR'));
  assert.ok(ceB4Codes.has('DMN_COLLECT_NON_NUMERIC'));

  // CE-B5 (F-15): isCollection="true" + <allowedValues> on <output> passes statically
  const ceB5 = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" id="D_B5" name="B5" namespace="https://example.org/b5">
  <itemDefinition id="ID_Tags" name="tTags" isCollection="true"><typeRef>string</typeRef><allowedValues><text>"A","B","C"</text></allowedValues></itemDefinition>
  <decision id="Dec1" name="Dec1"><decisionTable id="DT1" hitPolicy="UNIQUE">
    <input id="I1"><inputExpression typeRef="tTags"><text>in_tags</text></inputExpression></input>
    <output id="O1" name="out_tags" typeRef="tTags"><defaultOutputEntry><text>["A"]</text></defaultOutputEntry></output>
    <rule id="R1"><inputEntry><text>["A"]</text></inputEntry><outputEntry><text>["A","B"]</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="DD5"><dmndi:DMNShape id="S5" dmnElementRef="Dec1"><dc:Bounds x="0" y="0" width="120" height="60"/></dmndi:DMNShape></dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  assert.deepEqual(validateDmnXml(ceB5, 'ce-b5.dmn'), []);

  // CE-B6 (F-20): DMN-02 monotonicity preserved for recurrence_7d < 0
  const dmn02Model = parseDmnModel(fs.readFileSync(path.join(DMN_DIR, 'DMN-02-incident-severity-routing.dmn'), 'utf8'), 'DMN-02.dmn');
  const dmn02Dec = [...dmn02Model.decisions.values()][0];
  assert.equal(evaluateDmnTable(dmn02Dec, { security_or_data_exposure: false, service_outage_tier1: true, recurrence_7d: -1 }, { enforceCompleteDomain: true }).output.severity, 'SEV-1');
  assert.equal(evaluateDmnTable(dmn02Dec, { security_or_data_exposure: false, service_outage_tier1: true, recurrence_7d: -1 }, { enforceCompleteDomain: false }).output.severity, 'SEV-1');

  // CE-C1A (F-16): parseXmlStrict rejects reserved xmlns prefix on element
  assert.throws(() => parseXmlStrict('<xmlns:definitions/>', 'poc.xml'), /Reserved XML namespace prefix 'xmlns'/i);

  // CE-C1B (F-15): Foreign <evil:decisionTable/> and <literalExpression> rejected by validateDmnXml
  const ceC1B = `<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="https://www.omg.org/spec/DMN/20230324/MODEL/" xmlns:dmndi="https://www.omg.org/spec/DMN/20230324/DMNDI/" xmlns:dc="https://www.omg.org/spec/DMN/20180521/DC/" xmlns:evil="http://evil.example/" id="D_C1B" name="C1B" namespace="http://example.com/dmn">
  <decision id="Dec_Bypass" name="Bypass"><evil:decisionTable/><literalExpression><text>x + 1</text></literalExpression></decision>
  <decision id="Dec_Main" name="Main"><decisionTable id="DT_1" hitPolicy="UNIQUE">
    <input id="In_1"><inputExpression id="IE_1" typeRef="string"><text>x</text></inputExpression></input>
    <output id="Out_1" name="res" typeRef="string"><defaultOutputEntry><text>"SAFE"</text></defaultOutputEntry></output>
    <rule id="R_1"><inputEntry id="IE_R1"><text>"a"</text></inputEntry><outputEntry id="OE_R1"><text>"OK"</text></outputEntry></rule>
  </decisionTable></decision>
  <dmndi:DMNDI><dmndi:DMNDiagram id="Diag_1">
    <dmndi:DMNShape id="S_1" dmnElementRef="Dec_Bypass"><dc:Bounds x="10" y="10" width="120" height="60"/></dmndi:DMNShape>
    <dmndi:DMNShape id="S_2" dmnElementRef="Dec_Main"><dc:Bounds x="200" y="10" width="120" height="60"/></dmndi:DMNShape>
  </dmndi:DMNDiagram></dmndi:DMNDI>
</definitions>`;
  const ceC1BCodes = new Set(validateDmnXml(ceC1B, 'ce-c1b.dmn').map((e) => e.code));
  assert.ok(ceC1BCodes.has('DMN_FOREIGN_ELEMENT'));
  assert.ok(ceC1BCodes.has('DMN_UNSUPPORTED_EXPRESSION'));

  // CE-C2 (F-16): renderBpmnToSvg & renderDmnToSvg reject foreign root, foreign QName, and orphan shapes
  assert.throws(() => renderBpmnToSvg('<evil:wrapper xmlns:evil="http://evil.example/"/>'), /root must be <definitions>/i);
  assert.throws(
    () =>
      renderBpmnToSvg(`<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:evil="http://evil.example/" targetNamespace="https://example.org/ok"><bpmn:process id="P1"><bpmn:userTask id="T1" name="A"/></bpmn:process><bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="PL1" bpmnElement="P1"><bpmndi:BPMNShape id="S1" bpmnElement="evil:T1"><dc:Bounds x="10" y="10" width="100" height="60"/></bpmndi:BPMNShape></bpmndi:BPMNPlane></bpmndi:BPMNDiagram></bpmn:definitions>`),
    /foreign namespace/i,
  );
  assert.throws(
    () =>
      renderBpmnToSvg(`<bpmn:definitions xmlns="https://example.org/ok" xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" targetNamespace="https://example.org/ok"><bpmn:process id="P1"><bpmn:userTask id="T1" name="A"/></bpmn:process><bpmndi:BPMNDiagram id="D1"><bpmndi:BPMNPlane id="PL1" bpmnElement="P1"><bpmndi:BPMNShape id="S1" bpmnElement="Ghost_Task"><dc:Bounds x="10" y="10" width="100" height="60"/></bpmndi:BPMNShape></bpmndi:BPMNPlane></bpmndi:BPMNDiagram></bpmn:definitions>`),
    /Orphan <bpmndi:BPMNShape>/i,
  );
  assert.throws(() => renderDmnToSvg('<evil:wrapper xmlns:evil="http://evil.example/"/>'), /root must be <definitions>/i);
});

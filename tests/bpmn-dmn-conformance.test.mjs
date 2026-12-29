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
} from '../automation/dmn-evaluator.mjs';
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

# Business Redesign Case Study: As-Is → To-Be Change & Incident Governance

> **Scope:** End-to-end Lean BPM redesign case study for synthetic enterprise Change & Incident Governance (`CHG-01` + `INC-01`), demonstrating **SIPOC**, **Value-Added (`VA` / `BVA` / `NVA`)** time-motion analysis, and **Devil's Quadrangle** trade-off evaluation — 100% original synthetic benchmark with zero PII or proprietary customer data.

---

## 1. Executive Context & As-Is Problem Statement

Before adopting the Dual Standard architecture (`OMG BPMN™ 2.0.2` + `OMG DMN™ 1.5` + automated ITGC gates), the synthetic enterprise operated an ad-hoc Change & Incident workflow characterized by:

1. **Manual, unstructured intake:** Change requests arrived via email and chat without payload integrity checks or schema enforcement, generating high clarification rework (`NVA`).
2. **Undetected Segregation of Duties (SoD) gaps:** Engineers occasionally self-approved urgent changes when peer reviewers were unavailable, creating material SOX ITGC audit findings.
3. **Inconsistent risk triage:** Risk classification relied on subjective reviewer judgment rather than a deterministic decision table, causing `LOW`-risk standard changes to wait days for weekly CAB meetings (`NVA` waiting time).
4. **Manual post-deploy recovery:** Failed releases lacked a formal compensation rollback path and standardized incident escalation, inflating Mean Time to Recovery (`MTTR`) and delaying Post-Incident Reviews (`PIR`).
5. **Zero process observability:** No standardized event log existed to measure lead time, bottleneck queues, or approval bypasses.

---

## 2. SIPOC — Change & Incident Governance (`CHG-01` + `INC-01`)

| **S**uppliers | **I**nputs | **P**rocess (High-Level `To-Be` Steps) | **O**utputs | **C**ustomers |
| :--- | :--- | :--- | :--- | :--- |
| - Product & Platform Engineers<br>- CI/CD Release Pipelines<br>- Monitoring & Alerting Systems<br>- External/Internal Users (Incident Reporters) | - Signed RFC JSON Payload (`HMAC-SHA256`)<br>- Change Metadata (`scope`, `regulated_data`, `rollback`, `tier`)<br>- Automated Health Check Signals<br>- Incident Trigger & Recurrence Count (`7d`) | 1. **Authenticate & Validate Intake:** Verify HMAC signature (`RCM-01`), strict JSON schema, and SoD (`requester != approver`, `RCM-02`).<br>2. **Evaluate Risk (`DMN-01`):** Classify change risk (`LOW`–`CRITICAL`) and required approval gate fail-closed (`RCM-03`).<br>3. **Approve or Auto-Route:** Auto-approve `LOW` standard changes (`R8`); route `MEDIUM`/`HIGH`/`CRITICAL` to Peer or CAB with 24h timeout.<br>4. **Deploy & Verify Health:** Execute controlled deployment and run automated post-deploy health check.<br>5. **Compensate & Escalate on Failure (`INC-01`):** Trigger OMG §13.3.1 rollback compensation, invoke `INC-01`, classify severity (`DMN-02`), send 30m SLA updates, and publish PIR (`RCM-05`).<br>6. **Close & Mine Telemetry:** Emit immutable audit event (`IPE-01`) and run Process Mining conformance & KPI audit (`RCM-06`). | - Auditable Production Release (`CHG-01`)<br>- Rejected/Deferred Change Record with Reason<br>- Compensated Rollback + Resolved Incident & Signed PIR (`INC-01`)<br>- Process Mining Conformance & SLA KPI Report (`IPE-01`) | - End Users & Business Operations<br>- SRE & Platform Teams<br>- Change Advisory Board (CAB)<br>- Internal / External SOX Auditors |

---

## 3. Lean Value-Added Analysis (`VA` / `BVA` / `NVA`) — As-Is vs. To-Be

*Classification definitions:*
- **`VA` (Value-Adding):** Directly transforms the change or restores service for the customer.
- **`BVA` (Business Value-Adding):** Required by security, compliance, or SOX ITGC governance (`RCM-01..06`, HMAC, SoD, PIR) even though the end customer does not pay for it directly.
- **`NVA` (Non-Value-Adding / *Muda*):** Waiting queues, manual re-keying, clarification rework, redundant approvals, or manual audit chasing.

*Synthetic baseline benchmark (per typical `MEDIUM`/`LOW` production change with 15% historical failure/escalation rate):*

| # | Process Step | Class | As-Is Service Time | As-Is Waiting Time | Lean Action (To-Be Redesign) | To-Be Service Time | To-Be Waiting Time | Canonical Anchor |
| :-: | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :--- |
| 1 | Manual RFC email/chat triage & copy-paste into Jira | `NVA` | `20 min` | `180 min` | **Eliminate & Automate:** HMAC-verified webhook + strict JSON schema + idempotent Jira store (`RCM-01`) | `0.1 min` | `0 min` | `CHG-01#Start_MsgRFC_01` |
| 2 | Manual SoD & completeness check by Change Coordinator | `BVA` | `15 min` | `240 min` | **Automate (Poka-Yoke):** Deterministic `validateChangeRequest` (`403 SOD_VIOLATION` / `400`, `RCM-02`) | `0.1 min` | `0 min` | `CHG-01#Task_VerifyHmacSod_01` |
| 3 | Subjective risk assessment & CAB scheduling debate | `NVA` | `25 min` | `720 min` | **Eliminate via DMN 1.5:** Deterministic 72-state `DMN-01` table with fail-closed `R9` (`RCM-03`) | `0.1 min` | `0 min` | `DMN-01#Table_DMN_01_ChangeRisk` |
| 4 | Approval gate (`LOW` standard vs. `MED`/`HIGH`/`CRIT` CAB) | `BVA` | `20 min` | `1,440 min` | **Simplify & Split:** Auto-standard deploy for `LOW (R8)`; bounded 24h Event-Based Gateway timer for Peer/CAB | `10 min` *(weighted)* | `180 min` *(weighted)* | `CHG-01#Lane_CAB_01` |
| 5 | Production deployment execution | `VA` | `15 min` | `60 min` | **Standardize:** Controlled deployment task with pre-validated rollback artifact | `12 min` | `5 min` | `CHG-01#Task_DeployRelease_01` |
| 6 | Post-deploy health verification | `BVA` | `20 min` | `30 min` | **Automate:** Automated health check with interrupting `Boundary Error` event | `3 min` | `0 min` | `CHG-01#Task_VerifyReleaseHealth_01` |
| 7 | Manual rollback coordination & ad-hoc incident escalation *(conditional on failure)* | `NVA` / `VA` | `45 min` *(if fail)* | `90 min` *(if fail)* | **Automate Compensation:** OMG §13.3.1 `Throw_CompRollback_01` + `Call_OpenIncident_01` (`INC-01`) + `DMN-02` + 30m SLA timer (`RCM-05`) | `8 min` *(if fail)* | `2 min` *(if fail)* | `CHG-01#Throw_CompRollback_01`, `INC-01` |
| 8 | Manual audit evidence collection & spreadsheet tracking | `NVA` | `30 min` | `480 min` | **Eliminate via Telemetry:** Immutable `IPE-01` event log + `event-log-miner.mjs` conformance & KPI CLI (`RCM-06`) | `0.2 min` | `0 min` | `CHG-01#End_ChangeReleased_01` |

### Quantitative Summary (Standard Successful Change Path, Steps 1–6 & 8)

| Metric | As-Is Baseline | To-Be Target | Delta |
| :--- | :---: | :---: | :---: |
| **Total Touch / Service Time** | `145 min` (`2.4 h`) | `25.5 min` (`0.43 h`) | **`-82.4%`** |
| **Total Waiting Time** | `3,150 min` (`52.5 h`) | `185 min` (`3.08 h`) | **`-94.1%`** |
| **End-to-End Lead Time** | `3,295 min` (`54.9 h`) | `210.5 min` (`3.51 h`) | **`-93.6%`** |
| **Process Cycle Efficiency (`VA / Lead Time`)** | `0.46%` (`15 / 3,295`) | `5.70%` (`12 / 210.5`) | **`12.4×` improvement** |
| **NVA Touch Time Eliminated** | `75 min` | `0.4 min` | **`-99.5%`** |
| **Failed-Release Recovery Path (Step 7)** | `135 min` (`45` svc + `90` wait) | `10 min` (`8` svc + `2` wait) | **`-92.6%`** |

---

## 4. Devil's Quadrangle Analysis (*Time · Cost · Quality · Flexibility*)

In BPM redesign, optimizing one dimension of the **Devil's Quadrangle** inevitably creates tension in at least one other dimension. Below is the explicit trade-off evaluation of the `To-Be` architecture:

```mermaid
flowchart TB
    classDef gain fill:#009E73,stroke:#00664B,color:#FFFFFF
    classDef neutral fill:#56B4E9,stroke:#1B6B93,color:#000000
    classDef tension fill:#E69F00,stroke:#8C5E00,color:#000000

    Q["Quality and Compliance: STRONG GAIN (0 SoD bypass, fail-closed DMN)"]:::gain
    T["Time / Lead Time: STRONG GAIN (-93.6% E2E, auto LOW path)"]:::gain
    C["Cost: CONTROLLED (0 EUR runtime deps, upfront modeling effort)"]:::neutral
    F["Flexibility: DELIBERATE TENSION (strict schema, no ad-hoc hotfix bypass)"]:::tension

    Q --- T
    T --- C
    C --- F
    F --- Q
```

| Dimension | Direction | Concrete Impact in `To-Be` | Honest Trade-Off & Mitigation |
| :--- | :---: | :--- | :--- |
| **Time** | **Strong Gain (`↑↑`)** | End-to-end Lead Time drops from `~55 h` to `~3.5 h` (`< 20 min` for `LOW` `R8` auto-standard changes); failed-release rollback drops from `135 min` to `10 min`. | `HIGH` and `CRITICAL` changes still incur bounded CAB waiting time (`<= 24 h` timer) by design to preserve governance integrity. |
| **Quality & Compliance** | **Strong Gain (`↑↑`)** | `100%` deterministic risk/severity classification (`DMN-01`/`DMN-02`), fail-closed defaults on missing/null data, `0` self-approvals (`403 SOD_VIOLATION`), anti-XXE XML validation, and continuous `NON_CONFORMANT` bypass detection (`RCM-01..06`). | Automated checks catch structural and policy violations early, but still require periodic operational ToE sampling (`RCM §2.2`) to ensure real-world effectiveness. |
| **Cost** | **Controlled (`→`)** | Zero commercial BPMN/DMN engine licenses or third-party runtime dependencies (`Node.js >= 22` ESM, `MIT`, `0` external SaaS fees). | Shifts cost from recurring manual coordination/audit-chasing to **upfront engineering discipline** (maintaining `.bpmn`/`.dmn` XML, DI layouts, and golden test vectors in CI). |
| **Flexibility** | **Deliberate Tension (`↓`)** | Strict JSON schema (`400`), mandatory HMAC (`401`), SoD enforcement (`403`), and canonical BPMN paths **intentionally prevent** informal "shoulder-tap" deployments or undocumented hotfixes. | **Mitigation:** High-severity production outages follow the explicit `INC-01` emergency lane (`SEV-1` `15m` SLA) with mandatory post-hoc `PIR` and `RCM` review, preserving agility under crisis without breaking auditability. |

---

## 5. Traceability to Canonical Repository Artifacts

- **BPMN 2.0.2 Canonical Models:** [`models/bpmn/CHG-01-change-approval-collaboration.bpmn`](../models/bpmn/CHG-01-change-approval-collaboration.bpmn), [`models/bpmn/INC-01-incident-triage-escalation.bpmn`](../models/bpmn/INC-01-incident-triage-escalation.bpmn)
- **DMN 1.5 Decision Tables:** [`models/dmn/DMN-01-change-risk-matrix.dmn`](../models/dmn/DMN-01-change-risk-matrix.dmn), [`models/dmn/DMN-02-incident-severity-routing.dmn`](../models/dmn/DMN-02-incident-severity-routing.dmn)
- **SOX / Big-4 Risk & Control Matrix:** [`governance/RCM_Control_Matrix.md`](./RCM_Control_Matrix.md)
- **Verification & Mining Suite:** [`tools/validate-models.mjs`](../tools/validate-models.mjs), [`tests/governance.test.mjs`](../tests/governance.test.mjs), [`automation/event-log-miner.mjs`](../automation/event-log-miner.mjs)

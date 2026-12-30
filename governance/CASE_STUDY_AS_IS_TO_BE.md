# Business Redesign Case Study: As-Is → To-Be Change & Incident Governance

> **Scope:** End-to-end Lean BPM redesign case study for synthetic enterprise Change & Incident Governance (`CHG-01` + `INC-01`), demonstrating **SIPOC**, **Value-Added (`VA` / `BVA` / `NVA`)** time-motion analysis, and **Devil's Quadrangle** trade-off evaluation — 100% original synthetic benchmark with zero PII or proprietary customer data. *(Nominative Trademarks: `OMG®`, `BPMN™`, `DMN™`, `COSO®`, `COBIT®`, `ISO®`, `Jira®`, `GitHub®`, and `n8n®` belong to their respective owners and are cited strictly nominatively without endorsement; see [Trademarks & Originality Notice](../README.md#trademarks--originality-notice).)*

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

*SYNTHETIC / ILLUSTRATIVE baseline vs. deterministic PRNG `To-Be` simulation (legacy v1 synthetic fixture `automation/sample-event-log.json`, `seed=20260301`, `320` synthetic cases: `220 CHG-01` + `100 INC-01`; superseded in v2 by finite-capacity SimPy DES + `r4pm` 4D conformance in `quant/des_simulator.py` and `quant/conformance_miner.py`):*

| # | Process Step | Class | As-Is Service Time | As-Is Waiting Time | Lean Action (To-Be Redesign) | To-Be Simulated Avg (PRNG · Service / Wait) | Canonical Anchor |
| :-: | :--- | :---: | :---: | :---: | :--- | :---: | :--- |
| 1 | Manual RFC email/chat triage & copy-paste into Jira | `NVA` | `20 min` | `180 min` | **Eliminate & Automate:** HMAC-verified webhook + strict JSON schema + SQLite idempotent ITSM store (`RCM-01`) | Automated intake (`REQUEST_SUBMITTED`) | `CHG-01#Start_MsgRFC_01` |
| 2 | Manual SoD & completeness check by Change Coordinator | `BVA` | `15 min` | `240 min` | **Automate (Poka-Yoke):** Cryptographic OIDC/JWT `verifyCryptographicSoD` + `processGovernanceWebhook` (`403 SOD_VIOLATION` / `400`, `RCM-02`) | Automated pre-gate (`RISK_EVALUATED`) | `CHG-01#Task_VerifyHmacSod_01` |
| 3 | Subjective risk assessment & CAB scheduling debate | `NVA` | `25 min` | `720 min` | **Eliminate via DMN 1.5 Level 3:** Deterministic DRD `DS_ChangeRiskGovernance` (`BKM_ComputeRiskIndex` + `CHG_R1..R9` + fail-closed `DEFAULT`, Apache KIE, `RCM-03`) | Automated (`DMN-01` evaluation) | `DMN-01#Table_DMN_01_ChangeRisk` |
| 4 | Approval gate (`LOW` standard vs. `MED`/`HIGH`/`CRIT` CAB) | `BVA` | `20 min` | `1,440 min` | **Simplify & Split:** Auto-standard deploy for `LOW (CHG_R8)`; asymmetric `PT23H30M` / `PT24H` SLA timer for Peer/CAB | `9.26 min` svc / `271.80 min` wait *(granted, `n=169`)* | `CHG-01#Lane_CAB_01` |
| 5 | Production deployment execution | `VA` | `15 min` | `60 min` | **Standardize:** Controlled deployment task with pre-validated rollback artifact | `13.60 min` svc / `18.82 min` wait *(`CHANGE_DEPLOYED`, `n=182`)* | `CHG-01#Task_ExecuteRelease_01` |
| 6 | Post-deploy health verification | `BVA` | `20 min` | `30 min` | **Automate:** Automated health check with interrupting `Boundary Error` event | Included in release verification window | `CHG-01#Task_VerifyReleaseHealth_01` |
| 7 | Manual rollback coordination & ad-hoc incident escalation *(conditional on failure)* | `NVA` / `VA` | `45 min` *(if fail)* | `90 min` *(if fail)* | **Automate Compensation:** OMG §13.3.1 `Throw_CompRollback_01` + `Call_OpenIncident_01` (`INC-01`) + `DMN-02` (`UNIQUE`) + 30m SLA timer (`RCM-05`) | `3–12 min` `time_to_incident` (`n=23` linked rollbacks) | `CHG-01#Throw_CompRollback_01`, `INC-01` |
| 8 | Manual audit evidence collection & spreadsheet tracking | `NVA` | `30 min` | `480 min` | **Eliminate via Telemetry:** Canonical `IPE-01` XES / OCEL 2.0 event log + `quant/conformance_miner.py` (`r4pm` + A* 4D + AICPA `n=25` workpaper, `RCM-06`) | `3.07 min` avg `CLOSED` audit wrap-up (`n=320`) | `CHG-01#End_ChangeReleased_01` |

> **Arithmetic Scope Note (Row 7):** The `As-Is` baseline sum (`145.0 min` service / `3,150.0 min` waiting) sums unconditional steps 1–6 and 8, **excluding** conditional Row 7 (`45 min` / `90 min` if fail), whereas the `To-Be` averages below include all `23` rollback/failure cases across the `n=220` `CHG-01` synthetic population.

### Quantitative Summary — Historical v1 PRNG Calibration (`320` Synthetic Cases, `1,535` Events, `12` Variants)

All `To-Be` figures below are **SYNTHETIC / ILLUSTRATIVE** (not production operational evidence) from the archived v1 fixture (`archive/v1-bespoke-tooling/event-log-miner.mjs` against `automation/sample-event-log.json`). For the active v2 finite-capacity SimPy DES (`R=30`, CRN, Welch warm-up, Erlang-C/Kingman, Little's Law) and `r4pm` + A* 4D Conformance results, run `npm run des && npm run mine` and inspect [`artifacts/des-validation-report.json`](../artifacts/des-validation-report.json) and [`artifacts/conformance-4d-report.json`](../artifacts/conformance-4d-report.json):

| Metric | As-Is Baseline (`CHG-01`) | To-Be Simulated (PRNG · `CHG-01`, `n=220`) | Delta (`CHG-01`) | To-Be Simulated (PRNG · `INC-01`, `n=100`) | To-Be Overall (`n=320`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Avg Service / Touch Time** | `145.0 min` (`2.42 h`) | **`32.65 min`** (`0.54 h`; `p50: 24.0m`, `p95: 63.0m`) | **`-77.5%`** | **`41.90 min`** (`0.70 h`; `p50: 46.0m`, `p95: 75.0m`) | **`35.54 min`** (`p50: 31.0m`, `p95: 66.0m`) |
| **Avg Waiting Time** | `3,150.0 min` (`52.50 h`) | **`341.20 min`** (`5.69 h`; `p50: 128.0m`, `p95: 1,671.0m`) | **`-89.2%`** | **`61.64 min`** (`1.03 h`; `p50: 66.0m`, `p95: 124.0m`) | **`253.84 min`** (`p50: 73.0m`, `p95: 1,621.0m`) |
| **Avg End-to-End Lead Time** | `3,295.0 min` (`54.92 h`) | **`373.85 min`** (`6.23 h`; `p50: 170.0m`, `p95: 1,720.0m`) | **`-88.7%`** | **`103.54 min`** (`1.73 h`; `p50: 118.0m`, `p95: 183.0m`) | **`289.38 min`** (`p50: 127.0m`, `p95: 1,651.0m`) |
| **Aggregate Flow Efficiency (`Avg Service / Avg Lead`)** | `4.40%` (`145 / 3,295`) | **`8.73%`** (`32.65 / 373.85`) | **`1.98×` improvement** | **`40.47%`** (`41.90 / 103.54`) | **`12.28%`** (`35.54 / 289.38`) |
| **Strict Lean `VA`-Only PCE (`VA / Avg Lead`)** | `0.46%` (`15 / 3,295`) | **`3.64%`** (`13.60 / 373.85`) *(deploy `VA`)* | **`7.91×` improvement** | `N/A` *(containment/fix mix)* | — |
| **SLA Breaches** | Unmeasured | **`29 / 220` (`13.18%`)** *(> 24h CAB SLA)* | Detectable via `IPE-01` | **`30 / 100` (`30.0%`)** *(`DMN-02`: `15m`/`2h`/`1BD`)* | **`59 / 320` (`18.44%`)** |
| **BPMN Milestone-Graph Replay Fitness** | Unmeasured | **`94.09%`** (`207 / 220`, `avg_fitness: 0.9602`) | `13` bypasses flagged | **`96.0%`** (`96 / 100`, `avg_fitness: 0.9760`) | **`94.69%`** (`303 / 320`, `avg_fitness: 0.9652`) |
| **First-Pass Yield / `CHG↔INC` Correlation** | Unmeasured | **`66.36%` FPY** (`146 / 220`); **`23` rollbacks (`10.45%`)** | `100%` linked (`0` orphans) | `4` missing-`PIR` violations caught (`RCM-05`) | `time_to_incident`: `3–12 min` from `CHANGE_DEPLOYED` |

> **Synthetic Benchmark Reading:** Even after automating intake and `DMN-01 R8` standard changes (`93` cases), the `CHG-01` `p95` waiting time (`1,671 min` / `27.85 h`) and `29` CAB SLA breaches (`13.18%`) confirm that **human CAB queue time** (`RISK_EVALUATED -> APPROVAL_GRANTED`, `avg_wait: 271.80 min`) remains the #1 DFG bottleneck by total accumulated waiting time (`total_wait_ms`), while `INC-01` exhibits `30.0%` SLA breaches primarily on `SEV-1` (`15m` containment threshold) and `4` non-conformant closures missing `PIR_PUBLISHED` (`RCM-05`). *(Design Policy Note on `DMN-02 INC_R2`: non-security Tier-1 service degradation intentionally routes to `SEV-2` On-Call SRE with 30m SLA updates and `Boundary_SecEscalation_02`, keeping `SEV-1` dedicated to Security/Data Exposure and fail-closed `DEFAULT`.)*

---

## 4. Devil's Quadrangle Analysis (*Time · Cost · Quality · Flexibility*)

In BPM redesign, optimizing one dimension of the **Devil's Quadrangle** inevitably creates tension in at least one other dimension. Below is the explicit trade-off evaluation of the `To-Be` architecture:

```mermaid
flowchart TB
    classDef gain fill:#009E73,stroke:#00664B,color:#FFFFFF
    classDef neutral fill:#56B4E9,stroke:#1B6B93,color:#000000
    classDef tension fill:#E69F00,stroke:#8C5E00,color:#000000

    Q["Quality and Compliance: STRONG GAIN (SoD pre-check + audit, fail-closed DMN)"]:::gain
    T["Time / Lead Time: STRONG GAIN (-88.7% CHG-01 E2E synthetic benchmark, auto LOW path)"]:::gain
    C["Cost: CONTROLLED (0 EUR runtime deps, upfront modeling effort)"]:::neutral
    F["Flexibility: DELIBERATE TENSION (strict schema, no ad-hoc hotfix bypass)"]:::tension

    Q --- T
    T --- C
    C --- F
    F --- Q
```

| Dimension | Direction | Concrete Impact in `To-Be` | Honest Trade-Off & Mitigation |
| :--- | :---: | :--- | :--- |
| **Time** | **Strong Gain (`↑↑`)** | End-to-end `CHG-01` Lead Time (synthetic benchmark) drops from `54.92 h` (`3,295 min`) to `6.23 h` (`373.85 min` avg, `p50: 170.0 min`); failed releases correlate to `INC-01` within `3–12 min` from `CHANGE_DEPLOYED`. | `HIGH` and `CRITICAL` changes still incur bounded CAB waiting time (`<= 24 h` timer; `29` SLA breaches / `13.18%` in synthetic log) by design to preserve governance integrity. |
| **Quality & Compliance** | **Strong Gain (`↑↑`)** | `100%` deterministic risk/severity classification (`DMN-01`/`DMN-02`), fail-closed defaults on missing/null data, deterministic self-approval pre-check (`403 SOD_VIOLATION`) + `sod_audit`, anti-XXE XML validation, and continuous `NON_CONFORMANT` bypass detection (`RCM-01..06`). | Automated checks catch structural and policy violations early, but production SOX SoD still requires IdP/OIDC identity binding and periodic operational ToE sampling (`RCM §2.2`). |
| **Cost** | **Controlled (`→`)** | Zero commercial BPMN/DMN engine licenses or third-party runtime dependencies (`Node.js >= 22` ESM, `MIT`, `0` external SaaS fees). | Shifts cost from recurring manual coordination/audit-chasing to **upfront engineering discipline** (maintaining `.bpmn`/`.dmn` XML, DI layouts, and golden test vectors in CI). |
| **Flexibility** | **Deliberate Tension (`↓`)** | Strict JSON schema (`400`), mandatory HMAC (`401`), SoD enforcement (`403`), and canonical BPMN paths **intentionally prevent** informal "shoulder-tap" deployments or undocumented hotfixes. | **Mitigation:** High-severity production outages follow the explicit `INC-01` emergency lane (`SEV-1` `15m` SLA) with mandatory post-hoc `PIR` and `RCM` review, preserving agility under crisis without breaking auditability. |

---

## 5. Traceability to Canonical Repository Artifacts

- **BPMN 2.0.2 Canonical Models:** [`models/bpmn/CHG-01-change-approval-collaboration.bpmn`](../models/bpmn/CHG-01-change-approval-collaboration.bpmn), [`models/bpmn/INC-01-incident-triage-escalation.bpmn`](../models/bpmn/INC-01-incident-triage-escalation.bpmn)
- **DMN 1.5 Decision Tables:** [`models/dmn/DMN-01-change-risk-matrix.dmn`](../models/dmn/DMN-01-change-risk-matrix.dmn), [`models/dmn/DMN-02-incident-severity-routing.dmn`](../models/dmn/DMN-02-incident-severity-routing.dmn)
- **SOX / Big-4 Risk & Control Matrix:** [`governance/RCM_Control_Matrix.md`](./RCM_Control_Matrix.md)
- **Verification, Execution & Quantitative Suite:** [`tools/check-governance-contracts.mjs`](../tools/check-governance-contracts.mjs), [`scripts/validate-xsd-ci.sh`](../scripts/validate-xsd-ci.sh), [`runtime/operaton/run-execution-suite.mjs`](../runtime/operaton/run-execution-suite.mjs), [`quant/des_simulator.py`](../quant/des_simulator.py), [`quant/conformance_miner.py`](../quant/conformance_miner.py), [`tests/evolution-senior-staff.test.mjs`](../tests/evolution-senior-staff.test.mjs)

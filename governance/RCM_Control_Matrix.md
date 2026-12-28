# Risk & Control Matrix (RCM) — Change & Incident Governance

> **Scope:** Synthetic enterprise IT General Controls (ITGC) control matrix mapped 1:1 to canonical `CHG-01` / `INC-01` BPMN™ 2.0.2 processes, `DMN-01` / `DMN-02` decision tables, and automated CI tests.

## 1. Control Flow Architecture

```mermaid
flowchart LR
    classDef prevent fill:#0072B2,stroke:#004C77,color:#FFFFFF
    classDef detect fill:#009E73,stroke:#00664B,color:#FFFFFF
    classDef gate fill:#E69F00,stroke:#8C5E00,color:#000000
    classDef evidence fill:#56B4E9,stroke:#1B6B93,color:#000000

    R1["RCM-01: HMAC Intake"]:::prevent --> R2["RCM-02: SoD Gate"]:::prevent
    R2 --> R3["RCM-03: DMN Fail-Closed"]:::gate
    R3 --> R4["RCM-04: XML and Anti-XXE"]:::prevent
    R4 --> R5["RCM-05: Rollback and PIR"]:::detect
    R5 --> R6["RCM-06: Mining and CI Audit"]:::evidence
```

## 2. Risk & Control Matrix (`RCM-01..06`)

| Control ID | Risk Mitigated | Control Type | BPMN / DMN Anchor | Owner Role | Auditable Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`RCM-01`** | Spoofed or tampered webhook payloads triggering unauthorized production changes | Preventive (Automated) | `CHG-01` (`Start_MsgRFC_01`, `Task_VerifyHmacSod_01`) | Platform Engineering | Constant-time HMAC-SHA256 verification (`verifyHmacSignature` in `automation/webhook-handler.mjs`) + `401` rejection tests |
| **`RCM-02`** | Segregation of Duties (SoD) breach via requester self-approval | Preventive (Automated) | `CHG-01` (`Task_VerifyHmacSod_01`, `GW_SodValid_01`, `Lane_CAB_01`) | Change Governance / CAB | Deterministic `requester_id !== approver_id` check (`403 SOD_VIOLATION`) + immutable Jira audit receipt |
| **`RCM-03`** | Under-classified change risk or incident severity due to missing or unknown inputs | Preventive (Fail-Closed) | `DMN-01` (`Table_DMN_01_ChangeRisk`), `DMN-02` (`Table_DMN_02_IncidentSeverity`) | Architecture & SRE Lead | Explicit `<defaultOutputEntry>` (`CRITICAL/CAB_DUAL_APPROVAL`, `SEV-1`) verified in `tools/validate-models.mjs` and unit tests |
| **`RCM-04`** | Invalid process models, deadlocks, or XXE entity-expansion attacks in XML ingestion | Preventive (CI Gate) | `CHG-01`, `INC-01`, `DMN-01`, `DMN-02` | Process Architect | `npm run validate` (`tools/validate-models.mjs`) blocking `<!DOCTYPE`/`<!ENTITY`, pool leaks, and incomplete BPMN DI |
| **`RCM-05`** | Unrecovered failed deployment or silent SLA breach during major incidents | Detective & Corrective | `CHG-01` (`Boundary_DeployError_01`, `Boundary_CompRollback_01`, `Call_OpenIncident_01`), `INC-01` (`Boundary_SlaUpdate_02`) | On-Call SRE & Security Commander | Automated compensation rollback, `INC-01` escalation call, 30m non-interrupting SLA updates, and mandatory PIR for `SEV-1`/`SEV-2` |
| **`RCM-06`** | Process drift, unmeasured rework, or unpinned supply-chain execution in CI | Detective (Continuous) | `CHG-01` (`End_ChangeReleased_01`), `INC-01` (`End_IncidentResolved_02`) | Compliance & Engineering Lead | `automation/event-log-miner.mjs` conformance & `p50`/`p90` report (`n >= 5` guard) + SHA-40 pinned `.github/workflows/ci.yml` |

## 3. Audit Verification Mapping

Every control above is exercised offline without external services via `npm run ci`:

- `tools/validate-models.mjs` verifies **`RCM-03`** and **`RCM-04`** on canonical XML models.
- `tests/governance.test.mjs` verifies **`RCM-01`**, **`RCM-02`**, **`RCM-03`**, **`RCM-04`**, **`RCM-05`**, and **`RCM-06`** across both happy paths and adversarial failure modes.
- `automation/event-log-miner.mjs` produces reproducible JSON KPI telemetry for **`RCM-06`**.

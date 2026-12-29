# Risk & Control Matrix (RCM) — Change & Incident Governance

> **Scope:** Synthetic enterprise IT General Controls (ITGC) control matrix mapped 1:1 to canonical `CHG-01` / `INC-01` BPMN™ 2.0.2 processes, `DMN-01` / `DMN-02` decision tables, framework controls (COSO, COBIT 2019, ISO/IEC 27001:2022), and automated CI verification.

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

| Control ID | Key | Framework Mapping (COSO / COBIT / ISO 27001) | Control Objective & Risk Mitigated | Nature & Automation | Frequency | BPMN / DMN Anchor | Owner Role | Test Procedure, Pass/Fail & Remediation SLA |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`RCM-01`** | Yes | COSO P11 · COBIT BAI06.01 · ISO 27001 A.8.32 | Authenticate change intake payloads to prevent spoofed or tampered production change triggers. | Preventive · Automated | Per Event | `CHG-01` (`Start_MsgRFC_01`, `Task_VerifyHmacSod_01`) | Platform Engineering | Unit test `verifyHmacSignature` (`crypto.timingSafeEqual`): valid signature `201`, tampered/missing/malformed `401`. Exception SLA: `P1 / 4h`. |
| **`RCM-02`** | Yes | COSO P10 · COBIT BAI06.02 · ISO 27001 A.5.3 / A.8.32 | Enforce Segregation of Duties (`requester_id !== approver_id`) to block unauthorized self-approval. | Preventive · Automated | Per Event | `CHG-01` (`Task_VerifyHmacSod_01`, `GW_SodValid_01`, `Lane_CAB_01`) | Change Governance / CAB | Unit test `validateChangeRequest`: self-approval must return `403 SOD_VIOLATION`; unknown schema fields `400`. Exception SLA: `P1 / 4h`. |
| **`RCM-03`** | Yes | COSO P12 · COBIT BAI06.01 / DSS02.02 · ISO 27001 A.8.32 | Classify change risk and incident severity deterministically and fail-closed on missing or out-of-domain inputs. | Preventive · Automated | Per Event | `DMN-01` (`Table_DMN_01_ChangeRisk`, catch-all `CHG_R9_Default`), `DMN-02` (`Table_DMN_02_IncidentSeverity`, `<defaultOutputEntry>`) | Architecture & SRE Lead | Exhaustive 72-state golden truth-table + 4-axis monotonicity proof (`DMN-01`), complete `[0..∞)` domain check (`DMN-02`), and S-FEEL 1.5 conformance suite. Exception SLA: `P2 / 1BD`. |
| **`RCM-04`** | Yes | COSO P11 · COBIT BAI06.03 · ISO 27001 A.8.28 | Prevent malformed process/decision XML, deadlocks, broken cross-file contracts, or XXE entity-expansion attacks. | Preventive · Automated (CI Gate) | Per Commit / PR | `CHG-01`, `INC-01`, `DMN-01`, `DMN-02` | Process Architect | `npm run validate` (`tools/validate-models.mjs`) must exit `0` with `0` errors; negative fixtures must catch XXE, symlinks, illegal compensation, and `UNIQUE` overlaps. Exception SLA: block merge (`0h`). |
| **`RCM-05`** | Yes | COSO P13 · COBIT DSS02.04 / DSS02.05 · ISO 27001 A.5.24–A.5.28 | Recover failed production releases via deterministic compensation rollback and escalate major incidents within SLA. | Detective & Corrective · Semi-Automated | Per Incident / Release | `CHG-01` (`Task_VerifyReleaseHealth_01`, `Boundary_DeployError_01`, `Boundary_CompRollback_01`, `Throw_CompRollback_01`, `Call_OpenIncident_01`), `INC-01` (`Boundary_SlaUpdate_02`, `Task_PublishPIR_02`) | On-Call SRE & Security Commander | Verify OMG §13.3.1 compensation wiring, `<bpmn:import>` + None Start Event (`INC-01`), 30m non-interrupting SLA timer, and mandatory PIR for `SEV-1`/`SEV-2`. Exception SLA: `P1 / 15m` (`SEV-1`) or `2h` (`SEV-2`). |
| **`RCM-06`** | No | COSO P16 · COBIT MEA01.03 · ISO 27001 A.8.15 | Detect approval bypasses, process drift, and unpinned CI supply-chain execution via continuous telemetry. | Detective · Automated | Per Commit / Periodic | `CHG-01` (`End_ChangeReleased_01`), `INC-01` (`End_IncidentResolved_02`) | Compliance & Engineering Lead | `automation/event-log-miner.mjs` flags rejected-then-deployed and unapproved bypass traces (`NON_CONFORMANT`), enforces `n >= 5` statistical guard, and `.github/workflows/ci.yml` pins Actions to SHA-40. Exception SLA: `P2 / 5BD`. |

## 3. Audit Verification Mapping

Every control above is exercised offline without external services via `npm run ci`:

- `tools/validate-models.mjs` verifies **`RCM-03`** and **`RCM-04`** on canonical XML models.
- `tests/governance.test.mjs` verifies **`RCM-01`** through **`RCM-06`** across golden truth tables, S-FEEL 1.5 / DMN 1.5 conformance vectors, and adversarial failure modes.
- `automation/event-log-miner.mjs` produces reproducible JSON KPI and conformance telemetry for **`RCM-06`**.

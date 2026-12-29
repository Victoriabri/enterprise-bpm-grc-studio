# Risk & Control Matrix (RCM) — Change & Incident Governance (SOX / ITGC-Aligned Reference)

> **Scope:** Synthetic enterprise IT General Controls (ITGC) reference matrix mapped 1:1 to canonical `CHG-01` / `INC-01` BPMN™ 2.0.2 processes, `DMN-01` / `DMN-02` decision tables, framework controls (COSO 2013, COBIT 2019, ISO/IEC 27001:2022), Information Produced by Entity (IPE) controls, and separated **Test of Design (ToD)** vs. **Test of Operating Effectiveness (ToE)** audit procedures. *(See [Trademarks & Originality Notice](../README.md#trademarks--originality-notice) for strictly nominative trademark attribution.)*

---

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

---

## 2. Risk Rating & Audit Testing Methodology (SOX / PCAOB AS 2201 Aligned)

### 2.1 Inherent vs. Residual Risk Scale
- **Inherent Risk (`IR`):** Likelihood × Impact of the underlying failure mode **assuming no control operates** (`Critical`, `High`, `Medium`, `Low`).
- **Current Residual Risk (`Pre-ToE · Offline Studio`):** Exposure prior to production Operating Effectiveness testing (`ToE`). Under PCAOB AS 2201 ¶44, passing **Test of Design (`ToD`) alone never reduces `Current Residual Risk`**; therefore every control in this offline studio remains at its `Inherent Risk` level (`ToD Only`) until production `ToE` passes.
- **Target Residual Risk (`Post-ToE · Production`):** Expected remaining exposure **only after** the control is designed effectively (`ToD = Pass`) **and** operates consistently across the audit period (`ToE = Pass`).

### 2.2 Strict Separation: Test of Design (ToD) vs. Test of Operating Effectiveness (ToE)
- **Test of Design (ToD):** Evaluates whether the control, *as configured*, is capable of preventing or detecting a material error. Performed via **inquiry + walkthrough of 1 synthetic transaction + inspection of canonical code/XML** and offline deterministic unit tests (`npm run validate`, `node --test tests/governance.test.mjs`). **Unit tests prove design logic only — they NEVER substitute for ToE.**
- **Test of Operating Effectiveness (ToE):** Evaluates whether the control operated consistently **over the audit period** (e.g., 12-month SOX fiscal year) in production. Performed by obtaining the complete operational population (verified via IPE controls in §4), checking **ITGC Program Change Management** (no unauthorized edits to control code/models during the period), and inspecting sampled operational evidence using standard AICPA / Big-4 sample sizes:
  - *Automated application controls* (backed by effective ITGC change management): `1` walkthrough + full-period configuration/commit log integrity check (test-of-one reliance).
  - *Per-event / daily semi-automated or manual controls* (population `>= 250`): `n = 25` random operational samples across the fiscal year (or `100%` population analytics when automated telemetry covers every event).
  - *Per-commit / PR CI gates*: `n = 25` merged PRs (or `100%` branch-protection & CI status log reconciliation).

---

## 3. Risk & Control Matrix (`RCM-01..06`)

| Control ID | Key | Framework Mapping (COSO 2013 / COBIT 2019 / ISO 27001:2022) | Control Objective & Risk Mitigated | Inherent Risk | Current Residual Risk (Pre-ToE · Offline Studio) | Target Residual Risk (Post-ToE · Production) | Nature & Automation | Frequency | BPMN / DMN Anchor | Single Control Owner | Test of Design (ToD · Walkthrough & Unit Verification) | Test of Operating Effectiveness (ToE · Sampled Operational Evidence & SLA) |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **`RCM-01`** | Yes | COSO P11 · COBIT BAI06.01 · ISO 27001 A.8.32 | Authenticate change intake payloads via HMAC-SHA256 to prevent spoofed or tampered production change triggers. *(Note: `automation/n8n-change-governance.blueprint.json` is an inactive **Target-State** draft with `active: false` and outbound HTTP nodes disabled.)* | Critical | Critical *(ToD Only)* | Low | Preventive · Automated | Per Event | `CHG-01` (`Start_MsgRFC_01`, `Task_SubmitRFC_01`, `Task_VerifyHmacSod_01`) | Platform Engineering Lead | Inspect `verifyHmacSignature` (`crypto.timingSafeEqual`, `requireTimestamp = true` default) in `automation/webhook-handler.mjs`; run `node --test tests/governance.test.mjs` verifying valid signature `201` and tampered/missing/malformed/unsigned-timestamp `401`. | Reconcile `100%` of production webhook intake logs against `IPE-01` (`CHG` population); verify secret rotation logs (`<= 90d`) and zero `201` responses without valid HMAC verification over the audit period (test-of-one + ITGC change log). Exception SLA: `P1 / 4h`. |
| **`RCM-02`** | Yes | COSO P10 · COBIT BAI06.02 · ISO 27001 A.5.3 / A.8.32 | Enforce Segregation of Duties (mandatory nominated `approver_id` with `requester_id !== approver_id`, plus distinct optional `secondary_approver_id` for `CAB_DUAL_APPROVAL`) and strict schema validation to block unauthorized self-approval. *(Intake `approver_id` is a reference nominated-approver pre-check; production SOX validity and `Target Residual Risk: Low` require IdP/OIDC identity binding and independent second-party authentication in `Task_CabReview_01`. For emergency break-glass fixes in `INC-01`, SoD is covered via post-hoc detective control: mandatory independent Emergency Change Review in `Task_PublishPIR_02` / `PIR_PUBLISHED` enforced by `sod_audit`.)* | Critical | Critical *(ToD Only)* | Low *(with Production IdP/OIDC)* | Preventive · Automated (Reference Pre-Check) + Detective Post-Hoc (`INC-01`) | Per Event | `CHG-01` (`Task_VerifyHmacSod_01`, `GW_SodValid_01`, `Lane_CAB_01`), `INC-01` (`Task_PublishPIR_02`) | Change Governance Manager | Inspect `validateChangeRequest` and `automation/schemas/change-request.schema.json`; run `tests/governance.test.mjs` confirming missing `approver_id` returns `400`, self-approval or duplicate `secondary_approver_id` returns `403 SOD_VIOLATION`, and `sod_audit` catches `CHG-01` bypasses/revocations/missing dual-approval (`R1`/`DEFAULT`) and `INC-01` PIR self-review or missing PIR. | Extract full fiscal-year population of deployed changes and incidents (`IPE-01`); run automated `sod_audit` (`event-log-miner.mjs` excluding only automated `DMN-01 R8` `auto-gate` cases, enforcing dual approval on `DMN-01 R1`/`DEFAULT`, checking `requester !== approver`, `approver !== deployer`, `INC-01` `pir_reviewer !== executor`, and flagging unapproved/revoked deploy bypasses in `violations`) across `100%` of population and inspect `n = 25` sampled CAB approvals against Jira/IAM identity records. Exception SLA: `P1 / 4h`. |
| **`RCM-03`** | Yes | COSO P12 · COBIT BAI06.01 / DSS02.02 · ISO 27001 A.8.32 | Classify change risk and incident severity deterministically via DMN 1.5 and fail-closed on missing, null, or out-of-domain inputs. *(Note: `evaluateIncidentSeverity` is a reference library function without a standalone HTTP intake handler.)* | High | High *(ToD Only)* | Low | Preventive · Automated | Per Event | `DMN-01` (`Table_DMN_01_ChangeRisk`, `CHG_R1..R8` + `<defaultOutputEntry>`), `DMN-02` (`Table_DMN_02_IncidentSeverity`, `INC_R1..R4` + `<defaultOutputEntry>`) | Enterprise Architecture Lead | Inspect `DMN-01`/`DMN-02` XML and `automation/dmn-evaluator.mjs`; execute 72-state golden truth-table + 4-axis monotonicity proof (`DMN-01`), complete `[0..∞)` domain check (`DMN-02`), S-FEEL 1.5 subset conformance suite, and `100%` `dmn_inputs` re-execution parity over `IPE-01`. | Verify git commit history of `models/dmn/*.dmn` (ITGC change control); sample `n = 25` production change/incident decisions (`IPE-01`, `IPE-03`) and re-execute recorded `dmn_inputs` against the period's pinned DMN version confirming `100%` parity and zero silent fail-open downgrades. Exception SLA: `P2 / 1BD`. |
| **`RCM-04`** | Yes | COSO P11 · COBIT BAI06.03 · ISO 27001 A.8.28 | Prevent malformed BPMN/DMN XML, structural deadlocks, broken cross-file contracts, symlink escapes, or XXE entity-expansion attacks from merging. | High | High *(ToD Only)* | Low | Preventive · Automated (CI Gate) | Per Commit / PR | `CHG-01`, `INC-01`, `DMN-01`, `DMN-02` | Process Architect | Inspect `tools/validate-models.mjs` (100% AST-parsed, bounded token soundness, algebraic `UNIQUE` overlap) and `.github/workflows/ci.yml`; run `npm run validate` (`exit 0`, `0` errors) and negative fixtures in `tests/governance.test.mjs` (XXE, PI bypass, symlinks, nested subProcess, deadlocks, `UNIQUE` overlaps). | Inspect GitHub branch-protection rules on `main` (mandatory CI check, no admin bypass) and sample `n = 25` merged PRs (`IPE-02`) verifying each has a green SHA-40 pinned CI run with `validate-models` exit `0` prior to merge timestamp. Exception SLA: block merge (`0h`). |
| **`RCM-05`** *(Execution: Target-State Design)* | Yes | COSO P10–P12 / P16 · COBIT DSS02.04 / DSS02.05 · ISO 27001 A.5.24–A.5.28 | Recover failed production releases via deterministic compensation rollback and escalate major incidents (`SEV-1`/`SEV-2`) within SLA with mandatory Post-Incident Review (PIR). *(Offline studio validates BPMN model semantics & post-hoc event-log conformance; automated rollback/PIR execution is Target-State Design.)* | Critical | Critical *(ToD Only)* | Medium | Detective & Corrective · Semi-Automated | Per Incident / Failed Release | `CHG-01` (`Task_ExecuteRelease_01`, `Task_AutoRollback_01`, `Task_VerifyReleaseHealth_01`, `Boundary_DeployError_01`, `Boundary_CompRollback_01`, `Throw_CompRollback_01`, `Call_OpenIncident_01`), `INC-01` (`Boundary_SecEscalation_02`, `Boundary_SlaUpdate_02`, `Task_PublishPIR_02`) | SRE Commander | Walkthrough OMG §13.3.1 compensation wiring, `<bpmn:import>` + None Start Event (`INC-01`), 30m non-interrupting SLA timer (`attachedToRef="Sub_RootCauseFix_02"`), and mandatory `PIR_PUBLISHED` gate; verify via `npm run validate` and `tests/governance.test.mjs`. | Sample `100%` of `SEV-1` incidents and `n = 25` (or `100%` if `< 25`) failed releases / `SEV-2` incidents from `IPE-01` / `IPE-03`; verify rollback execution timestamp, 30m SLA update logs, and signed PIR closure within target SLA (`P1 / 15m` `SEV-1`, `2h` `SEV-2`, `1BD` `SEV-3`). |
| **`RCM-06`** | No | COSO P16 · COBIT MEA01.03 · ISO 27001 A.8.15 | Detect approval bypasses, process drift, and unpinned CI supply-chain execution via continuous process mining telemetry and periodic review. | Medium | Medium *(ToD Only)* | Low | Detective · Automated + Manual Review | Per Commit / Monthly | `CHG-01` (`End_ChangeReleased_01`), `INC-01` (`End_IncidentResolved_02`) | GRC Compliance Lead | Inspect `automation/event-log-miner.mjs` (TBR conformance, `--max-non-conformant` / `--max-sod-violations` fail-closed CLI gates) and `.github/workflows/ci.yml`; run `tests/governance.test.mjs` verifying `NON_CONFORMANT` detection, `exit 1` threshold breaches, `n >= 5` guard, and SHA-40 pinned Actions. | Inspect `12` monthly Process Mining review sign-offs (`IPE-01`, `IPE-02`); confirm production runs enforce `--max-non-conformant 0 --max-sod-violations 0` (triggering investigation tickets within `P2 / 5BD`), and verify quarterly review of CI SHA-40 pins. |

> **COSO 2013 Alignment Note:** `RCM-05` (release rollback compensation and incident escalation) is mapped to **COSO P10–P12** (*Control Activities*) and **P16** (*Monitoring Activities*), rather than **P13** (*Information & Communication*), which governs the completeness and accuracy of **IPE** artifacts in §4 below.

---

## 4. Information Produced by Entity (IPE) Controls (`COSO P13`)

Every report, event log, or telemetry extract relied upon by management or external auditors to execute or test `RCM-01..06` is governed as an **IPE** under **COSO P13** (Completeness & Accuracy — `C&A`):

| IPE ID | Report / Log Artifact | Source System | Generation Query / Parameters | Completeness & Accuracy (C&A) Verification | Controls Relying on IPE |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`IPE-01`** | Change & Incident Event Log (`automation/sample-event-log.json` / production immutable log) | Change Automation & Ticketing Store | Full period extract (`period_start`, `period_end`, `extracted_at`, `source_system`), dual timestamps (`start_ts`, `complete_ts`), fields `case_id`, `process_id`, `activity`, `resource`, `dmn_rule`, `outcome`, optional `dmn_inputs`, `linked_change_id`, `requester_id`, `approver_id`, `secondary_approver_id`. | Reconcile total distinct `case_id` count against source Jira/ITSM production ticket ledger (`delta == 0`, enforced offline via `event-log-miner.mjs --reconcile-ids <ledger.json>`); validate against canonical JSON schema (`automation/schemas/event-log.schema.json` v2.1.0, incl. period boundary check) and verify SHA-256 manifest checksum, byte size, `events_count`, `cases_summary`, and optional asymmetric Ed25519 manifest signature (`--pubkey <ed25519.pem>`, binding `signature_algorithm`). *Offline committed manifest carries SHA-256 only (ToD); Ed25519 verification is tested with ephemeral keys in CI, while persistent KMS/HSM signing and append-only WORM storage are **Target-State** for production COSO P13.* | `RCM-01`, `RCM-02`, `RCM-03`, `RCM-05`, `RCM-06` |
| **`IPE-02`** *(Target-State Design)* | CI/CD Pipeline Execution & PR Merge Log *(not generated offline)* | GitHub Actions & Branch Protection | All PRs merged to `main` in `[period_start .. period_end]` with commit SHA, workflow run ID, `validate-models` exit code, and reviewer identities. | Reconcile merged PR list directly against `git log --merges --first-parent main`; verify GitHub Actions run logs are bound to immutable commit SHAs and SHA-40 pinned action digests. | `RCM-04`, `RCM-06` |
| **`IPE-03`** *(Target-State Design)* | Incident Severity & PIR Register *(not generated offline)* | Incident Management System (`INC-01`) | All incidents (`SEV-1`, `SEV-2`, `SEV-3`) opened in `[period_start .. period_end]`, including `DMN-02` inputs/outputs, SLA update timestamps, and PIR links. | Reconcile incident count against monitoring/alerting router trigger log (`0` unlogged alerts); validate non-null `DMN-02` rule trace and signed PIR timestamp for all `SEV-1`/`SEV-2` cases. | `RCM-03`, `RCM-05` |

---

## 5. Evidence Retention Policy *(Target-State Design)*

To satisfy SOX Section 802 / PCAOB AS 1215 and ISO/IEC 27001 A.8.15 auditability requirements, all control and IPE evidence must follow strict retention and immutability rules:

| Evidence Category | Concrete Artifacts | Minimum Retention | Storage & Immutability Standard | Access & Privacy Guard | Custodian |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Change Approvals & Intake Logs** | Signed webhook intake records, SoD verification logs, CAB approval records, `DMN-01` decision traces (`IPE-01`) | **7 years** | Append-only WORM object storage + daily SHA-256 hash chain | RBAC read-only for Audit/GRC; zero plaintext secrets (`RCM-01`) | Platform Engineering Lead |
| **CI/CD & Model Validation Evidence** | Git commit history, signed release tags, `npm run validate` JSON reports, `tests/governance.test.mjs` outputs (`IPE-02`) | **7 years** | Immutable Git history + archived CI artifacts (exported beyond 90-day GitHub default retention) | Read-only repository/archive access | Process Architect |
| **Incident Response & PIR Records** | Rollback execution logs, 30m SLA update transcripts, `DMN-02` traces, signed PIR documents (`IPE-03`) | **7 years** | Versioned GRC repository / WORM archive with timestamped sign-off | Sanitized of customer PII; restricted to SRE & Audit | SRE Commander |
| **Process Mining & ToE Audit Workpapers** | Monthly `event-log-miner.mjs` JSON reports, IPE C&A reconciliations, ToD/ToE sampling workpapers, exception remediation tickets | **7 years** | Locked GRC audit vault (immutable post-sign-off) | External & Internal Audit read-only access | GRC Compliance Lead |

---

## 6. Offline Deterministic ToD Verification Mapping

Every **Test of Design (ToD)** check in this reference studio is executable offline without external services via `npm run ci`:

- `tools/validate-models.mjs` (`npm run validate`) verifies **`RCM-03`** and **`RCM-04`** on canonical BPMN 2.0.2 & DMN 1.5 XML models.
- `tests/governance.test.mjs` (`npm test`) verifies **`RCM-01`** through **`RCM-06`** across golden truth tables, S-FEEL 1.5 / DMN 1.5 conformance vectors, and adversarial failure modes.
- `automation/event-log-miner.mjs` (`npm run mine`) produces reproducible JSON KPI and conformance telemetry supporting **`RCM-06`** and **`IPE-01`** design validation.

# Enterprise BPM & GRC Studio

**Analytic-level OMG BPMN™ 2.0.2 & Executable DMN™ 1.5 reference architecture** combining canonical XML process models, fail-closed decision tables, a Risk & Control Matrix (RCM), HMAC-verified Change/Incident automation, and lightweight offline Process Mining — built with **zero runtime dependencies** (`Node.js >= 22` ESM, `MIT` license).

---

## Architecture Overview (Dual Standard)

This studio implements the **Dual Standard** pattern for auditable Business Process Management:

1. **Canonical Machine-Readable Models (`models/bpmn/`, `models/dmn/`):** Standards-compliant OMG BPMN 2.0.2 XML (with complete BPMN DI shapes and edge waypoints) and OMG DMN 1.5 XML (with DRD requirements and fail-closed defaults: catch-all `R9` in `DMN-01`, `<defaultOutputEntry>` in `DMN-02`).
2. **Human-Readable Derived Views (Mermaid + RCM):** Accessible colorblind-safe (Okabe-Ito) Mermaid diagrams and concise GRC control matrices synchronized to the canonical XML IDs and continuously verified in CI.

```mermaid
flowchart LR
    classDef intake fill:#0072B2,stroke:#004C77,color:#FFFFFF
    classDef gate fill:#E69F00,stroke:#8C5E00,color:#000000
    classDef action fill:#009E73,stroke:#00664B,color:#FFFFFF
    classDef risk fill:#D55E00,stroke:#8A3B00,color:#FFFFFF
    classDef audit fill:#56B4E9,stroke:#1B6B93,color:#000000

    A["Change Request - HMAC + Schema"]:::intake --> B{"SoD and DMN-01 Risk Gate"}:::gate
    B -->|"LOW (R8)"| C["Auto Standard Deploy"]:::action
    B -->|"MED/HIGH/CRIT"| D["CAB or Peer Review"]:::gate
    D -->|"Approved"| E["Controlled Deploy"]:::action
    D -->|"Rejected"| F["Close Deferred"]:::audit
    C --> G{"Health Check"}:::gate
    E --> G
    G -->|"Pass"| H["Close and Emit Audit Event"]:::audit
    G -->|"Error"| I["Compensate and Call INC-01"]:::risk
    H --> J["Process Mining KPI and RCM"]:::audit
```

---

## Repository Structure

| Path | Artifact Type | Purpose |
| :--- | :--- | :--- |
| `models/bpmn/CHG-01-change-approval-collaboration.bpmn` | OMG BPMN 2.0.2 XML | Multi-pool Change Management collaboration (`Event-Based Gateway`, `Boundary Error`, `Compensation`, `Call Activity` to `INC-01`, full BPMN DI). |
| `models/bpmn/INC-01-incident-triage-escalation.bpmn` | OMG BPMN 2.0.2 XML | Incident Triage & Escalation (`Black-Box Pool`, `Embedded Sub-Process`, `Escalation` & `Non-Interrupting Timer` SLA boundary events, full BPMN DI). |
| `models/dmn/DMN-01-change-risk-matrix.dmn` | OMG DMN 1.5 XML | `FIRST` hit-policy Change Risk & Approval Matrix (`9` rules: monotonic `R1..R8` covering all `72` valid input states + fail-closed `R9` catch-all `CRITICAL / CAB_DUAL_APPROVAL`). |
| `models/dmn/DMN-02-incident-severity-routing.dmn` | OMG DMN 1.5 XML | `PRIORITY` hit-policy Incident Severity & SLA routing (`4` rules covering `recurrence_7d >= 0` + `<outputValues>` + fail-closed `<defaultOutputEntry>` `SEV-1`). |
| `governance/RCM_Control_Matrix.md` | GRC Documentation | SOX / Big-4 ITGC Risk & Control Matrix (`RCM-01..06`) with Inherent/Residual Risk, ToD vs. ToE separation, IPE (`COSO P13`), and 7-year evidence retention. |
| `governance/CASE_STUDY_AS_IS_TO_BE.md` | Lean BPM Case Study | End-to-end As-Is → To-Be redesign of Change & Incident Governance with SIPOC, VA/BVA/NVA time analysis, and Devil's Quadrangle trade-offs. |
| `automation/webhook-handler.mjs` | Zero-Dep Node.js ESM | Fail-closed HMAC-SHA256 webhook verifier, JSON schema & Segregation of Duties enforcer, DMN-01/DMN-02 engine, and idempotent mock Jira store. |
| `automation/event-log-miner.mjs` | Zero-Dep Node.js ESM | Offline Process Mining CLI computing dual-timestamp Waiting vs. Service vs. Lead Time, DFG bottlenecks, SLA breaches (`24h`/`30m`), BPMN conformance (`CHG-01` & `INC-01`), and `CHG↔INC` correlation. |
| `automation/generate-synthetic-log.mjs` | Zero-Dep PRNG Generator | Deterministic Mulberry32 generator (`seed=20260301`) producing 320 dual-timestamp synthetic cases (`220 CHG-01` + `100 INC-01`) in `automation/sample-event-log.json`. |
| `automation/n8n-change-governance.blueprint.json` | Importable n8n D7 Blueprint | Inactive (`active: false`) n8n JSON workflow with `disabled: true` egress nodes, `meta.pudu_error_router_required: true`, and `$env.*` placeholders. |
| `automation/render-di-svg.mjs` | Zero-Dep SVG Renderer | Deterministic `<bpmndi:BPMNDiagram>` & `<dmndi:DMNDI>` to SVG renderer with accessible Okabe-Ito palette (`docs/diagrams/*.svg`). |
| `tools/validate-models.mjs` | Zero-Dep XML Linter | Anti-XXE BPMN 2.0.2 & DMN 1.5 validator checking soundness, Pool/Message rules, BPMN DI coverage, hit policies, and fail-closed defaults. |
| `tests/governance.test.mjs` | `node:test` Suite | Offline end-to-end tests covering XML validation (positive & negative fixtures), HMAC/SoD/DMN parity, and process mining KPIs. |

---

## Quickstart (100% Offline, Zero `npm install`)

Requires **Node.js 22+** (tested on Node.js 24 LTS). No external packages are required.

```bash
# 1. Validate canonical BPMN 2.0.2 & DMN 1.5 XML models (soundness, DI, hit policies, anti-XXE)
npm run validate

# 2. Run offline Process Mining on the deterministic 320-case synthetic event log
npm run mine

# 3. Render deterministic Okabe-Ito SVGs from canonical BPMN DI & DMN DI
npm run render-svg

# 4. Execute the full governance, security, and conformance test suite
npm test

# Or run the full CI pipeline locally in one command
npm run ci
```

---

## Canonical BPMN 2.0.2 & DMN 1.5 Diagrams (Derived from DI)

Generated deterministically from `<bpmndi:BPMNDiagram>` and `<dmndi:DMNDI>` via `npm run render-svg` using the colorblind-safe Okabe-Ito palette:

### CHG-01 · Change & CAB Approval Collaboration (BPMN 2.0.2)
![CHG-01 Change Approval Collaboration](docs/diagrams/CHG-01-change-approval-collaboration.svg)

### INC-01 · Incident Triage & SLA Escalation (BPMN 2.0.2)
![INC-01 Incident Triage & Escalation](docs/diagrams/INC-01-incident-triage-escalation.svg)

### DMN-01 · Change Risk & Approval Matrix DRD (DMN 1.5)
![DMN-01 Change Risk Matrix DRD](docs/diagrams/DMN-01-change-risk-matrix.svg)

### DMN-02 · Incident Severity & SLA Routing DRD (DMN 1.5)
![DMN-02 Incident Severity Routing DRD](docs/diagrams/DMN-02-incident-severity-routing.svg)

---

## Governance & Process Mining Highlights

- **Formal BPMN 2.0.2 Patterns:** Multi-pool collaboration with strict `SequenceFlow` (intra-pool) vs. `MessageFlow` (inter-pool) isolation, `Event-Based Gateway` CAB timeout handling, post-deploy health check interrupting `Boundary Error` triggering OMG §13.3.1 `Compensation` on the completed release task, `Call Activity` invocation of `INC-01` via `<bpmn:import>` + None Start Event, and `Embedded Sub-Process` with non-interrupting 30-minute SLA timer updates.
- **Deterministic DMN 1.5 & S-FEEL 1.5 Conformance:** Full 72-state golden truth-table and 4-axis monotonicity verification for `DMN-01` (`R1..R9`), complete `[0..∞)` domain coverage for `DMN-02` (`R1..R4` + `<defaultOutputEntry>`), and standalone S-FEEL 1.5 three-valued logic & 7 hit-policy conformance tests (`UNIQUE`, `FIRST`, `PRIORITY`, `ANY`, `COLLECT`, `RULE ORDER`, `OUTPUT ORDER`).
- **GRC Traceability & Lean Redesign:** See [governance/RCM_Control_Matrix.md](governance/RCM_Control_Matrix.md) for the SOX/Big-4 ITGC `RCM-01..06` matrix (Inherent/Residual Risk, ToD vs. ToE, IPE, retention) and [governance/CASE_STUDY_AS_IS_TO_BE.md](governance/CASE_STUDY_AS_IS_TO_BE.md) for the As-Is → To-Be SIPOC, VA/BVA/NVA, and Devil's Quadrangle analysis.
- **Security Posture:** See [SECURITY.md](SECURITY.md) for HMAC `timingSafeEqual`, SoD enforcement, anti-XXE XML validation, and pinned SHA-40 GitHub Actions.

---

## Trademarks & Originality Notice

- **Originality:** All BPMN/DMN XML models, validators, automation modules, synthetic event logs, and documentation in this repository are **100% original synthetic works** authored for architectural demonstration and released under the [MIT License](LICENSE). No proprietary schemas, normative OMG PDFs/XSDs, or production customer data are included.
- **Nominative Trademarks:** `OMG®`, `BPMN™`, and `DMN™` are trademarks or registered trademarks of Object Management Group, Inc. `ITIL®` is a registered trademark of PeopleCert. `COSO®` (Committee of Sponsoring Organizations of the Treadway Commission), `COBIT®` (ISACA), and `ISO®` (International Organization for Standardization) are trademarks of their respective owners. Their use here is strictly nominative to identify alignment with open industry standards and implies no endorsement or certification.

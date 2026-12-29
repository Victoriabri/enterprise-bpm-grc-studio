# Enterprise BPM & GRC Studio

**Zero-dependency reference architecture for Change & Incident Governance (`CHG-01`, `INC-01`, `DMN-01`, `DMN-02`)** combining canonical OMG BPMN™ 2.0.2 & DMN™ 1.5 XML models, fail-closed S-FEEL decision tables, a Risk & Control Matrix (RCM), HMAC-verified webhook automation, and lightweight offline Process Mining — built with **zero runtime dependencies** (`Node.js >= 22` ESM, `MIT` license). *(Scoped to the canonical models and subset rules documented in [Technical Scope & Buy-before-Build Boundaries](#technical-scope--buy-before-build-boundaries); not a universal OMG XSD, DMN TCK, or Petri-net certification engine.)*

---

## Architecture Overview (Dual Standard)

This studio implements the **Dual Standard** pattern for auditable Business Process Management:

1. **Canonical Machine-Readable Models (`models/bpmn/`, `models/dmn/`):** Canonical OMG BPMN 2.0.2 XML (`CHG-01`, `INC-01`, with complete BPMN DI shapes and edge waypoints) and OMG DMN 1.5 XML (`DMN-01` `CHG_R1..R8`, `DMN-02` `INC_R1..R4`, with DRD requirements and fail-closed `<defaultOutputEntry>` fallbacks).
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

```mermaid
flowchart LR
    classDef intake fill:#0072B2,stroke:#004C77,color:#FFFFFF
    classDef gate fill:#E69F00,stroke:#8C5E00,color:#000000
    classDef action fill:#009E73,stroke:#00664B,color:#FFFFFF
    classDef risk fill:#D55E00,stroke:#8A3B00,color:#FFFFFF
    classDef audit fill:#56B4E9,stroke:#1B6B93,color:#000000

    A["INC-01 Alert / CHG-01 Escalation"]:::intake --> B{"DMN-02 Severity (UNIQUE)"}:::gate
    B -->|"SEV-1 (15m)"| C["Containment & War Room"]:::risk
    B -->|"SEV-2 (2h)"| D["Root-Cause Sub-Process + 30m SLA Timer"]:::action
    B -->|"SEV-3 (1BD)"| E["Log Minor & Monitor 7d"]:::audit
    C --> F["Independent GRC PIR (SoD)"]:::audit
    D --> F
    F --> G["Close & Update RCM"]:::audit
```

---

## Repository Structure

| Path | Artifact Type | Purpose |
| :--- | :--- | :--- |
| `models/bpmn/CHG-01-change-approval-collaboration.bpmn` | OMG BPMN 2.0.2 XML | Multi-pool Change Management collaboration (`Event-Based Gateway`, `Boundary Error`, `Compensation`, `Call Activity` to `INC-01`, full BPMN DI). |
| `models/bpmn/INC-01-incident-triage-escalation.bpmn` | OMG BPMN 2.0.2 XML | Incident Triage & Escalation (`Black-Box Pool`, `Embedded Sub-Process`, `Escalation` & `Non-Interrupting Timer` SLA boundary events, full BPMN DI). |
| `models/dmn/DMN-01-change-risk-matrix.dmn` | OMG DMN 1.5 XML | `UNIQUE` hit-policy Change Risk & Approval Matrix (`8` disjoint monotonic rules `CHG_R1..R8` covering all `72` valid input states + fail-closed `<defaultOutputEntry>` `CRITICAL / CAB_DUAL_APPROVAL`). |
| `models/dmn/DMN-02-incident-severity-routing.dmn` | OMG DMN 1.5 XML | `UNIQUE` hit-policy Incident Severity & SLA routing (`4` disjoint rules `INC_R1..R4` covering `recurrence_7d >= 0` + `<outputValues>` + fail-closed `<defaultOutputEntry>` `SEV-1`). |
| `governance/RCM_Control_Matrix.md` | GRC Documentation | SOX / Big-4 ITGC Risk & Control Matrix (`RCM-01..06`) with Inherent/Residual Risk, ToD vs. ToE separation, IPE (`COSO P13`), and 7-year evidence retention. |
| `governance/CASE_STUDY_AS_IS_TO_BE.md` | Lean BPM Case Study | End-to-end As-Is → To-Be redesign of Change & Incident Governance with SIPOC, VA/BVA/NVA time analysis calibrated 1:1 to `event-log-miner.mjs`, and Devil's Quadrangle trade-offs. |
| `automation/webhook-handler.mjs` | Zero-Dep Node.js ESM | Fail-closed HMAC-SHA256 webhook verifier, JSON schema & mandatory-human-`approver_id` Segregation of Duties enforcer (blocking self-approval, duplicates, and bot/service accounts with `403 SOD_VIOLATION`), DMN-01/DMN-02 engine, and idempotent mock Jira store. |
| `automation/event-log-miner.mjs` | Zero-Dep Node.js ESM | Offline Process Mining CLI computing dual-timestamp Waiting vs. Service vs. Lead Time, union-interval flow efficiency, DFG bottlenecks, SLA breaches (`24h` CHG-01; strictest DMN-02 severity across `SEVERITY_CLASSIFIED` events `15m`/`2h`/`1BD` on INC-01), BPMN XML bounded Milestone-Graph Heuristic Replay conformance, `O((D+A+R) log(D+A+R))` fail-closed `CHG-01` & `INC-01` `sod_audit` across all `APPROVAL_GRANTED` events (including post-deploy R8 and pre-rejection self-approvals), `CHG↔INC` correlation, `IPE-01` v2.1.0 schema (`seed: null` supported for non-synthetic production logs) + manifest + v2.0.0 ledger (`period_start`/`period_end`/`source_system` required) + fail-closed pinned Ed25519 signature verification (`--trusted-pubkey-sha256` / `--trusted-keys`, or explicit `--allow-unpinned-pubkey`). |
| `automation/generate-synthetic-log.mjs` | Zero-Dep PRNG Generator | Deterministic Mulberry32 generator (`seed=20260301`) producing 320 dual-timestamp synthetic cases (`220 CHG-01` + `100 INC-01`) in `automation/sample-event-log.json` conforming to `automation/schemas/event-log.schema.json`. |
| `automation/n8n-change-governance.blueprint.json` | Importable n8n Draft Blueprint | Inactive (`active: false`) n8n JSON draft workflow mirroring `DMN-01` (`R1..R8`) and human-approver SoD (`403 SOD_VIOLATION` on bot/service accounts) in JS (with `disabled: true` egress nodes and `$env.*` placeholders; production deployment requires external anti-replay/idempotency store and canonical XML evaluation). |
| `automation/render-di-svg.mjs` | Zero-Dep SVG Renderer | Deterministic `<bpmndi:BPMNDiagram>` & `<dmndi:DMNDI>` to SVG renderer with accessible Okabe-Ito palette (`docs/diagrams/*.svg`), sharing `walkAst` (`automation/xml-ast.mjs`). |
| `automation/xml-ast.mjs` | Zero-Dep XML SSOT | Shared W3C XSD `resolveXmlQName` (strict `NCName`), `validateIdRef`, `XSD_DOUBLE_RE`, and `walkAst` (pruning `<extensionElements>`, `<bpmn:documentation>`, and `<dmn:description>` by default to prevent `CWE-436`). |
| `docs/decisions/*.md` | Derived DMN Mirrors | Deterministically derived SPDX-tagged Markdown tables for `DMN-01` and `DMN-02` generated via `tools/render-dmn-md.mjs` and drift-checked in CI (`--check`). |
| `tools/validate-models.mjs` | Zero-Dep XML Linter | Scoped 0-deps AST validator for canonical `CHG-01`/`INC-01`/`DMN-01`/`DMN-02` models using `automation/xml-ast.mjs` and copy-on-write `parseXmlStrict`, enforcing anti-XXE, `MAX_ERRORS=250` & complexity caps (`CWE-400`), memoized `<itemComponent>` cycle detection, `Semantic.xsd` subset order, bounded intra-pool weak-soundness (`MAX_STATES=2048, k=2`), static inter-pool wait-for dominance & `eventBasedGateway` cut-set checks, Kleene-trivalent `UNIQUE`/`ANY` overlap checks, static-vs-runtime DMN parity, and `RCM_Control_Matrix.md` XML anchor traceability. |
| `tests/governance.test.mjs` | `node:test` Suite | Offline end-to-end tests covering XML validation (positive & negative fixtures), HMAC/SoD/DMN parity, and process mining KPIs. |

---

## Quickstart (100% Offline, Zero `npm install`)

Requires **Node.js 22+** (tested on Node.js 24 LTS). No external packages are required.

```bash
# 1. Validate canonical BPMN 2.0.2 & DMN 1.5 XML models (soundness, DI, hit policies, anti-XXE)
npm run validate

# 2. Run offline Process Mining on the deterministic 320-case synthetic event log (explicit fixture overrides)
npm run mine:synthetic-fixture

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

- **Formal BPMN 2.0.2 Patterns:** Multi-pool collaboration with strict `SequenceFlow` (intra-pool) vs. `MessageFlow` (inter-pool) isolation, `Event-Based Gateway` CAB timeout handling, post-deploy health check interrupting `Boundary Error` triggering OMG §13.3.1 `Compensation` on the completed `Task_ExecuteRelease_01` activity, `Call Activity` invocation of `INC-01` via `<bpmn:import>` + None Start Event, and `Embedded Sub-Process` with non-interrupting 30-minute SLA timer updates.
- **Deterministic DMN 1.5 & S-FEEL 1.5 Subset Conformance:** Full 72-state golden truth-table and 4-axis monotonicity verification for `DMN-01` (`CHG_R1..R8` + `<defaultOutputEntry>`), complete `[0..∞)` domain coverage for `DMN-02` (`UNIQUE` `INC_R1..R4` + `<defaultOutputEntry>`), and standalone S-FEEL 1.5 subset three-valued logic & 7 hit-policy conformance tests (`UNIQUE`, `FIRST`, `PRIORITY`, `ANY`, `COLLECT`, `RULE ORDER`, `OUTPUT ORDER`).
- **GRC Traceability & Lean Redesign:** See [governance/RCM_Control_Matrix.md](governance/RCM_Control_Matrix.md) for the SOX/ITGC-aligned `RCM-01..06` reference matrix (Inherent/Residual Risk, ToD vs. ToE, `IPE-01..03`, retention) and [governance/CASE_STUDY_AS_IS_TO_BE.md](governance/CASE_STUDY_AS_IS_TO_BE.md) for the As-Is → To-Be SIPOC, synthetic PRNG-calibrated VA/BVA/NVA metrics, and Devil's Quadrangle analysis.
- **Security Posture:** See [SECURITY.md](SECURITY.md) for HMAC `timingSafeEqual`, mandatory-`approver_id` SoD enforcement, anti-XXE XML validation, and pinned SHA-40 GitHub Actions.

---

## Technical Scope & Buy-before-Build Boundaries

To preserve zero runtime dependencies (`0` external packages, `MIT` license) and respect the **Diminishing Returns Boundary** (Buy before Build), this studio is intentionally scoped as an offline reference architecture over its canonical models (`CHG-01`, `INC-01`, `DMN-01`, `DMN-02`) rather than a general-purpose OMG XSD, DMN TCK, or Petri-net verification suite:

- **OMG BPMN 2.0.2 Validation (`tools/validate-models.mjs`):** Performs AST-parsed XML Namespace-aware bounded intra-pool weak-soundness (`MAX_STATES=2048, k=2`, fail-closed) + static inter-pool wait-for dominance & `eventBasedGateway` cut-set deadlock detection, strict `xsd:QName`/`xsd:IDREF` validation, `subProcess` & `boundaryEvent` scope isolation, Pool/Message Table 9.1 isolation, BPMN DI coverage/geometry with `CWE-400` error/complexity caps, S-FEEL predicate checks, and anti-XXE checks offline. It explicitly fails closed on out-of-scope constructs (`linkEventDefinition`, non-FEEL `expressionLanguage`) and does **not** vendor or validate against proprietary OMG `BPMN20.xsd` schemas or perform unbounded formal Petri-net / unbounded-channel collaboration model checking (for formal XSD/MIWG certification in production CI, integrate standard tools such as `xmllint` against official XSDs or Camunda Modeler / `bpmn-moddle`).
- **OMG DMN 1.5 / FEEL Engine (`automation/dmn-evaluator.mjs`):** Implements a deterministic **S-FEEL 1.5 subset** (unary tests, intervals, disjunctions, negation, context-sensitive DRD name resolution, 7 hit policies, fail-closed `<defaultOutputEntry>`). It does **not** implement full FEEL 1.5 boxed expressions (`<literalExpression>`, `<context>`, `<invocation>`, `<relation>`, `<list>`, `<functionDefinition>` fail closed), ISO-8601 temporal arithmetic, decimal128, or the full `dmn-tck` Level 2/3 suite (for full TCK certification, adopt standard engines such as Drools DMN or Feel-Scala).
- **Process Mining (`automation/event-log-miner.mjs`):** Computes **DFG bottleneck analysis, dual-timestamp Waiting/Service/Lead decomposition, union-interval flow efficiency, SLA breach detection, and BPMN XML bounded Milestone-Graph Replay conformance (van der Aalst-inspired `m/c, r/p` fitness) + `CHG-01`/`INC-01` `sod_audit`** over `IPE-01` JSON logs (`automation/schemas/event-log.schema.json` v2.1.0). It does **not** implement formal Petri-net WF-net TBR, IEEE 1849 XES / OCEL 2.0 ingestion, or A* *Optimal Alignments* (for full academic mining, integrate dedicated engines such as `pm4py` in an isolated analytics pipeline).

---

## Trademarks & Originality Notice

- **Originality:** All BPMN/DMN XML models, validators, automation modules, synthetic event logs, and documentation in this repository are **100% original synthetic works** authored for architectural demonstration and released under the [MIT License](LICENSE). No proprietary schemas, normative OMG PDFs/XSDs, or production customer data are included.
- **Nominative Trademarks:** `OMG®`, `BPMN™`, and `DMN™` are trademarks or registered trademarks of Object Management Group, Inc. `COSO®` (Committee of Sponsoring Organizations of the Treadway Commission), `COBIT®` (ISACA), `ISO®` (International Organization for Standardization), and `AICPA®` (American Institute of Certified Public Accountants) are trademarks of their respective owners. `Jira®` (Atlassian Pty Ltd), `n8n®` (n8n GmbH), `GitHub®` (GitHub, Inc.), `Camunda®` (Camunda Services GmbH), `Drools®` (Red Hat, Inc. / Apache KIE), `Node.js®` (OpenJS Foundation), `JavaScript®` (Oracle America, Inc.), and `Mermaid` (Mermaid Chart, Inc.) are trademarks or registered trademarks of their respective owners. Their use here is strictly nominative to identify interoperability or alignment with open industry standards and implies no endorsement or certification.

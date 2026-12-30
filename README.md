<!-- SPDX-License-Identifier: MIT -->
# Enterprise BPM & GRC Studio (v2.0 · Execution-First Reference)

> **Conformance Target:** OMG BPMN™ 2.0.2 **Common Executable** · OMG DMN™ 1.5 **Level 3** (3-layer DRD + BKM + `DecisionService` + Full FEEL 1.5 UTC) · **SimPy DES** + **Erlang-C / Kingman** · **IEEE 1849-2023 XES** & **OCEL 2.0** · **4D Process Mining** (*Optimal Alignments*) · **OIDC/JWT EdDSA SoD** + **SQLite Persistence** · **Buy-before-Build (`<= 1.5:1` custom-to-model LOC enforced in CI)**.

## 1. Architecture & Verified SPDX Allowlist (`$0/mes`)

Every external dependency is verified against primary sources under strict SPDX allowlist (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`). `pm4py` (`AGPL-3.0`), `Camunda 8 / Zeebe` (`Camunda License v1`), and `bpmn-js`/`dmn-js` (`bpmn.io` watermark license) are formally **hard-blocked**.

| Pillar | Standard Engine / Artifact | Version | SPDX License | Role |
| :--- | :--- | :---: | :---: | :--- |
| **BPMN 2.0.2 Common Executable** | **Operaton** (`operaton/operaton`) | `2.0.0` | `Apache-2.0` | Live BPMN execution in Docker/CI (`CHG-01`, `INC-01`) |
| **DMN 1.5 Level 3 (TCK)** | **Apache KIE / Drools DMN** | `10.1.0` | `Apache-2.0` | `DS_ChangeRiskGovernance` (3-layer DRD, BKM, Full FEEL, `UNIQUE` + `COLLECT`) |
| **XSD Validation** | **`xmllint` (`libxml2`)** + OMG XSDs (CI-fetched) | System | `MIT` | Normative OMG BPMN 2.0.2 & DMN 1.5 XSD validation (0 OMG XSDs committed) |
| **DES Simulation** | **SimPy** (Python) | `4.1.1` | `MIT` | Finite-capacity CAB/SRE queues (`R=30`, CRN, Welch warm-up, IC 95%) + Erlang-C/Kingman |
| **Process Mining (XES / OCEL 2.0)** | **Rust4PM (`r4pm`)** + A\* WF-net verifier | `0.7.1` | `MIT OR Apache-2.0` | IEEE 1849 XES, OCEL 2.0 (`CHG ↔ INC`), 4D Conformance & AICPA `n=25` workpaper |
| **Cryptographic SoD & Persistence** | Node.js 22 (`node:crypto` EdDSA + `node:sqlite`) | `22+` | `MIT` | Mock OIDC/JWT Ed25519 SoD + persistent anti-replay & ITSM idempotency |

## 2. Key Upgrades in v2.0

1. **OMG BPMN 2.0.2 `Common Executable` (`models/bpmn/`):**
   - `CHG-01`: `isExecutable="true"`, `itemDefinition` + typed messages, `correlationKey` by `change_id`, asymmetric SLA (`PT23H30M` in Governance + explicit `Msg_SlaExpired_01` vs. `PT24H` failsafe in Engineering), `inclusiveGateway` (`OR-split/join`) for DPO/Exec/ITSM notifications, multi-instance `Task_CabReview_01` with `completionCondition` short-circuit & unanimity, and interrupting Event Sub-Process (`Sub_CancelRFC_01`).
   - `INC-01`: `isExecutable="true"`, `correlationKey` by `incident_id`, explicit `GW_MergeSev1_02` fixing implicit XOR merge, and `parallelGateway` (`AND-split/join`) for concurrent SEV-1 containment and forensic preservation.
2. **OMG DMN 1.5 Level 3 (`models/dmn/DMN-01-change-risk-matrix.dmn`):**
   - 3-layer DRD (`Decision_BlastRadius`, `Decision_RegulatoryExposure`, `Decision_ReleaseWindowPolicy` with Full FEEL temporal freeze-window arithmetic) → reusable `BKM_ComputeRiskIndex` → `Decision_ChangeRiskMatrix` (`UNIQUE`) + `Decision_RequiredEvidenceArtifacts` (`COLLECT`), exposed via `<decisionService id="DS_ChangeRiskGovernance">`.
   - `automation/n8n-change-governance.blueprint.json` delegates 100% of risk classification to Apache KIE (`5000ms` timeout + fail-closed fallback), removing duplicated `if/else` rules.
3. **Quantitative DES, XES / OCEL 2.0 & 4D Conformance (`quant/`):**
   - Finite-capacity DES (`R=30`, CRN, Welch warm-up `48h`) demonstrates non-linear CAB wait reduction (`As-Is W_q ≈ 4.19h` at `ρ = 0.92` → `To-Be W_q(CAB) ≈ 0.47h` / `W_q(all) ≈ 0.29h` at `ρ = 0.56`), cross-validated against Little's Law, Erlang-C, and Kingman.
   - Exports `artifacts/des-event-log.xes` (IEEE 1849-2023) and `artifacts/des-ocel2.json` (OCEL 2.0), computes out-of-sample 4D conformance (A\* Optimal Alignments Fitness, ETC Precision, Generalization, Simplicity), and emits a reproducible AICPA `n = 25` simulated `ToE` workpaper + real `IPE-02` git merge log (`tools/generate-ipe02.mjs`).
4. **Buy-before-Build (`<= 1.5:1` enforced in CI):**
   - Legacy v1 bespoke parsers/evaluators/renderers (`11,189 LOC`, `6.44:1`) archived reversibly under `archive/v1-bespoke-tooling/`; active custom glue is kept `<= 1.5:1` vs. canonical BPMN/DMN models (`npm run validate`).

## 3. Quick Verification

```bash
# Local deterministic verification (Node 22 + Python 3)
npm run ci

# Full execution stack (Operaton 2.0.0 + Apache KIE DMN 1.5)
docker compose up -d
node runtime/operaton/run-execution-suite.mjs
```

> **Trademarks & Originality Notice:** `OMG®`, `BPMN™`, `DMN™`, `COSO®`, `COBIT®`, `ISO®`, `AICPA®`, `Jira®`, `GitHub®`, and `n8n®` are trademarks of their respective owners, used strictly nominatively without endorsement. All models, code, and synthetic datasets are 100% original synthesis under the `MIT` license.

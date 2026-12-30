<!-- SPDX-License-Identifier: MIT -->
# Archived v1 Bespoke Tooling (Retired under Buy-before-Build)

These v1.0 zero-dependency reference scripts (`~11,189 LOC`, `6.4:1` custom-to-model ratio) were retired in v2.0 and superseded by standard SPDX-allowlisted permissive engines (`$0/mes`):

- `validate-models.mjs` / `xml-ast.mjs` → **OMG XSDs (`xmllint`, `MIT`)** + **Operaton 2.0.0 (`Apache-2.0`)** + **Apache KIE (`Apache-2.0`)** + lean `tools/check-governance-contracts.mjs`
- `dmn-evaluator.mjs` → **Apache KIE / Drools DMN 10.1.0 (`Apache-2.0`)** (`runtime/dmn-kie-service/`)
- `render-di-svg.mjs` → **`bpmn-visualization` (`Apache-2.0`)** + derived Markdown/Mermaid mirrors (`tools/render-dmn-md.mjs`)
- `generate-synthetic-log.mjs` → **SimPy 4.1.1 (`MIT`)** DES simulator (`quant/des_simulator.py`)
- `event-log-miner.mjs` → **Rust4PM (`r4pm 0.7.1`, `MIT OR Apache-2.0`)** + `quant/conformance_miner.py`

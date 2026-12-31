<!-- SPDX-License-Identifier: MIT -->
# Process Mining DACH vs. Global — Structural, Academic & Regulatory Observatory (2026)

Zero-dependency interactive web observatory and validated open-evidence dataset (`PM-DACH-2026-OBSERVATORY`), built from sanitized Pool A synthesis (`PM-DACH-2026-F1-RESEARCH`, H2 approved).

## Provenance & Editorial Guardrails

- **Provenance:** `ORIGINAL_SYNTHESIS` — zero copied paywalled tables (Gartner / Forrester / Everest), zero PII, zero sanctioned geographies (`ru` / `mm`), zero private vault access.
- **LENS Compliance:**
  - `@DataScientist`: DSAG 2025 (`n=243`, joint distribution bias with SAP, `coi_flag: true`) and DSAG 2026 (`n=198`, independent DSAG, `coi_flag: false`) are strictly separated — never merged into a homogeneous time series.
  - `@BILead`: ERP migration proxy (DSAG S/4HANA) is separated from direct Process Mining adoption (`NULL` by country).
  - `@DataVizLead`: Explicit `Vendor / COI` badges, explicit `NULL` cells with zero fabricated charts, and Okabe-Ito WCAG 2.1 AA dual-theme palette.
- **KILL Gate:** `npm run validate` fails closed (`exit 1`) if any non-`NULL` finding lacks a valid `https://` URL or boolean `coi_flag`, or if any `NULL` gap contains fabricated values.

## Local Preview (0 Dependencies)

```bash
cd observatories/process-mining-dach-2026
python3 -m http.server 8080
# Open http://localhost:8080
```

## Deterministic Verification (`Gate #3a`)

```bash
cd observatories/process-mining-dach-2026
npm run ci
```

This runs:
1. `npm run check:syntax` (`node --check` on all `.js`/`.mjs` files)
2. `npm run validate` (fail-closed schema, COI, URL, DSAG separation, NULL, PII & sanctions check)
3. `npm run export:csv:check` (byte-for-byte parity between `data/observatory.json` and `data/*.csv`)
4. `npm test` (`node --test` unit, negative KILL-gate, and UI security/WCAG guardrail tests)

<!-- SPDX-License-Identifier: MIT -->
# Process Mining Adoption in DACH vs. Global — Observatory (2026)

Zero-dependency interactive web observatory and validated open-evidence dataset (`PM-DACH-2026-OBSERVATORY`), built from sanitized Pool A synthesis (`PM-DACH-2026-F1-RESEARCH`, H2 approved).

## Key Interactive Views

1. **Executive Synthesis:** Four adoption takeaways translating Pool A academic, statutory, ERP proxy, and vendor-survey evidence into actionable strategy.
2. **Interactive SVG Conceptual Map:** Clickable 4-stage DACH adoption & maturity journey (`ERP & Event Logs` → `Governance & Legal Gate` → `CoE & Multi-Tool Stack` → `OCPM & Agentic AI`) with continuous EU AI Act / Betriebsrat compliance loop.
3. **Interactive SVG Analytics Hub:**
   - Executive AI & Silo signals (`C07`, `n=1,649`, `Vendor / COI: true`)
   - Qualitative Global Structural Asymmetry Map (`DACH`, `USA`, `China`, `RoE`, dashed rings for explicit `NULL`)
   - Strictly separated DSAG S/4HANA ERP Proxy cohorts (`C04` 2025 `n=243` vs. `C05` 2026 `n=198`) with category filters
4. **Tool-Stack & Enterprise Friction Explorer:** Interactive scenario playbooks contrasting DACH SAP ECC→S/4HANA, Global CoE & Agentic AI, and Open-Source/R&D teams.
5. **Full Evidence Catalog, Global 4-Axis Matrix, Explicit `NULL` Gaps (`N01`–`N04`), and Source Traceability.**

## Provenance & Editorial Guardrails

- **Provenance:** `ORIGINAL_SYNTHESIS` — zero copied paywalled tables (Gartner / Forrester / Everest), zero PII, zero sanctioned geographies (`ru` / `mm`), zero private vault access.
- **UI/UX Studio (`ui-ux-studio` v1.2.0) & OWASP ASVS 5.0 Ready:** 3-layer editorial progressive disclosure (Executive Overview -> Visual Exploration -> Collapsible Methodology & Open Data), zero internal jargon leakage in external UI (verified by deterministic 0-deps denylist test), OKLCH Okabe-Ito dual-theme tokens, WCAG 2.2 AA (`2.4.11` Focus Not Obscured, `2.5.8` Target Size `>= 24×24 CSS px`, `prefers-reduced-motion`), 6 explicit UI states (`default`, `loading`, `empty`, `error`, `offline`, `optimistic` + Undo), zero external CDNs, zero inline scripts/styles (`Strict CSP` + `Trusted Types` compatible).
- **LENS Compliance:** `@DataScientist` (separated DSAG cohorts + `n` + `NULL`), `@BILead` (ERP proxy vs. direct adoption `NULL`), `@DataVizLead` (`Vendor/COI` badges, explicit `NULL` cells, OKLCH Okabe-Ito WCAG 2.2 AA dual-theme).

## Local Preview (0 Dependencies)

```bash
cd observatories/process-mining-dach-2026
python3 -m http.server 8088 --bind 127.0.0.1
# Open http://127.0.0.1:8088 (or via SSH tunnel: ssh -N -L 8088:127.0.0.1:8088 <host>)
```

## Deterministic Verification (`Gate #3a`)

```bash
cd observatories/process-mining-dach-2026
npm run ci
```

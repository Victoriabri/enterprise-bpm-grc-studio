# Security Policy

## Scope & Design Guarantees (v2.0 Execution-First Reference)

`enterprise-bpm-grc-studio` is a **100% synthetic reference architecture** scoped to its canonical governance models (`CHG-01`, `INC-01`, `DMN-01`, `DMN-02`) under `MIT` with SPDX-allowlisted execution engines (`Operaton 2.0.0`, `Apache KIE 10.1.0`, `SimPy 4.1.1`, `Rust4PM 0.7.1`). It is **not** a production SOX/ITGC runtime without external IdP/JWKS, TLS/mTLS, distributed persistence, and WORM audit storage.

Key preventive and detective security controls enforced in code, models, and CI:

1. **Webhook Integrity (`RCM-01` · Preventive):** `automation/webhook-handler.mjs` authenticates payloads via HMAC-SHA256 (`secret.length >= 16`, 10-digit Unix `x-timestamp` with asymmetric skew `<= 300s` past / `<= 30s` future, `crypto.timingSafeEqual`), requires an explicit atomic SQLite anti-replay store (`500 REPLAY_STORE_REQUIRED` if omitted; `INSERT OR IGNORE` in `automation/oidc-sod-guard.mjs`), rejects Unicode control/BiDi characters in `summary`, and returns `409 IDEMPOTENCY_CONFLICT` when an existing `change_id` is resubmitted with conflicting risk/gate attributes.
2. **Cryptographic Segregation of Duties (`RCM-02` · Preventive):** `automation/oidc-sod-guard.mjs` enforces EdDSA (`Ed25519`) JWT verification (`alg`/`typ`/`iss`/`aud`/`nbf`/`exp`/`sub` + `change_id` binding against cross-RFC replay), strict role separation (`cab_reviewer` required for `CAB_REVIEW` and both approvers of `CAB_DUAL_APPROVAL`), and distinct identities (`requester != approver_1 != approver_2`).
3. **Fail-Closed DMN 1.5 Level 3 Decisioning (`RCM-03` · Preventive):** `DMN-01` (`CHG_R1..R9`, `UNIQUE` + `COLLECT`, `DS_ChangeRiskGovernance`, UTC-normalized freeze-window arithmetic) and `DMN-02` (`INC_R1..R4`, `UNIQUE`) execute on Apache KIE `10.1.0` (`runtime/dmn-kie-service/src/main/java/org/enterprise/bpm/DmnKieServer.java`, non-root container) with fail-closed HTTP client fallback (`automation/dmn-client.mjs` -> `CRITICAL / CAB_DUAL_APPROVAL` + full required evidence set) and fail-closed `data_classification ?? null` in `automation/n8n-change-governance.blueprint.json` (`active: false`).
4. **Anti-XXE, OMG XSD & Governance Contracts (`RCM-04` · Preventive CI Gate):** `scripts/validate-xsd-ci.sh` validates canonical XML against official OMG BPMN 2.0.2 & DMN 1.5 XSDs via `xmllint --nonet`; `tools/check-governance-contracts.mjs` enforces anti-XXE (`<!DOCTYPE`/`<!ENTITY` blocked), duplicate-ID checks, Common Executable & DMN Level 3 invariants, and Buy-before-Build LOC ratio `<= 1.5:1`.
5. **Rollback, Cancellation & Incident Escalation (`RCM-05` · Detective & Corrective):** `CHG-01` models OMG §13.3.1 compensation rollback (`Task_AutoRollback_01`), `Call_OpenIncident_01` escalation to `INC-01`, asymmetric SLA (`PT23H30M` vs `PT24H`), and Event Sub-Process `Sub_CancelRFC_01` with `MF_CHG_Cancelled` closure notification to prevent 24h Engineering orphan waits, verified in `runtime/operaton/run-execution-suite.mjs`.
6. **Pinned CI Supply Chain & Audit Evidence (`RCM-06` · Detective):** `.github/workflows/ci.yml` pins GitHub Actions to 40-char commit SHAs, pins Operaton by `@sha256` digest, enforces `pip --require-hashes` on `quant/requirements.txt`, runs `tools/generate-ipe02.mjs`, and executes `tests/evolution-senior-staff.test.mjs`.

## Reporting a Vulnerability

If you discover a security issue in any validator, script, or workflow template in this repository:

- Please open a **GitHub Security Advisory** (private vulnerability reporting) in `Victoriabri/enterprise-bpm-grc-studio` rather than filing a public issue with exploit details.
- Include reproduction steps, affected file path, and expected vs. actual behavior.
- Never submit real secrets, production tokens, or personal data in reports.

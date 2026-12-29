# Security Policy

## Scope & Design Guarantees

`enterprise-bpm-grc-studio` is a **100% synthetic, offline-executable reference repository** licensed under `MIT` with zero runtime third-party dependencies.

Key preventive and detective security controls enforced in code, models, and CI:

1. **Webhook Integrity (`RCM-01` · Preventive):** `automation/webhook-handler.mjs` authenticates incoming payloads using HMAC-SHA256 (`secret.length >= 16`, optional anti-replay timestamp binding) and constant-time comparison (`crypto.timingSafeEqual`), plus payload-hash conflict detection (`409 IDEMPOTENCY_CONFLICT`). Missing, malformed, or mismatched signatures fail closed with `401`.
2. **Segregation of Duties (`RCM-02` · Preventive Input Pre-Check + Detective `IPE-01` Audit):** `automation/schemas/change-request.schema.json` and `automation/webhook-handler.mjs` require a non-empty `approver_id` (`400` if omitted) and deterministically reject self-approval (`approver_id === requester_id`) with `403 SOD_VIOLATION` *(production SOX SoD additionally requires IdP/OIDC identity binding in `Task_CabReview_01`)*. `automation/event-log-miner.mjs` also runs automated `sod_audit` across `IPE-01`.
3. **Fail-Closed Decisioning (`RCM-03` · Preventive):** `DMN-01` (Change Risk, `FIRST` hit policy, `CHG_R1..R8` with explicit input domains preventing `null` downgrade) defines explicit `<defaultOutputEntry>` fallback values (`CRITICAL / CAB_DUAL_APPROVAL / DMN-01 DEFAULT`), and `DMN-02` (Incident Severity, `UNIQUE` hit policy, `INC_R1..R4`) defines explicit `<defaultOutputEntry>` fallback values (`SEV-1 / 15m_SECURITY_COMMANDER`), both evaluated directly from canonical XML using a deterministic S-FEEL 1.5 subset engine (prototype-pollution denylist + `Object.defineProperty` output maps, DMN 1.5 §8.2.11 distinct `COLLECT COUNT`).
4. **Anti-XXE XML Validation (`RCM-04` · Preventive CI Gate):** `tools/validate-models.mjs` and `automation/dmn-evaluator.mjs` reject any XML file containing `<!DOCTYPE`, `<!ENTITY`, or `<!NOTATION` declarations before parsing, enforce element caps (`MAX_XML_ELEMENTS`) and `<definitions>` OMG namespace checks, reject symlinked model directories/files, and enforce a 1 MiB XML size cap.
5. **Rollback, Escalation & Workflow Hardening (`RCM-05` · Detective & Corrective):** `CHG-01` and `INC-01` model interrupting error boundaries, OMG §13.3.1 compensation handlers on completed release activity `Task_ExecuteRelease_01`, non-interrupting 30-minute SLA timers, and `INC-01` escalation via `<bpmn:import>` + None Start Event; `automation/n8n-change-governance.blueprint.json` ships with `active: false`, `disabled: true` on all outbound HTTP nodes, strict `additionalProperties: false` schema, `_httpStatus` tamper protection, `500` fallback routing, explicit node-referenced `$json`, and `$env.*` placeholders only — zero real credentials, tokens, or private endpoints.
6. **Pinned Supply Chain & Conformance Mining (`RCM-06` · Detective):** `.github/workflows/ci.yml` pins all GitHub Actions to immutable 40-character commit SHAs and runs with least-privilege `contents: read`; `automation/event-log-miner.mjs` enforces fail-closed `IPE-01` SHA-256 manifest and schema verification.

## Reporting a Vulnerability

If you discover a security issue in any validator, script, or workflow template in this repository:

- Please open a **GitHub Security Advisory** (private vulnerability reporting) in `Victoriabri/enterprise-bpm-grc-studio` rather than filing a public issue with exploit details.
- Include reproduction steps, affected file path, and expected vs. actual behavior.
- Never submit real secrets, production tokens, or personal data in reports.

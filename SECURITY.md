# Security Policy

## Scope & Design Guarantees

`enterprise-bpm-grc-studio` is a **100% synthetic, offline-executable reference repository** licensed under `MIT` with zero runtime third-party dependencies.

Key preventive security controls enforced in code and CI:

1. **Webhook Integrity (`RCM-01`):** `automation/webhook-handler.mjs` authenticates incoming payloads using HMAC-SHA256 and constant-time comparison (`crypto.timingSafeEqual`). Missing, malformed, or mismatched signatures fail closed with `401`.
2. **Segregation of Duties (`RCM-02`):** Change requests where `approver_id` equals `requester_id` are rejected deterministically with `403 SOD_VIOLATION`.
3. **Fail-Closed Decisioning (`RCM-03`):** `DMN-01` (Change Risk, `FIRST` hit policy, explicit input domains preventing `null` downgrade) defines explicit `<defaultOutputEntry>` fallback values (`CRITICAL / CAB_DUAL_APPROVAL / DMN-01 DEFAULT`), and `DMN-02` (Incident Severity, `PRIORITY` hit policy) defines explicit `<defaultOutputEntry>` fallback values (`SEV-1 / 15m_SECURITY_COMMANDER`), both evaluated directly from canonical XML.
4. **Anti-XXE XML Validation (`RCM-04`):** `tools/validate-models.mjs` rejects any XML file containing `<!DOCTYPE`, `<!ENTITY`, or `<!NOTATION` declarations before parsing, rejects symlinked model directories/files, and enforces a 1 MiB XML size cap.
5. **Rollback, Escalation & Workflow Hardening (`RCM-05`):** `CHG-01` and `INC-01` enforce interrupting error boundaries, OMG §13.3.1 compensation handlers on completed release activities, non-interrupting 30-minute SLA timers, and `INC-01` escalation via `<bpmn:import>` + None Start Event; `automation/n8n-change-governance.blueprint.yaml` ships with `active: false`, `disabled: true` on all outbound HTTP nodes, fail-closed stub code, `errorWorkflow` placeholder, and `REPLACE_ME_*` placeholders only — zero real credentials, tokens, or private endpoints.
6. **Pinned Supply Chain (`RCM-06`):** `.github/workflows/ci.yml` pins all GitHub Actions to immutable 40-character commit SHAs and runs with least-privilege `contents: read`.

## Reporting a Vulnerability

If you discover a security issue in any validator, script, or workflow template in this repository:

- Please open a **GitHub Security Advisory** (private vulnerability reporting) in `Victoriabri/enterprise-bpm-grc-studio` rather than filing a public issue with exploit details.
- Include reproduction steps, affected file path, and expected vs. actual behavior.
- Never submit real secrets, production tokens, or personal data in reports.

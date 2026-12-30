<!-- SPDX-License-Identifier: MIT -->
# DMN-02 Enterprise Incident Severity Routing (Derived Markdown Mirror)

> **Dual Standard Notice:** Derived deterministically from canonical OMG DMN 1.5 XML [`models/dmn/DMN-02-incident-severity-routing.dmn`](../../models/dmn/DMN-02-incident-severity-routing.dmn). Do not edit manually; regenerate via `node tools/render-dmn-md.mjs`.


## `Decision_IncidentSeverity` — Incident Severity and SLA Routing

- **Decision Table ID:** `Table_DMN_02_IncidentSeverity` · **Hit Policy:** `UNIQUE`

| Rule ID | In: Security or Data Exposure | In: Tier-1 Service Degradation (No Security Exposure) | In: Occurrences in 7 Days | Out: `severity` | Out: `response_sla` | Out: `pir_requirement` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `INC_R1` | `true` | `-` | `-` | `"SEV-1"` | `"15m_SECURITY_COMMANDER"` | `"MANDATORY_PIR_AND_RCM_UPDATE"` |
| `INC_R2` | `false` | `true` | `>= 0` | `"SEV-2"` | `"2h_ONCALL_SRE"` | `"MANDATORY_PIR_AND_TEST"` |
| `INC_R3` | `false` | `false` | `>= 3` | `"SEV-2"` | `"2h_ONCALL_SRE"` | `"MANDATORY_PIR_AND_TEST"` |
| `INC_R4` | `false` | `false` | `[0..3)` | `"SEV-3"` | `"1BD_QUEUE"` | `"LOG_AND_TREND"` |
| `DEFAULT (Fail-Closed)` | *(no match)* | *(no match)* | *(no match)* | `"SEV-1"` | `"15m_SECURITY_COMMANDER"` | `"MANDATORY_PIR_AND_RCM_UPDATE"` |

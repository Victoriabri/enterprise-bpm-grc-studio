<!-- SPDX-License-Identifier: MIT -->
# Incident Severity and SLA Routing (Derived Markdown Mirror)

> **Dual Standard Notice:** Derived deterministically from canonical OMG DMN 1.5 XML [`models/dmn/DMN-02-incident-severity-routing.dmn`](../../models/dmn/DMN-02-incident-severity-routing.dmn). Do not edit manually; regenerate via `node tools/render-dmn-md.mjs`.

- **Decision ID:** `Decision_IncidentSeverity`
- **Decision Table ID:** `Table_DMN_02_IncidentSeverity`
- **Hit Policy:** `UNIQUE`

| Rule ID | Input: `security_or_data_exposure` (`boolean`) | Input: `service_outage_tier1` (`boolean`) | Input: `recurrence_7d` (`number`) | Output: `severity` (`string`) | Output: `response_sla` (`string`) | Output: `pir_requirement` (`string`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `INC_R1` | `true` | `-` | `-` | `SEV-1` | `15m_SECURITY_COMMANDER` | `MANDATORY_PIR_AND_RCM_UPDATE` |
| `INC_R2` | `false` | `true` | `>= 0` | `SEV-2` | `2h_ONCALL_SRE` | `MANDATORY_PIR_AND_TEST` |
| `INC_R3` | `false` | `false` | `>= 3` | `SEV-2` | `2h_ONCALL_SRE` | `MANDATORY_PIR_AND_TEST` |
| `INC_R4` | `false` | `false` | `[0..3)` | `SEV-3` | `1BD_QUEUE` | `LOG_AND_TREND` |
| `DEFAULT (Fail-Closed)` | *(no rule matched)* | *(no rule matched)* | *(no rule matched)* | `"SEV-1"` | `"15m_SECURITY_COMMANDER"` | `"MANDATORY_PIR_AND_RCM_UPDATE"` |

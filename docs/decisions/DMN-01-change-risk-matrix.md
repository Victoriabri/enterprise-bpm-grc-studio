<!-- SPDX-License-Identifier: MIT -->
# Change Risk and Approval Gate (Derived Markdown Mirror)

> **Dual Standard Notice:** Derived deterministically from canonical OMG DMN 1.5 XML [`models/dmn/DMN-01-change-risk-matrix.dmn`](../../models/dmn/DMN-01-change-risk-matrix.dmn). Do not edit manually; regenerate via `node tools/render-dmn-md.mjs`.

- **Decision ID:** `Decision_ChangeRiskMatrix`
- **Decision Table ID:** `Table_DMN_01_ChangeRisk`
- **Hit Policy:** `UNIQUE`

| Rule ID | Input: `change_scope` (`string`) | Input: `touches_regulated_data` (`boolean`) | Input: `has_automated_rollback` (`boolean`) | Input: `service_tier` (`string`) | Output: `risk_level` (`string`) | Output: `approval_gate` (`string`) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CHG_R1` | `"iam_security_policy","database_schema"` | `true` | `-` | `-` | `CRITICAL` | `CAB_DUAL_APPROVAL` |
| `CHG_R2` | `"application_code","workflow_automation","standard_config","documentation"` | `true,false` | `false` | `"tier-1","tier-2","tier-3"` | `HIGH` | `CAB_REVIEW` |
| `CHG_R3` | `"iam_security_policy","database_schema"` | `false` | `true,false` | `"tier-1","tier-2","tier-3"` | `HIGH` | `CAB_REVIEW` |
| `CHG_R4` | `"application_code","workflow_automation","standard_config","documentation"` | `true` | `true` | `"tier-1","tier-2","tier-3"` | `HIGH` | `CAB_REVIEW` |
| `CHG_R5` | `"application_code","workflow_automation"` | `false` | `true` | `"tier-1"` | `HIGH` | `CAB_REVIEW` |
| `CHG_R6` | `"application_code","workflow_automation"` | `false` | `true` | `"tier-2","tier-3"` | `MEDIUM` | `PEER_AND_OWNER_APPROVAL` |
| `CHG_R7` | `"documentation","standard_config"` | `false` | `true` | `"tier-1"` | `MEDIUM` | `PEER_AND_OWNER_APPROVAL` |
| `CHG_R8` | `"documentation","standard_config"` | `false` | `true` | `"tier-2","tier-3"` | `LOW` | `AUTO_STANDARD` |
| `DEFAULT (Fail-Closed)` | *(no rule matched)* | *(no rule matched)* | *(no rule matched)* | *(no rule matched)* | `"CRITICAL"` | `"CAB_DUAL_APPROVAL"` |

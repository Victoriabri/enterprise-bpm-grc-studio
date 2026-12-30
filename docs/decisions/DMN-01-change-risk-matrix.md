<!-- SPDX-License-Identifier: MIT -->
# DMN-01 Enterprise Change Risk Governance (Level 3 DRD) (Derived Markdown Mirror)

> **Dual Standard Notice:** Derived deterministically from canonical OMG DMN 1.5 XML [`models/dmn/DMN-01-change-risk-matrix.dmn`](../../models/dmn/DMN-01-change-risk-matrix.dmn). Do not edit manually; regenerate via `node tools/render-dmn-md.mjs`.

- **Decision Service:** `` ()
- **Business Knowledge Models (BKM):** ``, `BKM_ComputeRiskIndex`

## `Decision_BlastRadius` — Blast Radius Score

- **Decision Table ID:** `Table_BlastRadius` · **Hit Policy:** `UNIQUE`

| Rule ID | In: Change Scope | In: Service Tier | Out: `blast_radius_score` |
| :--- | :--- | :--- | :--- |
| `BR_R1` | `"iam_security_policy","database_schema"` | `"tier-1","tier-2","tier-3"` | `4` |
| `BR_R2` | `"application_code","workflow_automation"` | `"tier-1"` | `3` |
| `BR_R3` | `"application_code","workflow_automation"` | `"tier-2","tier-3"` | `2` |
| `BR_R4` | `"standard_config","documentation"` | `"tier-1"` | `2` |
| `BR_R5` | `"standard_config","documentation"` | `"tier-2","tier-3"` | `1` |
| `DEFAULT (Fail-Closed)` | *(no match)* | *(no match)* | `4` |

## `Decision_RegulatoryExposure` — Regulatory Exposure Level

- **Decision Table ID:** `Table_RegExposure` · **Hit Policy:** `UNIQUE`

| Rule ID | In: Touches Regulated Data | In: Data Classification | Out: `reg_exposure_level` |
| :--- | :--- | :--- | :--- |
| `RE_R1` | `true` | `-` | `"REGULATED_SOX_PII"` |
| `RE_R2` | `false` | `"REGULATED_SOX_PII"` | `"REGULATED_SOX_PII"` |
| `RE_R3` | `false` | `"INTERNAL","CONFIDENTIAL"` | `"INTERNAL"` |
| `RE_R4` | `false` | `"PUBLIC"` | `"NONE"` |
| `DEFAULT (Fail-Closed)` | *(no match)* | *(no match)* | `"REGULATED_SOX_PII"` |

## `Decision_ReleaseWindowPolicy` — Release Window Policy (Full FEEL Context Expression)

- `utc_deploy_ts` = `if planned_deploy_ts = null then null else if planned_deploy_ts.time offset = null then planned_deploy_ts else planned_deploy_ts - planned_deploy_ts.time offset`
- `deploy_dow` = `if utc_deploy_ts = null then "UNKNOWN" else day of week(utc_deploy_ts)`
- `deploy_hour` = `if utc_deploy_ts = null then -1 else time(utc_deploy_ts).hour`
- `in_freeze_window` = `if planned_deploy_ts = null then true else (deploy_dow = "Saturday" or deploy_dow = "Sunday" or (deploy_dow = "Friday" and deploy_hour >= 16) or deploy_hour < 8 or deploy_hour >= 19)`
- `window_penalty` = `if in_freeze_window then 25 else 0`

## `Decision_ChangeRiskMatrix` — Change Risk and Approval Gate

- **Decision Table ID:** `Table_DMN_01_ChangeRisk` · **Hit Policy:** `UNIQUE`

| Rule ID | In: Blast Radius Score | In: Regulatory Exposure | In: Automated Rollback Verified | In: Composite Risk Index (BKM) | Out: `risk_level` | Out: `approval_gate` | Out: `min_approvers` | Out: `cab_sla_duration` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CHG_R1` | `[1..4]` | `"NONE","INTERNAL","REGULATED_SOX_PII"` | `-` | `>= 75` | `"CRITICAL"` | `"CAB_DUAL_APPROVAL"` | `2` | `"PT23H30M"` |
| `CHG_R2` | `4` | `"REGULATED_SOX_PII"` | `-` | `[0..75)` | `"CRITICAL"` | `"CAB_DUAL_APPROVAL"` | `2` | `"PT23H30M"` |
| `CHG_R3` | `4` | `"NONE","INTERNAL"` | `true,false` | `[0..75)` | `"HIGH"` | `"CAB_REVIEW"` | `1` | `"PT23H30M"` |
| `CHG_R4` | `[1..3]` | `"REGULATED_SOX_PII"` | `true,false` | `[0..75)` | `"HIGH"` | `"CAB_REVIEW"` | `1` | `"PT23H30M"` |
| `CHG_R5` | `[1..3]` | `"NONE","INTERNAL"` | `false` | `[0..75)` | `"HIGH"` | `"CAB_REVIEW"` | `1` | `"PT23H30M"` |
| `CHG_R6` | `3` | `"NONE","INTERNAL"` | `true` | `[0..75)` | `"HIGH"` | `"CAB_REVIEW"` | `1` | `"PT23H30M"` |
| `CHG_R7` | `2` | `"NONE","INTERNAL"` | `true` | `[0..75)` | `"MEDIUM"` | `"PEER_AND_OWNER_APPROVAL"` | `1` | `"PT23H30M"` |
| `CHG_R8` | `1` | `"NONE","INTERNAL"` | `true` | `[0..35)` | `"LOW"` | `"AUTO_STANDARD"` | `0` | `"PT0M"` |
| `CHG_R9` | `1` | `"NONE","INTERNAL"` | `true` | `[35..75)` | `"MEDIUM"` | `"PEER_AND_OWNER_APPROVAL"` | `1` | `"PT23H30M"` |
| `DEFAULT (Fail-Closed)` | *(no match)* | *(no match)* | *(no match)* | *(no match)* | `"CRITICAL"` | `"CAB_DUAL_APPROVAL"` | `2` | `"PT23H30M"` |

## `Decision_RequiredEvidenceArtifacts` — Required Evidence Artifacts

- **Decision Table ID:** `Table_RequiredEvidence` · **Hit Policy:** `COLLECT`

| Rule ID | In: Risk Level | In: Regulatory Exposure | In: Automated Rollback Verified | In: In Freeze Window |
| :--- | :--- | :--- | :--- | :--- |
| `EV_R1` | `-` | `-` | `-` | `-` | `"SAST_AND_CI_RECEIPT"` |
| `EV_R2` | `-` | `-` | `true` | `-` | `"ROLLBACK_DRY_RUN_LOG"` |
| `EV_R3` | `-` | `-` | `false` | `-` | `"MANUAL_BACKOUT_RUNBOOK"` |
| `EV_R4` | `-` | `"REGULATED_SOX_PII"` | `-` | `-` | `"DPO_COMPLIANCE_SIGNOFF"` |
| `EV_R5` | `"HIGH","CRITICAL"` | `-` | `-` | `-` | `"SIGNED_CAB_MINUTES"` |
| `EV_R6` | `-` | `-` | `-` | `true` | `"FREEZE_WINDOW_WAIVER"` |

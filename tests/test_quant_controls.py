# SPDX-License-Identifier: MIT
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "quant"))

from conformance_miner import evaluate_trace_controls  # noqa: E402
from des_simulator import CAB_SLA_H, simulate_replication  # noqa: E402


class TestQuantControlsAndReneging(unittest.TestCase):
    def test_rework_after_rejection_without_reapproval_fails(self) -> None:
        tr = {
            "activities": ("RFC_Submitted", "DMN_Evaluated", "Approval_Granted", "CAB_Rejected", "Release_Deployed"),
            "actors": ["eng-1", "kie", "cab-1", "cab-2", "cicd"],
        }
        sod_ok, app_ok, _, req, reasons = evaluate_trace_controls(tr)
        self.assertEqual(req, "eng-1")
        self.assertTrue(sod_ok)
        self.assertFalse(app_ok)
        self.assertIn("APPROVAL_BYPASS", reasons)

    def test_rework_after_rejection_with_fresh_approval_passes(self) -> None:
        tr = {
            "activities": ("RFC_Submitted", "DMN_Evaluated", "CAB_Rejected", "Approval_Granted", "Release_Deployed"),
            "actors": ["eng-1", "kie", "cab-1", "cab-2", "cicd"],
        }
        sod_ok, app_ok, approver, _, reasons = evaluate_trace_controls(tr)
        self.assertTrue(sod_ok)
        self.assertTrue(app_ok)
        self.assertEqual(approver, "cab-2")
        self.assertEqual(reasons, [])

    def test_multi_approval_second_approver_self_or_duplicate_fails(self) -> None:
        tr_self = {
            "activities": ("RFC_Submitted", "DMN_Evaluated", "Approval_Granted", "Approval_Granted", "Release_Deployed"),
            "actors": ["eng-1", "kie", "cab-1", "eng-1", "cicd"],
        }
        sod_ok, _, _, _, reasons = evaluate_trace_controls(tr_self)
        self.assertFalse(sod_ok)
        self.assertIn("SOD_SELF_APPROVAL", reasons)

        tr_dup = {
            "activities": ("RFC_Submitted", "DMN_Evaluated", "Approval_Granted", "Approval_Granted", "Release_Deployed"),
            "actors": ["eng-1", "kie", "cab-1", "cab-1", "cicd"],
        }
        sod_ok2, _, _, _, reasons2 = evaluate_trace_controls(tr_dup)
        self.assertFalse(sod_ok2)
        self.assertIn("DUPLICATE_APPROVER", reasons2)

    def test_second_deploy_without_fresh_approval_fails(self) -> None:
        tr = {
            "activities": ("RFC_Submitted", "DMN_Evaluated", "Approval_Granted", "Release_Deployed", "Release_Deployed"),
            "actors": ["eng-1", "kie", "cab-1", "cicd", "cicd"],
        }
        _, app_ok, _, _, reasons = evaluate_trace_controls(tr)
        self.assertFalse(app_ok)
        self.assertIn("APPROVAL_BYPASS", reasons)

    def test_cab_queue_reneging_at_pt23h30m(self) -> None:
        # 2 jobs arrive at t=0; first occupies c=1 server for 25h (truncated at 23.5h), second reneges at 23.5h
        arrivals = [
            {
                "idx": 1, "change_id": "CHG-2026-0001", "arrival_h": 0.0, "is_standard": False,
                "svc_cab_h": 25.0, "svc_deploy_h": 0.5, "cab_reject": False,
                "clarification_hold": False, "deploy_fail": False, "requester": "eng-1", "approver": "cab-1",
            },
            {
                "idx": 2, "change_id": "CHG-2026-0002", "arrival_h": 0.0, "is_standard": False,
                "svc_cab_h": 1.0, "svc_deploy_h": 0.5, "cab_reject": False,
                "clarification_hold": False, "deploy_fail": False, "requester": "eng-2", "approver": "cab-1",
            },
        ]
        res = simulate_replication(arrivals, c_cab=1, warmup_h=0.0, horizon_h=48.0, automate_standard=False, collect_log=True)
        self.assertGreater(res["queue_renege_rate"], 0.0)
        for _, t_arr, _, t_cab_end, t_end, variant, deployed in res["events_log"]:
            self.assertEqual(variant, "SLA_TIMEOUT")
            self.assertFalse(deployed)
            self.assertAlmostEqual(t_cab_end - t_arr, CAB_SLA_H, places=6)
            self.assertAlmostEqual(t_end - t_arr, CAB_SLA_H, places=6)


if __name__ == "__main__":
    unittest.main()

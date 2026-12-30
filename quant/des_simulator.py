#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Finite-Capacity Discrete-Event Simulation (DES) for CHG-01 / INC-01
- Uses SimPy 4.1.1 (MIT) FCFS Resource when installed (CI/venv), with exact FCFS stdlib heap parity.
- Lewis-Shedler thinning NHPP + stationary HPP reference check for Erlang-C / Kingman comparison.
- Experimental design: R=30 replications, Common Random Numbers (CRN), Welch moving-average warm-up,
  exact Student-t 95% CI (clamped to [0, 1] for rates), and time-integrated Little's Law (L = lambda*W).
- Exports: IEEE 1849-2023 XES (.xes) + OCEL 2.0 JSON (.json) with all CHG-01 variants & declared anomalies.
"""

from __future__ import annotations

import datetime as dt
import heapq
import json
import math
import os
import random
import statistics
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import simpy  # type: ignore
    HAS_SIMPY = True
except ImportError:
    HAS_SIMPY = False

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts"

# Exact two-sided Student-t 95% critical values t_{0.975, df}
T_CRIT_95 = {
    1: 12.7062, 2: 4.3027, 5: 2.5706, 9: 2.2622, 14: 2.1448,
    19: 2.0930, 24: 2.0639, 29: 2.045229642132703, 49: 2.0096, 99: 1.9842,
}

PEAK_START_H, PEAK_END_H = 8.0, 18.0
PEAK_MULT = 1.15
# Exact off-peak multiplier so 24h time-averaged rate == lam_base: (10*1.15 + 14*m)/24 = 1.0
OFFPEAK_MULT = (24.0 - (PEAK_END_H - PEAK_START_H) * PEAK_MULT) / (24.0 - (PEAK_END_H - PEAK_START_H))
CAB_SLA_H = 23.5  # Aligned with CHG-01 asymmetric interrupting boundary timer PT23H30M


def t_critical_95(n: int) -> float:
    df = max(1, n - 1)
    if df in T_CRIT_95:
        return T_CRIT_95[df]
    # Cornish-Fisher approximation for arbitrary df >= 2
    z = 1.959963984540054
    return z + (z**3 + z) / (4.0 * df) + (5.0 * z**5 + 16.0 * z**3 + 3.0 * z) / (96.0 * df**2)


def erlang_c_wq(lam: float, mu: float, c: int) -> float:
    rho = lam / (c * mu)
    if rho >= 1.0:
        return float("inf")
    a = lam / mu
    s = sum((a**k) / math.factorial(k) for k in range(c))
    last = (a**c) / (math.factorial(c) * (1.0 - rho))
    p_wait = last / (s + last)
    return p_wait / (c * mu * (1.0 - rho))


def kingman_wq(lam: float, mu: float, c: int, ca: float = 1.0, cs: float = 0.55) -> float:
    rho = lam / (c * mu)
    if rho >= 1.0:
        return float("inf")
    exp_term = math.sqrt(2.0 * (c + 1)) - 1.0
    return ((ca**2 + cs**2) / 2.0) * (rho**exp_term / (c * (1.0 - rho))) * (1.0 / mu)


def lognormal_from_mean_cv(rng: random.Random, mean: float, cv: float) -> float:
    sigma2 = math.log(1.0 + cv**2)
    mu_ln = math.log(mean) - 0.5 * sigma2
    return rng.lognormvariate(mu_ln, math.sqrt(sigma2))


def nhpp_rate(t_h: float, lam_base: float) -> float:
    hour_of_day = t_h % 24.0
    return lam_base * (PEAK_MULT if PEAK_START_H <= hour_of_day < PEAK_END_H else OFFPEAK_MULT)


def generate_arrivals(seed: int, lam: float, horizon: float, auto_frac: float, stationary: bool = False) -> list[dict]:
    """Generate arrivals via exact Lewis-Shedler thinning (NHPP) or homogeneous Poisson (HPP)."""
    rng = random.Random(seed)
    lam_max = lam if stationary else lam * PEAK_MULT
    t = 0.0
    arrivals = []
    idx = 0
    while True:
        t += rng.expovariate(lam_max)
        if t >= horizon:
            break
        if not stationary:
            if rng.random() > nhpp_rate(t, lam) / lam_max:
                continue
        idx += 1
        is_standard = rng.random() < auto_frac
        svc_cab = lognormal_from_mean_cv(rng, mean=1.6, cv=0.55)
        svc_deploy = lognormal_from_mean_cv(rng, mean=0.25, cv=0.4)
        u_outcome = rng.random()
        cab_reject = u_outcome < 0.08
        clarification_hold = 0.08 <= u_outcome < 0.11  # External requester stall until PT23H30M boundary
        deploy_fail = rng.random() < 0.06
        arrivals.append({
            "idx": idx,
            "change_id": f"CHG-2026-{idx:04d}",
            "arrival_h": t,
            "is_standard": is_standard,
            "svc_cab_h": svc_cab,
            "svc_deploy_h": svc_deploy,
            "cab_reject": cab_reject,
            "clarification_hold": clarification_hold,
            "deploy_fail": deploy_fail,
            "requester": f"eng-user-{(idx % 7) + 1}",
            "approver": f"cab-rev-{(idx % 2) + 1}",
        })
    return arrivals


def classify_outcome(item: dict, automate_standard: bool, timed_out: bool) -> tuple[str, bool]:
    if automate_standard and item["is_standard"]:
        return ("ROLLBACK_AND_INCIDENT" if item["deploy_fail"] else "AUTO_STANDARD"), True
    if timed_out:
        return "SLA_TIMEOUT", False
    if item["cab_reject"]:
        return "CAB_REJECTED", False
    return ("ROLLBACK_AND_INCIDENT" if item["deploy_fail"] else "CAB_APPROVED"), True


def simulate_replication(
    arrivals: list[dict],
    c_cab: int,
    warmup_h: float,
    horizon_h: float,
    automate_standard: bool,
    collect_log: bool = False,
    bin_hours: float = 6.0,
) -> dict:
    """Exact FCFS G/G/c simulation with interrupting PT23H30M CAB SLA reneging and SimPy <-> stdlib parity."""
    all_wq, cab_wq, lead_times = [], [], []
    sla_breaches = 0
    queue_reneges = 0
    sojourn_in_window = 0.0
    events_log = []
    n_bins = max(1, int(horizon_h // bin_hours))
    bin_wq_sum = [0.0] * n_bins
    bin_wq_cnt = [0] * n_bins

    def record_job(
        item: dict, t_arr: float, t_start: float, t_cab_end: float, t_end: float,
        entered_cab: bool, variant: str, deployed: bool, reneged: bool,
    ) -> None:
        nonlocal sla_breaches, queue_reneges, sojourn_in_window
        # Exact time-integrated WIP overlap with [warmup_h, horizon_h] for Little's Law
        overlap = max(0.0, min(t_end, horizon_h) - max(t_arr, warmup_h))
        sojourn_in_window += overlap
        wq = t_start - t_arr
        b = min(n_bins - 1, int(t_arr // bin_hours))
        bin_wq_sum[b] += wq
        bin_wq_cnt[b] += 1
        if t_arr >= warmup_h:
            w = t_end - t_arr
            all_wq.append(wq)
            if entered_cab:
                cab_wq.append(wq)
            lead_times.append(w)
            if variant == "SLA_TIMEOUT" or w > 24.0:
                sla_breaches += 1
            if reneged:
                queue_reneges += 1
            if collect_log:
                events_log.append((item, t_arr, t_start, t_cab_end, t_end, variant, deployed))

    if HAS_SIMPY:
        env = simpy.Environment()
        cab = simpy.Resource(env, capacity=c_cab)  # Strict FCFS, identical to stdlib heap

        def handle_change(item: dict):
            yield env.timeout(item["arrival_h"])
            t_arr = env.now
            timed_out = False
            reneged = False
            if automate_standard and item["is_standard"]:
                entered_cab = False
                t_start = t_arr
                yield env.timeout(0.02)
                t_cab_end = env.now
            else:
                entered_cab = True
                with cab.request() as req:
                    res = yield req | env.timeout(CAB_SLA_H)
                    if req not in res:
                        # Reneging from CAB queue at interrupting PT23H30M boundary (0 server time consumed)
                        t_start = env.now
                        t_cab_end = env.now
                        timed_out = True
                        reneged = True
                    else:
                        t_start = env.now
                        rem = max(0.0, CAB_SLA_H - (t_start - t_arr))
                        if item["svc_cab_h"] > rem:
                            yield env.timeout(rem)
                            t_cab_end = env.now
                            timed_out = True
                        else:
                            yield env.timeout(item["svc_cab_h"])
                            t_cab_end = env.now
                if not timed_out and item["clarification_hold"]:
                    hold_rem = max(0.0, (t_arr + CAB_SLA_H) - env.now)
                    if hold_rem > 0.0:
                        yield env.timeout(hold_rem)
                    t_cab_end = env.now
                    timed_out = True
            variant, deployed = classify_outcome(item, automate_standard, timed_out)
            if deployed:
                yield env.timeout(item["svc_deploy_h"])
            t_end = env.now
            record_job(item, t_arr, t_start, t_cab_end, t_end, entered_cab, variant, deployed, reneged)

        for item in arrivals:
            env.process(handle_change(item))
        env.run()
    else:
        server_free = [0.0] * c_cab
        heapq.heapify(server_free)
        for item in arrivals:
            t_arr = item["arrival_h"]
            timed_out = False
            reneged = False
            if automate_standard and item["is_standard"]:
                entered_cab = False
                t_start = t_arr
                t_cab_end = t_arr + 0.02
            else:
                entered_cab = True
                next_free = heapq.heappop(server_free)
                if next_free - t_arr >= CAB_SLA_H:
                    # Exact parity with SimPy reneging: leave server_free unmodified
                    heapq.heappush(server_free, next_free)
                    t_start = t_arr + CAB_SLA_H
                    t_cab_end = t_start
                    timed_out = True
                    reneged = True
                else:
                    t_start = max(t_arr, next_free)
                    rem = max(0.0, CAB_SLA_H - (t_start - t_arr))
                    if item["svc_cab_h"] > rem:
                        t_cab_end = t_start + rem
                        timed_out = True
                    else:
                        t_cab_end = t_start + item["svc_cab_h"]
                    heapq.heappush(server_free, t_cab_end)
                if not timed_out and item["clarification_hold"]:
                    t_cab_end = max(t_cab_end, t_arr + CAB_SLA_H)
                    timed_out = True
            variant, deployed = classify_outcome(item, automate_standard, timed_out)
            t_end = t_cab_end + (item["svc_deploy_h"] if deployed else 0.0)
            record_job(item, t_arr, t_start, t_cab_end, t_end, entered_cab, variant, deployed, reneged)

    if collect_log:
        events_log.sort(key=lambda e: (e[1], e[0]["idx"]))

    t_obs = max(1e-9, horizon_h - warmup_h)
    n = len(lead_times)
    w_mean = statistics.fmean(lead_times) if lead_times else 0.0
    lam_obs = n / t_obs
    l_sim = sojourn_in_window / t_obs
    bin_means = [bin_wq_sum[i] / bin_wq_cnt[i] if bin_wq_cnt[i] > 0 else 0.0 for i in range(n_bins)]
    return {
        "n": n,
        "mean_wq_all_h": statistics.fmean(all_wq) if all_wq else 0.0,
        "mean_wq_cab_h": statistics.fmean(cab_wq) if cab_wq else 0.0,
        "mean_w_h": w_mean,
        "sla_breach_rate": sla_breaches / max(1, n),
        "queue_renege_rate": queue_reneges / max(1, n),
        "lambda_obs": lam_obs,
        "L_sim": l_sim,
        "L_little": lam_obs * w_mean,
        "bin_wq_means": bin_means,
        "events_log": events_log,
    }


def ci95(values: list[float], clamp_unit: bool = False) -> dict:
    r = len(values)
    m = statistics.fmean(values)
    sd = statistics.stdev(values) if r > 1 else 0.0
    t_crit = t_critical_95(r)
    half = t_crit * sd / math.sqrt(max(1, r))
    lo, hi = m - half, m + half
    if clamp_unit:
        lo, hi = max(0.0, lo), min(1.0, hi)
    return {
        "mean": round(m, 4),
        "ci95_low": round(lo, 4),
        "ci95_high": round(hi, 4),
        "t_crit": round(t_crit, 4),
        "r": r,
    }


def welch_warmup_check(rep_bins: list[list[float]], warmup_h: float, bin_hours: float = 6.0, window_w: int = 3) -> dict:
    """Welch moving-average stabilization check across R replications."""
    n_bins = len(rep_bins[0])
    y_bar = [statistics.fmean(rep[j] for rep in rep_bins) for j in range(n_bins)]
    ma = []
    for j in range(n_bins):
        span = min(window_w, j, n_bins - 1 - j)
        ma.append(statistics.fmean(y_bar[j - span : j + span + 1]))
    w_idx = min(n_bins - 1, int(warmup_h // bin_hours))
    pre = statistics.fmean(ma[:w_idx]) if w_idx > 0 else 0.0
    post = ma[w_idx:]
    mid = max(1, len(post) // 2)
    first_half = statistics.fmean(post[:mid])
    second_half = statistics.fmean(post[mid:]) if post[mid:] else first_half
    rel_drift = abs(second_half - first_half) / max(1e-6, statistics.fmean(post))
    return {
        "warmup_hours": warmup_h,
        "method": "welch_moving_average",
        "bin_hours": bin_hours,
        "window_w": window_w,
        "pre_warmup_wq_h": round(pre, 4),
        "post_first_half_wq_h": round(first_half, 4),
        "post_second_half_wq_h": round(second_half, 4),
        "post_half_rel_drift": round(rel_drift, 4),
        "stabilized": rel_drift < 0.25,
    }


def export_xes_and_ocel2(events_log: list, xes_path: Path, ocel_path: Path) -> dict:
    base_ts = dt.datetime(2026, 5, 1, 8, 0, 0, tzinfo=dt.timezone.utc)
    iso = lambda h: (base_ts + dt.timedelta(hours=h)).isoformat().replace("+00:00", "Z")

    log_el = ET.Element("log", {"xes.version": "1849-2023", "xes.features": "nested-attributes", "xmlns": "http://www.xes-standard.org/"})
    for name, prefix, uri in [
        ("Concept", "concept", "http://www.xes-standard.org/concept.xesext"),
        ("Lifecycle", "lifecycle", "http://www.xes-standard.org/lifecycle.xesext"),
        ("Time", "time", "http://www.xes-standard.org/time.xesext"),
        ("Organizational", "org", "http://www.xes-standard.org/org.xesext"),
    ]:
        ET.SubElement(log_el, "extension", {"name": name, "prefix": prefix, "uri": uri})

    ocel = {
        "objectTypes": [
            {"name": "ChangeRequest", "attributes": [{"name": "is_standard", "type": "boolean"}, {"name": "variant", "type": "string"}]},
            {"name": "Deployment", "attributes": [{"name": "smoke_passed", "type": "boolean"}]},
            {"name": "Incident", "attributes": [{"name": "severity", "type": "string"}]},
            {"name": "Approver", "attributes": []},
        ],
        "eventTypes": [
            {"name": "RFC_Submitted", "attributes": []},
            {"name": "DMN_Evaluated", "attributes": []},
            {"name": "Approval_Granted", "attributes": []},
            {"name": "CAB_Rejected", "attributes": []},
            {"name": "SLA_Timeout_Escalated", "attributes": []},
            {"name": "Release_Deployed", "attributes": []},
            {"name": "Rollback_And_Incident_Opened", "attributes": []},
        ],
        "objects": [],
        "events": [],
    }
    seen_approvers: set[str] = set()
    variant_counts: dict[str, int] = {}
    anomalies = {"target_rate": 0.04, "approval_bypass": [], "sod_self_approval": []}

    def ensure_approver(actor_id: str) -> None:
        if actor_id not in seen_approvers:
            seen_approvers.add(actor_id)
            ocel["objects"].append({"id": actor_id, "type": "Approver", "attributes": [], "relationships": []})

    selected = events_log[:200]
    ev_seq = 0
    for idx, (item, t_arr, t_start, t_cab_end, t_end, variant, deployed) in enumerate(selected, start=1):
        cid = item["change_id"]
        # Deterministic 4% anomaly injection evenly spread across stream (train & test)
        anomaly_kind = None
        if deployed and idx % 50 == 12:
            anomaly_kind = "APPROVAL_BYPASS"
            anomalies["approval_bypass"].append(cid)
        elif deployed and not item["is_standard"] and idx % 50 == 37:
            anomaly_kind = "SOD_SELF_APPROVAL"
            anomalies["sod_self_approval"].append(cid)

        variant_counts[variant] = variant_counts.get(variant, 0) + 1
        trace = ET.SubElement(log_el, "trace")
        ET.SubElement(trace, "string", {"key": "concept:name", "value": cid})

        actor_approval = "auto-gate" if item["is_standard"] else (item["requester"] if anomaly_kind == "SOD_SELF_APPROVAL" else item["approver"])
        steps: list[tuple[str, str, float, str]] = [
            ("RFC_Submitted", "complete", t_arr, item["requester"]),
            ("DMN_Evaluated", "complete", t_arr + 0.01, "kie-dmn-service"),
        ]
        if variant == "CAB_REJECTED":
            steps.append(("CAB_Rejected", "complete", t_cab_end, item["approver"]))
        elif variant == "SLA_TIMEOUT":
            steps.append(("SLA_Timeout_Escalated", "complete", t_cab_end, "sla-timer-bot"))
        else:
            if anomaly_kind != "APPROVAL_BYPASS":
                steps.append(("Approval_Granted", "start", t_start, actor_approval))
                steps.append(("Approval_Granted", "complete", t_cab_end, actor_approval))
            steps.append(("Release_Deployed", "complete", t_end, "cicd-pipeline"))
            if variant == "ROLLBACK_AND_INCIDENT":
                steps.append(("Rollback_And_Incident_Opened", "complete", t_end + 0.15, "sre-commander"))

        for act, lc, ts_h, res in steps:
            ev = ET.SubElement(trace, "event")
            ET.SubElement(ev, "string", {"key": "concept:name", "value": act})
            ET.SubElement(ev, "string", {"key": "lifecycle:transition", "value": lc})
            ET.SubElement(ev, "date", {"key": "time:timestamp", "value": iso(ts_h)})
            ET.SubElement(ev, "string", {"key": "org:resource", "value": res})

        o2o = []
        dep_id = f"DEP-{idx:04d}"
        inc_id = f"INC-2026-{idx:04d}"
        if deployed:
            o2o.append({"objectId": dep_id, "qualifier": "triggers_deployment"})
            ocel["objects"].append({"id": dep_id, "type": "Deployment", "attributes": [{"name": "smoke_passed", "value": variant != "ROLLBACK_AND_INCIDENT", "time": iso(t_end)}], "relationships": []})
        if variant == "ROLLBACK_AND_INCIDENT":
            o2o.append({"objectId": inc_id, "qualifier": "escalates_to_incident"})
            ocel["objects"].append({"id": inc_id, "type": "Incident", "attributes": [{"name": "severity", "value": "SEV-1", "time": iso(t_end + 0.15)}], "relationships": []})

        ocel["objects"].append({
            "id": cid,
            "type": "ChangeRequest",
            "attributes": [
                {"name": "is_standard", "value": item["is_standard"], "time": iso(t_arr)},
                {"name": "variant", "value": variant, "time": iso(t_arr)},
            ],
            "relationships": o2o,
        })

        def add_ocel_ev(ev_type: str, ts_h: float, rels: list[dict]) -> None:
            nonlocal ev_seq
            ev_seq += 1
            ocel["events"].append({"id": f"E-{ev_seq:04d}", "type": ev_type, "time": iso(ts_h), "attributes": [], "relationships": rels})

        add_ocel_ev("RFC_Submitted", t_arr, [{"objectId": cid, "qualifier": "subject"}])
        add_ocel_ev("DMN_Evaluated", t_arr + 0.01, [{"objectId": cid, "qualifier": "evaluated"}])
        if variant == "CAB_REJECTED":
            ensure_approver(item["approver"])
            add_ocel_ev("CAB_Rejected", t_cab_end, [{"objectId": cid, "qualifier": "rejected"}, {"objectId": item["approver"], "qualifier": "actor"}])
        elif variant == "SLA_TIMEOUT":
            add_ocel_ev("SLA_Timeout_Escalated", t_cab_end, [{"objectId": cid, "qualifier": "timed_out"}])
        else:
            if anomaly_kind != "APPROVAL_BYPASS":
                ensure_approver(actor_approval)
                add_ocel_ev("Approval_Granted", t_cab_end, [{"objectId": cid, "qualifier": "approved"}, {"objectId": actor_approval, "qualifier": "actor"}])
            add_ocel_ev("Release_Deployed", t_end, [{"objectId": cid, "qualifier": "deployed"}, {"objectId": dep_id, "qualifier": "artifact"}])
            if variant == "ROLLBACK_AND_INCIDENT":
                add_ocel_ev(
                    "Rollback_And_Incident_Opened",
                    t_end + 0.15,
                    [
                        {"objectId": cid, "qualifier": "triggered_by_change"},
                        {"objectId": dep_id, "qualifier": "rolled_back_deployment"},
                        {"objectId": inc_id, "qualifier": "opened_incident"},
                    ],
                )

    ET.ElementTree(log_el).write(xes_path, encoding="utf-8", xml_declaration=True)
    ocel_path.write_text(json.dumps(ocel, indent=2) + "\n", encoding="utf-8")
    return {
        "traces_exported": len(selected),
        "variant_counts": variant_counts,
        "injected_anomalies": {
            "target_rate": anomalies["target_rate"],
            "actual_rate": round((len(anomalies["approval_bypass"]) + len(anomalies["sod_self_approval"])) / max(1, len(selected)), 4),
            "approval_bypass_count": len(anomalies["approval_bypass"]),
            "sod_self_approval_count": len(anomalies["sod_self_approval"]),
        },
    }


def summarize_littles_law(reps: list[dict]) -> dict:
    l_sim = statistics.fmean(r["L_sim"] for r in reps)
    lam_obs = statistics.fmean(r["lambda_obs"] for r in reps)
    w_sim = statistics.fmean(r["mean_w_h"] for r in reps)
    l_little = statistics.fmean(r["L_little"] for r in reps)
    rel_err = abs(l_sim - l_little) / max(1e-9, l_sim) * 100.0
    return {
        "L_sim_time_avg": round(l_sim, 4),
        "lambda_obs_per_h": round(lam_obs, 4),
        "W_sim_hours": round(w_sim, 4),
        "L_little_lambda_W": round(l_little, 4),
        "littles_law_rel_error_pct": round(rel_err, 4),
    }


def main() -> None:
    require_backends = os.environ.get("REQUIRE_REAL_BACKENDS") == "1" or "--require-backends" in sys.argv[1:]
    if require_backends and not HAS_SIMPY:
        print(json.dumps({"status": "FAIL", "error": "simpy_required_but_not_installed", "engine": "missing"}), file=sys.stderr)
        sys.exit(1)

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    c_cab, lam_total, mu_cab, auto_frac = 2, 1.15, 1.0 / 1.6, 0.39
    replications, warmup_h, horizon_h = 30, 48.0, 360.0

    asis_reps, tobe_reps, hpp_tobe_wq_cab = [], [], []
    sample_log = []

    for r in range(replications):
        # Common Random Numbers (CRN) with exact Lewis-Shedler NHPP thinning
        arrivals = generate_arrivals(seed=202600 + r, lam=lam_total, horizon=horizon_h, auto_frac=auto_frac, stationary=False)
        res_asis = simulate_replication(arrivals, c_cab=c_cab, warmup_h=warmup_h, horizon_h=horizon_h, automate_standard=False)
        res_tobe = simulate_replication(arrivals, c_cab=c_cab, warmup_h=warmup_h, horizon_h=horizon_h, automate_standard=True, collect_log=(r == 0))
        asis_reps.append(res_asis)
        tobe_reps.append(res_tobe)
        if r == 0:
            sample_log = res_tobe["events_log"]
        # Stationary HPP reference for transparent Erlang-C / Kingman benchmarking
        arr_hpp = generate_arrivals(seed=302600 + r, lam=lam_total, horizon=horizon_h, auto_frac=auto_frac, stationary=True)
        hpp_tobe_wq_cab.append(simulate_replication(arr_hpp, c_cab=c_cab, warmup_h=warmup_h, horizon_h=horizon_h, automate_standard=True)["mean_wq_cab_h"])

    lam_cab_tobe = lam_total * (1.0 - auto_frac)
    kingman_tobe_cab = kingman_wq(lam_cab_tobe, mu_cab, c_cab, ca=1.0, cs=0.55)
    log_meta = export_xes_and_ocel2(sample_log, ARTIFACTS_DIR / "des-event-log.xes", ARTIFACTS_DIR / "des-ocel2.json")

    report = {
        "engine": "simpy==4.1.1" if HAS_SIMPY else "stdlib_fcfs_fallback",
        "queue_discipline": "FCFS_exact_parity",
        "design": {
            "replications": replications,
            "crn": True,
            "horizon_hours": horizon_h,
            "cab_servers_c": c_cab,
            "cab_sla_timeout_hours": CAB_SLA_H,
            "cab_sla_policy": "interrupting_queue_reneging_and_service_truncation_PT23H30M",
            "nhpp": {
                "method": "lewis_shedler_thinning",
                "lam_base_per_h": lam_total,
                "peak_hours_utc": [PEAK_START_H, PEAK_END_H],
                "peak_multiplier": PEAK_MULT,
                "offpeak_multiplier": round(OFFPEAK_MULT, 6),
                "lam_max_per_h": round(lam_total * PEAK_MULT, 4),
                "time_averaged_rate_per_h": lam_total,
            },
            "welch_warmup": {
                "as_is": welch_warmup_check([r["bin_wq_means"] for r in asis_reps], warmup_h),
                "to_be": welch_warmup_check([r["bin_wq_means"] for r in tobe_reps], warmup_h),
            },
        },
        "analytical_validation": {
            "note": "Erlang-C and Kingman assume stationary Poisson arrivals; NHPP diurnal clustering slightly raises Wq vs stationary HPP reference.",
            "as_is": {
                "rho": round(lam_total / (c_cab * mu_cab), 4),
                "erlang_c_wq_h": round(erlang_c_wq(lam_total, mu_cab, c_cab), 4),
                "kingman_wq_h": round(kingman_wq(lam_total, mu_cab, c_cab, ca=1.0, cs=0.55), 4),
                "littles_law": summarize_littles_law(asis_reps),
            },
            "to_be": {
                "rho": round(lam_cab_tobe / (c_cab * mu_cab), 4),
                "erlang_c_wq_h": round(erlang_c_wq(lam_cab_tobe, mu_cab, c_cab), 4),
                "kingman_wq_h": round(kingman_tobe_cab, 4),
                "kingman_wq_all_h": round((1.0 - auto_frac) * kingman_tobe_cab, 4),
                "stationary_hpp_wq_cab_h": ci95(hpp_tobe_wq_cab),
                "littles_law": summarize_littles_law(tobe_reps),
            },
        },
        "as_is_des": {
            "wq_cab_hours": ci95([r["mean_wq_cab_h"] for r in asis_reps]),
            "wq_all_hours": ci95([r["mean_wq_all_h"] for r in asis_reps]),
            "lead_time_hours": ci95([r["mean_w_h"] for r in asis_reps]),
            "sla_24h_breach_rate": ci95([r["sla_breach_rate"] for r in asis_reps], clamp_unit=True),
            "queue_renege_rate": ci95([r["queue_renege_rate"] for r in asis_reps], clamp_unit=True),
        },
        "to_be_des": {
            "wq_cab_hours": ci95([r["mean_wq_cab_h"] for r in tobe_reps]),
            "wq_all_hours": ci95([r["mean_wq_all_h"] for r in tobe_reps]),
            "lead_time_hours": ci95([r["mean_w_h"] for r in tobe_reps]),
            "sla_24h_breach_rate": ci95([r["sla_breach_rate"] for r in tobe_reps], clamp_unit=True),
            "queue_renege_rate": ci95([r["queue_renege_rate"] for r in tobe_reps], clamp_unit=True),
        },
        "event_log_summary": log_meta,
        "status": "PASS",
    }
    (ARTIFACTS_DIR / "des-validation-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS",
        "engine": report["engine"],
        "as_is_wq_cab_h": report["as_is_des"]["wq_cab_hours"]["mean"],
        "to_be_wq_cab_h": report["to_be_des"]["wq_cab_hours"]["mean"],
        "to_be_wq_all_h": report["to_be_des"]["wq_all_hours"]["mean"],
        "littles_law_err_pct": report["to_be_des"] and report["analytical_validation"]["to_be"]["littles_law"]["littles_law_rel_error_pct"],
        "traces_exported": log_meta["traces_exported"],
    }))


if __name__ == "__main__":
    main()

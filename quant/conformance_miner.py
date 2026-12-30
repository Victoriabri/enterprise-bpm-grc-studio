#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Permissive 4D Process Mining Conformance, Discovery & AICPA n=25 Audit Workpaper
- Primary OSS engine in CI: r4pm 0.7.1 (rust4pm, MIT OR Apache-2.0). Hard-block: pm4py (AGPL-3.0).
- Invokes real r4pm XES/OCEL 2.0 APIs when installed; declares "offline_astar_conformance" honestly otherwise.
- Non-circular 4D conformance on full CHG-01 normative WF-net with explicit END state + AICPA n=25 workpaper.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import os
import random
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

try:
    import r4pm  # type: ignore
    HAS_R4PM = True
except ImportError:
    HAS_R4PM = False

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts"

# Normative CHG-01 WF-net complete paths (derived from CHG-01 Common Executable incl. Sub_CancelRFC_01)
NORMATIVE_PATHS = [
    ("RFC_Submitted", "DMN_Evaluated", "Approval_Granted", "Release_Deployed"),
    ("RFC_Submitted", "DMN_Evaluated", "Approval_Granted", "Release_Deployed", "Rollback_And_Incident_Opened"),
    ("RFC_Submitted", "DMN_Evaluated", "CAB_Rejected"),
    ("RFC_Submitted", "DMN_Evaluated", "SLA_Timeout_Escalated"),
    ("RFC_Submitted", "DMN_Evaluated", "RFC_Cancelled"),
]


def run_r4pm_backend(xes_path: Path, ocel_path: Path) -> dict:
    """Invoke real r4pm==0.7.1 Rust bindings for XES & OCEL 2.0 parsing/discovery when available."""
    if not HAS_R4PM:
        return {"used": False, "reason": "r4pm_not_installed"}
    stats: dict = {"used": False}
    try:
        from r4pm import bindings  # type: ignore

        log_id = r4pm.import_item("EventLog", str(xes_path))
        stats["xes_registry_id"] = str(log_id)
        if hasattr(bindings, "discover_dfg"):
            dfg_res = bindings.discover_dfg(event_log=log_id)
            stats["r4pm_dfg_discovered"] = dfg_res is not None
        ocel_id = r4pm.import_item("OCEL", str(ocel_path))
        stats["ocel_registry_id"] = str(ocel_id)
        locel_id = None
        if hasattr(bindings, "slim_link_ocel"):
            locel_id = bindings.slim_link_ocel(ocel=ocel_id)
        elif hasattr(ocel_id, "convert"):
            locel_id = ocel_id.convert("SlimLinkedOCEL")
        elif hasattr(bindings, "index_link_ocel"):
            locel_id = bindings.index_link_ocel(ocel=ocel_id)
        if locel_id is not None:
            stats["ocel_linked_id"] = str(locel_id)
            if hasattr(bindings, "num_events"):
                stats["r4pm_ocel_num_events"] = int(bindings.num_events(ocel=locel_id))
        stats["used"] = True
        return stats
    except Exception as exc:
        return {"used": False, "reason": f"r4pm_runtime_error: {type(exc).__name__}: {exc}"}


def parse_xes_traces(xes_path: Path) -> list[dict]:
    ns = {"x": "http://www.xes-standard.org/"}
    root = ET.parse(xes_path).getroot()
    traces = []
    for tr in root.findall("x:trace", ns):
        cid = next((s.attrib["value"] for s in tr.findall("x:string", ns) if s.attrib.get("key") == "concept:name"), "UNKNOWN")
        acts, actors, timestamps = [], [], []
        for ev in tr.findall("x:event", ns):
            lc = next((s.attrib["value"] for s in ev.findall("x:string", ns) if s.attrib.get("key") == "lifecycle:transition"), "complete")
            if lc != "complete":
                continue
            act = next((s.attrib["value"] for s in ev.findall("x:string", ns) if s.attrib.get("key") == "concept:name"), "")
            res = next((s.attrib["value"] for s in ev.findall("x:string", ns) if s.attrib.get("key") == "org:resource"), "")
            ts = next((d.attrib["value"] for d in ev.findall("x:date", ns) if d.attrib.get("key") == "time:timestamp"), "")
            acts.append(act)
            actors.append(res)
            timestamps.append(ts)
        traces.append({"case_id": cid, "activities": tuple(acts), "actors": actors, "first_ts": timestamps[0] if timestamps else ""})
    return traces


def astar_optimal_alignment_cost(trace: tuple[str, ...], model_seq: tuple[str, ...]) -> int:
    """Exact A* optimal alignment (sync=0, log-move=1, model-move=1) between trace and normative path."""
    n, m = len(trace), len(model_seq)
    pq = [(abs(n - m), 0, 0, 0)]
    best = {(0, 0): 0}
    while pq:
        _, g, i, j = heapq.heappop(pq)
        if i == n and j == m:
            return g
        if g > best.get((i, j), 10**9):
            continue
        if i < n and j < m and trace[i] == model_seq[j]:
            nxt = (i + 1, j + 1)
            if g < best.get(nxt, 10**9):
                best[nxt] = g
                heapq.heappush(pq, (g + abs((n - i - 1) - (m - j - 1)), g, i + 1, j + 1))
        if i < n:
            nxt = (i + 1, j)
            if g + 1 < best.get(nxt, 10**9):
                best[nxt] = g + 1
                heapq.heappush(pq, (g + 1 + abs((n - i - 1) - (m - j)), g + 1, i + 1, j))
        if j < m:
            nxt = (i, j + 1)
            if g + 1 < best.get(nxt, 10**9):
                best[nxt] = g + 1
                heapq.heappush(pq, (g + 1 + abs((n - i) - (m - j - 1)), g + 1, i, j + 1))
    return n + m


def build_normative_prefix_automaton() -> dict[tuple[str, ...], set[str]]:
    """Prefix automaton of normative CHG-01 paths with explicit terminal state END."""
    enabled: dict[tuple[str, ...], set[str]] = defaultdict(set)
    for path in NORMATIVE_PATHS:
        full = path + ("END",)
        for i, act in enumerate(full):
            enabled[full[:i]].add(act)
    return enabled


def trace_alignment_fitness(seq: tuple[str, ...], worst_cost: int) -> tuple[float, int]:
    cost = min(astar_optimal_alignment_cost(seq, p) for p in NORMATIVE_PATHS)
    denom = len(seq) + worst_cost
    return max(0.0, 1.0 - (cost / max(1, denom))), cost


def compute_4d_conformance(traces: list[dict], r4pm_stats: dict) -> dict:
    ordered = sorted(traces, key=lambda t: t["first_ts"])
    split = max(1, int(len(ordered) * 0.7))
    train, test = ordered[:split], ordered[split:]

    # 1. Fitness via A* Optimal Alignments on test split + clean-only verification
    worst_cost = min(len(p) for p in NORMATIVE_PATHS)
    test_fitness, clean_fitness, anomalous_test = [], [], []
    for tr in test:
        fit, cost = trace_alignment_fitness(tr["activities"], worst_cost)
        test_fitness.append(fit)
        if cost == 0:
            clean_fitness.append(fit)
        else:
            anomalous_test.append(tr["case_id"])
    fitness = sum(test_fitness) / max(1, len(test_fitness))
    fitness_clean = sum(clean_fitness) / max(1, len(clean_fitness)) if clean_fitness else 0.0

    # 2. ETC Precision against normative CHG-01 prefix automaton with explicit END state
    norm_enabled = build_normative_prefix_automaton()
    observed_at_prefix: dict[tuple[str, ...], set[str]] = defaultdict(set)
    prefix_freq: Counter[tuple[str, ...]] = Counter()
    for tr in test:
        full = tr["activities"] + ("END",)
        for i, act in enumerate(full):
            pref = full[:i]
            prefix_freq[pref] += 1
            observed_at_prefix[pref].add(act)

    etc_num, etc_den = 0, 0
    for pref, freq in prefix_freq.items():
        en_m = norm_enabled.get(pref, set())
        en_l = observed_at_prefix[pref]
        etc_num += freq * len(en_l & en_m)
        etc_den += freq * max(1, len(en_m))
    precision = etc_num / max(1, etc_den)

    # 3. Process Discovery (DFG with explicit START/END) on train split & Out-of-Sample Generalization
    dfg_train: dict[str, set[str]] = defaultdict(set)
    edge_freq: Counter[tuple[str, str]] = Counter()
    for tr in train:
        seq = ("START",) + tr["activities"] + ("END",)
        for a, b in zip(seq, seq[1:]):
            dfg_train[a].add(b)
            edge_freq[(a, b)] += 1

    explained = 0
    for tr in test:
        seq = ("START",) + tr["activities"] + ("END",)
        if all(b in dfg_train.get(a, set()) for a, b in zip(seq, seq[1:])):
            explained += 1
    generalization = explained / max(1, len(test))

    # 4. Simplicity (inverse arc-to-node ratio on discovered DFG incl. START/END)
    nodes = {x for edge in edge_freq for x in edge}
    simplicity = round(1.0 / (1.0 + max(0.0, (len(edge_freq) / max(1, len(nodes))) - 1.0)), 4)

    engine = "r4pm==0.7.1 + astar_wfnet" if r4pm_stats.get("used") else "offline_astar_conformance"
    return {
        "engine": engine,
        "r4pm_backend": r4pm_stats,
        "split": {"train_cases": len(train), "test_cases": len(test)},
        "metrics_4d": {
            "fitness_optimal_alignments": round(fitness, 4),
            "fitness_clean_traces": round(fitness_clean, 4),
            "precision_etc": round(precision, 4),
            "generalization_oos": round(generalization, 4),
            "simplicity": simplicity,
        },
        "anomalous_test_cases_detected": anomalous_test,
        "discovered_dfg_edges": {f"{a} -> {b}": cnt for (a, b), cnt in edge_freq.most_common()},
    }


def evaluate_trace_controls(tr: dict) -> tuple[bool, bool, str | None, str, list[str]]:
    acts = list(tr["activities"])
    actors = tr["actors"]
    req = actors[0] if actors else ""
    has_deploy = "Release_Deployed" in acts
    has_approval = "Approval_Granted" in acts
    app_idx = acts.index("Approval_Granted") if has_approval else -1
    dep_idx = acts.index("Release_Deployed") if has_deploy else -1
    app = actors[app_idx] if app_idx >= 0 and app_idx < len(actors) else None

    approval_before_deploy = (not has_deploy) or (has_approval and app_idx < dep_idx)
    sod_ok = (app is None) or (req != app)
    reasons = []
    if not approval_before_deploy:
        reasons.append("APPROVAL_BYPASS")
    if not sod_ok:
        reasons.append("SOD_SELF_APPROVAL")
    return sod_ok, approval_before_deploy, app, req, reasons


def generate_aicpa_workpaper(traces: list[dict], ocel_path: Path, sample_size: int = 25) -> dict:
    rng = random.Random(20261230)
    k = min(sample_size, len(traces))
    sampled = rng.sample(traces, k)
    ocel = json.loads(ocel_path.read_text(encoding="utf-8"))
    pop_exceptions = sum(1 for tr in traces if evaluate_trace_controls(tr)[4])
    exceptions = []
    samples_out = []
    for tr in sampled:
        sod_ok, approval_before_deploy, app, req, reasons = evaluate_trace_controls(tr)
        if reasons:
            exceptions.append({"case_id": tr["case_id"], "reasons": reasons})
        samples_out.append({
            "case_id": tr["case_id"],
            "requester": req,
            "approver": app,
            "sod_compliant": sod_ok,
            "approval_before_deploy": approval_before_deploy,
            "control_compliant": len(reasons) == 0,
            "activities": list(tr["activities"]),
        })

    return {
        "workpaper_id": "WP-AICPA-TOE-SIM-2026",
        "audit_scope": "ToE_SIMULATED (DES + XES/OCEL 2.0 population; never substitutes for production fiscal ToE)",
        "population_size": len(traces),
        "population_exceptions_count": pop_exceptions,
        "ocel2_objects_count": len(ocel.get("objects", [])),
        "ocel2_events_count": len(ocel.get("events", [])),
        "sample_size_n": k,
        "exceptions_count": len(exceptions),
        "exceptions": exceptions,
        "conclusion": "PASS_SIMULATED_TOE" if len(exceptions) == 0 else "EXCEPTIONS_FOUND",
        "sha256_population": hashlib.sha256(ocel_path.read_bytes()).hexdigest(),
        "samples": samples_out,
    }


def main() -> None:
    require_backends = os.environ.get("REQUIRE_REAL_BACKENDS") == "1" or "--require-backends" in sys.argv[1:]
    xes_path = ARTIFACTS_DIR / "des-event-log.xes"
    ocel_path = ARTIFACTS_DIR / "des-ocel2.json"
    r4pm_stats = run_r4pm_backend(xes_path, ocel_path)
    if require_backends and not r4pm_stats.get("used"):
        print(json.dumps({"status": "FAIL", "error": "r4pm_required_but_unavailable", "r4pm_backend": r4pm_stats}), file=sys.stderr)
        sys.exit(1)
    traces = parse_xes_traces(xes_path)
    conf = compute_4d_conformance(traces, r4pm_stats)
    wp = generate_aicpa_workpaper(traces, ocel_path, sample_size=25)

    (ARTIFACTS_DIR / "conformance-4d-report.json").write_text(json.dumps(conf, indent=2) + "\n", encoding="utf-8")
    (ARTIFACTS_DIR / "aicpa-n25-workpaper.json").write_text(json.dumps(wp, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS",
        "engine": conf["engine"],
        "metrics_4d": conf["metrics_4d"],
        "anomalous_test_cases": len(conf["anomalous_test_cases_detected"]),
        "aicpa_sample_n": wp["sample_size_n"],
        "aicpa_exceptions": wp["exceptions_count"],
    }))


if __name__ == "__main__":
    main()

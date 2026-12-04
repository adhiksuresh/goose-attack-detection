"""Run the full study: clean runs, three attacks, three detectors.

Usage:  python run_experiment.py
Writes: results/summary.csv, results/false_alarms.csv, results/example_masquerade.pcap
"""
import csv
import os
import sys

import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))
from detect import context_alarm, counter_alarm, features, ml_matrix  # noqa: E402
from goose import write_pcap  # noqa: E402
from simulate import DURATION, clean_run, inject  # noqa: E402

TRAIN_SEEDS = range(0, 30)       # clean runs to train the ML detector
CALIB_SEEDS = range(30, 60)      # clean runs to set its threshold
TEST_SEEDS = range(100, 200)     # 100 test runs per attack
ATTACKS = ["replay", "st_jump", "masquerade"]
FA_BUDGET = 0.01                 # ML threshold: 1% of clean messages flagged
OUT = os.path.join(os.path.dirname(__file__), "results")


def rows_for(seed, attack=None):
    frames, current, info = clean_run(seed)
    t_a = None
    if attack:
        frames, t_a = inject(frames, info, attack, seed)
    return features(frames, current), info, t_a, frames


def main():
    os.makedirs(OUT, exist_ok=True)

    # ---- train Isolation Forest on clean traffic only ----
    X = np.vstack([ml_matrix(rows_for(s)[0]) for s in TRAIN_SEEDS])
    iforest = IsolationForest(n_estimators=300, random_state=0).fit(X)
    calib = np.concatenate([iforest.score_samples(ml_matrix(rows_for(s)[0])) for s in CALIB_SEEDS])
    thr = np.quantile(calib, FA_BUDGET)

    detectors = {
        "counters": lambda rows: [counter_alarm(r) is not None for r in rows],
        "context": lambda rows: [context_alarm(r) is not None for r in rows],
        "iforest": lambda rows: list(iforest.score_samples(ml_matrix(rows)) < thr),
    }

    # ---- false alarms on clean test runs ----
    fa = []
    for name, det in detectors.items():
        n_alarm, n_msg, fault_runs = 0, 0, 0
        for s in TEST_SEEDS:
            rows, info, _, _ = rows_for(s)
            flags = det(rows)
            n_alarm += sum(flags); n_msg += len(rows)
            tf = info["t_fault"]
            if any(f for f, r in zip(flags, rows) if tf <= r["arrival"] <= tf + 1.0):
                fault_runs += 1
        hours = len(TEST_SEEDS) * DURATION / 3600
        fa.append(dict(detector=name, false_alarms_per_hour=round(n_alarm / hours, 1),
                       pct_messages_flagged=round(100 * n_alarm / n_msg, 2),
                       pct_real_faults_flagged=round(100 * fault_runs / len(TEST_SEEDS), 1)))

    # ---- detection of attacks ----
    summary = []
    for attack in ATTACKS:
        for name, det in detectors.items():
            first, within_1s = 0, 0
            for s in TEST_SEEDS:
                rows, _, t_a, _ = rows_for(s, attack)
                flags = det(rows)
                forged_idx = [i for i, r in enumerate(rows) if r["forged"]]
                first += flags[forged_idx[0]]
                within_1s += any(f for f, r in zip(flags, rows) if t_a <= r["arrival"] <= t_a + 1.0)
            n = len(TEST_SEEDS)
            summary.append(dict(attack=attack, detector=name,
                                pct_caught_on_first_forged_message=round(100 * first / n, 1),
                                pct_caught_within_1s=round(100 * within_1s / n, 1)))

    with open(os.path.join(OUT, "summary.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=summary[0].keys(), lineterminator="\n")
        w.writeheader(); w.writerows(summary)
    with open(os.path.join(OUT, "false_alarms.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fa[0].keys(), lineterminator="\n")
        w.writeheader(); w.writerows(fa)

    # one example capture to open in Wireshark
    _, _, _, frames = rows_for(100, "masquerade")
    write_pcap(os.path.join(OUT, "example_masquerade.pcap"),
               [(1_767_225_600.0 + f["arrival"], f["raw"]) for f in frames])

    print("Attack detection (100 runs each)")
    for r in summary:
        print(f"  {r['attack']:<11} {r['detector']:<9} first msg {r['pct_caught_on_first_forged_message']:>5}%"
              f"   within 1 s {r['pct_caught_within_1s']:>5}%")
    print("False alarms on clean runs")
    for r in fa:
        print(f"  {r['detector']:<9} {r['false_alarms_per_hour']:>6}/h   "
              f"{r['pct_messages_flagged']:>5}% of msgs   real fault flagged in {r['pct_real_faults_flagged']}% of runs")


if __name__ == "__main__":
    main()

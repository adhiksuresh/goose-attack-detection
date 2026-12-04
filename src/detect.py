"""Three detectors that run message by message, as a subscriber would.

1. counters : checks stNum / sqNum / timestamp rules from IEC 61850-8-1
2. context  : counters + "a new trip must coincide with overcurrent"
3. iforest  : Isolation Forest on per-message features (trained on clean runs)
"""
import numpy as np
from goose import decode
from simulate import EPOCH

PICKUP_A = 1200.0      # 3x rated current
LOOKBACK = 0.10        # s of current history checked for a new trip
MAX_AGE = 0.10         # s, a state change must be fresh


def features(frames, current):
    """Decode frames in arrival order and build one feature row per message."""
    ts, cur = current
    rows, prev = [], None
    for f in frames:
        m = decode(f["raw"])
        arr = f["arrival"]
        w = (ts >= arr - LOOKBACK) & (ts <= arr)
        imax = float(cur[w].max()) if w.any() else 0.0
        if prev is None:
            d_st, d_sq, gap = 0, 1, 1.0
        else:
            d_st, d_sq = m.st_num - prev.st_num, m.sq_num - prev.sq_num
            gap = arr - prev_arr
        rows.append(dict(arrival=arr, forged=f["forged"], st=m.st_num, sq=m.sq_num,
                         d_st=d_st, d_sq=d_sq, gap=gap, age=arr - (m.t - EPOCH),
                         trip=m.trip, closed=m.breaker_closed,
                         new_trip=(d_st != 0 and m.trip), imax=imax,
                         prev_trip=prev.trip if prev else False))
        prev, prev_arr = m, arr
    return rows


def counter_alarm(r):
    if r["d_st"] < 0:
        return "stNum went back"
    if r["d_st"] > 1:
        return "stNum jumped"
    if r["d_st"] == 1 and r["sq"] != 0:
        return "new state but sqNum not 0"
    if r["d_st"] == 0 and r["d_sq"] != 1:
        return "sqNum not consecutive"
    if r["d_st"] != 0 and r["age"] > MAX_AGE:
        return "stale timestamp on new state"
    return None


def context_alarm(r):
    a = counter_alarm(r)
    if a:
        return a
    if r["d_st"] != 0 and r["trip"] and not r["prev_trip"] and r["imax"] < PICKUP_A:
        return "trip without overcurrent"
    return None


def ml_matrix(rows):
    return np.array([[np.sign(r["d_st"]) * np.log1p(abs(r["d_st"])),
                      np.sign(r["d_sq"]) * np.log1p(abs(r["d_sq"])),
                      np.log10(max(r["gap"], 1e-4)),
                      np.log10(max(r["age"], 1e-4)),
                      float(r["trip"]), float(r["closed"]),
                      r["imax"] / 1000.0] for r in rows])

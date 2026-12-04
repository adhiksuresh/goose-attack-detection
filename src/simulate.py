"""Simulate one protection IED publishing GOOSE, a feeder current stream,
one real fault, and three kinds of attack.

Simplifications (stated in the README):
- one publisher, one subscriber, no real network or IED;
- the current is a 100 Hz RMS stream, not real Sampled Values frames.
"""
import numpy as np
from goose import GooseMsg, encode

EPOCH = 1_767_225_600.0          # 2026-01-01 00:00:00 UTC
DURATION = 60.0                  # s
HEARTBEAT = 1.0                  # s, steady-state retransmission
BURST = [0.002 * 2 ** k for k in range(10)]   # 2, 4, 8 ... 1024 ms after a change
RATED_A = 400.0
CS_DT = 0.01                     # current stream step, s


def _retransmit_times(t_change, t_next_change):
    """Send times after a state change: fast burst, then heartbeat."""
    times, t = [t_change], t_change
    for gap in BURST:
        if gap >= HEARTBEAT:
            break
        t += gap
        times.append(t)
    while True:
        t += HEARTBEAT
        if t >= t_next_change:
            break
        times.append(t)
    return [x for x in times if x < t_next_change]


def _ttl_ms(send_times, k):
    nxt = send_times[k + 1] - send_times[k] if k + 1 < len(send_times) else HEARTBEAT
    return int(round(2 * nxt * 1000))


def clean_run(seed):
    """Return (frames, current, info). frames: list of dicts sorted by arrival."""
    rng = np.random.default_rng(seed)
    t_fault = float(rng.uniform(15, 25))
    events = [  # (time, trip, breaker_closed)
        (0.0, False, True),
        (t_fault + 0.020, True, True),      # relay trips 20 ms after fault
        (t_fault + 0.080, True, False),     # breaker opens 60 ms later
        (t_fault + 0.200, False, False),    # trip resets
        (t_fault + 20.0, False, True),      # breaker reclosed
    ]
    # current stream
    n = int(DURATION / CS_DT)
    ts = np.arange(n) * CS_DT
    load = RATED_A * (0.9 + 0.1 * np.sin(2 * np.pi * ts / 45 + rng.uniform(0, 6.28)))
    cur = load * (1 + 0.02 * rng.standard_normal(n))
    cur[(ts >= t_fault) & (ts < t_fault + 0.080)] = rng.uniform(3500, 5000)
    cur[(ts >= t_fault + 0.080) & (ts < t_fault + 20.0)] = 0.0

    frames = []
    for st, (t_ev, trip, closed) in enumerate(events, start=1):
        t_next = events[st][0] if st < len(events) else DURATION
        sends = _retransmit_times(t_ev, t_next)
        for sq, t_send in enumerate(sends):
            m = GooseMsg("IED1LD0/LLN0$GO$gcbTrip", "IED1LD0/LLN0$dsTrip", "IED1_TRIP",
                         _ttl_ms(sends, sq), EPOCH + t_ev, st, sq, 1, trip, closed)
            frames.append(dict(arrival=t_send + rng.uniform(0.0002, 0.001), raw=encode(m),
                               forged=False))
    frames.sort(key=lambda f: f["arrival"])
    info = dict(t_fault=t_fault, last_st=len(events), events=events)
    return frames, (ts, cur), info


def inject(frames, info, kind, seed):
    """Add one attack to a clean run. Returns (frames, t_attack)."""
    rng = np.random.default_rng(seed + 10_000)
    t_a = float(rng.uniform(45, 55))     # breaker closed, normal load
    st_now = info["last_st"]
    forged = []

    if kind == "replay":
        # attacker recorded the first frames of the real trip burst and resends them
        trip_st = 2
        rec = [f for f in frames if f["raw"] and _st(f) == trip_st][:6]
        t0 = rec[0]["arrival"]
        forged = [dict(arrival=t_a + (f["arrival"] - t0), raw=f["raw"], forged=True) for f in rec]

    elif kind in ("st_jump", "masquerade"):
        st = st_now + 50 if kind == "st_jump" else st_now + 1
        sends = [t_a] + list(t_a + np.cumsum(BURST[:5]))
        for sq, t_send in enumerate(sends):
            m = GooseMsg("IED1LD0/LLN0$GO$gcbTrip", "IED1LD0/LLN0$dsTrip", "IED1_TRIP",
                         _ttl_ms(sends, sq), EPOCH + t_a, st, sq, 1, True, True)
            forged.append(dict(arrival=t_send + 0.0003, raw=encode(m), forged=True))
    else:
        raise ValueError(kind)

    out = sorted(frames + forged, key=lambda f: f["arrival"])
    return out, t_a


def _st(frame):
    from goose import decode
    return decode(frame["raw"]).st_num

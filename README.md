# GOOSE attack detection: counters, context and ML

A small simulation that asks one question: **can a substation subscriber tell a forged IEC 61850 GOOSE trip from a real one, on the first message, before it acts?**

One protection IED publishes GOOSE frames (real IEC 61850-8-1 encoding, opens in Wireshark). A feeder current stream runs alongside. Each 60 s run has one real fault (trip, breaker opens, reclose). Three attacks are then injected, one at a time:

| Attack | What the attacker sends |
|---|---|
| `replay` | Recorded frames from the real trip, resent later, unchanged |
| `st_jump` | A forged trip with `stNum` raised by 50 (a known GOOSE poisoning trick) |
| `masquerade` | A careful forged trip: `stNum` + 1, `sqNum` = 0, fresh timestamp, correct retransmission timing |

Three detectors run message by message, as a subscriber would:

| Detector | Idea |
|---|---|
| `counters` | `stNum` / `sqNum` / timestamp rules from IEC 61850-8-1 |
| `context` | `counters`, plus: a new trip must coincide with overcurrent (> 3x rated in the last 100 ms) |
| `iforest` | Isolation Forest on per-message features, trained on clean traffic, threshold at 1% of clean messages |

## Results (100 runs per attack)

| Attack | counters | context | iforest |
|---|---|---|---|
| replay, caught on first forged message | 100% | 100% | 0% |
| st_jump, caught on first forged message | 100% | 100% | 30% |
| masquerade, caught on first forged message | **0%** | 100% | 30% |
| masquerade, caught within 1 s | 100% | 100% | 30% |

| Clean runs | counters | context | iforest |
|---|---|---|---|
| False alarms per hour | 0 | 0 | 58.8 |
| Real faults wrongly flagged | 0% | 0% | **96%** |

What I take from this:

- **Counter checks catch clumsy attacks, not careful ones.** The masquerade passes every counter rule. It is only noticed when the real IED's next heartbeat arrives with a lower `stNum`, which is after the forged trip has already been accepted.
- **One line of physics context catches all three,** with no false alarms on the real fault.
- **The generic ML detector did worst.** Real faults are rare in clean traffic, so it flagged them as anomalies in 96% of runs. It missed every replay, because each replayed frame looks like a normal frame on its own.

## Limits (read before quoting these numbers)

- Simulation only: one publisher, no real IED, no network timing, no edge hardware.
- The current is a 100 Hz RMS stream, not real Sampled Values frames.
- The `context` rule works because the attacker here cannot touch the current stream. **An attacker who also forges Sampled Values would beat it.** That case, where the detector has to judge whether several streams agree with each other and with the grid, is the open problem I want to work on.
- The perfect scores reflect a clean, simple setup. They are not a claim about real substations.

## Run it

```bash
pip install -r requirements.txt
python run_experiment.py
```

Takes about 15 s. Writes `results/summary.csv`, `results/false_alarms.csv` and `results/example_masquerade.pcap` (open in Wireshark, filter `goose`).

## Files

```
src/goose.py        GOOSE frame encoder/decoder (BER) and pcap writer
src/simulate.py     IED publisher, current stream, real fault, three attacks
src/detect.py       counter, context and Isolation Forest detectors
run_experiment.py   runs everything and writes results/
```

## Note

Built by Adhik S, with AI assistance for code structure. Licensed under MIT.

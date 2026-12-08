# Session report: live-flight-1

**Drone18 isolated 34 s after the attack began; 195 records quarantined; 2 drones still under watch**

## Run

- Session: live-flight-1 (attack from 275 s)
- Run id: c0a0b775deb4
- Started: 2026-12-08 00:13:16 UTC
- Mode: Live, from Kafka
- Flight time: 516 s, archived for 48 s
- Drones: 54 in the run
- Input: Kafka topic uav.telemetry at localhost:19092
- Archive: out
- Fault injected: set by the producer, not visible to the sink
- Contract: uav_telemetry.odcs.yaml v1.0.0
- Models: e5de1a722496, trained on CriticalNode, MITM, Sybil
- Code: commit cd85c07 with local changes
- Partitions: 4
- Latency: p50 0.020 ms, p99 0.102 ms per message

## Issues to review

- **Review: Drone44 ended the run in Monitor.** Entered Monitor at 500 s: 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34). Ground truth says it is honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: Drone5 ended the run in Monitor.** Entered Monitor at 305 s: 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34). Ground truth says it is honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: ML flagged 5 honest drones at 320 s.** Drone14, Drone34, Drone36, Drone41, Drone42. First reason: anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.630 (threshold 0.589; 15 requests, 100% unanswered, unanswered streak 28). 5 of 5 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: 195 records quarantined (3.0%), spread evenly over the run.** Most common reasons: Trust_CDM.in_range 40, Trust_RI.in_range 34, Trust_SM.in_range 27. No 15 s window exceeds 3x the run's rate, so peaks follow traffic. In a live run the sink cannot see whether the producer injected a fault: if it did (produce.py --fault), that explains them; if not, check the source. _(Listed because: quarantined records, grouped by break reason and compared with traffic.)_

## Data quality

Score 98.73 (Passing, scorecard).

| Dimension | Pass % |
|---|---:|
| Completeness | 100.0 |
| Validity | 97.0 |
| Timeliness | 98.3 |
| Uniqueness | 99.7 |
| Consistency | 99.0 |
| Contract format | 97.0 |
| Contract plausibility | 100.0 |

195 records quarantined:

| Break reason | Records | Drones |
|---|---:|---:|
| Trust_CDM.in_range | 40 | 25 |
| Trust_RI.in_range | 34 | 23 |
| Trust_SM.in_range | 27 | 20 |
| Trust_BFM.in_range | 26 | 18 |
| Trust_BA.in_range | 24 | 17 |
| Trust_CR.in_range | 23 | 19 |
| Trust_Score.in_range | 21 | 15 |

## Against ground truth

| | Trustworthy | Monitor | Malicious |
|---|---:|---:|---:|
| Attacked | 0 | 0 | 1 |
| Honest | 51 | 2 | 0 |

- First alert: 19.0 s after onset
- Isolated: 34.0 s after onset
- Type named: CriticalNode

## Alert log

| Time | Drone | Layer | Verdict | Reason |
|---:|---|---|---|---|
| 290 s | Drone18 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 294 s | Drone18 | Rule | SUPPRESSION | suppression: 80 consecutive unanswered requests as target, while 22 self-initiated exchanges succeeded in the last 15s (alive and in range, not answering) |
| 305 s | Drone17 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75) |
| 305 s | Drone5 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 309 s | Drone18 | Trust state | ISOLATED |  |
| 320 s | Drone14 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.630 (threshold 0.589; 15 requests, 100% unanswered, unanswered streak 28) |
| 320 s | Drone34 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.630 (threshold 0.589; 24 requests, 100% unanswered, unanswered streak 57) |
| 320 s | Drone36 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.612 (threshold 0.589; 17 requests, 100% unanswered, unanswered streak 43) |
| 320 s | Drone41 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.601 (threshold 0.589; 6 requests, 100% unanswered, unanswered streak 35) |
| 320 s | Drone42 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.606 (threshold 0.589; 10 requests, 100% unanswered, unanswered streak 16) |
| 425 s | Drone17 | Trust state | CLEARED | evidence leans to honest again (LLR -0.43) |
| 500 s | Drone44 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 500 s | Drone48 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 516 s | Drone48 | Trust state | CLEARED | evidence leans to honest again (LLR -1.94) |

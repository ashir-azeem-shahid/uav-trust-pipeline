# Session report: live-flight-2

**Drone34 isolated 45 s after the attack began; 196 records quarantined; 3 drones still under watch**

## Run

- Session: live-flight-2 (attack from 275 s)
- Run id: 243745aa57d5
- Started: 2026-12-08 00:13:35 UTC
- Mode: Live, from Kafka
- Flight time: 735 s, archived for 53 s
- Drones: 54 in the run
- Input: Kafka topic uav.telemetry at localhost:19092
- Archive: out
- Fault injected: set by the producer, not visible to the sink
- Contract: uav_telemetry.odcs.yaml v1.0.0
- Models: e5de1a722496, trained on CriticalNode, MITM, Sybil
- Code: commit cd85c07 with local changes
- Partitions: 4
- Latency: p50 0.023 ms, p99 0.130 ms per message

## Issues to review

- **Review: 3 drones ended the run in Monitor.** Drone44, Drone48, Drone9, entering Monitor between 305 and 710 s (first reason: 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75)). Ground truth: 3 of 3 are honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: ML flagged 1 honest drone at 320 s.** Drone14. First reason: anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.600 (threshold 0.589; 12 requests, 100% unanswered, unanswered streak 31). 1 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: ML flagged 1 honest drone at 440 s.** Drone46. First reason: classifier: P(compromised) = 0.59, most likely MITM for window 420-435s (5 requests, 100% unanswered). 1 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: ML flagged 1 honest drone at 455 s.** Drone48. First reason: classifier: P(compromised) = 0.62, most likely MITM for window 435-450s (3 requests, 100% unanswered, unanswered streak 12). 0 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: ML flagged 1 honest drone at 515 s.** Drone48. First reason: anomaly: unlike clean traffic for consecutive windows, latest 495-510s scored 0.602 (threshold 0.589; 1 requests, 100% unanswered, unanswered streak 16). 0 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: 196 records quarantined (3.0%), spread evenly over the run.** Most common reasons: Trust_CDM.in_range 40, Trust_RI.in_range 34, Trust_SM.in_range 28. No 15 s window exceeds 3x the run's rate, so peaks follow traffic. In a live run the sink cannot see whether the producer injected a fault: if it did (produce.py --fault), that explains them; if not, check the source. _(Listed because: quarantined records, grouped by break reason and compared with traffic.)_

## Data quality

Score 98.41 (Passing, scorecard).

| Dimension | Pass % |
|---|---:|
| Completeness | 100.0 |
| Validity | 97.0 |
| Timeliness | 97.8 |
| Uniqueness | 99.5 |
| Consistency | 97.7 |
| Contract format | 97.0 |
| Contract plausibility | 100.0 |

196 records quarantined:

| Break reason | Records | Drones |
|---|---:|---:|
| Trust_CDM.in_range | 40 | 28 |
| Trust_RI.in_range | 34 | 25 |
| Trust_SM.in_range | 28 | 22 |
| Trust_BFM.in_range | 26 | 20 |
| Trust_BA.in_range | 24 | 18 |
| Trust_CR.in_range | 23 | 18 |
| Trust_Score.in_range | 21 | 15 |

## Against ground truth

| | Trustworthy | Monitor | Malicious |
|---|---:|---:|---:|
| Attacked | 0 | 0 | 1 |
| Honest | 50 | 3 | 0 |

- First alert: 30.0 s after onset
- Isolated: 45.0 s after onset
- Type named: MITM

## Alert log

| Time | Drone | Layer | Verdict | Reason |
|---:|---|---|---|---|
| 305 s | Drone34 | Rule | MITM | mitm: 75% of requests to it and 81% of its own requests unanswered, and its answers take 1.7 s (link degraded in both directions) |
| 305 s | Drone42 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 305 s | Drone9 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 320 s | Drone14 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.600 (threshold 0.589; 12 requests, 100% unanswered, unanswered streak 31) |
| 320 s | Drone34 | Trust state | ISOLATED |  |
| 365 s | Drone42 | Trust state | CLEARED | evidence leans to honest again (LLR -0.43) |
| 440 s | Drone46 | ML (B-RF) | ML_COMPROMISED | classifier: P(compromised) = 0.59, most likely MITM for window 420-435s (5 requests, 100% unanswered) |
| 455 s | Drone48 | ML (B-RF) | ML_COMPROMISED | classifier: P(compromised) = 0.62, most likely MITM for window 435-450s (3 requests, 100% unanswered, unanswered streak 12) |
| 515 s | Drone48 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 495-510s scored 0.602 (threshold 0.589; 1 requests, 100% unanswered, unanswered streak 16) |
| 530 s | Drone48 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 3.58) |
| 710 s | Drone44 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75) |

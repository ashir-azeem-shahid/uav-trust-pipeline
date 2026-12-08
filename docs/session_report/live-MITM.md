# Session report: live-MITM

**Drone34 isolated 48 s after the attack began; 228 records quarantined; 2 drones still under watch**

## Run

- Session: live-MITM (attack from 275 s)
- Run id: 5ca4ab41f928
- Started: 2026-12-08 00:09:33 UTC
- Mode: Live, from Kafka
- Flight time: 735 s, archived for 61 s
- Drones: 54 in the run
- Input: Kafka topic uav.telemetry at localhost:19092
- Archive: out
- Fault injected: set by the producer, not visible to the sink
- Contract: uav_telemetry.odcs.yaml v1.0.0
- Models: e5de1a722496, trained on CriticalNode, MITM, Sybil
- Code: commit 34527e7
- Partitions: 4
- Latency: p50 0.023 ms, p99 0.129 ms per message

## Issues to review

- **Review: Drone44 ended the run in Monitor.** Entered Monitor at 710 s: 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75). Ground truth says it is honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: Drone48 ended the run in Monitor.** Entered Monitor at 530 s: 3 of 4 detectors flagged it; evidence leans to attack (LLR 3.58). Ground truth says it is honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: ML flagged 1 honest drone at 320 s.** Drone14. First reason: anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.603 (threshold 0.589; 13 requests, 100% unanswered, unanswered streak 32). 1 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: ML flagged 1 honest drone at 440 s.** Drone46. First reason: classifier: P(compromised) = 0.59, most likely MITM for window 420-435s (5 requests, 100% unanswered). 1 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: ML flagged 1 honest drone at 455 s.** Drone48. First reason: classifier: P(compromised) = 0.62, most likely MITM for window 435-450s (3 requests, 100% unanswered, unanswered streak 12). 0 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: ML flagged 1 honest drone at 515 s.** Drone48. First reason: anomaly: unlike clean traffic for consecutive windows, latest 495-510s scored 0.602 (threshold 0.589; 1 requests, 100% unanswered, unanswered streak 16). 0 of 1 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: 228 records quarantined (3.5%), spread evenly over the run.** Most common reasons: Trust_CDM.in_range 42, Trust_RI.in_range 40, Trust_BFM.in_range 33. No 15 s window exceeds 3x the run's rate, so peaks follow traffic. In a live run the sink cannot see whether the producer injected a fault: if it did (produce.py --fault), that explains them; if not, check the source. _(Listed because: quarantined records, grouped by break reason and compared with traffic.)_

## Data quality

Score 98.43 (Passing, scorecard).

| Dimension | Pass % |
|---|---:|
| Completeness | 100.0 |
| Validity | 96.5 |
| Timeliness | 97.8 |
| Uniqueness | 99.4 |
| Consistency | 98.9 |
| Contract format | 96.5 |
| Contract plausibility | 100.0 |

228 records quarantined:

| Break reason | Records | Drones |
|---|---:|---:|
| Trust_CDM.in_range | 42 | 23 |
| Trust_RI.in_range | 40 | 22 |
| Trust_BFM.in_range | 33 | 23 |
| Trust_SM.in_range | 32 | 19 |
| Trust_BA.in_range | 30 | 17 |
| Trust_Score.in_range | 26 | 17 |
| Trust_CR.in_range | 25 | 19 |

## Against ground truth

| | Trustworthy | Monitor | Malicious |
|---|---:|---:|---:|
| Attacked | 0 | 0 | 1 |
| Honest | 51 | 2 | 0 |

- First alert: 30.0 s after onset
- Isolated: 48.0 s after onset
- Type named: MITM

## Alert log

| Time | Drone | Layer | Verdict | Reason |
|---:|---|---|---|---|
| 305 s | Drone34 | ML (B-RF) | ML_COMPROMISED | classifier: P(compromised) = 0.62, most likely MITM for window 285-300s (68 requests, 75% unanswered, mean trust of answers 0.34, unanswered streak 12) |
| 305 s | Drone42 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 305 s | Drone9 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75) |
| 308 s | Drone34 | Rule | MITM | mitm: 75% of requests to it and 82% of its own requests unanswered, and its answers take 1.7 s (link degraded in both directions) |
| 320 s | Drone14 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.603 (threshold 0.589; 13 requests, 100% unanswered, unanswered streak 32) |
| 320 s | Drone9 | Trust state | CLEARED | evidence leans to honest again (LLR -0.39) |
| 323 s | Drone34 | Trust state | ISOLATED |  |
| 365 s | Drone42 | Trust state | CLEARED | evidence leans to honest again (LLR -0.43) |
| 440 s | Drone46 | ML (B-RF) | ML_COMPROMISED | classifier: P(compromised) = 0.59, most likely MITM for window 420-435s (5 requests, 100% unanswered) |
| 455 s | Drone48 | ML (B-RF) | ML_COMPROMISED | classifier: P(compromised) = 0.62, most likely MITM for window 435-450s (3 requests, 100% unanswered, unanswered streak 12) |
| 515 s | Drone48 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 495-510s scored 0.602 (threshold 0.589; 1 requests, 100% unanswered, unanswered streak 16) |
| 530 s | Drone48 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 3.58) |
| 710 s | Drone44 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75) |

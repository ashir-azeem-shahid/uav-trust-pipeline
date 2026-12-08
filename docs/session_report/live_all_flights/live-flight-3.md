# Session report: live-flight-3

**Drone35 isolated 22 s after the attack began; 195 records quarantined**

## Run

- Session: live-flight-3 (attack from 275 s)
- Run id: 79cf1f7c1b35
- Started: 2026-12-08 00:14:04 UTC
- Mode: Live, from Kafka
- Flight time: 582 s, archived for 43 s
- Drones: 54 in the run
- Input: Kafka topic uav.telemetry at localhost:19092
- Archive: out
- Fault injected: set by the producer, not visible to the sink
- Contract: uav_telemetry.odcs.yaml v1.0.0
- Models: e5de1a722496, trained on CriticalNode, MITM, Sybil
- Code: commit cd85c07 with local changes
- Partitions: 4
- Latency: p50 0.022 ms, p99 0.095 ms per message

## Issues to review

- **Review: ML flagged 6 honest drones at 320 s.** Drone14, Drone17, Drone33, Drone34, Drone39, Drone41. First reason: anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.628 (threshold 0.589; 17 requests, 100% unanswered, unanswered streak 40). 6 of 6 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: Drone27: 10 DT_Heading_deg.in_range warnings at 522–529 s.** First value: DT_Heading_deg=-179.39. No detector flagged this drone; check whether the contract envelope or the sensor is wrong. _(Listed because: contract warnings on a drone no detector flagged.)_
- **Review: 195 records quarantined (3.0%), spread evenly over the run.** Most common reasons: Trust_CDM.in_range 40, Trust_RI.in_range 34, Trust_SM.in_range 27. No 15 s window exceeds 3x the run's rate, so peaks follow traffic. In a live run the sink cannot see whether the producer injected a fault: if it did (produce.py --fault), that explains them; if not, check the source. _(Listed because: quarantined records, grouped by break reason and compared with traffic.)_
- **Confirmed: Data quality saw Drone35 first.** DT_RotorAvgSpeed.in_range warnings began at 280 s (DT_RotorAvgSpeed=0.02), 2 s before the first alert at 282 s; 28 warnings in all. _(Listed because: contract warnings on a drone a detector also flagged.)_

## Data quality

Score 98.41 (Passing, scorecard).

| Dimension | Pass % |
|---|---:|
| Completeness | 100.0 |
| Validity | 96.4 |
| Timeliness | 98.3 |
| Uniqueness | 99.7 |
| Consistency | 98.1 |
| Contract format | 97.0 |
| Contract plausibility | 99.4 |

195 records quarantined:

| Break reason | Records | Drones |
|---|---:|---:|
| Trust_CDM.in_range | 40 | 30 |
| Trust_RI.in_range | 34 | 20 |
| Trust_SM.in_range | 27 | 20 |
| Trust_BFM.in_range | 26 | 17 |
| Trust_BA.in_range | 24 | 17 |
| Trust_CR.in_range | 23 | 18 |
| Trust_Score.in_range | 21 | 17 |

## Against ground truth

| | Trustworthy | Monitor | Malicious |
|---|---:|---:|---:|
| Attacked | 0 | 0 | 1 |
| Honest | 53 | 0 | 0 |

- First alert: 7.0 s after onset
- Isolated: 22.0 s after onset
- Type named: DataManipulation

## Alert log

| Time | Drone | Layer | Verdict | Reason |
|---:|---|---|---|---|
| 282 s | Drone35 | Rule | DATA_MANIPULATION | data manipulation: 5 consecutive reports break physics (rotors at 0.02 while 35 m up) |
| 297 s | Drone35 | Trust state | ISOLATED |  |
| 305 s | Drone23 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |
| 320 s | Drone14 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.628 (threshold 0.589; 17 requests, 100% unanswered, unanswered streak 40) |
| 320 s | Drone17 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.590 (threshold 0.589; 10 requests, 100% unanswered, unanswered streak 18) |
| 320 s | Drone33 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.591 (threshold 0.589; 8 requests, 100% unanswered, unanswered streak 36) |
| 320 s | Drone34 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.631 (threshold 0.589; 19 requests, 100% unanswered, unanswered streak 68) |
| 320 s | Drone39 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.603 (threshold 0.589; 6 requests, 100% unanswered, unanswered streak 26) |
| 320 s | Drone41 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.607 (threshold 0.589; 18 requests, 100% unanswered, unanswered streak 31) |
| 425 s | Drone23 | Trust state | CLEARED | evidence leans to honest again (LLR -0.39) |

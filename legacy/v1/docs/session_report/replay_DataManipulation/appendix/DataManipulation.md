# Session report: DataManipulation

**Drone35 isolated 22 s after the attack began; 201 records quarantined; 1 drone still under watch**

## Run

- Session: DataManipulation (attack from 275 s)
- Run id: 1d12dda2df4b
- Started: 2026-12-07 23:52:41 UTC
- Mode: Recorded flight, offline replay
- Flight time: 582 s, processed in 1.4 s
- Drones: 54 in the run
- Input: bsc-reference/simulation/sessions
- Archive: out
- Fault injected: trust_corrupt on 5% of records, seed 7
- Contract: uav_telemetry.odcs.yaml v1.0.0
- Models: e5de1a722496, trained on CriticalNode, MITM, Sybil
- Code: commit ae79b50 with local changes
- Partitions: 4
- Latency: p50 0.017 ms, p99 0.062 ms per message

## Issues to review

- **Review: Drone18 ended the run in Monitor.** Entered Monitor at 425 s: 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34). Ground truth says it is honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: ML flagged 6 honest drones at 320 s.** Drone14, Drone17, Drone33, Drone34, Drone39, Drone41. First reason: anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.628 (threshold 0.589; 17 requests, 100% unanswered, unanswered streak 40). 6 of 6 stayed Trustworthy: the trust states did not act on this alone. _(Listed because: an ML alert on a drone that ground truth calls honest.)_
- **Review: Drone27: 11 DT_Heading_deg.in_range warnings at 522–529 s.** First value: DT_Heading_deg=-179.39. No detector flagged this drone; check whether the contract envelope or the sensor is wrong. _(Listed because: contract warnings on a drone no detector flagged.)_
- **Confirmed: Data quality saw Drone35 first.** DT_RotorAvgSpeed.in_range warnings began at 280 s (DT_RotorAvgSpeed=0.02), 2 s before the first alert at 282 s; 29 warnings in all. _(Listed because: contract warnings on a drone a detector also flagged.)_
- **Info: 201 records quarantined (3.1%), spread evenly over the run.** Most common reasons: Trust_CDM.in_range 41, Trust_RI.in_range 35, Trust_SM.in_range 29. No 15 s window exceeds 3x the run's rate, so peaks follow traffic. The run injected trust_corrupt into 5% of records, which explains them. _(Listed because: quarantined records, grouped by break reason and compared with traffic.)_

## Data quality

Score 98.5 (Passing, scorecard).

| Dimension | Pass % |
|---|---:|
| Completeness | 100.0 |
| Validity | 96.3 |
| Timeliness | 98.3 |
| Uniqueness | 99.7 |
| Consistency | 98.9 |
| Contract format | 96.9 |
| Contract plausibility | 99.4 |

201 records quarantined:

| Break reason | Records | Drones |
|---|---:|---:|
| Trust_CDM.in_range | 41 | 28 |
| Trust_RI.in_range | 35 | 24 |
| Trust_SM.in_range | 29 | 18 |
| Trust_BFM.in_range | 27 | 21 |
| Trust_BA.in_range | 24 | 14 |
| Trust_CR.in_range | 24 | 18 |
| Trust_Score.in_range | 21 | 14 |

## Against ground truth

| | Trustworthy | Monitor | Malicious |
|---|---:|---:|---:|
| Attacked | 0 | 0 | 1 |
| Honest | 52 | 1 | 0 |

- First alert: 7.0 s after onset
- Isolated: 22.0 s after onset
- Type named: DataManipulation

## Alert log

| Time | Drone | Layer | Verdict | Reason |
|---:|---|---|---|---|
| 282 s | Drone35 | Rule | DATA_MANIPULATION | data manipulation: 5 consecutive reports break physics (rotors at 0.02 while 35 m up) |
| 297 s | Drone35 | Trust state | ISOLATED |  |
| 320 s | Drone14 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.628 (threshold 0.589; 17 requests, 100% unanswered, unanswered streak 40) |
| 320 s | Drone17 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.590 (threshold 0.589; 10 requests, 100% unanswered, unanswered streak 18) |
| 320 s | Drone33 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.591 (threshold 0.589; 8 requests, 100% unanswered, unanswered streak 36) |
| 320 s | Drone34 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.631 (threshold 0.589; 19 requests, 100% unanswered, unanswered streak 68) |
| 320 s | Drone39 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.603 (threshold 0.589; 6 requests, 100% unanswered, unanswered streak 26) |
| 320 s | Drone41 | ML (B-IF) | ANOMALY | anomaly: unlike clean traffic for consecutive windows, latest 300-315s scored 0.607 (threshold 0.589; 18 requests, 100% unanswered, unanswered streak 31) |
| 425 s | Drone18 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 4.34) |

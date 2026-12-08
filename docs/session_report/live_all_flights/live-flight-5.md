# Session report: live-flight-5

**Ghost1 and 7 more isolated 15 s after the attack began; 219 records quarantined; 1 drone still under watch**

## Run

- Session: live-flight-5 (attack from 275 s)
- Run id: 4399539b0856
- Started: 2026-12-08 00:14:47 UTC
- Mode: Live, from Kafka
- Flight time: 506 s, archived for 101 s
- Drones: 62 in the run
- Input: Kafka topic uav.telemetry at localhost:19092
- Archive: out
- Fault injected: set by the producer, not visible to the sink
- Contract: uav_telemetry.odcs.yaml v1.0.0
- Models: e5de1a722496, trained on CriticalNode, MITM, Sybil
- Code: commit cd85c07 with local changes
- Partitions: 4
- Latency: p50 0.021 ms, p99 0.087 ms per message

## Issues to review

- **Review: Drone36 ended the run in Monitor.** Entered Monitor at 500 s: 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75). Ground truth says it is honest. _(Listed because: a drone is still in Monitor when the session ends.)_
- **Review: 219 records quarantined (2.2%), spread evenly over the run.** Most common reasons: Trust_CDM.in_range 42, Trust_RI.in_range 39, Trust_SM.in_range 31. No 15 s window exceeds 3x the run's rate, so peaks follow traffic. In a live run the sink cannot see whether the producer injected a fault: if it did (produce.py --fault), that explains them; if not, check the source. _(Listed because: quarantined records, grouped by break reason and compared with traffic.)_

## Data quality

Score 99.07 (Passing, scorecard).

| Dimension | Pass % |
|---|---:|
| Completeness | 100.0 |
| Validity | 97.8 |
| Timeliness | 98.9 |
| Uniqueness | 99.8 |
| Consistency | 99.1 |
| Contract format | 97.8 |
| Contract plausibility | 100.0 |

219 records quarantined:

| Break reason | Records | Drones |
|---|---:|---:|
| Trust_CDM.in_range | 42 | 27 |
| Trust_RI.in_range | 39 | 27 |
| Trust_SM.in_range | 31 | 23 |
| Trust_BFM.in_range | 30 | 25 |
| Trust_BA.in_range | 29 | 20 |
| Trust_CR.in_range | 24 | 22 |
| Trust_Score.in_range | 24 | 18 |

## Against ground truth

| | Trustworthy | Monitor | Malicious |
|---|---:|---:|---:|
| Attacked | 0 | 0 | 8 |
| Honest | 53 | 1 | 0 |

- First alert: 0.0 s after onset
- Isolated: 15.0 s after onset
- Type named: Sybil

## Alert log

| Time | Drone | Layer | Verdict | Reason |
|---:|---|---|---|---|
| 275 s | Ghost1 | Rule | SYBIL | sybil: 'Ghost1' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost3 | Rule | SYBIL | sybil: 'Ghost3' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost4 | Rule | SYBIL | sybil: 'Ghost4' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost6 | Rule | SYBIL | sybil: 'Ghost6' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost2 | Rule | SYBIL | sybil: 'Ghost2' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost5 | Rule | SYBIL | sybil: 'Ghost5' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost8 | Rule | SYBIL | sybil: 'Ghost8' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 275 s | Ghost7 | Rule | SYBIL | sybil: 'Ghost7' is not a registered fleet identity, 5 requests to it went unanswered and it has never sent anything itself |
| 290 s | Ghost1 | Trust state | ISOLATED |  |
| 290 s | Ghost3 | Trust state | ISOLATED |  |
| 290 s | Ghost4 | Trust state | ISOLATED |  |
| 290 s | Ghost6 | Trust state | ISOLATED |  |
| 290 s | Ghost2 | Trust state | ISOLATED |  |
| 290 s | Ghost5 | Trust state | ISOLATED |  |
| 290 s | Ghost8 | Trust state | ISOLATED |  |
| 290 s | Ghost7 | Trust state | ISOLATED |  |
| 500 s | Drone36 | Trust state | MONITOR | 3 of 4 detectors flagged it; evidence leans to attack (LLR 2.75) |

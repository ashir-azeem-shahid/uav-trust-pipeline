# Pipeline run report

5 flight(s), 71,770 messages, 2026-12-08

**12 drones under attack, 4 attack types; 12 of 12 isolated; 0 honest drones isolated; data quality 98.6.**

| Attack type | Drones | Isolated |
|---|---:|---:|
| Critical node | 1 | 1 |
| MITM | 1 | 1 |
| Data manipulation | 2 | 2 |
| Sybil | 8 | 8 |

| Flight | Attack | Attack began | First alert | Isolated |
|---|---|---:|---:|---:|
| live-flight-1 | Critical node | 275 s | +19 s | +34 s |
| live-flight-2 | MITM | 275 s | +30 s | +45 s |
| live-flight-3 | Data manipulation | 275 s | +7 s | +22 s |
| live-flight-4 | Data manipulation | 275 s | +2 s | +17 s |
| live-flight-5 | Sybil | 275 s | +0 s | +15 s |

| Data quality issue | Records |
|---|---:|
| Trust value outside 0 to 1 (quarantined) | 1,006 |
| Rotor speed outside 200 to 900 (flagged, kept) | 112 |
| Heading outside 0 to 360 (flagged, kept) | 10 |

## Analysis

1. Every attack was caught: all 12 attacked identities were isolated 15 to 45 s after the attack began, and no honest drone was isolated.
2. MITM was the slowest to stop (45 s) and Sybil the fastest (15 s).
3. 12 honest drones ended a flight in Monitor without a decision, 6 of them in flight 4. To discuss: is the Monitor threshold too eager?
4. Data quality 98.6: 1,006 records (2.8%) quarantined, mostly trust value outside 0 to 1. One real issue: Drone27 reports a heading of -179.39, outside the contract range; check the contract or the sensor.

Appendix: [appendix/index.md](appendix/index.md)

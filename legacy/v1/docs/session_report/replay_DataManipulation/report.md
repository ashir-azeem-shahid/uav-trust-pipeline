# Pipeline run report

1 flight(s), 12,874 messages, 2026-12-07

**1 drones under attack, 1 attack types; 1 of 1 isolated; 0 honest drones isolated; data quality 98.5.**

| Attack type | Drones | Isolated |
|---|---:|---:|
| Data manipulation | 1 | 1 |

| Flight | Attack | Attack began | First alert | Isolated |
|---|---|---:|---:|---:|
| DataManipulation | Data manipulation | 275 s | +7 s | +22 s |

| Data quality issue | Records |
|---|---:|
| Trust value outside 0 to 1 (quarantined) | 201 |
| Rotor speed outside 200 to 900 (flagged, kept) | 29 |
| Heading outside 0 to 360 (flagged, kept) | 11 |

## Analysis

1. Every attack was caught: all 1 attacked identities were isolated 22 s after the attack began, and no honest drone was isolated.
2. 1 honest drone ended a flight in Monitor without a decision. To discuss: is the Monitor threshold too eager?
3. Data quality 98.5: 201 records (3.1%) quarantined, mostly trust value outside 0 to 1, which matches the injected trust_corrupt test fault. One real issue: Drone27 reports a heading of -179.39, outside the contract range; check the contract or the sensor.

Appendix: [appendix/index.md](appendix/index.md)

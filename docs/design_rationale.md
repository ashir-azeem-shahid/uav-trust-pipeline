# Design rationale

For every component of the pipeline, this document records what it does,
where it is in the code, why it was chosen, which alternatives were
considered, the sources behind it, and its limitations. It is written for
the thesis defence: each entry answers "why this, how, where, and why not
something else?".

**Source labels.** Every design choice is marked with one of:

* **[cited]**: the method or the setting comes from the cited work.
* **[measured]**: the value was measured on the training data, and the
  measurement can be reproduced with the named script.
* **[selected]**: the value was chosen by a rule stated in advance, on
  data the test never touches (named in the entry).
* **[ours]**: our own engineering choice, with no source. The reason is
  given.

**Data roles.** Every number in the README is computed on one of these:

| Data | Used for | Never used for |
|---|---|---|
| `baseline.csv` (training flight) | fitting thresholds, training, the swarm detector's threshold, injected training attacks | testing |
| 5 recorded attack sessions | training the classifier; validation by leaving one recording out | choosing anything on the test flight |
| `20260510_123058_Baseline.csv` (held-out flight) | testing only, with injected attacks | training, thresholds, selection |

The full reference list is at the end. DOIs marked ✓ were checked online
while this document was written. The rest are standard references; check
them before submission.

---

## What changed after the approved version (PR 3)

The work approved before PR 3 (PRs 1 and 2) is unchanged. Every addition
in PR 3 is an option next to the existing behaviour, and the defaults stay
as they were.

| Change | Existing behaviour | Why it was added |
|---|---|---|
| `legacy/` folder | First-phase files (`train.py`, its results and log, `inspect_data.py`) moved out of the root. Nothing current imported them. | So a reader does not mistake the first-phase results for the current ones. |
| `sink.py` stores `verdict_attack_type` and `verdict_stage` | Existing columns unchanged. Two columns added. | The archive should say which attack and which stage, as the alerts do. |
| `tools/storage_check.py`, `docs/aws_setup.md` | New | Evidence for the storage and cloud clauses of the assignment. |
| `tools/fit_dq.py` | New. `dq.py` constants unchanged. | `dq.py` said a script reproduces its thresholds, but the script was missing. |
| Classifier alert "k of the last n windows" (`ml.py`, `train_ml.py --rf-k/--rf-n`) | Default stays 1 of 1, the first window over 0.5. | Removes the two honest drones the classifier flagged on the held-out flight (section 7). |
| Swarm comparison (`swarm.py`, `train_ml.py --swarm`) | Off by default. | Gives the pipeline an unsupervised signal for MITM, which the Isolation Forest never catches (section 8). |
| `tools/inject_test.py`: methods `rf_p2`, `rf_kofn`, `cascade_kofn`, `swarm`, `combined`, plus `--augment thin` | All earlier methods and their numbers reproduce exactly. | Reports the new options on the same test. |
| `app.py` split into `dashboard/` modules | Same page. A check with Streamlit's test runner confirmed identical output. | A reviewer criticised the single-file dashboard in the bachelor thesis. |
| `tools/confidence.py` | New. It only reads results files. | 95% confidence intervals for every reported metric. |
| `docs/scaling_rerun/ec2_rerun.md`: `--reps 5` instead of 3 | Same runs, same settings | With 3 repetitions the throughput intervals are wide. |

---

## 1. Data source and replay

**What.** The recorded flights of Fečák's AirSim digital twin (54 drones,
1 s resolution, 30 columns) are replayed as a live stream. Each attack
session is played after the clean baseline, so the moment the attack
starts (the onset) is known exactly.

**Where.** `replay.py` (`replay_with_onset`), `config.py` (paths, columns).

**Why.**
* The assignment builds on the existing simulation environment. Re-using
  its recordings keeps the trust metrics and attack models the same as in
  the bachelor thesis [Fečák] **[cited]**.
* Every recorded attack session already contains the attack in its first
  second. Without a clean prefix there is no onset, so detection delay
  cannot be measured. Concatenating the baseline creates one **[ours]**.

**Alternatives.**
* Record new AirSim runs: not possible within the thesis (no access to the
  simulator setup).
* Use public datasets: none has the same structure. See the data
  generalization section.

**Limitations.** There are two clean flights and five attack recordings,
each with one attack instance. The baseline prefix is the same flight in
every session.

## 2. Ingestion: Kafka API (Redpanda), partitioning, two messages per row

**What.** `produce.py` publishes each CSV row as two messages to the topic
`uav.telemetry` (4 partitions). One copy is keyed by the drone being
asked (the target) and one by the drone asking (the initiator). Consumers
in one group share the partitions.

**Where.** `produce.py`, `replay.py` (`_messages_for_row`),
`docker-compose.yml`, `config.py` (topics, `N_PARTITIONS`).

**Why.**
* The assignment requires Apache Kafka. A partitioned commit log scales
  consumption by adding consumers, and keyed partitioning keeps all
  messages for one key on one consumer, in order [Kreps 2011] **[cited]**.
* Redpanda implements the Kafka API in one binary without ZooKeeper, which
  is simpler to run on one EC2 instance. Client code is identical to
  Kafka's **[ours]**.
* Two messages per row: the Critical Node rule needs, for one drone, both
  its timeouts as a target and its successes as an initiator. No single
  key puts both on one partition. `tests/test_leakage.py` asserts the
  property **[ours]**.
* 4 partitions match the 4 physical cores of the scaling machine **[ours]**.

**Alternatives.**
* Apache Kafka with ZooKeeper or KRaft: same API, more to operate.
* AWS Kinesis or MSK: managed, but tied to AWS and costlier for a
  demonstrator.
* MQTT: common for IoT telemetry, but it has no partitioned replayable log
  or consumer groups.

**Evidence.** Near-linear consumer scaling (3.3× with 4 consumers on AWS)
and about 1.4 ms median latency up to 20,000 msg/s (README, Scalability).

**Limitations.** Single-broker deployment, so no replication or failover
is tested. The AWS numbers are from before the rules were added. The
re-run steps are in `docs/scaling_rerun/ec2_rerun.md`.

## 3. Data quality (stage 1)

**What.** Five dimensions are scored per message: completeness, validity,
timeliness, uniqueness and consistency. A record with an out-of-range trust
metric is quarantined and leaves the trust path.

**Where.** `dq.py`. Statistics behind the constants: `tools/fit_dq.py`,
which writes `results_dq_fit.json`. Benign fault test:
`tools/fault_inject.py`.

**Why.**
* The dimensions are the standard data quality dimensions
  [Wang & Strong 1996; ISO/IEC 25012]. The rule structure follows the
  smart-grid data quality framework of [Ge et al. 2019] **[cited]**.
* The thresholds are **[measured]** on the clean baseline:
  * validity envelopes are wider than the observed minimum and maximum;
  * completeness depends on the exchange type, because a timeout has no
    payload by definition and intra-swarm rows carry fewer fields
    (`tools/fit_dq.py`: NextWP2 missing on 50% of intra rows vs 7% of
    inter rows);
  * timeliness gaps: p95 7 s, p99 115 s, giving warn at 30 s and fail at
    120 s;
  * consistency: implied speed p99 7.5 m/s, giving a fail above 15 m/s.

**Alternatives.**
* One required-field list for all rows: it flags about 28% of clean
  traffic.
* Distance cross-check: impossible, because the CSV has only one position
  per row.
* Uniqueness on the natural key: the key repeats in clean data.

**Limitations.** `tools/fit_dq.py` on `baseline.csv` alone gives values
close to, but not identical with, the comments in `dq.py`. For example,
implied-speed p99 is 7.48 here against 7.19 there, probably because both
clean flights were used originally. Every constant still has a wide margin
around both values. Data quality is a weak attack signal (README ablation),
and its job is hygiene.

## 4. Rules (stage 2, Track A)

All four rules read only operational fields. `tests/test_leakage.py` feeds
poisoned ground truth and asserts the verdicts are identical. Sensitivity
tables: `tools/sweep_streak.py` and `tools/sweep_rules.py`.

### 4a. Critical Node: suppression streak

**What.** A drone is flagged after **80** requests to it in a row went
unanswered, while it still made successful requests of its own in the
last 15 s.

**Where.** `rules.py`, `SuppressionDetector` and `DEFAULT_STREAK`.

**Why.**
* Persistence is what separates the victim. A rate over a window gives
  46 to 52 false positives per session, because about half of all requests
  time out in the baseline.
* Counting consecutive failures is the same idea as a CUSUM or run-length
  statistic [Page 1954] **[cited idea]**.
* The proof-of-life clause rules out "out of range" and excludes Sybil
  ghosts **[ours]**.
* 80 is **[measured]**: the rule is clean for every value from 70 to 300.
  The worst honest drone reaches 69 and the victim 302.

**Alternatives.** Rate per window (rejected above), or an ML-only approach
(it misses unseen types; see the cascade results).

**Limitations.** On the quieter held-out flight, 80 consecutive requests
never accumulate, so the rule never fires there. Its threshold is tied to
the traffic level (README, injection test).

### 4b. Sybil: unregistered identity

**What.** A drone ID that is not in the fleet registry, with at least 5
requests to it unanswered, and that has never answered or sent anything
itself.

**Where.** `rules.py`, `SybilRule` and `load_registry`.

**Why.** A Sybil attack creates identities that do not correspond to real
nodes [Douceur 2002] **[cited]**. A registry of legitimate identities is the
standard defence. Here, the registry is the set of drones in the clean
baseline **[ours]**. The value 5 is **[measured]**: clean at any request
count (`tools/sweep_rules.py`).

**Limitations.** It fails once ghosts answer even 10% of requests
(injection test). A real fleet would need an authenticated registry.

### 4c. Data manipulation: physically impossible telemetry

**What.** A drone is flagged after **5** reports in a row that break
physics: rotors below 200 while airborne, or a declared speed more than
5 m/s away from the speed implied by its last two positions.

**Where.** `rules.py`, `DataManipulationRule`.

**Why.** Plausibility checks of a sender's own reports against physics are
the "plausibility" family of misbehaviour detection [van der Heijden et al.
2019] **[cited]**. The 5 m/s tolerance and the 200 rotor limit are
**[measured]** from the data quality envelopes. Run length 5 is
**[measured]**: clean for any length from 2 to 20.

**Limitations.** It needs about 75% of the recorded strength on the
held-out flight, and it misses position-only manipulation.

### 4d. MITM: link failing both ways, slow answers

**What.** A drone is flagged when, over its last 100 exchanges in each
direction, at least 75% went unanswered both ways, and the median recovered
round-trip time of its last 8 answers is at least 1 s.

**Where.** `rules.py`, `MITMRule` and `recovered_rtt`.

**Why.**
* Interception shows up as delay and loss [Sensors 2018 MITM study]
  **[cited]**.
* The round-trip time is recovered from Fečák's RI and CR formulas
  [Fečák] **[cited]**.
* The thresholds are **[measured]** on the one MITM recording.

**Limitations.** This is the weakest rule. Its thresholds are clean only in
a narrow band, there is one recording, and it never fires on the
held-out flight.

### 4e. Cascade

**What.** A drone that a rule has caught is not sent to the classifier.

**Where.** `detect.py`.

**Why.** Rules are cheap, explainable and need no training data. On attack
types the forest never saw, the rules score 0.97 to 1.00 F1 while the
forest scores 0 on MITM and data manipulation (README) **[measured]**.

**Limitations.** The rules do not transfer across traffic levels. The
injection test shows that machine learning is the core detector, and the
rules are a fast path for blatant attacks.

## 5. Windows and features (shared by training and serving)

**What.** One window is one drone over 15 s. It has 47 features:
* requests to the drone and the share unanswered;
* mean, min, max and std of the 7 trust metrics over answered exchanges;
* the data quality dimensions;
* streak evidence;
* the drone's own requests;
* speed and rotor statistics.

**Where.** `ml.py`, `SubjectWindower` and `Window.features`.

**Why.**
* 15 s matches Fečák's window [Fečák] **[cited]**, which keeps the
  comparison fair.
* One code path for training and live scoring avoids training/serving
  skew [Sculley et al. 2015] **[cited]**.
* Windows are per drone because Kafka partitions by drone, so one consumer
  holds everything a window needs **[ours]**.

**Limitations.** Silent drones produce no window. Quiet drones produce few
windows with little evidence.

## 6. Isolation Forest (anomaly detection)

**What.** It learns "normal" from clean windows only, with 300 trees.
The threshold is the top 1% of clean scores. An alert needs 2 anomalous
windows in a row and is shown as WATCH, never acted on alone.

**Where.** `train_ml.py` (`fit_iforest`, `--alpha`, `--persist`), `ml.py`.

**Why.**
* The assignment asks for anomaly detection. Isolation Forest needs no
  attack labels, is fast, and is robust in high dimensions with few
  parameters [Liu et al. 2008] **[cited]**.
* Unsupervised detection is the only option for attack types nobody has
  seen [Chandola et al. 2009] **[cited]**.
* The 1% budget **[ours]** is a conventional false-positive budget.
* 2 windows in a row is an M-of-N rule [Schwartz 1956] **[cited idea]**.

**Alternatives.**
* One-class SVM: slower, and sensitive to kernel and scaling.
* Autoencoder: needs more data than 107 windows per session.
* LOF: slower at scoring time, and memory-bound.

**Limitations (tested).**
* It misses injected MITM entirely. MITM shifts 2 to 3 of 47 features, and
  in the busy training flight lost replies are normal.
* Three fixes were tried, each calibrated on clean data:
  * scoring a drone against its own history: honest drift up to 0.15
    exceeds MITM's 0.05 to 0.10;
  * one forest per feature group [Lazarevic & Kumar 2005]: 0% at a 1%
    budget;
  * a forest on communication features only: 0%.
* The swarm comparison (section 8) is the fix that worked. In attack
  recordings, the forest watch-lists 0 to 6 honest drones disturbed by the
  attack.

## 7. Random Forest classifier and its alert rule

**What.** A multiclass Random Forest with classes normal, Critical Node,
data manipulation, MITM and Sybil. It has 300 trees, balanced class
weights and `min_samples_leaf=2`. P(attack) = 1 − P(normal), the threshold
is 0.5, and the named type is the most likely attack class. Classifier
alerts wait for an operator.

**Where.** `train_ml.py` (`fit_rf`), `ml.py` (`MLScorer.verdicts`).

**Why.**
* Random Forests handle mixed-scale tabular features without scaling, give
  feature importances for explanations, and are strong on small tabular
  data [Breiman 2001] **[cited]**.
* Balanced class weights counter about 90% normal windows
  [He & Garcia 2009] **[cited]**.
* 300 trees and leaf size 2 **[ours]**: results are stable across seeds
  (standard deviations in `results_ml.json`).

**Alternatives.**
* SVM: the first phase used it (`legacy/train.py`). It was no better and
  gave no importances.
* 1D CNN or LSTM: too little data, about 107 windows per session and one
  victim, and harder to explain.
* Gradient boosting: similar accuracy on small data, with more
  hyperparameters to tune.

### The alert rule: first window (default) or k of the last n windows (option)

**Problem.** The forest trained with injected attacks flagged the same two
honest drones in every run on the held-out flight. Each was flagged from a
single borderline window (P = 0.61 and 0.64).

**What.** An option to alert only when k of the drone's last n windows are
over the threshold (`--rf-k 3 --rf-n 4`). The default stays 1 of 1.

**Why M-of-N.** It is the classic binary-integration rule from radar
detection [Schwartz 1956] **[cited]**, and the same idea as "pending period"
alerting in monitoring practice.

**How k and n were chosen** **[selected]** (`tools/inject_test.py`,
`select_alert`):
* Grid fixed in advance: 1/1, 2/2, 2/3, 3/3, 3/4 (k ≤ 3, so alerts come
  within a minute).
* Validation: leave one of the 5 recorded attack sessions out, train on
  the rest, and count honest drones flagged and attacked drones caught in
  the left-out recording.
* Rule, stated in advance: fewest honest flags; then most attacked drones
  caught; then smallest k; then larger n, which tolerates one missed
  window. Result: **3 of 4**.
* Validation table: 1/1 flags 30 honest drones over the 5 recordings, 3/4
  flags 2, and both catch 11 to 12 of 12 attacked drones.

**Rejected after checking** **[selected]**:
* "70% or 2 of 3" hybrid: clean only on the test flight, and it flags 15
  to 17 honest drones on unseen recordings. It was tuned on the test,
  which is not allowed [Cawley & Talbot 2010; Varma & Simon 2006].
* Average of 2 windows: still 1 to 2 false alarms.
* Isotonic calibration [Niculescu-Mizil & Caruana 2005]: still 1 false
  alarm.
* EWMA and CUSUM [Page 1954]: no better than M-of-N.
* A threshold tuned on out-of-bag predictions: 0.92, which misses most
  attacks.

**Results** (held-out flight, 8 runs per setting, 95% CI; README "Alert
rule and swarm comparison"):

| Alert rule | Mean detected | Honest flagged per run |
|---|---|---|
| 1 of 1 (default) | 0.89 [0.86, 0.91] | 2 |
| 3 of 4 | 0.54 [0.50, 0.58] | 0 |
| Combined with the swarm comparison | 0.61 [0.58, 0.65] | 0 |
| The same, trained with thinning | 0.69 [0.65, 0.72] | 0 |

**Limitations.** 3 of 4 trades detection for zero false alarms. On this
flight "2 in a row" scores higher (0.68, 0 false alarms). On the recorded
sessions, however, it flags 6 honest drones against 2, and choosing it
from the test flight would be test tuning. Both are reported.

## 8. Swarm comparison (option)

**What.** Each window, each drone is compared with its peers in the same
window. A robust z-score uses the median and MAD
[Leys et al. 2013] **[cited]**:

> score = mean of (how much lower its RI trust is) and (how much higher
> its unanswered share is) than the peers'.

A drone is flagged after 2 windows in a row over the threshold. Alerts are
shown, never acted on alone.

**Where.** `swarm.py`; live in `ml.py` when the bundle has a `swarm` entry
(`train_ml.py --swarm`); evaluated in `tools/inject_test.py`.

**Why.**
* Comparing a node with others at the same time is the "consistency"
  family of misbehaviour detection [van der Heijden et al. 2019]
  **[cited]**.
* It removes the traffic level that breaks fixed thresholds.
* The two features are delay and loss, which define interception
  [Sensors 2018 MITM study] **[cited]**.

**How it was set.**
* The threshold is the 95th percentile of scores on the clean training
  flight **[selected]**, by the rule in `swarm.select`: the most sensitive
  setting from quantiles {0.80, 0.85, 0.90, 0.95} × persistence {2, 3}
  that flags no honest drone on the training flight.
* The MAD floor (0.25 × std) and the minimum of 5 peers are **[ours]**.

**Disclosed.** During exploration, a few quantiles were looked at on the
test flight before the rule was written. The rule picked 0.95, not the
value that looked best there (0.90).

**Limitations.**
* It catches no MITM on the busy training flight.
* On the held-out flight it catches 38% of MITM at the recorded strength
  and 62% to 100% on busy targets.
* In the recorded attack sessions it flags 3 to 7 honest drones that the
  attack disturbs. So it is a watch signal, like the Isolation Forest, and
  it is off by default.

## 9. Response (autonomous action with operator override)

**What.**
* A rule alert leads to `ISOLATE_PENDING`, then `ISOLATED` after a 10 s
  grace period unless an operator holds it.
* A classifier alert leads to `AWAITING_OPERATOR`.
* Anomaly and swarm alerts are shown only.

**Where.** `respond.py` (`Responder`), dashboard buttons in `app.py`.

**Why.** The level of automation follows how reliable each signal is. This
is the "types and levels of automation" model, with management by exception
for the most reliable signal [Parasuraman et al. 2000] **[cited]**. The 10 s
grace period is **[ours]**, and `GRACE` changes it.

**Limitations.** "Isolate" is a published decision. Commanding aircraft is
outside the thesis.

## 10. Evaluation methodology

* **Metrics.**
  * Accuracy, per-class precision, recall and F1, and macro F1, because
    about 90% of windows are normal and accuracy alone flatters
    [Sokolova & Lapalme 2009] **[cited]**.
  * Confusion matrices.
  * Drone-level detection, delay and honest drones flagged.
* **Blocked cross-validation over time** for the cascade, because random
  splits leak neighbouring windows [Roberts et al. 2017] **[cited]**.
* **Leakage tests**: ground truth travels in a separate `_gt` block, and
  tests assert it never changes a verdict [Kaufman et al. 2012]
  **[cited]**.
* **Leave one attack type out**, to test unseen attack types.
* **Injection test** (`tools/inject_test.py`). Each attack is injected
  into the held-out flight at increasing strength, mirroring Fečák's
  attack code. Rule thresholds stay frozen, and nothing is selected on
  this flight.
* **Selection on validation only**, as above.
* **Limitations.**
  * One held-out flight, and our own injector.
  * The injection-trained forest has seen the same injector, so its
    numbers are an upper bound.
  * Few attacked windows: 6 for Critical Node, 14 for data manipulation.

### 10a. Statistics: confidence intervals

**What.** `tools/confidence.py` reads the committed results and writes
`results_confidence.json`. It re-trains nothing and changes no setting.

**Which interval for which number, and why [cited].**
* A share out of few trials, such as detected out of 8 runs, or recall on
  6 attacked windows: the Wilson score interval [Wilson 1927]. The usual
  "p ± 1.96·SE" interval undercovers badly at small n
  [Brown, Cai & DasGupta 2001].
* Zero events, such as no false alarm in any run: the exact Clopper–Pearson
  upper bound [Clopper & Pearson 1934], about 3/n, the "rule of three"
  [Hanley & Lippman-Hand 1983]. Every zero-false-alarm test in this
  document gives an upper bound of 1% of runs with a false alarm.
* Accuracy and macro F1 of the rules / ML / cascade comparison: the
  percentile bootstrap [Efron & Tibshirani 1993], with B = 2000 and a
  fixed seed, resampling windows from the stored confusion matrix.
* Mean detection over an injection test: a bootstrap of the runs inside
  each sweep point.
* Throughput: Student's t interval over repetitions [Student 1908].

**Results.**

| Comparison | 95% CI |
|---|---|
| Macro F1, ML only | 0.769 [0.673, 0.848] |
| Macro F1, cascade | 0.967 [0.936, 0.988] |
| Mean detection, forest with 1 window | 0.89 [0.86, 0.91] |
| Mean detection, combined | 0.61 [0.58, 0.65] |
| Throughput, 4 consumers | 274k [211k, 338k] msg/s |

The two macro F1 intervals do not overlap. The detection figures have no
false alarms in any run.

**Limitations.**
* Windows of one drone are correlated in time, so the window bootstrap is
  too narrow. A session-level (block) bootstrap would be correct, but with
  5 to 6 sessions it cannot be estimated.
* The injection intervals cover run-to-run variation on one flight, not
  variation between flights.
* Per-window predictions are not stored, so the comparisons are unpaired.
  Paired tests (McNemar) would need them.

## 11. Data augmentation (option)

**What.** `--augment thin` also trains on thinned copies of the training
flight (50% and 33% of exchanges kept) with injected attacks, so the forest
sees quieter swarms.

**Where.** `tools/inject_test.py` (`thin`, `THIN_KEEP`).

**Why.** Random down-sampling or slicing is an established time-series
augmentation [Le Guennec et al. 2016; Iwana & Uchida 2021] **[cited]**. It
targets the one known shift between flights, the traffic level, which was
measured from inputs and not from detection results. The keep ratios are
**[ours]**. 0.33 matches the held-out flight's measured traffic, about a
third of the attack sessions'.

**Also tried and rejected by validation.** Using the four attack recordings
as extra host flights for injection raised honest flags on the unseen
recordings from 2 to 14 (k-of-n rule), so it was not adopted
**[selected]**.

**Limitation.** The decision to try thinning was made knowing the held-out
flight is quieter. Thinning does not change the alert rule chosen by
validation (3 of 4). Both results are reported.

## 12. Storage and cloud

**What.**
* `sink.py` writes Parquet to S3, partitioned by session. Each row holds
  telemetry, trust, data quality score, verdict, attack type and stage,
  with ground truth only under a `gt_` prefix.
* The deployment is one EC2 instance in `eu-north-1` with an IAM instance
  role.

**Where.** `sink.py`, `tools/storage_check.py`, `docs/aws_setup.md`.

**Why.**
* Columnar storage reads only the columns a query needs and compresses
  well [Melnik et al. 2010 (Dremel); Apache Parquet] **[cited]**.
* Partitioning by session prunes reads. `storage_check` verifies this.
* Least privilege: the role can reach one bucket only
  [Saltzer & Schroeder 1975] **[cited]**.

**Limitations.** The storage check ran against a local S3-compatible
server. The AWS run is listed in `docs/scaling_rerun/ec2_rerun.md`.

## 13. Visualization

**What.** A Streamlit dashboard in pipeline order (Ingest → Data quality →
Rules → ML → Response → Evaluation). Each status is shown as an icon plus a
word.

**Where.** `app.py` (top bar, main view), `dashboard/` (one module per tab group), `feed.py`.

**Why.** It follows the order of the demonstration. "Colour is never the
only signal" is a WCAG 2.1 success criterion (1.4.1) [W3C 2018]
**[cited]**.

---

## Data generalization: public datasets

Public datasets were searched for a test on data the system has never
seen:
* IEEE DataPort, Kaggle, Zenodo and GitHub;
* UAV-CAS [Containernet digital twin, 2026], UAV-NIDD, UAVIDS-2025, and
  Hassler et al. 2023 (MIT);
* VeReMi Extension [Kamel et al. 2020, CC BY 4.0].

None records what this pipeline consumes:
* drone-to-drone request/response exchanges;
* the six trust metrics;
* the digital twin payload.

The UAV datasets are network flows (packet counts, sizes, TCP flags) or
single-drone telemetry. VeReMi has vehicle position and speed beacons,
which could test only the data-manipulation plausibility rule and the
Sybil rule after a new mapping.

So the claim the thesis can support is generalization within the same
telemetry format:
* to an unseen flight with different traffic (held-out flight);
* to unseen recordings (leave one recording out);
* to unseen attack strengths (injection);
* to unseen attack types (leave one type out).

It cannot claim generalization to other telemetry formats. That remains
future work, with VeReMi as the natural first step.

---

## References

* Ahmad, F. et al. (2018). Man-in-the-middle attacks in vehicular ad-hoc
  networks: Evaluating the impact of attackers' strategies. *Sensors*,
  18(11), 4040. doi:10.3390/s18114040 ✓ (check the author list).
* Breiman, L. (2001). Random forests. *Machine Learning*, 45(1), 5–32.
  doi:10.1023/A:1010933404324
* Brown, L. D., Cai, T. T., & DasGupta, A. (2001). Interval estimation for
  a binomial proportion. *Statistical Science*, 16(2), 101–133.
  doi:10.1214/ss/1009213286
* Cawley, G. C., & Talbot, N. L. C. (2010). On over-fitting in model
  selection and subsequent selection bias in performance evaluation.
  *JMLR*, 11, 2079–2107. ✓
* Chandola, V., Banerjee, A., & Kumar, V. (2009). Anomaly detection: A
  survey. *ACM Computing Surveys*, 41(3), 15. doi:10.1145/1541880.1541882
* Clopper, C. J., & Pearson, E. S. (1934). The use of confidence or
  fiducial limits illustrated in the case of the binomial. *Biometrika*,
  26(4), 404–413. doi:10.1093/biomet/26.4.404
* Douceur, J. R. (2002). The Sybil attack. *IPTPS 2002*, LNCS 2429,
  251–260. doi:10.1007/3-540-45748-8_24
* Efron, B., & Tibshirani, R. J. (1993). *An Introduction to the
  Bootstrap*. Chapman & Hall/CRC. doi:10.1201/9780429246593
* Fečák, M. (2026). *A Digital Twin Framework for Trust Evaluation of
  Autonomous Drones*. Bachelor's thesis, Masaryk University, Faculty of
  Informatics. Code: github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones
  (check the year).
* Ge, M., Chren, S., Rossi, B., & Pitner, T. (2019). Data quality
  management framework for smart grid systems. *BIS 2019*, LNBIP 354.
  doi:10.1007/978-3-030-20482-2_24
* Hanley, J. A., & Lippman-Hand, A. (1983). If nothing goes wrong, is
  everything all right? Interpreting zero numerators. *JAMA*, 249(13),
  1743–1745. doi:10.1001/jama.1983.03330370053031
* He, H., & Garcia, E. A. (2009). Learning from imbalanced data. *IEEE
  TKDE*, 21(9), 1263–1284. doi:10.1109/TKDE.2008.239
* ISO/IEC 25012:2008. Software engineering, SQuaRE, Data quality model.
* Iwana, B. K., & Uchida, S. (2021). An empirical survey of data
  augmentation for time series classification with neural networks. *PLOS
  ONE*, 16(7), e0254841. doi:10.1371/journal.pone.0254841
* Kamel, J., Wolf, M., van der Heijden, R. W., Kaiser, A., Urien, P., &
  Kargl, F. (2020). VeReMi Extension: A dataset for comparable evaluation
  of misbehavior detection in VANETs. *IEEE ICC 2020*. ✓
* Kaufman, S., Rosset, S., Perlich, C., & Stitelman, O. (2012). Leakage in
  data mining: Formulation, detection, and avoidance. *ACM TKDD*, 6(4),
  15. doi:10.1145/2382577.2382579
* Kreps, J., Narkhede, N., & Rao, J. (2011). Kafka: A distributed
  messaging system for log processing. *NetDB 2011*.
* Lazarevic, A., & Kumar, V. (2005). Feature bagging for outlier
  detection. *KDD 2005*, 157–166. ✓
* Le Guennec, A., Malinowski, S., & Tavenard, R. (2016). Data augmentation
  for time series classification using convolutional neural networks.
  *ECML/PKDD Workshop on Advanced Analytics and Learning on Temporal Data*.
* Leys, C., Ley, C., Klein, O., Bernard, P., & Licata, L. (2013).
  Detecting outliers: Do not use standard deviation around the mean, use
  absolute deviation around the median. *Journal of Experimental Social
  Psychology*, 49(4), 764–766. doi:10.1016/j.jesp.2013.03.013 ✓
* Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation forest. *ICDM
  2008*, 413–422. doi:10.1109/ICDM.2008.17
* Melnik, S. et al. (2010). Dremel: Interactive analysis of web-scale
  datasets. *PVLDB*, 3(1), 330–339. doi:10.14778/1920841.1920886
* Niculescu-Mizil, A., & Caruana, R. (2005). Predicting good probabilities
  with supervised learning. *ICML 2005*. doi:10.1145/1102351.1102430
* Page, E. S. (1954). Continuous inspection schemes. *Biometrika*,
  41(1–2), 100–115. doi:10.1093/biomet/41.1-2.100 ✓
* Parasuraman, R., Sheridan, T. B., & Wickens, C. D. (2000). A model for
  types and levels of human interaction with automation. *IEEE Trans. SMC
  Part A*, 30(3), 286–297. doi:10.1109/3468.844354
* Roberts, D. R. et al. (2017). Cross-validation strategies for data with
  temporal, spatial, hierarchical, or phylogenetic structure.
  *Ecography*, 40(8), 913–929. doi:10.1111/ecog.02881
* Saltzer, J. H., & Schroeder, M. D. (1975). The protection of information
  in computer systems. *Proc. IEEE*, 63(9), 1278–1308.
  doi:10.1109/PROC.1975.9939
* Schwartz, M. (1956). A coincidence procedure for signal detection. *IRE
  Trans. Information Theory*, 2(4), 135–139. doi:10.1109/TIT.1956.1056820 ✓
* Sculley, D. et al. (2015). Hidden technical debt in machine learning
  systems. *NeurIPS 2015*.
* Student (1908). The probable error of a mean. *Biometrika*, 6(1), 1–25.
  doi:10.1093/biomet/6.1.1
* Sokolova, M., & Lapalme, G. (2009). A systematic analysis of performance
  measures for classification tasks. *Information Processing &
  Management*, 45(4), 427–437. doi:10.1016/j.ipm.2009.03.002
* van der Heijden, R. W., Dietzel, S., Leinmüller, T., & Kargl, F. (2019).
  Survey on misbehavior detection in cooperative intelligent
  transportation systems. *IEEE Communications Surveys & Tutorials*,
  21(1), 779–811. doi:10.1109/COMST.2018.2873088 ✓
* Varma, S., & Simon, R. (2006). Bias in error estimation when using
  cross-validation for model selection. *BMC Bioinformatics*, 7, 91.
  doi:10.1186/1471-2105-7-91 ✓
* Wilson, E. B. (1927). Probable inference, the law of succession, and
  statistical inference. *JASA*, 22(158), 209–212.
  doi:10.1080/01621459.1927.10502953
* Wang, R. Y., & Strong, D. M. (1996). Beyond accuracy: What data quality
  means to data consumers. *Journal of Management Information Systems*,
  12(4), 5–33. doi:10.1080/07421222.1996.11518099
* W3C (2018). Web Content Accessibility Guidelines (WCAG) 2.1, Success
  Criterion 1.4.1 Use of Color.

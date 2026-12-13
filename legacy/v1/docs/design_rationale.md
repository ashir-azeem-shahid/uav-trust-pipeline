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
| Synthetic flights (`synth.py`, seed 2026) | testing the frozen pipeline only (section 21) | training, thresholds, selection, generator settings |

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
| `app.py` split into `dashboard/` modules | Same page. A check with Streamlit's test runner confirmed identical output. | A reviewer criticised the single-file dashboard of the testbed (Fečák, 2026). |
| `tools/confidence.py` | New. It only reads results files. | 95% confidence intervals for every reported metric. |
| `docs/scaling_rerun/ec2_rerun.md`: `--reps 5` instead of 3 | Same runs, same settings | With 3 repetitions the throughput intervals are wide. |

---

## What changed after Danish's review (PR 4, 2026-12-06)

Danish's review asked for: a clear data source; three trust states; data
quality tied to standards and to industry tools; methods for unlabelled
data (SVM, graph centrality); rules grounded in standards; a fully
automatic decision; a comparison of SVM, CNN and Random Forest with
figures. Everything approved before stays as it was. The approved results
reproduce exactly: `train_ml.py` with default settings gives a
`results_ml.json` identical to the committed one, except for timings.

| Change | Existing behaviour | Why it was added |
|---|---|---|
| S3 raw zone: `sources.py`, `tools/upload_raw.py`, `--source` / `UAV_SOURCE` on `produce.py`, `detect.py`, `train_ml.py` | Default source is still the local folder | The data path is now AirSim CSV, then S3 `raw/`, then the pipeline. The raw files are unlabelled input, checked by SHA-256 (section 14). |
| Three trust states with SPRT and a 15 s override window (`trust_state.py`, `respond.py --policy states`) | `--policy operator` keeps the approved policy. Without SPRT parameters in the bundle, `respond.py` falls back to it. | The decision is fully automatic, with no human in the loop. A person may still confirm, overrule or release (section 15). |
| One-Class SVM (`unsup.py`) and communication-graph centrality (`graph.py`) as extra ML readings (`train_ml.py --unsupervised`) | Off by default. Model inputs unchanged: the graph edges live in `Window.meta`, not in the features. | Unsupervised methods for unlabelled data (section 16). |
| Model comparison (`tools/compare_models.py`, `docs/model_comparison/`) | New | Random Forest, SVM and 1D-CNN on the same splits, with figures (section 17). |
| Data contract, ODCS v3.2.0 (`contracts/`, `contract.py`, `detect.py --contract`) | Off by default. On the recorded sessions it rejects nothing and changes no verdict (test). | One agreed, testable format at ingest (section 18). |
| Feed checks (`observability.py`) | Run with `--contract` | Freshness, volume and schema drift: problems a check on a single record cannot see (section 18). |
| Data quality score with bands (`dq.band`, `tools/dq_report.py`, dashboard) | Reporting only; no verdict changes | One readable number per drone, window and session (section 18). |
| Quarantine zone (`sink.py --quarantine`) | Off by default; the main archive is unchanged | Rejected records can be found and replayed (section 18). |
| Soda Core check of the archive (`tools/odcs_to_soda.py`, `tools/soda_check.py`) | New, own environment | An independent engine checks the stored data against the same contract (section 18). |
| Rule verdicts carry a STRIDE threat category (`rules.RULE_STRIDE`) | One added field | Each rule is tied to a standard threat model (section 19). |
| Dashboard: trust-state table with evidence, countdown with Confirm / Overrule, data quality bands, feed checks | Unchanged when the earlier policy runs | The operator sees why a drone is in its state (section 15). |
| Dropped: severity regression (R², RMSE) | Not built | Its only target would be the attack strength our own injector sets, which makes the regression circular. The metrics stay precision, recall, F1 and confusion matrices, with intervals. |

---

## What changed after PR 4: the session report (2026-12-07)

Ashir asked for a one-page report at the end of every pipeline session,
to see what happened and what went wrong, in the spirit of the "archive
break records" of Collibra Data Quality. Everything approved stays as it
was: with the default flags, `sink.py` writes the same archive as before
(test: `tests/test_session_report.py`, archived rows are identical with
and without `--events`).

| Change | Existing behaviour | Why it was added |
|---|---|---|
| `sink.py --events` with `session_events.py`: ML alerts, trust-state changes, contract warnings under `_events/`, and a run card `run.json` under `_runs/` | Off by default. Archived rows unchanged. The leading `_` keeps both out of a plain read of the archive root. | The record archive held only rule verdicts: the ML alerts, the trust states and the run's settings were lost when the run ended (section 20). |
| `sink.py --fault/--fault-rate/--fault-seed` | Off by default | Replays with the benign faults of `faults.py`, as `produce.py` already could, so the report can show quarantine. |
| `sink.py --name` (Kafka mode) | Default `live`, as before | Replaces the `live` prefix of the session folders, so runs can be kept apart. |
| All-flights live runs: with `--events`, each flight (PR 5's neutral flight number) gets its own events and run card; the report writes one report per session plus an index | Session folders as PR 5 made them (`live-flight-<n>`) | A new flight is a new mission with fresh state (PR 5), so it gets its own report. |
| `pyyaml` in `requirements.txt` | Was only in `requirements-soda.txt` | `contract.py` needs it for `--contract`, and the recorder checks the contract; a fresh Codespace without it fails at startup. |
| `tools/session_report.py` and `tools/report_page.py`: one page per run (HTML, Markdown, JSON), with a detailed report per flight as appendix | New. Reads the archive only, local or S3. Changes no verdict. | Section 20. |

---

## What changed after PR 7: the synthetic-flight test (2026-12-08)

Ashir asked whether the pipeline also works on data it was not trained
on. Nothing approved changes: every addition is a new file or a new option
that is off by default, the models and thresholds are frozen, and the
results go to their own file.

| Change | Existing behaviour | Why it was added |
|---|---|---|
| `synth.py`: synthetic flights from scratch, in the recorded CSV schema | New file | Section 21: answers the circularity critique (the live run tests the models on their own training flights). |
| `produce.py --synthetic DIR` | Off by default; without it the producer streams the recordings as before | Sends the synthetic flights through the same live Kafka path. |
| `replay.replay_files()` | New function; `replay_all()` unchanged | One synthetic CSV is one whole flight (clean part, then the attack), so no baseline is put in front of it. |
| `sink.py --from-synthetic DIR` | Off by default | The same per-flight archive without a broker, for a quick check and the tests. The thesis numbers come from Kafka. |
| `tools/synth_eval.py`, `tools/synth_fidelity.py`, `tools/synth_run.sh` | New | Scoring with the success criteria fixed in advance, the fidelity check, and the one-script run. |
| `rules_extra.py`, `detect.py --extra-rules`, `sink.py --extra-rules`, `tools/fit_extra_rules.py` | Off by default; without the option every verdict is unchanged (tested) | Section 22: Ashir asked to raise detection of weak attacks; three checks kept after testing on synthetic and real flights, one (LINK) left out. |
| `tools/synth_run.sh`: `EXTRA`, `RESULT`, `LOGS`; consumer groups reset before a live run | Defaults as before | A second run on the same broker (with the extra rules) starts clean and writes its own result file. |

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
  the testbed recordings (Fečák, 2026) **[cited]**.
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
  [Wang & Strong 1996; ISO/IEC 25012] **[cited]**. Each rule names its
  dimension, severity, threshold and remediation **[stated rule]**.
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

### 3a. Which faulty records are quarantined, and which are flagged and kept

**The rule.** A record is quarantined only when it is unusable or
impossible by definition. Two things trigger that: a trust metric outside
[0, 1], which is a probability and cannot be anything else, or a record
whose mean score over the five dimensions is below 0.5, meaning several
dimensions failed at once (`dq.py`). With `--contract` on, a format break
(wrong type, missing required field, unknown exchange type) also
quarantines the record. Every other failed check **flags** the record: its
data quality score drops and the reason is recorded, but the record still
goes on to the rules and ML.

**Why plausible-but-suspicious values are kept.** Noise, a GPS jump, a
missing field, a duplicate, or a position or speed outside the fitted
envelope can come from a faulty sensor, but they are also exactly what
an attack produces. The data manipulation rule detects a drone because its
reports break physics. If data quality removed those records first, it
would hide the attack from the stage built to detect it. So data quality
decides whether a record can be used. It does not decide whether the drone
behind it is honest.

**Is "out of range" being kept intended?** Yes. The ranges for position,
speed, distance and rotor speed are **[measured]** envelopes, fitted on the
clean flight with a margin (`tools/fit_dq.py`), not physical laws. The data
contract marks each of them `severity: warning`, with the note "a
plausibility check, not a format rule: an attack can produce such values,
so the record is NOT rejected (the data manipulation rule reads them)"
(`contracts/uav_telemetry.odcs.yaml`). A trust metric outside [0, 1] is
different, because no honest process can produce it.

**Evidence.** Run with `tools/check_faults_speed.py` on all five recorded
flights, with rules, data quality, ML and trust states, 5% of records
faulty, seed 7. Results are in `results_faults_speed.json`.

| Fault | Quarantined (per flight) | Flagged share of all records | Attackers caught | Honest drones raised | Decisions vs no fault |
|---|---|---|---|---|---|
| none | 0 | 1.7 to 4.1% | all (12 of 12) | 0 | — |
| sensor_noise | 0 | 1.7 to 4.1% | all | 0 | same |
| out_of_range | 0 | 3.4 to 7.3% | all | 0 | same |
| trust_corrupt | 168 to 228 | 3.4 to 7.2% | all | 0 | same |
| dropout | 0 | 3.5 to 7.4% | all | 0 | same |
| duplicate | 0 | 3.5 to 7.2% | all | 0 | same |
| position_jump | 0 | 2.5 to 6.0% | all | 0 | same |

No fault changed any decision on any flight, and no honest drone was raised.
The same script plays each flight at 1x and at 50x, one real second at a
time, and finds identical decisions (drone, state, attack type, second).
The speed setting only paces the stream. The 15 s override window runs in
real seconds in the dashboard, so it is the one thing speed affects there.

**Why 5%.** 5% is a demonstration default, chosen so the dashboard shows
the data quality stage at work without the fault dominating the flight. It
does **not** come from a citation, and should not be presented as one. Real
deployments vary widely: a 2024 low-cost IoT monitoring network found about
0.5% unreliable values and 1.4% outliers [Parmar et al. 2024], while a 2026
greenhouse deployment found dropouts over 26.4% of the time span and
stuck-at or out-of-range faults on 2.9 to 73% of single sensors [Lamhour et
al. 2026]. Because no single rate is "the" rate, the result is stated as a
sweep: `tools/sweep_fault_rate.py` runs every fault type on every flight at
1, 5, 10, 20 and 50% of records, and reports the lowest rate at which a
decision changes or an honest drone is raised
(`results_fault_rate_sweep.json`).

**Sensitivity result.** `tools/sweep_fault_rate.py` on the real recordings,
with rules, data quality, ML and trust states, seed 7, all five flights
(`results_fault_rate_sweep.json`):

| Fault | 1% | 5% | 10% | 20% | 50% |
|---|---|---|---|---|---|
| sensor_noise, out_of_range, dropout, duplicate | no change | no change | no change | no change | no change |
| position_jump | no change | no change | 1 honest drone Malicious (MITM flight) | 2 to 3 honest drones per flight | 3 to 6 per flight |
| trust_corrupt | no change | no change | no change | 1 honest drone (second data manipulation flight) | 1 honest drone on 3 of 5 flights |

Every attacker was caught at every rate, on every flight, with every fault.
Faults never hid an attack. At high rates they added honest drones as
Malicious, and only two fault types did so.

**Why GPS jumps look like data manipulation.** The data manipulation rule
(`rules.py`) fires when 5 answered reports in a row from one drone break
physics: the declared speed disagrees by more than 5 m/s with the speed
implied by two consecutive positions. A 250 m position glitch does exactly
that, and costs two broken reports, the jump and the jump back, because
every report becomes the next reference. At 10 to 20% of records, the
chance of 5 broken reports in a row from one drone is no longer negligible
over thousands of reports, so the rule fires on an honest drone and names it
"DataManipulation". The comment in `rules.py` estimated this chance as
0.2^5 per report at 20%, but that counts each glitch once, not twice, so it
understates the effect. From the data alone, a GPS that glitches on every
few reports and a drone whose position is being forged are hard to tell
apart. Both send positions that contradict their own speed, which is why the
rule relies on persistence.

**Why heavy trust corruption raises a drone.** At 20 to 50%, data quality
quarantines 800 to 2,300 records per flight, which takes them out of the
trust path. A drone whose answers are mostly removed then looks to the rules
like a drone whose answers stop arriving or arrive broken. The raised drones
were named Critical Node (suppression) or MITM, the two rules that look at
missing or failed exchanges. This explanation is inferred from the rule
types, not traced message by message.

**How to state it.** Up to 5% of faulty records, which covers the low end of
the field rates above, no fault changes any decision. Up to 50%, four of the
six fault types still change nothing. GPS jumps on 10% or more of records,
and trust corruption on 20% or more, can make an honest drone Malicious. A
real deployment would need either a per-drone sensor-health signal or a
longer persistence for the data manipulation rule. Neither is built, and
changing `DM_CONSECUTIVE` now would mean re-checking every approved result.

**Limitation.** Quarantine is decided per record, by that record's own
scores, so a higher fault rate quarantines more records of the same kind
but never changes which kind is quarantined. A sensor that fails on most
of its records therefore stays flagged-and-kept record by record. There is
no per-drone "sensor health" escalation, and flagged-and-kept relies on the
rules and ML staying robust to the bad values. The sweep measures how far
that holds.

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

## 14. Data source: the S3 raw zone

**What.** The recorded AirSim CSVs are uploaded unchanged to an S3 prefix
`raw/`, with a SHA-256 manifest (`tools/upload_raw.py`). The pipeline reads
them from there with `--source s3://bucket/uav/raw/` or `UAV_SOURCE`. The
full path is AirSim CSV, then S3 `raw/`, then `produce.py`, Redpanda,
`detect.py`, and finally `sink.py`, which writes S3 Parquet (plus
`quarantine/`).

**Where.** `sources.py`, `config.set_source`, `tools/upload_raw.py`,
`tests/test_sources.py`.

**Why.**
* The raw zone keeps the simulator's bytes, so every result can be traced
  back to the exact input **[ours]**.
* Nothing is labelled or classified in the raw zone. The three trust
  states are the pipeline's output (section 15).
* Each downloaded file is checked against the manifest, and a tampered
  file is refused. This gives traceability in the sense of ISO/IEC 25012
  **[cited]**.

**Alternatives.** Reading S3 objects directly with s3fs on every replay.
The local cache plus hash check is simpler and gives the same bytes.

**Limitations.** The cache is a local folder, and the first read downloads
about 5 MB.

## 15. Three trust states, decided automatically

**What.**
* **TRUSTWORTHY**: no evidence against the drone, or the evidence cleared
  it.
* **MONITOR**: the evidence leans towards an attack but has not reached
  the limit.
* **MALICIOUS**: a rule named an attack, or the evidence reached the
  limit. The drone is isolated 15 s later unless an operator overrules.

**Where.** `trust_state.py`, `respond.py` (`--policy states`),
`train_ml.py --states`, `tools/eval_states.py`, `results_states.json`,
`tests/test_trust_state.py`.

**How the evidence is weighed.**
* Every 15 s window, four detectors give a yes or no for each drone:
  Isolation Forest, One-Class SVM, low PageRank, and the Random Forest.
* The observation is k, the number of detectors that said yes.
* p0(k) and p1(k) are measured on training data only: the post-onset
  windows of the training sessions, with honest and attacked windows
  counted separately. The forest's calls are out of fold, from the same
  blocked folds as the cascade evaluation, so the forest is not judged on
  windows it was trained on.
* Each window adds log(p1(k) / p0(k)) to the drone's evidence. This is a
  sequential probability ratio test [Wald 1945].
* The limits come from two error rates fixed as policy: alpha = 1% (chance
  of isolating an honest drone) and beta = 5% (chance of clearing an
  attacked drone). Wald's formula gives an upper limit of
  ln(0.95 / 0.01) = 4.55 and a lower limit of ln(0.05 / 0.99) = −2.99
  **[selected]**.
* After 8 windows (2 minutes) without a decision, the side the evidence
  leans to decides (truncated SPRT) **[ours]**.

**Measured steps** on the deployed training set (`results_states.json`):
k = 0 gives about −2.9, k = 3 gives +4.0, and k = 4 gives +4.7. One clean
window clears a drone. Two windows in which three detectors agree make it
MALICIOUS.

**Who names the attack.**
* The rule, if one fired.
* Otherwise the forest's most likely class, marked "ML (unconfirmed)".
* Otherwise "unknown anomaly".

ML owns the state decision, as the assignment asks: "ML-based trust
classification". The rules name the type when they can.

**The 15 s override window (human on the loop).**
* When a drone becomes MALICIOUS, the isolation is announced with a 15 s
  deadline. An operator may Confirm or Overrule. With no click, the
  isolation is applied automatically.
* 15 s is one window. No new evidence arrives sooner, so waiting longer
  gains nothing **[ours, stated rule]**.
* Release reverses an isolation, as the EU AI Act, Art. 14(4)(d), asks
  ("disregard, override or reverse the output").
* Every override is logged next to the automatic decision.
* This is level 3 in the autonomy model of [Srinivas et al. 2025]: the
  system acts and a person reviews. It also follows the "safe automatic
  default" argued for trusted swarms by [Borghoff et al. 2026]. Feeding
  detector flags into an SPRT to declare a device compromised is the
  design of [Mainuddin et al. 2024].

**Results** (`tools/eval_states.py`). No operator clicks in any of these
runs, so every number is the fully automatic path.

* **Recorded sessions, attack type held out:**
  * all 5 attacks isolated, each named correctly by its rule;
  * 0 false isolations;
  * 22 honest drone-episodes reached MONITOR, and none went further.
* **Held-out clean flight:** 0 false isolations and 0 MONITOR.
* **Injected into the held-out flight** (32 runs, recorded strength):
  * 20 of 32 attacks isolated (0.63, 95% CI 0.45–0.77);
  * 0 false isolations;
  * the same as the baseline policy (rule, or forest 3 of 4 windows).
  * By attack type:
    * MITM: 0 of 8 caught;
    * Critical Node: 4 of 8, all named by ML;
    * data manipulation: 8 of 8;
    * Sybil: 8 of 8.
  * Detection is slower for data manipulation (median 100 s against
    61 s) and faster for Critical Node (151 s against 173 s).
* **Fečák's own two-state `Trust_Label`** (a cut at `Trust_Score` 0.5),
  taken per drone as the majority label after the onset, marks 211 of the
  262 honest drone-sessions MALICIOUS. Our states mark none.

**Limitations.**
* Wald's bounds assume independent windows, and one drone's consecutive
  windows are correlated. So 1% and 5% are design targets, not
  guarantees; the measured rates above are what to report.
* MITM on the quieter held-out flight is still missed, as in PR 3.
* "Isolate" is a published decision.

## 16. Unsupervised readings: One-Class SVM and graph centrality

**What.**
* **One-Class SVM**: an RBF kernel on standardised window features
  [Schölkopf et al. 2001]. nu = 0.05 **[selected]**. The alarm threshold
  is the 99th percentile of the clean windows' scores, the same rule as
  the Isolation Forest **[selected]**.
* **Communication graph**, one per window: an edge R → S, weighted by the
  answered requests from R to S. Two scores per drone:
  * PageRank [Page et al. 1999], damping 0.85;
  * eigenvector centrality on the undirected graph [Bonacich 1972].
* Both scores are scaled by the swarm size, and a drone is flagged when
  its score falls in the clean flight's 1% tail.

**Where.** `unsup.py`, `graph.py`, `ml.MLScorer._extra`,
`tests/test_graph.py`.

**Why.**
* Thresholds on one drone's own numbers ignore the swarm. Centrality asks
  how much the swarm can rely on the drone: ghosts and cut-off drones
  fall to the floor.
* Critical drones in a swarm are identified by communication-graph
  centrality in [Complex & Intelligent Systems 2024].
* The One-Class SVM is the standard second unsupervised detector for
  unlabelled UAV data [Etemadi & Ahmed 2026; Islam et al. 2025].

**Which graph score feeds the trust state.** PageRank was declared primary
before any measurement, because eigenvector centrality is undefined for
nodes that only receive. The comparison afterwards showed that eigenvector
centrality separates better on this data:

| Detector | F1 | AUC |
|---|---|---|
| Low eigenvector centrality | 0.77 | 0.90 |
| Low PageRank | 0.07 | 0.72 |

PageRank's teleport step spreads rank evenly over drones that never
answer, so ghosts end up level with quiet honest drones. The choice was
**not** switched after seeing these numbers, because switching would be
selection on the test data. The thesis reports both.

**Limitations.** With several consumers, each one sees only the part of
the graph it holds.

## 17. Model comparison: Random Forest, SVM, 1D-CNN

**What.**
* Five supervised models on identical splits:
  * the deployed forest;
  * an SVM with RBF kernel, standardised, balanced, scikit-learn defaults;
  * a forest and an SVM on the drone's last 4 windows;
  * a 1D-CNN over those 4 windows (two Conv1d layers, 300 epochs, fixed
    in advance).
* Two splits:
  * known attack types: blocked 5-fold cross-validation;
  * unseen types: leave one type out.
* Four unsupervised detectors.

**Where.** `tools/compare_models.py`, `results_model_comparison.json`,
`docs/model_comparison/*.png`.

**Results** (macro F1, 95% bootstrap CI):

| Model | Macro F1 | 95% CI |
|---|---|---|
| Random Forest | 0.75 | 0.66–0.84 |
| 1D-CNN | 0.75 | 0.67–0.81 |
| RF, 4 windows | 0.69 | |
| SVM, 4 windows | 0.68 | |
| SVM | 0.66 | 0.55–0.71 |

* The intervals overlap.
* On unseen types, every model scores 0 on data manipulation.
* On unseen MITM, only the CNN scores above 0 (0.24).
* Among the unsupervised detectors, the Isolation Forest has the best AUC
  (0.98).

**Why the forest stays deployed.**
* It is as accurate as the CNN.
* It is much cheaper to train and to explain.
* It needs one window, not four.

This agrees with recent UAV intrusion-detection comparisons, where tree
ensembles lead [Zarkadis & Douligeris 2026; Islam et al. 2025].

**Limitations.** There are few attacked windows (6 to 120 per class), so
per-class F1 values move by 0.1 to 0.3 with one window more or less.

## 18. Data quality: ideas taken from industry data quality and observability tools

Four ideas from leading data quality and observability vendors (Soda,
Collibra) are adopted, each closing a gap in the approved data quality
stage.

| Idea (source) | Gap it closes | Where | Tested by |
|---|---|---|---|
| **Data contract** (Soda data contracts; format: Open Data Contract Standard v3.2.0, Bitol / Linux Foundation) | `dq.py` scored a broken format as low quality and carried on. The contract rejects it at ingest with the clause it broke. | `contracts/uav_telemetry.odcs.yaml`, `contract.py`, `detect.py --contract` | `tests/test_contract.py`: valid ODCS (official JSON Schema), format breaks rejected, plausibility only warned, no verdict changes on recorded data |
| **Feed monitors**: freshness, volume, schema (Soda / Collibra monitors; windowed checks on streams [Papastergios & Gounaris 2025]) | Every check ran on a record, so a stopped feed looked clean. | `observability.py` | `tests/test_contract.py` |
| **Score with Passing / Warning / Failing bands** (Collibra Data Quality & Observability: passing / active × 100; 90 and 76) | There was no per-drone or per-session score. | `dq.band`, `tools/dq_report.py`, dashboard | `results_dq_score.json` |
| **Quarantine zone** | Quarantined records sat in the main archive with nothing to find them by. | `sink.py --quarantine` | `tests/test_contract.py` |

**Design decisions.**
* Physical envelopes, such as rotor speed in [200, 900], are
  *warnings* in the contract, not rejections. An attack produces such
  values, and the data manipulation rule must still see them. Format
  rules (type, required, allowed values, trust in [0, 1]) are errors.
* Low volume is not checked per window. The clean held-out flight itself
  has silent windows, so the check would raise false alarms. A stopped
  feed is caught by freshness instead.

**Second engine.** `tools/odcs_to_soda.py` converts the ODCS contract into
Soda Core 4's contract language, because Soda does not read ODCS. Soda then
checks the archived Parquet through DuckDB (`tools/soda_check.py`).

On the five archived sessions (35,885 rows), 23 of 24 checks pass, 0 fail,
and 1 warns: the rotor-speed plausibility check, which is exactly the data
manipulation attack (`results_soda.json`). Before 2026-12-09 the heading
check warned too, on 11 records whose heading had wrapped past ±180°: the
simulator reports heading as −180..180, and the envelope was 0..360. The
envelope now follows the source.

**Cross-check in the dashboard.** `dq_crosscheck.py` runs our contract
code (the same `contract.py` used at ingest) over the archived Parquet and
lines it up with Soda's result, check by check. The Data quality tab shows
both, with a button to re-run each; pointed at the live sink's folder it
compares the archive as it grows. On the five archived sessions and on the
live Sybil run, the two engines agree on 24 of 24 checks with identical
failing-row counts. Agreement shows that the in-pipeline check does what the
contract says; a disagreement would point to the clause where one
implementation is wrong.

**Standards.**
* The dimensions follow ISO/IEC 25012, as mapped in [Miller et al. 2024].
* Uniqueness and validity are defined as in DAMA-DMBOK2 (2024 revision).
* ODCS calls validity "conformity".

**Enterprise governance (design idea, not deployed).** With a governance
catalog such as Collibra:
* S3 `raw/` and the processed Parquet are registered as data assets.
* Lineage runs from CSV to S3 raw to `uav.telemetry` to Parquet.
* `results_dq_score.json` is ingested as results from an external data
  quality tool.
* Scores roll up from drone to fleet to a "Telemetry trustworthiness"
  business term (Collibra calls this an "aggregation path").
* Each contract clause gets an owner.

No catalog API is called, and no non-public material is used.

## 19. Rules and threat categories

Each rule now carries its threat category in the STRIDE model, as adapted
to UAV systems by xT-STRIDE [Yerden et al. 2025]. The attack taxonomy
follows [Wang et al. 2025, ACM Computing Surveys].

| Rule | STRIDE category | Property broken |
|---|---|---|
| Sybil | Spoofing | authenticity |
| Critical Node | Denial of service | availability |
| Data manipulation | Tampering | integrity |
| MITM | Tampering / Information disclosure | integrity, confidentiality |

The thresholds are unchanged, with their sources in section 4. A rule
names the attack type. The ML states and the SPRT decide when there is no
rule. Rules have no training data, so they can name types the forest never
saw; that is why the type comes from the rule when one fires (section 15,
unseen-type results in section 17).

**Process standard.** The flow from detection through triage (the three
states) to containment (isolation) follows NIST SP 800-61 Rev. 3 (2025),
which is organised around the CSF 2.0 Detect and Respond functions.

## 20. Session report

**The page.** At the end of a run, `tools/session_report.py` writes one
page for the team to discuss (`reports/report.html`, from
`tools/report_page.py`), in the order a discussion goes:

| On the page | What it answers | Basis |
|---|---|---|
| Four numbers: drones under attack and attack types, attackers isolated, honest drones isolated, data quality score | Did it work, and did it harm anyone honest? | Post-incident review starts from scope and impact [NIST SP 800-61r3, 2025; Eldenk & Çetin 2025]. [cited] |
| Who was attacked, by attack type: one square per attacked drone or fake identity, filled when isolated | Which attacks, how many targets | Attack taxonomy of the rules (section 19). One square per unit so a Sybil's 8 fake identities are visible as 8. [ours] |
| Data quality issues: bars with counts, quarantined vs flagged and kept | What was wrong with the data | ISO/IEC 25012 dimensions; quarantine as break records [Collibra 2026]. [cited] |
| When each attack started and when it was stopped, per flight | How fast, and which attack was slowest | Incident timeline [Eldenk & Çetin 2025]. [cited] |
| Analysis: up to four sentences | What to discuss | Each written by a fixed rule below, from the numbers on the page; no free text. [ours] |

Colours: one fixed colour per attack type (Critical node, MITM, Data
manipulation, Sybil), the first four slots of a categorical palette
checked for colour-vision deficiency; the type is always named in text as
well, never by colour alone. Without labels (a real flight) the page
counts the drones the pipeline isolated and the types the rules named,
and says it has no labels to check against.

The four analysis rules (`report_page.ANALYSIS_RULES`):
1. detection: whether every attacked identity was isolated, the range of
   times to isolation, and how many honest drones were isolated;
2. speed: the slowest and the fastest attack type to be stopped;
3. undecided: honest drones still in Monitor at the end of a flight, and
   the flight with the most;
4. data quality: the score, the share quarantined and its main reason,
   and the first warning on a drone no detector flagged.

Everything else below is the appendix: one detailed report per flight
(`reports/appendix/`), which is what the rest of this section describes.

**What.** `tools/session_report.py` writes a one-page report for one
session from the archive `sink.py` wrote: HTML for reading and printing,
Markdown for a pull request or a wiki, JSON for a dashboard or a catalog.
It reads only the archive, so the same report can be made later from S3
for any past run. It never changes a verdict.

**Where.** `tools/session_report.py` (analysis and rendering),
`session_events.py` (what the archive did not hold), `sink.py --events`.

**Why a report, and why these parts.** Each part has a source or a
stated rule.

| Part | Basis | Label |
|---|---|---|
| Run card: run id, times, mode, source, contract version, model bundle hash and training sessions, code commit, settings, latency | Run provenance makes a result reproducible and comparable [Pina et al. 2025, DLProv; W3C PROV-O 2013]. Collibra break records also carry a run id and date per job run [Collibra 2026, archive break records]. | [cited] |
| The finding as the title, then key figures | A post-incident review feeds lessons learned into improvement [NIST SP 800-61r3, 2025]. Postmortems state the duration and the scope of the effect [Eldenk & Çetin 2025]. | [cited] |
| Timeline per drone | Postmortems hold the incident timeline [Eldenk & Çetin 2025]. Incident tools give the root-cause category with a narrative [Chen et al. 2024, RCACopilot]. | [cited] |
| Data quality by dimension with a score band | Dimensions of ISO/IEC 25012:2008, measured as in ISO/IEC 25024:2015; dimension framework [Miller et al. 2024]; streams [Papastergios & Gounaris 2025]; bands as in section 18. Same counting as `tools/dq_report.py`. | [cited] |
| Quarantine grouped by break reason, with records and drones | Collibra keeps the rows that fail a rule per run, named by the rule [Collibra 2026, archive break records]. The reasons are the ODCS contract clause names (section 18). | [cited] |
| Alert log, alerts of one layer at the same time grouped into one line, each with layer and reason | Correlation collapses related alerts into one incident [Ndichu et al. 2026]; prioritisation criteria for alerts [Jalalvand et al. 2024]; explanations should name the features an analyst would use [Kalakoti et al. 2025]. | [cited] |
| Issues to review: exceptions only, each with the rule that listed it | Listing only exceptions limits alert fatigue [Ndichu et al. 2026]. The rules are below. | [ours] |
| Against ground truth, only when `gt_*` columns exist | Same metrics as section 10 [Sokolova & Lapalme 2009]. The pipeline never reads `gt_*` (test_leakage). | [cited] |

**The issue rules.** Each is a fixed rule, stated before any run was
looked at, and printed next to every issue it lists:

1. A drone is still in Monitor when the session ends.
2. A drone was isolated that ground truth calls honest.
3. Ground truth marks a drone as attacked, no alert named it, and it
   never left Trustworthy. For Sybil the attacked identities are the Ghost
   drones, the label rule of `ml.label`.
4. An ML alert on a drone that ground truth calls honest, grouped by time.
   Without ground truth: an ML alert on a drone that no rule and no trust
   state confirmed.
5. Contract warnings (plausibility, record kept) on a drone no detector
   flagged: review. On a drone a detector flagged: "confirmed" if the
   first warning came before the first alert, otherwise "explained".
6. Quarantine, grouped by reason. A 15 s window with at least 50 records
   whose quarantine rate is above 3 times the run's rate is a burst
   (review). Otherwise the rate is steady; it is "explained" when the run
   injected a fault, and "review" when it did not.
7. A feed-level finding (freshness, volume, schema drift).
8. The session's data quality score is below the Passing band.

Bin width 15 s = one ML window (section 5) [selected]. The factor 3 and
the minimum of 50 records are [ours]: 3 times the mean rate is far above
the variation of a uniform fault, and below 50 records a single record
moves the rate by more than 2 percentage points.

**Example.** DataManipulation replay with 5% `trust_corrupt` faults and a
model bundle that never saw DataManipulation. The report lists, without
any tuning:
* Drone35 isolated 22 s after the attack began (rule at +7 s, then the
  15 s window);
* Drone27 reported heading −179.39° at 522–529 s, outside the contract's
  then [0, 360] envelope. No detector flagged it: the simulator reports
  heading as yaw in −180..180 (observed −179.39 .. 179.25), so it was a
  convention mismatch, not an attack. The envelope in `dq.py` and the
  contract is now [−180, 180] (2026-12-09, Ashir's decision); the report
  no longer lists it;
* the Isolation Forest flagged 6 honest drones in one window; none left
  Trustworthy;
* Drone18 ended the run in Monitor;
* data quality warned about Drone35's rotor speed 2 s before the rule.

Live, all flights (the thesis setting):

```
python sink.py --local out/ --seconds 600 --contract --quarantine --events
python produce.py --speed 10 --fault trust_corrupt        # every flight, no attack named
python tools/session_report.py --archive out/             # one report per flight + index
```

The same flight in the live all-flights run (`live-flight-3` in
docs/session_report/live_all_flights/appendix/) gives the same isolation time and
the same Drone27, Drone35 and Isolation Forest findings. Drone18 does not
end in Monitor there: with all flights in one stream the 5% fault falls on
different records, which changes the DQ features the ML reads. The replay
check without a broker: `sink.py --from-replay DataManipulation ...` and
`--session DataManipulation`.

**Alternatives.**
* A dashboard page only: it disappears when the run ends and cannot be
  attached to a ticket or the thesis. The report is a file. A dashboard
  button can call the same function later.
* PDF output: needs an extra library. The HTML prints to PDF from any
  browser and has a print style.
* Free-text summaries written by a language model: not reproducible, and
  every sentence would need checking. Each sentence here comes from a
  rule on archived data.

**Limitations.**
* Without `--events` the report has rule alerts, quarantine and DQ
  scores only, and says which sections were not recorded.
* In Kafka mode the sessions are `live` (one recording) or
  `live-flight-<n>` (all flights), with `--name` replacing `live`; reuse a
  name in the same folder and the run overwrites the earlier one. The
  sink cannot see whether the producer injected faults, so the run card
  says so and the quarantine issue stays "review".
* The issue thresholds are not validated on labelled incidents: they
  decide what is shown, not what is detected.

---

## 21. Synthetic flights: testing on data the models never saw

**The critique.** The final live run isolated 12 of 12 attacked drones
with no false isolation (`results_live.json`), but the forest and the SPRT
were trained on those same recordings. That run shows the system working
end to end; it is not evidence that the system generalises. Testing on the
training distribution, or on data that shares its generator with the
training data, inflates results: a re-evaluation of network intrusion
detection found binary F1 falling from 0.997 to 0.596 once whole
experiments were held out, and recall rarely above 70% across datasets
[Campos 2026] **[cited]**; the same holds for any information the test set
passes to training [Apicella et al. 2025] **[cited]**. The earlier answers
in this document were held-out flights, leave-one-recording-out and
injection (section 10). Their limit is that every one of them starts from
the same seven AirSim recordings.

**What.** `synth.py` generates new flights from scratch: new swarm counts
(4 to 9), swarm sizes (3 to 8), routes, spawn layouts, attack onsets and
strengths, from a seed. It re-implements the parts of Fečák's simulator
that produce the CSV: the flight plan, beacons, the request/answer
protocol, the delivery probability of `wireless_medium.py`, the trust
formulas and the logging rules of `Brno.py` [Fečák] **[cited]**. Eight
scenarios, 40 flights each, at three strengths where an attack has one:

| Scenario | Kind | How it is made | Success (fixed before the run) |
|---|---|---|---|
| Clean | none | no attack | no drone isolated |
| Critical Node | known | victim's answers suppressed, q = 0.5 / 0.75 / 1 | every attacked identity isolated |
| MITM | known | victim's frames dropped (0.4 × s) and delayed (1.5 s × s), s = 0.5 / 0.75 / 1 | same |
| Data manipulation | known | victim's reports moved a share s = 0.5 / 0.75 / 1 to the recorded attack values | same |
| Sybil | known | 3 / 5 / 8 ghosts beacon near the victim, never answer | every ghost isolated |
| Replayed twin | novel | victim answers with its own state from 10 / 20 / 30 s earlier | victim at least MONITOR |
| On-off | novel | data manipulation for 5 / 10 / 15 s of every 30 s, honest otherwise | victim at least MONITOR |
| Radio interference zone | benign anomaly | every frame to or from a 30 m circle loses 40 / 60 / 80% more, for 40 s | no honest drone isolated |

The two novel attacks have no rule and were never in training. The
replayed twin is a timeliness attack: every message is valid and
consistent, only stale, so integrity checks stay green [Sonaglio et al.
2026] **[cited]**. The on-off attack alternates good and bad behaviour to
escape a trust average [Zhang et al. 2025] **[cited]**. The interference
zone is not an attack: it tests that a benign loss of packets is not
punished as one.

**Where.** `synth.py` (generator), `produce.py --synthetic`,
`replay.replay_files`, `tools/synth_eval.py` (scoring),
`tools/synth_fidelity.py` (fidelity), `tools/synth_run.sh` (the run).

**Rules that keep the test honest.**
* The models are frozen: `models/ml.joblib` is trained once on the
  recordings (the deployed recipe), its SHA-256 is recorded before the
  run, and the scoring refuses a bundle that changed **[ours]**.
* Nothing is trained, tuned or selected on synthetic data. The test seed
  (2026) and the success criteria were fixed before any test flight was
  generated; seeds 7 and 99 were used only to check the generator and the
  plumbing **[selected]**.
* The generator's noise settings were set by comparing clean synthetic
  flights with the clean training flight only, and checked against the
  held-out clean flight; no attack recording and no detector output was
  used. Each setting is named in `synth.py` with the observation behind it
  **[measured]**.
* The flights go through the live Kafka path, as the recordings do.
* Results go to `results_synthetic.json`, a separate table, with Wilson
  95% intervals per scenario and per strength (section 10a).

**Fidelity.** `tools/synth_fidelity.py` compares clean synthetic flights
with both clean recordings by the two-sample Kolmogorov-Smirnov statistic,
and puts it next to the distance between the two real recordings, the
same idea as judging a calibrated UAV digital twin against the spread
between real measurement campaigns [Mishra et al. 2026] **[cited]**.
Generating benchmark data from an approximate model of the
data-generating process, to test methods where real data is scarce,
follows [Alwash et al. 2025] **[cited]**. Result (`results_synthetic_fidelity.json`):
the synthetic flights are close but cleaner than AirSim. Their links lose
fewer packets (inter-swarm RI median 0.94 against 0.97, but a lower
quartile of 0.88 against 0.75) and the declared neighbour counts agree
more often (CDM median 0.93 against 0.69 and 0.81). KS distances are 0.05
to 0.42, against 0.02 to 0.25 between the two recordings. The synthetic
flights are therefore a shifted but related domain, which is what a
generalisation test needs, and the shift is stated rather than tuned away.

**Why not a public dataset.** None carries this telemetry (section "Data
generalization").

**Limitations.**
* It is a re-implementation, not AirSim: kinematic flight with Gaussian
  jitter, no avoidance, no re-planning when attacked, no radio contention.
* The person who wrote the detectors also wrote the generator. Synthetic
  benchmarks can carry design artefacts that make detection easier than
  in reality [Flood et al. 2024] **[cited]**; the success criteria were
  fixed in advance to limit this, and the attack models follow the
  simulator's code, not the detectors.
* A detection here means the pipeline works on new flights of the same
  telemetry format. It says nothing about other formats (section "Data
  generalization").

**Results.** 320 flights (seed 2026, 40 per scenario), streamed through
live Kafka (Redpanda) at 20x and scored from the archive with the model
bundle unchanged (SHA-256 `3b81718d…`, checked). Run of 2026-12-08, logs in
`docs/synthetic/logs/`, numbers in `results_synthetic.json`. Wilson 95%
intervals.

| Scenario | Success | 95% CI | Full / medium / light strength | Median delay |
|---|---|---|---|---|
| Clean | 40/40 no isolation | [0.91, 1.00] | | |
| Sybil | 40/40 | [0.91, 1.00] | 13/13, 13/13, 14/14 | 1 s |
| Data manipulation | 27/40 | [0.52, 0.80] | 13/13, 13/13, 1/14 | 135 s |
| Critical Node | 17/40 | [0.29, 0.58] | 13/13, 3/13, 1/14 | 164 s |
| MITM | 1/40 | [0.00, 0.13] | 1/13, 0/13, 0/14 | |
| On-off (novel) | 28/40 at least MONITOR (22 isolated) | [0.55, 0.82] | 11/13, 10/13, 7/14 | 151 s |
| Replayed twin (novel) | 4/40 at least MONITOR | [0.04, 0.23] | 2/13, 2/13, 0/14 | 154 s |
| Interference zone (benign) | 40/40 no isolation | [0.91, 1.00] | | |

Over all 320 flights, **0 of 10,931 honest drones were isolated** (95%
upper bound 0.03%), including the 40 flights with a benign radio
interference zone; 6 honest drones ended in MONITOR.

What this shows:
* **The pipeline transfers to flights it has never seen** for the attacks
  that change what a drone reports or who exists: Sybil at every strength,
  data manipulation and Critical Node at the recorded (full) strength, 13
  of 13 each, with the type named correctly.
* **It does not punish benign trouble.** The interference zone caused no
  isolation, the property that matters most for an automatic responder.
* **Weak attacks are missed,** as in the injection test on the held-out
  flight (section 10). Light data manipulation (half the recorded lie)
  and light or medium Critical Node (half or three quarters of answers
  withheld) mostly pass.
* **MITM is the known weak spot**, as before (0 of 8 on the held-out
  flight). Here the forest names MITM on 7 flights, but late, when the
  victim's swarm is back in contact near the end of the flight, so the
  SPRT has no time to decide.
* **The novel attacks split.** On-off is caught most of the time because
  its "on" phases look like data manipulation (named so in 29 of 40 flights),
  which is the right reaction even without a dedicated rule. The replayed
  twin is the honest failure: every report is plausible and consistent,
  the simulator's SM does not compare declared position with the radio
  envelope (as recorded), so there is almost nothing to see. This is a
  gap a position-consistency check (declared position against the
  beacon's) would close, and it is stated as future work, not tuned in.
  (Section 22 later tests such a check as an option, with limits set on
  the training recordings only; these numbers stay as they are.)
* **Delays are long (2 to 3 minutes)** because in these flights the
  attack starts as the swarms leave the start area; the evidence arrives
  when the victim next meets other swarms. They measure time to the next
  contact more than detector speed.

Taken with section 10, the claim the thesis can make is: the frozen
pipeline generalises to new flights, swarm layouts and sizes without a
single false isolation, detects blatant attacks of the known kinds, and
does not detect stealthy ones (MITM, replayed state) reliably.

---

## 22. Extra rules for weak attacks (option `--extra-rules`)

**Why this exists.** Section 21 showed that the frozen pipeline misses weak
attacks: light Critical Node, light data manipulation, MITM, and the
replayed twin. Ashir asked whether that can be improved, and to keep only
what helps on both the synthetic flights and the testbed recordings (Fečák, 2026). All
of this is off by default. Without `--extra-rules` every verdict is the
same as before, and a test checks that (`tests/test_rules_extra.py`).

**Where.** `rules_extra.py` (the checks), `detect.py` and `sink.py`
(`--extra-rules`), `tools/fit_extra_rules.py` (limits),
`results_extra_rules_fit.json`.

### 22a. Why the weak attacks were missed (dev seed 7 only)

| Attack | What the approved rule needs | What a weak attack does | Honest drones |
|---|---|---|---|
| Critical Node (light, medium) | an unbroken streak of unanswered requests (section 4a) | withholds 50 to 75% of answers, so the streak keeps breaking; unanswered share 0.57 to 0.94 | at most 0.25 |
| Data manipulation (light) | rotor below 200 or speed off by more than 5 m/s, 5 times in a row (4c) | rotor about 210, speed off by about 3 m/s: inside the limits, but every report | rotor never below 318 |
| Replayed twin | nothing looks at where the drone says it is against how far away it is measured | declared position 60 to 160 m from where the radio distance puts it | 0.6 m median (synthetic), 0.0 m (recordings) |
| MITM | 75% of exchanges failing both ways over 100 (4d) | 37 to 74% both ways | 13 to 33% |

### 22b. The four checks

Each check is a published idea; the limits are set by a stated rule on the
**training recordings only** (baseline flight plus every attack session,
honest drones only). No synthetic flight and no held-out flight was used to
set them.

* **POSITION, position consistency.** When drone A asks drone B, it
  measures the distance (`Distance_m`) and receives B's declared position.
  The residual is |distance(B's declared position, A's own last declared
  position, at most 1 s old and moved on by its velocity) - measured
  distance|. Each observer-subject pair keeps a CUSUM of residual minus the
  honest 99th percentile [Page 1954; Meng et al. 2025]. This is the
  plausibility idea of misbehaviour detection [van der Heijden et al.
  2019], with the measured distance standing in for signal strength as in
  [Abdelkreem et al. 2026]. Three guards, each added because of a failure
  seen on dev data:
  1. *Two observers must agree.* A drone that lies about its own position
     makes every drone it asks look wrong to it. So one observer is never
     enough, and an observer that finds two or more drones wrong is itself
     suspect and does not count as a witness.
  2. *Evidence from two different seconds.* The recordings' clock ticks
     once a second. In the held-out real flight a logging stall bunched
     about 25 m of motion into one tick, and the check wrongly isolated an
     honest drone. Evidence from one tick cannot be ordered in time, so at
     least two ticks are needed.
  3. *Limits:* reference = honest 99th percentile on training (2.59 m);
     CUSUM limit = highest honest pair peak on training rounded up to the
     next 5 m (10 m).
* **SILENCE, partial silence (grey hole).** Over the last 100 requests
  each way (the window of the approved MITM rule), the share of requests
  *to* the drone that go unanswered minus the share of *its own* requests
  that go unanswered must be at least 0.50, while the drone is alive (one
  of its own requests answered in the last 15 s). An honest drone on a bad
  link loses both ways about equally, because it talks to the same
  neighbours; a drone withholding answers does not. Grey holes as partial,
  selective dropping: [Hutchins et al. 2025]. Limit = highest honest value
  on training rounded up to the next 0.05.
* **DRIFT, small but persistent physics breaks.** CUSUMs of |speed implied
  by successive positions - declared speed| minus its honest 99th
  percentile, and of how far the rotor speed is below the lowest honest
  rotor speed on training (318) [Page 1954; Meng et al. 2025]. Limits =
  highest honest peak, rounded up to the next 5.
* **LINK, both directions failing with slow answers (MITM): not switched
  on.** On the real recordings honest drones reach a both-way failure
  share of 1.0 and a median recovered answer time of 5.0 s, so no limit
  separates a MITM victim from an honest drone there. The code is kept,
  inert, as the record of that result. Delay-based detection
  [Soltani et al. 2025] needs per-hop timing the recordings do not have.

Verdicts of the extra checks enter the trust state exactly like those of the
approved rules (rule verdict, 15 s decision window, section 15). They only
act when no approved rule has fired and the drone is not already flagged.
Type names: POSITION and DRIFT → data manipulation (Tampering), SILENCE →
Critical Node (Denial of service).

Every honest drone on the training recordings stays below every limit
(`honest_fired_on_training: []` in `results_extra_rules_fit.json`).

### 22c. Development: which check helps (offline, dev seeds 7 and 99)

Success as in section 21: known attacks, every attacked identity
isolated; novel attacks, the attacked drone reaches at least MONITOR;
clean and interference, no honest drone isolated. 15 flights per scenario.

| Scenario | Seed 7 before | POSITION only | SILENCE only | DRIFT only | All three | Seed 99 before | Seed 99 all three |
|---|---|---|---|---|---|---|---|
| Clean | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 |
| Critical Node | 8/15 | 8 | **13** | 8 | 13 | 8/15 | **15/15** |
| MITM | 1/15 | 1 | 1 | 1 | 1 | 1/15 | 1/15 |
| Data manipulation | 12/15 | 12 | 12 | **15** | 15 | 10/15 | **15/15** |
| Sybil | 15/15 | 15 | 15 | 15 | 15 | 15/15 | 15/15 |
| Replayed twin | 3/15 | **11** | 3 | 4 | 11 | 2/15 | **10/15** |
| On-off | 13/15 | 13 | 13 | **15** | 15 | 10/15 | 12/15 |
| Interference (no isolation) | 13/15 | 12 | 13 | 13 | 12 | 15/15 | 14/15 |
| Honest drones isolated | 5 of 4,078 | 6 | 6 | 5 | 7 | 3 of 4,205 | 4 of 4,205 |

Each kept check adds catches the others do not, which is why all three are
kept. The cost is one or two more honest isolations per 4,000 honest
drones, all in flights with an attack or benign interference.

### 22d. The testbed recordings (Fečák, 2026), before and after (rules + ML, as in the live run)

| Session | Before | After |
|---|---|---|
| Critical Node | attacker isolated, 34 s; 0 honest isolated | same |
| Data manipulation (1) | isolated, 22 s; 0 honest | isolated, **20 s**; 0 honest |
| Data manipulation (2) | isolated, 17 s; 0 honest | isolated, **15 s**; 0 honest |
| MITM | isolated, 48 s; 0 honest | same |
| Sybil | 8 of 8 ghosts, 15 s; 0 honest | same |
| Held-out clean flight (never used for any fit) | 0 of 54 isolated | 0 of 54 isolated (1 before guard 2 was added) |

The rules are not synthetic-only: on the real recordings nothing that was
caught is lost, two detections are 2 s faster, and the held-out flight
stays clean.

### 22e. Confirmation on a fresh seed through live Kafka (seed 2027)

Seed 2027 was fixed before any result and never used during development.
One live Kafka run (Redpanda, 320 flights, producer 20x real time) fed two
sinks reading the same stream in separate consumer groups, one with
`--extra-rules` and one without, so both columns see exactly the same
messages (`SEED=2027 EXTRA=both tools/synth_run.sh`). Models unchanged
(SHA-256 `3b81718dfabd...`). Results: `results_synthetic_2027.json`
(before) and `results_synthetic_2027_extra.json` (after); logs in
`docs/synthetic/logs_2027/`.

| Scenario | Before | 95% CI | After | 95% CI |
|---|---|---|---|---|
| Clean (no isolation) | 40/40 | [0.91, 1.00] | 40/40 | [0.91, 1.00] |
| Critical Node | 21/40 | [0.38, 0.67] | **36/40** | [0.77, 0.96] |
| &nbsp;&nbsp;light / medium / full | 3/14, 6/13, 12/13 | | 10/14, 13/13, 13/13 | |
| MITM | 1/40 | [0.00, 0.13] | 1/40 | [0.00, 0.13] |
| Data manipulation | 29/40 | [0.57, 0.84] | **40/40** | [0.91, 1.00] |
| &nbsp;&nbsp;light / medium / full | 3/14, 13/13, 13/13 | | 14/14, 13/13, 13/13 | |
| Sybil | 40/40 | [0.91, 1.00] | 40/40 | [0.91, 1.00] |
| Replayed twin (at least MONITOR) | 5/40 | [0.05, 0.26] | **34/40** | [0.71, 0.93] |
| On-off (at least MONITOR) | 24/40 | [0.45, 0.74] | 28/40 | [0.55, 0.82] |
| Interference (no isolation) | 39/40 | [0.87, 1.00] | 39/40 | [0.87, 1.00] |
| Honest drones isolated | 1 of 11,178 | | 1 of 11,178 | |

The one honest isolation is the same drone in both columns (a light
interference flight), so it comes from the approved pipeline, not from
the extra rules. 34 of the 40 replayed twins were also isolated after the
change (before 5 of 40). The types named were right in
36/40 (Critical Node) and 40/40 (data manipulation) flights.

The development results (22c) held on the fresh seed. What the thesis can
claim: the three checks raise detection of weak Critical Node and data
manipulation and of the replayed twin, without a single extra honest
isolation on 11,178 honest drones or on the real recordings. MITM is not
helped.

### 22f. Limits

* MITM stays the weak spot. On these recordings it cannot be told apart
  from an honest drone on a bad link per drone, by rules or by ML.
* POSITION needs drones that ask the subject from different places. With
  N consumers, each sees only its partitions' exchanges, so evidence is
  split (the live run uses one detector).
* The replayed twin is caught only while the stale positions are far from
  the true ones; a lag of a few seconds at hover would pass.
* The limits come from two clean AirSim flights and five attack sessions.
  New hardware would need a new fit with `tools/fit_extra_rules.py`.

---

## 23. Alignment fixes after the 2026-12-09 audit

A check of every dashboard panel, results file and thesis number against
the code and a fresh live run found places where they did not say the same
thing. Each fix below is additive: the approved pipeline, rules, models and
SPRT parameters are unchanged.

**1. The live result is scored from what the deployed processes decided.**
Before, `results_live.json` was computed from `sink.py --events`, which runs
its own copy of the pipeline and trust states on the flight clock, while
`respond.py` measures its 15 s override window on the wall clock. At 10x
speed the deployed responder isolated attackers 145-190 flight seconds after
the onset, not the 15-48 s the archive copy gave. Now `sink.py --decisions`
also archives every message on `uav.verdict` and `uav.action` with the flight
time at which it arrived, and `tools/live_eval.py --decisions` scores the
responder's published actions. The archive copy is still scored and kept
per flight, with where the two differ. The live run is made at 1x
(`aws_final_run.sh` default), so wall time and flight time are the same
**[stated rule]**.

**2. One communication graph across all partitions.** `detect.py` closed
windows per Kafka partition and built the PageRank graph from each batch,
so a graph held only one partition's drones; training and the offline path
use the whole swarm. The graph flag differed on 144 of 2,458 windows. The
detector now holds a window until every partition it reads has closed it
(a partition quiet for three windows does not hold the others back) and
scores them together (`Pipeline._take`). With several detector processes
each still sees only its own partitions; the thesis states this limit.
Test: `tests/test_audit_fixes.py::test_graph_is_built_across_partitions`.

**3. No ground truth on the wire.** Messages on `uav.telemetry` carried the
`_gt` block and the onset. No detector read them (leakage tests), but a
reviewer could not see that from the topic. `produce.py` now sends
`replay.wire(msg)`, which drops both; `tools/make_labels.py` writes the
labels to `labels/recorded.json` from the simulator's `Attack_Type`,
`Attack_Target` and Sybil ghost identities (Drone12, the Sybil recording's
target, is the anchor the ghosts are placed around and is honest,
`bsc-reference/simulation/attack_injector.py`). Onset = where the producer
starts the attack recording (275 s). The evaluators join by flight number.

**4. Dashboard labels.** "Caught by" read "Rule, then ML" for drones only a
rule caught (the trust-state signal was always called ML); the Flights
played table counted any drone ever watched as Monitor (now: in Monitor at
the end of the flight, as the thesis counts it); the ML "Skipped" box always
showed a dash live (now hidden when unknown); the F1 tip said leave one
recording out (it is blocked 5-fold CV); the "This run" text pointed to an
offline replay; node 7 said "records archived" for the dashboard's own
count; two different data quality numbers had the same name (now "Clean
records", "Records flagged", "DQ score").

**5. Provenance on every results file.** `provenance.py` records commit,
modified files, machine and library versions; `tools/stamp_results.py`
stamps a file after a run and back-fills older files from git history,
saying so and recording "not recorded" where the machine is unknown.

**6. A second, simpler dashboard** (`app_simple.py`, port 8502) next to
`app.py`, for comparison: seven pages (Overview, Stream, Data quality, Rules,
ML votes with k and the SPRT step, Trust states with evidence, Results).
Same read model (`feed.LiveState`), so both show the same numbers.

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
* Lamhour, M. A., Msalek, M., Kasbouya, M., Ardchir, S., & Azzouazi, M. (2026).
  From faulty greenhouse sensors to usable training data. *International Journal
  of Prognostics and Health Management*, 17(2). doi:10.36001/IJPHM.2026.v17i2.5171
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
* Parmar, A., Sara, S., Dwivedi, A. K., et al. (2024). Development of end-to-end
  low-cost IoT system for densely deployed PM monitoring network: an Indian case
  study. *Frontiers in the Internet of Things*, 3. doi:10.3389/friot.2024.1332322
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

**Added in PR 4 (Danish's review):**

* Bitol / Linux Foundation (2025). Open Data Contract Standard (ODCS)
  v3.2.0. https://bitol-io.github.io/open-data-contract-standard/ ✓
* Bonacich, P. (1972). Factoring and weighting approaches to status scores
  and clique identification. *J. Mathematical Sociology*, 2(1), 113–120.
* Borghoff, U. M., Bottoni, P., & Pareschi, R. (2026). Guarded swarms:
  Building trusted autonomy through digital intelligence and physical
  safeguards. *Future Internet*, 18(1), 64. doi:10.3390/fi18010064 ✓
* Collibra (2026). Data Quality & Observability: core concepts; data
  quality scores. Public product documentation,
  productresources.collibra.com ✓
* Complex & Intelligent Systems (2024). A communication-based
  identification of critical drones in malicious drone swarm networks.
  doi:10.1007/s40747-023-01316-9 ✓ (add the author list).
* DAMA International (2024). *DAMA-DMBOK: Data Management Body of
  Knowledge*, 2nd ed., revised. ✓
* Etemadi, A., & Ahmed, M. (2026). Trust-gated ensemble fusion for
  unsupervised UAV intrusion detection with temporal smoothing. *SN
  Computer Science*, 7, 796. doi:10.1007/s42979-026-05394-7 ✓
* European Union (2024). Regulation (EU) 2024/1689 (AI Act), Article 14,
  Human oversight. ✓
* Islam, M. S., Mahmoud, A. S., & Sheltami, T. R. (2025). AI-enhanced
  intrusion detection for UAV systems: A taxonomy and comparative review.
  *Drones*, 9(10), 682. ✓
* Mainuddin, M., Duan, Z., & Dong, Y. (2024). Detecting compromised IoT
  devices using autoencoders with sequential hypothesis testing.
  arXiv:2404.13690 ✓
* Miller, R., Whelan, H., Chrubasik, M., Whittaker, D., Duncan, P., &
  Gregório, J. (2024). A framework for current and new data quality
  dimensions: An overview. *Data*, 9(12), 151. doi:10.3390/data9120151 ✓
* NIST (2025). SP 800-61 Rev. 3: Incident response recommendations and
  considerations for cybersecurity risk management (CSF 2.0 profile). ✓
* Page, L., Brin, S., Motwani, R., & Winograd, T. (1999). The PageRank
  citation ranking: Bringing order to the web. Stanford InfoLab.
* Papastergios, V., & Gounaris, A. (2025). Stream DaQ: Stream-first data
  quality monitoring. arXiv:2506.06147 ✓
* Schölkopf, B., Platt, J. C., Shawe-Taylor, J., Smola, A. J., &
  Williamson, R. C. (2001). Estimating the support of a high-dimensional
  distribution. *Neural Computation*, 13(7), 1443–1471.
* Soda (2026). Soda Core 4 contract language reference. docs.soda.io ✓
* Srinivas, S. et al. (2025). AI-augmented SOC: A survey of LLMs and
  agents for security automation. *J. Cybersecurity and Privacy*, 5(4),
  95. ✓
* Wald, A. (1945). Sequential tests of statistical hypotheses. *Annals of
  Mathematical Statistics*, 16(2), 117–186. doi:10.1214/aoms/1177731118
* Wang et al. (2025). A survey on security of UAV swarm networks: Attacks
  and countermeasures. *ACM Computing Surveys*. doi:10.1145/3703625 ✓
  (add the full author list).
* Yerden, A. U., Senol, S., Kara, M., et al. (2025). xT-STRIDE threat
  model for unmanned air vehicle security. *Int. J. Information
  Security*, 24, 169. doi:10.1007/s10207-025-01082-4 ✓
* Zarkadis, I.-C., & Douligeris, C. (2026). XAI and statistical analysis
  for reliable intrusion detection in the UAVIDS-2025 dataset.
  arXiv:2605.13922 ✓

**Added for the session report (section 20):**

* Chen, Y., Xie, H., Ma, M., Kang, Y., Gao, X., Shi, L., Cao, Y., Gao,
  X., Fan, H., Wen, M., Zeng, J., Ghosh, S., Zhang, X., Lin, Q.,
  Rajmohan, S., & Zhang, D. (2024). Automatic root cause analysis via
  large language models for cloud incidents. *EuroSys 2024*. ✓
* Collibra (2026). About archive break records. Public product
  documentation, productresources.collibra.com ✓
* Eldenk, D., & Çetin, H. A. (2025). Incidents during microservice
  decomposition: A case study. *EASE 2025*. arXiv:2505.09813 ✓
* ISO/IEC 25024:2015. Systems and software engineering, SQuaRE,
  Measurement of data quality.
* Jalalvand, F., Baruwal Chhetri, M., Nepal, S., & Paris, C. (2024).
  Alert prioritisation in security operations centres: A systematic
  survey on criteria and methods. *ACM Computing Surveys*, 57(2).
  doi:10.1145/3695462 ✓
* Kalakoti, R., Vaarandi, R., Bahsi, H., & Nõmm, S. (2025). Evaluating
  explainable AI for deep learning-based network intrusion detection
  system alert classification. arXiv:2506.07882,
  doi:10.5220/0013180700003899 ✓ (check the venue).
* Ndichu, S., Ban, T., Ozawa, S., Takahashi, T., & Inoue, D. (2026).
  AI-driven security alert screening and alert fatigue mitigation in
  security operations centers: A survey. arXiv:2605.08316 ✓
* Pina, D. et al. (2025). DLProv: A suite of provenance services for deep
  learning workflow analyses. *PeerJ Computer Science*, 11, e2985.
  doi:10.7717/peerj-cs.2985 ✓ (add the full author list).
* W3C (2013). PROV-O: The PROV Ontology. W3C Recommendation.

**Added for the synthetic-flight test (section 21):**

* Alwash, M., Al Hajj, G. S., Grytten, I., & Sandve, G. K. (2025). Meta
  simulation approach for evaluating machine learning method selection in
  data limited settings. *Scientific Reports*, 15, 40766.
  doi:10.1038/s41598-025-24627-y ✓
* Apicella, A., Isgrò, F., & Prevete, R. (2025). Don't push the button!
  Exploring data leakage risks in machine learning and transfer learning.
  *Artificial Intelligence Review*, 58, 339. doi:10.1007/s10462-025-11326-3 ✓
* Campos, J. R. (2026). An empirical evaluation of validation practices
  for machine learning-based network intrusion detection. arXiv:2611.36399 ✓
* Flood, R., Engelen, G., Aspinall, D., & Desmet, L. (2024). Bad design
  smells in benchmark NIDS datasets. *IEEE EuroS&P 2024* (IEEE Xplore
  10629000) ✓
* Mishra, S., Bhargava, B., Liu, Z., & Islam, S. (2026). UAV-CAS: A
  calibrated digital-twin dataset for intrusion detection in UAV swarm
  networks. arXiv:2606.17845 ✓
* Sonaglio, W. C., Ferraz, Á. L. R., Barbieri, S., Melo, A. E., Noubir,
  G., & Pereira Júnior, L. A. (2026). FlyBlind: Cross-slice timeliness
  attacks on UAV situational awareness over 5G. arXiv:2608.27604 ✓
* Zhang, C., Lan, S., Wang, L., Liu, L., & Ren, J. (2025). Trust attacks
  and defense in the Social Internet of Things: Taxonomy and
  simulation-based evaluation. *Sensors*, 25(24), 7513.
  doi:10.3390/s25247513 ✓

**Added for the extra rules (section 22):**

* Abdelkreem, E., Hussein, S., & Tammam, A. (2026). A machine learning
  based scheme for enhancing the detection of position falsification
  attacks in vehicular ad hoc networks. *Scientific Reports*, 16, 8950.
  doi:10.1038/s41598-026-39867-9
* Hutchins, C., Aniello, L., Gerding, E., & Halak, B. (2025). A flying
  ad-hoc network dataset for early time series classification of grey
  hole attacks. *Scientific Data*, 12, 1431. doi:10.1038/s41597-025-05560-1
* Meng, H., Luo, S., Liang, Z., Huang, Q., Khazraei, A., & Pajic, M.
  (2025). MARS: Defending unmanned aerial vehicles from attacks on
  inertial sensors with model-based anomaly detection and recovery.
  arXiv:2505.00924
* Soltani, K., Corò, F., Chatterjee, P., & Das, S. K. (2025). DATAMUt:
  Deterministic algorithms for time-delay attack detection in multi-hop
  UAV networks. arXiv:2505.07670

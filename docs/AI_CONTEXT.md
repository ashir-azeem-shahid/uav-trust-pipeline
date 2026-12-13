# AI_CONTEXT.md: how the UAV trust pipeline fits together

This file is for another AI model (or a new developer) who has to work on this
repository without the history behind it. It explains what each part does,
how the parts talk to each other, where data and results live, and what has
to change together if the detection order is changed.

Everything here was checked against the code on `main` at commit `27a31c3`.
File and function names are exact. Where a claim comes from project notes
rather than from the code, it says so.

---

## 0. Project rules (read first)

These are standing rules of the thesis project. They override convenience.

1. **Pipeline results come only from the live Kafka pipeline on AWS** (EC2 +
   Redpanda in Docker + S3), run with the current code on `main`. A result
   produced locally, in a container or Codespace, or with an older commit is
   not a thesis pipeline result. If you find one, say so plainly and propose
   an AWS re-run.
2. **Offline evaluations are allowed only where a stream does not apply**
   (cross-validation, paired statistical tests, threshold sweeps, injection
   sweeps). The thesis must label them as offline.
3. **Wording of the data input.** The input is *recorded flights streamed at
   their original pace*. Do not call it "replay" in the thesis, in results
   text or in explanations to the author. The code still uses the word in
   module and function names (`replay.py`, `replay_all`, `--from-replay`,
   the dashboard's "Offline replay" test toggle). Those are code identifiers,
   not thesis wording.
4. **No tuning on test data.** Never set a threshold, hyperparameter or rule
   constant on a test seed, the held-out clean flight
   (`20260510_123058_Baseline.csv`), or the synthetic test flights. Every
   fitted constant has a fitting script that reads training data only
   (`tools/fit_dq.py`, `tools/fit_extra_rules.py`, `train_ml.py`).
5. **Code is frozen** for the thesis submission on 2026-12-15. Work now goes
   into the write-up. Do not change pipeline code, retrain models or
   regenerate results files unless the author asks for it. Any change to the
   files in section 3 invalidates the AWS results and needs a new AWS run.
6. **Ground truth never reaches the detectors.** `produce.py` strips it
   before sending. Labels live in `labels/recorded.json` and are read by the
   evaluators only. `tests/test_leakage.py` guards this.
7. **Leave out secrets.** No bucket names, credentials, account ids or
   personal details in code, docs, commits or results. Use `s3://<bucket>/`.

---

## 1. The system in one picture

```
 Fečák testbed recordings (CSV)            labels/recorded.json
 bsc-reference/simulation/sessions/        (ground truth, evaluators only)
        |                                              |
        | replay.py builds messages, strips labels     |
        v                                              |
 produce.py  --speed 1 (original pace) ------------>  Kafka / Redpanda
                                                     topic uav.telemetry (4 partitions, key = drone)
        +----------------------+------------------------+---------------------+
        |                      |                        |                     |
 detect.py --ml --contract   sink.py --s3 ... --events  app.py / app_simple.py
 (group uav-detect)          (group uav-sink)           (group uav-dashboard-<t>)
   stage 0 contract            runs ITS OWN copy of       read model: feed.LiveState
   stage 1 DQ                  detect.Pipeline + trust    reads uav.telemetry,
   stage 3 rules               states, writes Parquet     uav.verdict, uav.action
   stage 4 ML (gated)          to S3; with --decisions    writes uav.operator
        |                      also archives uav.verdict
        v                      and uav.action
 topic uav.verdict (4 partitions, key = drone)
        |
 respond.py --policy states (group uav-respond)
   trust_state.TrustStates: TRUSTWORTHY / MONITOR / MALICIOUS,
   SPRT over the ML readings, 15 s override window
        |
        v
 topic uav.action (1 partition)  <---- uav.operator (1 partition) from the dashboard

 S3 archive  ->  tools/live_eval.py, tools/session_report.py, tools/soda_check.py,
                 tools/after_pipeline.py, tools/attack_compare.py --archive
             ->  results_*.json (committed in the repo root)
```

The thesis "live run" is `tools/aws_final_run.sh` on one EC2 instance. It
starts all of the above, streams the five recorded flights at real speed, and
scores the S3 archive afterwards.

---

## 2. Data source

* **Where:** the testbed recordings of Fečák (2026), a digital-twin swarm
  simulator. They are **not committed** (`.gitignore` has `bsc-reference/`).
  Clone them next to the code, inside the repo root:

  ```bash
  git clone https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones bsc-reference
  ```

  `config.SESSIONS_DIR = Path("bsc-reference/simulation/sessions")`.
* **Files** (`config.py`):
  * `baseline.csv`: clean flight. Used for training, DQ thresholds and the
    fleet registry (`rules.load_registry`).
  * `20260510_123058_Baseline.csv`: second clean flight, the **held-out**
    test flight (`config.BASELINE_HELD_OUT`). Never fit anything on it.
  * `config.ATTACK_SESSIONS` (dict order is the flight order):
    `CriticalNode`, `MITM`, `DataManipulation`, `DataManipulation2`, `Sybil`.
* **Row = one data exchange** between a requester drone and a contacted drone:
  `Timestamp` (1 s resolution), `Requester`, `ContactedDrone`, `TargetSwarm`,
  `Exchange_Type` (`intra`, `inter`, `timeout`), `Distance_m`, 14 `DT_*`
  digital-twin payload columns (null on timeouts), 7 drone-computed `Trust_*`
  columns, and the ground-truth columns `Attack_Type`, `Attack_Target`,
  `Trust_Label`. `Trust_Label` is a cut on `Trust_Score`, so it is ground
  truth too and must never be a feature.
* **Alternative sources:** `--source s3://<bucket>/<prefix>/raw/` or
  `UAV_SOURCE=...` makes `config.set_source()` read the CSVs from an S3 raw
  zone through `sources.py` (download to `.cache/raw/`, SHA-256 check against
  the `manifest.json` written by `tools/upload_raw.py`).
* **Synthetic flights:** `synth.py` re-implements the simulator's flight plan,
  radio, exchange protocol and trust formulas and writes new flights in the
  same CSV schema (`synth_out/synth_*.csv` plus a JSON manifest per flight).
  Used for the generalisation test (`tools/synth_run.sh`).
* **Injected attacks (offline):** `inject.py` re-applies an attack at a chosen
  strength to a clean recording, for `tools/inject_test.py` and
  `tools/eval_states.py`.

### What one streamed "flight" is

`replay.replay_with_onset(name)` sends the whole clean `baseline.csv` first,
then the attack recording, as one continuous stream. The join point is the
known attack onset (`onset_s = 275` for every recorded flight). Every attack
recording already has its attack running from its first second, so without
the clean part there would be no onset to measure a delay from.

`produce.py` with no attack argument calls `replay.replay_all()`: the five
flights in `ATTACK_SESSIONS` order, each tagged with a neutral `flight`
number 1 to 5, `t_session` restarting at 0 for each flight.

| flight | recording | attack type | attacked identity |
|---|---|---|---|
| 1 | `CriticalNode_20260513_233052.csv` | Critical Node | Drone18 |
| 2 | `MITM_20260518_170536.csv` | MITM | Drone34 |
| 3 | `DataManipulation_20260513_234805.csv` | Data Manipulation | Drone35 |
| 4 | `DataManipulation_20260513_235829.csv` | Data Manipulation | Drone37 |
| 5 | `Sybil_54.csv` | Sybil | Ghost1 to Ghost8 (Drone12 is the drone they are placed around, not an attacker) |

(From `labels/recorded.json`, written by `tools/make_labels.py` from the
simulator's own columns.)

---

## 3. The runtime files (the frozen pipeline)

| file | role |
|---|---|
| `config.py` | paths, column names, `BOOTSTRAP` (env `UAV_BOOTSTRAP`, default `localhost:19092`), topic names, `N_PARTITIONS = 4`, `WINDOW_SECONDS = 15`, `GROUND_TRUTH_FIELDS`, `FORBIDDEN_FEATURES` |
| `replay.py` | CSV rows to messages; two messages per row; `wire()` strips `OFF_WIRE = ("_gt", "onset")`; label helpers |
| `produce.py` | the producer (stand-in for the drones) |
| `contract.py`, `contracts/uav_telemetry.odcs.yaml` | stage 0 data contract (ODCS v3.2.0) |
| `observability.py` | feed monitors: freshness, volume, schema drift (track `OBS`) |
| `dq.py` | stage 1 data quality, five dimensions, quarantine |
| `rules.py` | stage 3 rules: `RuleEngine` with Sybil, Critical Node (suppression), data manipulation, MITM |
| `rules_extra.py` | four optional weak-attack rules, `--extra-rules`, off by default |
| `ml.py` | stage 4: `SubjectWindower` (15 s windows), `MLScorer` (IF, RF, OCSVM, graph) |
| `graph.py`, `unsup.py`, `swarm.py` | PageRank/eigenvector graph scorer, One-Class SVM, optional swarm comparison |
| `trust_state.py` | `SPRT`, `TrustStates`: TRUSTWORTHY / MONITOR / MALICIOUS, 15 s override |
| `detect.py` | the detector process: `Pipeline`, `PerFlight`, `run_kafka`, `run_offline` |
| `respond.py` | the responder process |
| `sink.py`, `session_events.py` | the storage tier and the run card / event log |
| `feed.py`, `method_compare.py`, `app.py`, `app_simple.py`, `dashboard/` | the dashboards |
| `train_ml.py` | trains and writes `models/ml.joblib` |
| `faults.py` | benign sensor faults for the DQ demo (`--fault`) |

`models/` is gitignored. The bundle is rebuilt on every AWS run by
`python train_ml.py --no-eval --states`.

---

## 4. Producer

`produce.py` (`main()`):

* Source: all five recorded flights (default), one recording
  (`produce.py MITM`, debugging only), or synthetic flights
  (`--synthetic synth_out/`).
* Pacing: `--speed 0` (default) sends as fast as possible, `--speed 1` sends
  at the original pace (the thesis live run), `--speed 10` ten times faster.
  Pacing restarts at the start of each flight.
* `--fault NAME --fault-rate 0.05 --fault-seed 7` corrupts a share of
  answered records with a benign fault from `faults.FAULTS`
  (`sensor_noise`, `out_of_range`, `trust_corrupt`, `dropout`, `duplicate`,
  `position_jump`). The AWS "live-fault" run uses `trust_corrupt`.
* `--dry-run` prints instead of sending. `--limit N` stops early.
* Kafka producer settings: `linger.ms=5`, `lz4`, `enable.idempotence=True`.
* It asserts `key == msg["about"]` for every message, and sends
  `replay.wire(msg)`: no `_gt`, no `onset`. **The pipeline is never told the
  attack type, the attacked drone or the onset.**

---

## 5. Topics and message schemas

Topics are created by `docker-compose.yml` (`init-topics`) and recreated by
`tools/aws_final_run.sh` (`reset_topics`). The broker does not auto-create
them.

| topic | partitions | key | written by | read by |
|---|---|---|---|---|
| `uav.telemetry` | 4 | drone the message is about | `produce.py` | `detect.py`, `sink.py`, dashboards |
| `uav.verdict` | 4 | `drone` | `detect.py` | `respond.py`, dashboards, `sink.py --decisions` |
| `uav.operator` | 1 | `drone` | dashboards (`feed.KafkaFeed.publish_decision`) | `respond.py` |
| `uav.action` | 1 | `drone` | `respond.py` | dashboards, `sink.py --decisions` |

Consumer groups: `uav-detect`, `uav-respond`, `uav-sink` (or `--group`, the
synthetic run adds `uav-sink-extra`), and one fresh `uav-dashboard-<unix time>`
per dashboard connection.

### 5.1 `uav.telemetry`

Each CSV row becomes **two** messages with the same payload
(`replay._messages_for_row`):

* `role="target"`, `about=<contacted drone>`: evidence about the drone being
  asked.
* `role="initiator"`, `about=<requester>`: evidence about the asking drone.

Both copies are keyed by `about`, so all evidence about one drone lands on one
partition, in order, and one consumer holds a drone's full history. This keying
is what makes the Critical Node streak rule and the per-drone ML windows
work. Do not change it.

Payload on the wire:

```json
{
  "t_session": 312,              // seconds since flight start (int)
  "ts_original": "23:31:07",
  "requester": "Drone12", "contacted": "Drone18",
  "swarm": "...", "exchange_type": "intra|inter|timeout", "distance_m": 41.2,
  "dt":    { "DT_Pos_X": ..., ... 14 DT_* fields, null on timeout },
  "trust": { "Trust_RI": ..., ... 7 Trust_* fields },
  "role": "target|initiator",
  "about": "Drone18",
  "seq": 1234,                   // monotonic ingest sequence (timestamps repeat)
  "flight": 1                    // only when all flights are sent
}
```

Off the wire (only in offline paths): `_gt {attack_type, attack_target,
malicious, trust_label_csv}` and `onset`.

### 5.2 `uav.verdict`

All verdicts carry `drone`, `t_session`, `verdict`, `track`, `reason`, and on
Kafka also `partition` and `flight`. Kinds:

| verdict | track | stage | from | extra fields |
|---|---|---|---|---|
| `SYBIL`, `SUPPRESSION`, `DATA_MANIPULATION`, `MITM` (and with `--extra-rules`: `POSITION`, `SILENCE`, `LINK`, `DRIFT`) | `A` | `rule` | `Pipeline.handle` | `attack_type`, `threat_category` (STRIDE), `onset`, `detection_delay_s` (both `null` live) |
| `QUARANTINE` | `CONTRACT` or `DQ` | none | `Pipeline.handle` | `dq_score` |
| `SCORE` (one per drone per 15 s window) | `B` | `ml` | `MLScorer.verdicts` | `window_start`, `anomaly_score`, `anomaly_threshold`, `p_compromised`, `attack_type` (RF's most likely attack class), `anomalous`, `compromised`, `ocsvm_score`, `ocsvm_anomalous`, `pagerank`, `eigenvector`, `graph_flag`, `dq_pct`, `dq_band` |
| `ML_COMPROMISED` | `B-RF` | `ml` | `MLScorer.verdicts` | as SCORE base; once per drone |
| `ANOMALY` | `B-IF` | `ml` | `MLScorer.verdicts` | `attack_type: null`; needs `if_persist` (2) windows in a row |
| `LINK_ANOMALY` | `B-SW` | `ml` | swarm comparison | only if the bundle was trained with `--swarm` (the AWS bundle is not) |
| feed findings (freshness, volume, schema) | `OBS` | none | `observability.FeedMonitor` | `drone: "*feed*"`, `severity` |

`t_session` of an ML verdict is the window end.

### 5.3 `uav.action` (trust-state policy, the default)

From `TrustStates._emit`: `drone`, `state` (`TRUSTWORTHY|MONITOR|MALICIOUS`),
`action` (`MONITOR`, `CLEARED`, `ISOLATE_PENDING`, `ISOLATED`, `OVERRULED`,
`RELEASED`), `by` (`auto|operator`), `at` (wall-clock seconds in
`respond.py`), `attack_type`, `type_source` (`rule|ml|null`), `evidence {llr,
upper, lower, windows, max_windows, recent}`, `reason`, `flight`; plus
`deadline` and `decision_s` on `ISOLATE_PENDING`.

`reason` starts with `"rule: "` when a rule caused the MALICIOUS decision.
`tools/live_eval.py` and `feed.py` parse that prefix (see section 12).

The older `--policy operator` (`Responder` class) emits `ISOLATE_PENDING`,
`AWAITING_OPERATOR`, `ISOLATED`, `CANCELLED`, `RELEASED` with `due_at`,
`grace_s`, `seconds_since_alert`. It is kept for comparison only.

### 5.4 `uav.operator`

`{drone, incident_id, tracks, decision, decided_by, reasons_shown,
actionable, decided_at, flight?}`. The dashboard sends `ACCEPT`, `REJECT`,
`RELEASE`. `TrustStates.on_operator` accepts `CONFIRM`/`ACCEPT`,
`OVERRULE`/`REJECT` (only while `ISOLATE_PENDING`) and `RELEASE` (only after
`ISOLATED`).

---

## 6. Detector stages, in order (`detect.py`)

`python detect.py --ml --contract` is what runs on AWS. `run_kafka()` keeps
one `Pipeline` per flight through `PerFlight` (the two newest flights stay
open, because Kafka orders only within a partition). Every message goes
through `Pipeline.handle(msg, partition)`:

```
handle(msg)
 ├─ stage 0  contract (only with --contract, only role=target)
 │    feed.observe(msg) -> OBS verdicts queued in ml_pending
 │    contract.errors(...) -> QUARANTINE (track CONTRACT), RETURN
 │       (rules and ML do not see this message)
 ├─ stage 1  DQ (only role=target): DQValidator.evaluate(msg)
 │    if res.quarantine: self._ml(msg, dq_res) then QUARANTINE (track DQ), RETURN
 │       (rules do not see this message; the ML window counts it as quarantined)
 ├─ stage 3  rules: fired, reason = self.rules.handle(msg)        # RuleEngine
 │    optional: self.extra.handle(msg)   # rules_extra, --extra-rules
 ├─ stage 4  ML: self._ml(msg, dq_res, partition)
 │    SubjectWindower.observe(msg, dq_res, self.suppression.drones[about], partition)
 │    closed windows -> self._take(closed)
 │        gate: todo = [w for w in closed if w.subject not in self.already_flagged]
 │        ml_gated += windows skipped
 │        graph needs every partition's window of the same 15 s: held in _held
 │        MLScorer.verdicts(todo) -> SCORE / ML_COMPROMISED / ANOMALY into ml_pending
 └─ if a rule fired and the drone is not in already_flagged:
        already_flagged.add(drone); rule_hits[drone] = (verdict, type, t)
        RETURN rule verdict (track A, stage rule)
```

`run_kafka` then publishes the returned verdict and everything from
`drain_ml()`. Stage 2 ("trust ingest") is a commented-out placeholder.

### 6.1 Stage 0: data contract and feed monitors

`contract.Contract().check(msg)` returns `(clause, severity, detail)` per
violation. Severity `error` quarantines the record; `warning` is reported
only (by `session_events.SessionRecorder` as `contract_warning`).
`observability.FeedMonitor` emits freshness (>= 30 s warning, >= 120 s
failure), volume (more than twice the clean maximum per 15 s window) and
schema-drift findings, shown but never acted on. The Soda contract
`contracts/uav_telemetry.soda.yaml` is generated from the ODCS file by
`tools/odcs_to_soda.py`.

### 6.2 Stage 1: data quality (`dq.py`)

Five dimensions per record (completeness, validity, timeliness, uniqueness,
consistency; ISO/IEC 25012). Completeness depends on the exchange type
(timeouts have no payload by design). Validity envelopes and other constants
are fitted on the clean baseline (`tools/fit_dq.py` -> `results_dq_fit.json`).
A record is quarantined when a trust metric is out of range or the record
score is below 0.5. Score bands: `BAND_PASSING = 90`, `BAND_WARNING = 76`
(`dq.band`). Heading envelope is -180..180.

### 6.3 Stage 3: rules (`rules.py`)

`RuleEngine.handle(msg)` runs all four rules on every message (so their
state stays current) and returns the first that fires, in this precedence:

| rule class | verdict | attack type | key constants |
|---|---|---|---|
| `SybilRule` | `SYBIL` | Sybil | identity not in the fleet registry (identities of `baseline.csv`), `SYBIL_MIN_REQUESTS = 5` unanswered requests |
| `SuppressionDetector` | `SUPPRESSION` | CriticalNode | `DEFAULT_STREAK = 80` consecutive timeouts as target while the drone still completes its own requests |
| `DataManipulationRule` | `DATA_MANIPULATION` | DataManipulation | `DM_CONSECUTIVE = 5` physically impossible reports (`ROTOR_MIN_AIRBORNE = 200`, `AIRBORNE_Z = -5`, `SPEED_TOLERANCE = 5`) |
| `MITMRule` | `MITM` | MITM | `MITM_FAIL_RATE = 0.75` unanswered in both directions over `MITM_HISTORY = 100`, recovered median RTT >= `MITM_MIN_RTT_S = 1.0` over 8 answers |

`RULE_ATTACK_TYPE` and `RULE_STRIDE` map verdicts to attack types and STRIDE
categories. Each drone gets at most one rule verdict.

`rules_extra.py` (`--extra-rules`): `ExtraRules` with CUSUM-style rules
`POSITION`, `SILENCE`, `LINK`, `DRIFT`; `ON = ("POSITION", "SILENCE",
"DRIFT")` is what the flag enables (LINK cannot separate MITM on the real
recordings). Constants fitted on training data by `tools/fit_extra_rules.py`.
The extra rule only reports if no main rule fired on that message. It is off
in the thesis live run; it was used in the synthetic seed-2027 run
(`EXTRA=both`).

### 6.4 Stage 4: ML (`ml.py`)

* **Windows:** `SubjectWindower` builds one window per (drone, 15 s bucket)
  from the messages on that drone's partition. Time is kept per partition;
  a window closes `GRACE = 5` s after its end. 47 features: request counts
  and unanswered share, trust statistics on answered exchanges, DQ dimension
  means, suppression evidence read from the **rule engine's per-drone
  state** (`max_streak`, `streak_end`, `alive_end`), the drone's own requests,
  payload speed and rotor statistics.
* **Training and serving share one code path:** `ml.session_windows()` runs
  the recordings through `detect.Pipeline(collect_windows=True)` (no scorer,
  so no gate) and labels the windows; `train_ml.py` fits on them.
* **Bundle** `models/ml.joblib` (`train_ml.main`, `_bundle`): `feature_names`,
  `iforest` + `if_threshold` (alpha 0.01 on clean windows), `if_persist`
  (2), `rf` (multiclass RF: `normal`, `CriticalNode`, `DataManipulation`,
  `MITM`, `Sybil`) + `rf_threshold` (0.5), `rf_k`/`rf_n` (1 of 1), and with
  `--states` (which implies `--unsupervised`): `ocsvm` + `ocsvm_threshold`,
  `graph` (PageRank floor), `sprt` (p0, p1, limits). The deployed RF is
  trained **without the CriticalNode recording** (`--exclude` default), on
  baseline + MITM + both DataManipulation + Sybil.
* **Scoring:** `MLScorer.verdicts(windows)` emits one `SCORE` per window
  with `n_requests > 0`, plus `ML_COMPROMISED` the first time P(compromised)
  = 1 - P(normal) >= 0.5, and `ANOMALY` after 2 anomalous windows in a row.
  `attack_type` on every SCORE is the RF's most likely non-normal class.

### 6.5 Trust states and the SPRT (`trust_state.py`)

The detector does **not** decide states. `TrustStates` runs in
`respond.py` (live), in `session_events.SessionRecorder` (the sink's archive
copy), in `feed.Player` (dashboard offline test mode) and in
`tools/eval_states.py`.

* `on_verdict(v, now)`:
  * **track `A` (a rule alert): straight to MALICIOUS**, `type_source =
    "rule"`, `ISOLATE_PENDING` with a 15 s deadline, reason `"rule: ..."`.
  * `SCORE`: one SPRT step. `k` = how many of four detectors say yes
    (`anomalous`, `ocsvm_anomalous`, `graph_flag`, `compromised`).
    LLR += log(p1[k] / p0[k]). Limits from `ALPHA = 0.01`, `BETA = 0.05`
    (Wald): upper ln(0.95/0.01), lower ln(0.05/0.99). `MAX_WINDOWS = 8`
    truncates. The drone shows MONITOR while LLR > 0; MALICIOUS when LLR >=
    upper (or truncation leaning to attack), with `attack_type` = the RF's
    guess (`type_source = "ml"`) or `"unknown anomaly"`.
  * Every other verdict (ML_COMPROMISED, ANOMALY, QUARANTINE, OBS) is ignored
    by the state machine.
* `tick(now)` isolates every pending drone whose 15 s deadline passed.
* `on_operator` handles Confirm, Overrule, Release.
* p0/p1 are measured on training windows (`fit_sprt`, with out-of-fold RF
  flags from `train_ml.rf_oof_flags`).

**Who decides today, precisely:** for a drone a rule catches, the rule
decides MALICIOUS and names the type, and ML stops scoring that drone (the
gate). For every other drone, the SPRT over the four ML readings decides,
and the RF names the type. So "ML owns the state verdict, rules name the
type" is only true for drones no rule caught. In the thesis live run
(`results_live.json`, both `live` and `live-fault`), every attacked drone on
all five flights was isolated by a rule decision (`isolations_decided_by:
["rule"]` on every flight), so the SPRT path decided none of those
isolations. Its effect shows on honest drones (MONITOR, CLEARED) and in the
synthetic and injection tests, where rules fire less often.

### 6.6 Responder (`respond.py`)

`python respond.py --decision-window 15` (AWS). Subscribes to `uav.verdict`
and `uav.operator`, keeps one `TrustStates` per flight (two newest flights
open; a late verdict of a closed flight is dropped), polls every 0.2 s,
calls `tick(time.time())`, and publishes every state change to `uav.action`.
The 15 s override window runs on the wall clock, which is why the thesis run
streams at `--speed 1`. If the bundle has no `sprt`, it falls back to
`--policy operator` (rule alerts isolate after `--grace 10` s; classifier
alerts wait for an operator).

"Isolate" is a published decision on `uav.action`. Nothing commands aircraft.

---

## 7. Sink, S3 layout and the archive

### 7.1 What `sink.py` writes

`python sink.py --s3 <ARCHIVE> --name live --seconds 7200 --contract
--quarantine --events --decisions` (AWS). Important facts:

* The sink reads `uav.telemetry` and **runs its own copy of
  `detect.Pipeline`** (`_recorder()`), with the contract stage and, with
  `--events`, the ML bundle and trust states (`SessionRecorder`). The
  `verdict*` columns in the archive come from this copy, not from the
  deployed `detect.py`. The copy's trust states run on flight time
  (`t_session`), not on the wall clock.
* `--decisions` additionally archives what `detect.py` and `respond.py`
  actually published (`uav.verdict`, `uav.action`) with the flight clock at
  arrival. `tools/live_eval.py --decisions` scores from these and reports
  where the two differ.
* One row per exchange (only `role=target` copies, so rows = messages / 2),
  one session folder per flight: `session=<name>-flight-<n>`.
* Parquet, snappy, `BATCH = 5000` rows per part. String/float columns are
  typed explicitly so empty batches stay readable together.
* Ground-truth columns `gt_attack_type`, `gt_attack_target`, `gt_malicious`
  exist but are **null in live runs**, because the wire carries no `_gt`.
  Evaluators join `labels/recorded.json` by flight number instead.
* `SIGTERM` closes and writes every open flight (`_stop_on_term`).

Archive row columns (`sink._flatten`): `t_session, ts_original, requester,
contacted, swarm, exchange_type, distance_m, dq_score, verdict,
verdict_track, verdict_reason, verdict_attack_type, verdict_stage,
detection_delay_s`, the 7 `Trust_*`, the 14 `DT_*`, `gt_*`.

### 7.2 S3 layout

```
s3://<bucket>/
├── uav-final/<UTC stamp>/                 one folder per tools/aws_final_run.sh run
│   ├── session=live-flight-1/part-00000.parquet ...   records + verdict of the archive copy
│   ├── session=live-flight-2..5/
│   ├── session=live-fault-flight-1..5/                the 5% trust_corrupt run
│   ├── quarantine/session=<flight>/part-*.parquet     quarantined rows only (--quarantine)
│   ├── _events/session=<flight>/part-00000.parquet    rule/ML alerts, state changes,
│   │                                                  contract warnings, feed findings
│   │      columns: t_session, drone, kind, layer, verdict, attack_type,
│   │               state, severity, reason   (kind: rule|ml|state|contract_warning|feed)
│   ├── _runs/session=<flight>/run.json                run card: run_id, times, mode,
│   │      source, partitions, contract version, model card, git commit (+dirty flag),
│   │      settings, pipeline stats, dq_scorecard, events count
│   ├── _decisions/session=<flight>/part-00000.parquet published verdicts and actions
│   │      columns: topic, wall, t_flight, drone, t_session, verdict, track, stage,
│   │               attack_type, action, state, by, type_source, llr, reason
│   └── results.tar.gz                                 the "bundle" phase output
├── uav-final/soda/          Soda and contract cross-check results (per the 12-10 runbook)
├── uav-final/synth/         synthetic-run results tarball (per the 12-10 runbook)
├── uav-synth/<UTC stamp>/   tools/synth_run.sh archive: session=synth-flight-<n>/ ...
├── uav-synth/<UTC stamp>-extra/   second sink with --extra-rules (EXTRA=both)
└── <prefix>/raw/            optional raw zone: CSVs + manifest.json (tools/upload_raw.py)
```

Folders starting with `_` are skipped by a plain `pd.read_parquet()` of the
archive root, so reading the archive gives only the records.

### 7.3 Results scripts that read the archive

| script | reads | writes |
|---|---|---|
| `tools/make_labels.py` | recordings | `labels/recorded.json` |
| `tools/live_eval.py --archive A --name live --name live-fault --labels labels/recorded.json --decisions` | `session=*`, `_events`, `_runs`, `_decisions` | `results_live.json` |
| `tools/session_report.py --archive A --labels ...` | same | `docs/aws_final/reports/` (html, md, json) |
| `tools/soda_check.py <local copy of the archive>` (needs `.venv-soda`, `requirements-soda.txt`) | `session=*` Parquet via DuckDB | `results_soda.json` / `results_soda_fault.json` |
| `dq_crosscheck.py` (`ours`, `compare`) | same rows, our contract | `results_dq_crosscheck*.json` |
| `tools/after_pipeline.py` | archive with `--events --decisions` | `results_after_pipeline.json` (Fig. 7.1 lower rows) |
| `tools/attack_compare.py --archive <local copy> --run live` | pipeline output rows | `results_attack_compare_pipeline.json` (offline scoring of AWS data, not a pipeline run) |
| `tools/synth_eval.py --archive A --flights synth_out --expect-sha <sha>` | synthetic archive | `results_synthetic*.json` |

`live_eval.py` scores the drone level: attacked drones that ended MALICIOUS,
isolation and first-alert delays, whether the **rule** named the right type,
honest drones isolated or left in MONITOR, a 2 x 3 truth-by-state matrix,
precision/recall/F1 of "isolated", Wilson and Clopper-Pearson intervals, and
a storage read-back (objects, bytes, rows, partition pruning).

### 7.4 Provenance of the committed results

Every `results_*.json` should carry a `provenance` block (`provenance.py`,
`tools/stamp_results.py`). From those blocks and project notes:

| results | where | commit |
|---|---|---|
| `results_live.json` (E1, run `20261209T180115Z`) | AWS EC2, live Kafka | `7255572` |
| `results_scaling_*.json` (not `*_offline*`), `results_train_scale.json`, `results_confidence.json` (E7) | AWS EC2 | `219e253` |
| `results_synthetic.json`, `results_synthetic_2027*.json`, `results_synthetic_fidelity.json` (E5/E5b) | AWS EC2, live Kafka | `248556d` |
| `results_soda*.json`, `results_dq_crosscheck*.json` | EC2 on the E1 S3 archive (project notes; these files have no provenance block) | n/a |
| `results_ml.json`, `results_model_comparison.json`, `results_predictions.json`, `results_twin_eval.json`, `results_attack_compare.json`, `results_states.json`, `results_injection*.json`, `results_rule_sweep.json`, `results_fault_*.json`, `results_dq_*.json` | **offline** evaluations | various |
| `results_live_container_20261209.json`, `results_*_offline*.json` | container / no broker: **not thesis pipeline results** | |
| `results_live_aws_20261208.json` | older AWS run, older code | `b6adb3c` |

Checked with `git diff <commit> 27a31c3` over the runtime files of section 3
plus `tools/aws_final_run.sh`, `tools/synth_run.sh` and `tools/live_eval.py`:
nothing changed since `248556d` and `219e253`; since `7255572` only
`tools/aws_final_run.sh` changed (session reports get `--labels`, provenance
stamping only on files the run rewrote), which does not touch detection.
Repeat the check if `main` moves.

---

## 8. Dashboards

Two Streamlit apps read the same topics with their own consumer groups:

```bash
streamlit run app.py        --server.port 8501   # full dashboard
streamlit run app_simple.py --server.port 8502   # simpler seven-page view
```

Both build their view from `feed.LiveState`, filled by `feed.KafkaFeed.drain`
(topics `uav.telemetry`, `uav.verdict`, `uav.action`). The dashboard is a
read model: it never classifies a drone itself in live mode. It runs DQ and
streak bookkeeping on the telemetry it reads to draw charts, and it publishes
operator decisions to `uav.operator`.

`app.py` opens in **Live** mode. The "Offline replay, no Kafka" toggle
(`feed.Player`, which runs `detect.Pipeline` in-process) only appears with
`UAV_TEST_OPTIONS=1`. It is a test mode, not a source of thesis results.

### 8.1 Where each panel reads its data (`app.py`)

| step / page | code | data |
|---|---|---|
| Pipeline map (7 steps, live counters, the "caught by a rule: skips ML" bypass) | `dashboard/pipeline.py: pipeline_map`, `STEPS`, `STEP_INFO` | live: `LiveState` |
| Overview (state counts, isolations waiting with Confirm/Overrule, Monitor list, Release) | `pipeline.live_overview`, `monitor_panel`, `isolated_panel` | live: `uav.action` + `uav.verdict` |
| 1 Producer (+ "Data source" flow) | `pipeline.replay_view`, `_data_source` | live counters; static text |
| 2 Kafka | `dashboard/stages.py: _tab_ingest` | live: telemetry rate, partitions, flights |
| 3 Data quality | `stages._tab_dq` | live: DQ per record and QUARANTINE verdicts |
| 3 Data quality, "Cross-check: our contract against Soda Core" | `stages._dq_crosscheck`, `dashboard/soda_runs.py`, `dq_crosscheck.py` | **S3 archive** (`UAV_S3_ARCHIVE=s3://<bucket>/uav-final/`) or local archive(s) (`UAV_ARCHIVE`, comma-separated, default `out`); committed AWS runs come from `results_soda*.json` / `results_dq_crosscheck*.json`; new checks are cached in `results_soda_runs/` (gitignored) |
| 4 Rules | `stages._tab_rules` | live: track-A verdicts |
| 5 ML | `stages._tab_ml` | live: SCORE and B-* verdicts |
| 6 Trust states (+ drone details) | `stages._tab_response`, `dashboard/overview.py: _tab_overview` | live: `uav.action` (SPRT evidence, deadlines) |
| 7 S3 + scoring | `pipeline.storage_view` | live counters only; it does not read S3 |
| Compare methods (top right) | `dashboard/compare.py: page` + `method_compare.py` | live verdicts and actions; per flight scored against `labels/recorded.json` (env `UAV_LABELS`) once the flight ends |
| Compare methods, offline part | `dashboard/evaluation.py: _tab_eval`, `_model_comparison` | committed `results_ml.json`, `results_injection.json`, `results_model_comparison.json` (offline, labelled as such) |

`app_simple.py` pages: Overview, Stream, Data quality, Rules, ML votes, Trust
states, Results. Results reads the committed `results_live.json`.

`dashboard/theme.py` holds labels, icons, tooltips (`INFO`), CSS.
`dashboard/scenarios.py` names recordings for the single-flight test option.
`dashboard/common.py` has `_summary` (counts of rule-caught vs ML-only
incidents) and shared widgets.

### 8.2 How the read model interprets verdicts (`feed.py`)

* `SIGNAL_NAME` / `LAYER_NAME` map tracks to "Rule" / "ML".
* `ALERT_TRACKS = {"A", "B-RF"}`; ANOMALY alone is a watch.
* With the trust-state policy, an incident's severity follows the drone's
  state (`MALICIOUS` = alert).
* `Incident.attack_type` prefers track A, then B-RF, then S.
* `Incident.caught_by` lists layers in firing order ("Rule", "ML",
  "ML, then Rule"); a state decision whose reason starts with `"rule:"` is
  shown as "Rule" (`stage="state-rule"`).
* `method_compare.MethodTally`: methods `Rules`, `Random Forest`, `Cascade`
  (rule or RF hit), `Isolation Forest`, `One-Class SVM`, `Graph (PageRank)`,
  `Trust states`. The unit is the drone per flight.

---

## 9. Tools, settings, flags, tests

### 9.1 Orchestration scripts

* `tools/aws_final_run.sh s3://<bucket>`: phases `tests model broker live
  eval reports scaling train confidence bundle` (pick with `PHASES="..."`).
  `SPEED=1` default. `QUICK=1` = smoke test, not thesis numbers.
  `ARCHIVE=<earlier archive>` reuses a run folder. Live phase per run:
  `reset_topics`, start `detect.py --ml --contract`, `respond.py
  --decision-window 15`, `sink.py ... --contract --quarantine --events
  --decisions`, then `produce.py --speed $SPEED [--fault trust_corrupt]`,
  wait 25 s, stop the sink with SIGTERM. Runs twice: `live` and
  `live-fault`. Logs go to `docs/aws_final/logs/`. Runbook:
  `docs/aws_final_run.md`, setup: `docs/aws_setup.md`.
* `tools/synth_run.sh <dest>`: phases `model generate fidelity broker live
  eval`. Defaults `PER=40` flights per scenario, `SEED=2026`, **`SPEED=20`**
  (synthetic flights are streamed at 20x, not at the original pace; say so
  if the thesis describes them), `EXTRA=0|1|both`. Records the model SHA-256
  before any test flight and `synth_eval.py --expect-sha` refuses a changed
  bundle.
* `tools/live_demo.sh`: broker + detector + responder + dashboard in tmux,
  then all flights at 10x. Demo only.
* `tools/run_experiments.sh`: the no-broker experiments (offline).

### 9.2 Other tools (all offline unless stated)

| tool | purpose |
|---|---|
| `scale_test.py consumers / swarm / latency [--ml]` | throughput and latency **through Kafka** (E7; `--offline` exists, not for the thesis). Built-in check: with `--copies N` the suppression rule must fire exactly N times |
| `train_scale.py` | training time at 1x to 30x data |
| `confidence.py` | 95% intervals from committed results |
| `compare_models.py` | RF, SVM, RF/SVM on 4 windows, 1D-CNN, plus IF/OCSVM, same splits (`requirements-compare.txt`) |
| `export_predictions.py` | per-window predictions of every method -> `results_predictions.json` |
| `twin_eval.py` | Trial-by-Twin format tables, McNemar, Friedman, Wilcoxon -> `results_twin_eval.json` |
| `attack_compare.py [--archive]` | per-attack comparison of all models (E2); stops if its labels differ from `results_predictions.json` / `results_twin_eval.json` |
| `eval_states.py` | trust states on held-out attack types and injected attacks -> `results_states.json` |
| `inject_test.py` | detector limits under injected attacks -> `results_injection*.json` |
| `fault_inject.py`, `sweep_fault_rate.py`, `check_faults_speed.py` | DQ layer vs benign faults |
| `fit_dq.py`, `fit_extra_rules.py` | fit constants on training data only |
| `sweep_rules.py`, `sweep.py`, `sweep_streak.py` | rule threshold sensitivity |
| `anomaly.py`, `analysis3.py`, `simulate.py`, `storage_check.py` | earlier-phase experiments (`storage_check.py` superseded by `live_eval.py` read-back) |
| `dq_report.py`, `session_report.py`, `report_page.py` | reports |
| `odcs_to_soda.py`, `soda_check.py` | Soda contract generation and check |
| `synth_fidelity.py`, `synth_eval.py` | synthetic flight test |
| `upload_raw.py` | S3 raw zone |
| `stamp_results.py` | provenance blocks |
| `make_labels.py` | `labels/recorded.json` |

`export_predictions.py` mentions `tools/stats_tests.py`, which is not in the
repo; the paired tests live in `twin_eval.py`.

### 9.3 Settings and environment variables

* `config.py`: `BOOTSTRAP` (`UAV_BOOTSTRAP`), `UAV_SOURCE`,
  `N_PARTITIONS = 4`, `WINDOW_SECONDS = 15`.
* `ml.py`: `GRACE = 5`, `MODEL_PATH = models/ml.joblib`.
* `trust_state.py`: `ALPHA`, `BETA`, `MAX_WINDOWS`, `DECISION_S = 15`.
* Dashboards: `UAV_TEST_OPTIONS=1`, `UAV_S3_ARCHIVE`, `UAV_ARCHIVE`,
  `UAV_SODA_CACHE`, `UAV_LABELS`, `UAV_SODA_PYTHON`.
* `tools/scale_test.py`: `UAV_SCALE_ML` (set by `--ml`).
* Pinned versions in `requirements.txt` (scikit-learn 1.5.2, numpy 1.26.4,
  pyarrow 17.0.0, streamlit 1.38.0). They need Python 3.12; do not float them,
  the ML numbers move between scikit-learn versions.

### 9.4 CLI flags of the runtime processes

| process | flags |
|---|---|
| `produce.py [ATTACK]` | `--speed`, `--fault`, `--fault-rate`, `--fault-seed`, `--source`, `--synthetic DIR`, `--dry-run`, `--limit` |
| `detect.py` | `--ml`, `--contract`, `--extra-rules`, `--source`, `--offline ATTACK` |
| `respond.py` | `--policy states|operator`, `--decision-window 15`, `--grace 10` |
| `sink.py` | `--s3 URI | --local DIR`, `--name`, `--seconds`, `--group`, `--contract`, `--quarantine`, `--events`, `--decisions`, `--models`, `--extra-rules`, `--from-replay ATTACK|all`, `--from-synthetic DIR`, `--fault*` |
| `train_ml.py` | `--states`, `--unsupervised`, `--swarm`, `--exclude`, `--seeds`, `--alpha`, `--persist`, `--rf-threshold`, `--rf-k`, `--rf-n`, `--folds`, `--no-eval`, `--out`, `--source` |

### 9.5 Tests

`python -m pytest tests/ -q`: 20 files, 112 test functions (some are
parametrised). Most need `bsc-reference/`. The ones that pin the design:

* `test_leakage.py`: poisoned ground truth gives identical verdicts; no
  forbidden feature.
* `test_rules.py`: per-attack rules, and the cascade gate test (ML never
  scores a drone after a rule caught it, `ml_gated > 0`).
* `test_trust_state.py`: SPRT steps, rule alert -> ISOLATE_PENDING with
  `type_source == "rule"`, ML-named types.
* `test_feed.py`, `test_method_compare.py`: read model and Cascade semantics.
* `test_live_eval.py`, `test_session_report.py`, `test_audit_fixes.py`:
  scoring from the archive and `_decisions`.
* `test_storage.py`, `test_all_flights.py`, `test_contract.py`,
  `test_crosscheck.py`, `test_soda_runs.py`, `test_synth.py`, `test_inject.py`,
  `test_graph.py`, `test_swarm.py`, `test_sources.py`, `test_scenarios.py`,
  `test_rules_extra.py`.

---

## 10. Changing the detection order to "ML first" (description only)

**Do not make this change during the code freeze.** This section only says
what would have to change and what would break, so that whoever does it
later knows the coupling.

### 10.1 What "rules first" means in the code today

1. `detect.Pipeline.handle`: rules run on every message; a rule hit returns a
   track-`A` verdict at once and adds the drone to `self.already_flagged`.
2. `detect.Pipeline._take`: **the gate.** Closed windows of drones in
   `already_flagged` are not scored (`ml_gated` counts them).
3. `trust_state.TrustStates.on_verdict`: a track-`A` verdict makes the drone
   MALICIOUS immediately (`type_source = "rule"`); SCORE readings drive the
   SPRT only for drones no rule caught, because the gate stops their SCOREs.
4. The offline "cascade" in every evaluation is "the rule's label if a rule
   fired, otherwise the RF's label".

### 10.2 Two possible meanings of "ML first"

* **Variant A, ML decides, rules only name the type** (closest to the
  intended "ML owns the verdict, rules name the type"): remove the gate so
  every drone is scored, and make a rule alert set `attack_type` /
  `type_source = "rule"` without forcing MALICIOUS. The SPRT decides the state
  for every drone.
* **Variant B, ML gates the rules:** rules still observe every message (they
  must, see 10.3) but only emit a verdict for drones that ML already flagged
  (RF alert, or SPRT MONITOR/MALICIOUS).

### 10.3 Exact places to touch

| file | function / constant | change |
|---|---|---|
| `detect.py` | `Pipeline._take` | Variant A: drop the `already_flagged` filter (or make it a flag), so `todo = closed`; `ml_gated` stays 0 |
| `detect.py` | `Pipeline.handle` | Keep `self.rules.handle(msg)` **before** `self._ml(...)`: `SubjectWindower.observe` reads `self.suppression.drones[...]` for the streak features, so the rule state must be updated first or the features no longer match the trained models. Variant B: keep calling the rules on every message but only return the verdict if the drone is ML-flagged (`self.scorer.flagged_rf`, or a state passed back from the trust states) |
| `detect.py` | `__main__` argparse | add a flag such as `--order rules-first|ml-first`, default `rules-first`, passed into `Pipeline(...)` from `run_kafka`, `run_offline` and every other place that builds a `Pipeline` |
| `trust_state.py` | `TrustStates.on_verdict` | Variant A: on track `A`, set `d.attack_type`, `d.type_source = "rule"` and return without calling `_malicious`; let `_window` decide. Also in `_window`, keep a rule-named type instead of overwriting it with `d.ml_guess` |
| `trust_state.py` | `fit_sprt` / `k_values` | no change needed: p0/p1 are already measured on ungated training windows |
| `respond.py` | `Responder` (`--policy operator`), `AUTO_TRACKS`, `HUMAN_TRACKS` | only if the old policy must follow the new order |
| `sink.py` | `_recorder` | builds `Pipeline(contract=..., ml=..., extra_rules=...)`: pass the same order flag, plus a `--order` CLI option, or the archive copy will disagree with the live detector |
| `session_events.py` | `SessionRecorder.verdict` | `kind = "rule" if track == "A" else "ml"`: still valid; only change if the order should be recorded |
| `feed.py` | `Player.__init__` | builds `Pipeline(ml=ml)` for the offline test mode: pass the flag |
| `ml.py` | `session_windows` | builds `Pipeline(collect_windows=True)` without a scorer, so training is unaffected; `w.meta["rule"]` is still recorded |
| `tools/scale_test.py`, `tools/eval_states.py`, `tools/inject_test.py`, `tools/fault_inject.py` (and the older `evaluate.py`, `features.py`) | build `detect.Pipeline(...)` directly | pass the flag where the experiment should follow the new order |
| `tools/check_faults_speed.py`, `tools/sweep_fault_rate.py`, `tools/storage_check.py`, `tools/train_scale.py`, `tools/attack_compare.py` | reach the pipeline through `feed.build_offline`, `feed.Player`, `sink.from_replay` or `ml.session_windows` | follow whichever of those you change |
| `tools/aws_final_run.sh`, `tools/synth_run.sh`, `tools/live_demo.sh` | process command lines | add the flag to `detect.py` and `sink.py` |

### 10.4 What breaks or changes downstream

**Dashboards**

* `dashboard/pipeline.py`: `STEPS` order (Rules step 4, ML step 5, hand-off
  text "not caught"), `STEP_INFO["rules"]` ("skips the ML step"), and the SVG
  bypass "caught by a rule: skips ML (n drones)" in `pipeline_map`.
* `dashboard/theme.py`: `INFO["rules"]` ("Drones caught here skip the ML
  stage") and `INFO["ml"]` ("Scores only drones the rules have not caught").
* `dashboard/stages.py: _tab_ml`: "Classifier alerts (n not caught by
  rules)". `dashboard/common.py: _summary`: `ml_only` = incidents with B-RF
  but no rule.
* `feed.py`: `Incident.caught_by` and the `state-rule` stage label (depends
  on the `"rule: "` reason prefix); `Incident.attack_type` precedence.
* `method_compare.py`: the docstring and the `Cascade` method (rule hit or
  RF hit) and the note "the four window detectors run only on drones no rule
  has caught".
* `app.py` docstring and `app_simple.py` page text describe the bypass.

**Results scripts**

* `tools/live_eval.py: score_responder`: `types_named` comes only from
  `uav.verdict` rows with `stage == "rule"`, so an ML-named type never counts
  as "type named correctly". `isolations_decided_by` splits on the
  `"rule:"` reason prefix. `first_alert_delay_s` is the first **rule** alert.
  In Variant A, rule verdicts no longer isolate, so `decision_delay_s` and
  `isolation_delay_s` will grow (an SPRT decision needs at least one closed
  15 s window plus the 5 s grace, usually several).
* `tools/live_eval.py: storage` and `tools/session_report.py: analyse`
  select rule alerts by `verdict_stage == "rule"`; still valid if rule
  verdicts keep that stage.
* `tools/after_pipeline.py` (Fig. 7.1) reads the same archive fields.

**Offline evaluations (all encode "rules then RF")**

* `train_ml.py: _three_way` (`cascade = rule label if fired else RF`),
  `evaluate_cascade`, `report_cascade` -> `results_ml.json["cascade"]`.
* `tools/export_predictions.py` -> `results_predictions.json`.
* `tools/attack_compare.py` (`REFERENCE = ("rules", "cascade")`, the
  `lab["cascade"]` line) and its gate against `results_predictions.json` and
  `results_twin_eval.json`: if one is regenerated, all three must be.
* `tools/twin_eval.py`, `tools/confidence.py`, `tools/inject_test.py`
  (`METHODS` with `cascade*`, the per-drone gate), `tools/eval_states.py`
  (rule alerts feed the baseline policy and the states).

**Tests that would fail as written**

* `tests/test_rules.py` cascade gate test (asserts ML never scores a drone
  after a rule caught it, and `ml_gated > 0`).
* `tests/test_trust_state.py` (rule alert -> `ISOLATE_PENDING`,
  `type_source == "rule"`).
* `tests/test_method_compare.py` (Cascade membership), possibly
  `tests/test_feed.py`, `tests/test_audit_fixes.py`,
  `tests/test_live_eval.py`, `tests/test_session_report.py`.

**Performance and evaluation**

* More windows scored per message (no gate): per-message cost and the
  `scale_test.py --ml` throughput change. The `--copies N` correctness check
  counts suppression verdicts, so it still holds if rules keep emitting.
* The deployed RF never saw a Critical Node recording (`--exclude
  CriticalNode`). Under Variant A the Critical Node flight depends on IF,
  OCSVM, graph and the SPRT instead of the streak rule.
* Every thesis number that involves detection, states, delays, types or
  scaling with ML would have to be regenerated: `results_live.json`,
  `results_synthetic*.json`, `results_states.json`, `results_scaling_*ml*.json`,
  `results_after_pipeline.json`, `results_ml.json` cascade,
  `results_predictions.json`, `results_twin_eval.json`,
  `results_attack_compare*.json`, `results_injection*.json`,
  `results_confidence.json`, the session reports, and the thesis text and
  figures that quote them. Per the project rules, the pipeline numbers must
  come from a new AWS run (`tools/aws_final_run.sh`, `tools/synth_run.sh`) on
  `main` after the change.

### 10.5 Safe way to do it later

1. Add the order flag with `rules-first` as default, so existing results stay
   reproducible.
2. Make every `Pipeline(...)` construction take it (`grep -n "Pipeline(" *.py tools/*.py`).
3. Update `TrustStates.on_verdict` behind the same switch.
4. Update the dashboard texts and `live_eval.py` type scoring to accept an
   ML-named type when the order is ML first.
5. Add tests for both orders; keep the old ones for `rules-first`.
6. Re-run on AWS with `main`, both orders side by side if a comparison is
   wanted (two detector/sink pairs with separate consumer groups and
   archives, as `synth_run.sh EXTRA=both` does for the extra rules).

---

## 11. Running things

### 11.1 Thesis results (AWS only)

On a c7i.2xlarge in eu-north-1 with an IAM role for S3, inside `tmux`, from the
repo root with `.venv` (Python 3.12) and `bsc-reference/` present:

```bash
bash tools/aws_final_run.sh s3://<bucket>
# results.tar.gz lands in s3://<bucket>/uav-final/<stamp>/
```

Steps in detail: `docs/aws_final_run.md`. The author prefers cloud tools
(EC2 Instance Connect, Codespaces) over installing anything on a Windows PC;
give Linux/Codespaces instructions.

### 11.2 Local checks (not thesis results)

```bash
python produce.py --dry-run --limit 6
python detect.py --offline Sybil --ml
python sink.py --local out/ --from-replay all --quarantine --events
docker compose up -d   # then detect.py, respond.py, produce.py --speed 10, streamlit run app.py
```

---

## 12. Known inconsistencies in the code text (frozen, do not fix now)

* `produce.py` docstring says "Replay -> Kafka" and `--speed` help says
  "replay speed"; `replay.py` is the module name. Thesis wording must still
  be "recorded flights streamed at their original pace".
* `dashboard/pipeline.py: replay_view` shows the sender command as
  `python produce.py --speed 10`; the thesis live run uses `--speed 1`.
* `dashboard/stages.py: _tab_ml` caption says classifier alerts "always
  wait for an operator", and `dashboard/theme.py INFO["response"]` mentions
  a 10 s countdown. Both describe `--policy operator`, not the default trust
  states.
* `tools/synth_run.sh` streams synthetic flights at `SPEED=20`.
* The project's phrase "ML owns the state verdict, rules name the type" is
  only true for drones no rule caught (section 6.5).

---

## 13. Related repository

The thesis text is a separate private LaTeX repository (synced to Overleaf).
Numbers there must match the committed `results_*.json` here. When writing
thesis text: define every abbreviation at first use, call the data
"telemetry records" (not "drones" as data), say "testbed recordings (Fečák,
2026)", and label offline evaluations as offline.

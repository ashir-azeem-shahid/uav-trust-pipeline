# uav-trust-pipeline

Cloud-based streaming pipeline that checks the data quality of autonomous UAV
swarm telemetry and decides, per node, whether the node can still be trusted.
It runs live on AWS (EC2 for Kafka and the pipeline, S3 for the archive) and is
fully automated: no step waits for a person.

**Current design: ML-first (December 2026).** Rules no longer isolate. They only
attach an attack-type label. A machine-learning model scores every node in 15 s
windows, a sequential probability ratio test (SPRT) turns those scores into a
decision, and a node decided Malicious is isolated 15 s later. One model
(k-Nearest Neighbours) decides; four more (Random Forest, XGBoost, SVM,
Logistic Regression) run in shadow mode on the same stream for comparison and
never act. The earlier rules-first design (commit `27a31c3`) is described at the
end of this file and is kept for the record.

```
produce.py ─► Kafka (Redpanda) uav.telemetry, 4 partitions, keyed by node
                 │
                 ▼  one detector + responder pair per model lane (UAV_LANE=knn|rf|xgb|svm|lr)
   detect.py --contract --ml-first <bundle>
      1 data contract (ODCS v3.2.0, contract.py)   bad records quarantined
      2 data quality, 5 dimensions (dq.py)
      3 rules (rules.py)                           attack-type LABEL only, never isolate
      4 ML score per node per 15 s window          P(attack) + attack type (mlfirst.py)
                 │  uav.verdict.<model>
                 ▼
   respond.py --model <bundle>                     SPRT per node (alpha 0.01, beta 0.05,
                 │                                 at most 8 windows) → Trustworthy /
                 │  uav.action.<model>             Monitor / Malicious → isolate after 15 s
                 ▼
   sink.py --decisions --lanes rf,xgb,svm,knn,lr ─► S3 Parquet (telemetry, verdicts, decisions)
   app.py (Streamlit dashboard, runs on EC2 next to the broker)
```

Only the `knn` lane's actions isolate nodes. The shadow lanes publish their own
decisions on their own topics, are archived in S3 and are shown on the
dashboard, but never act. The lanes never combine.

Master's thesis, Masaryk University, Faculty of Informatics. The data source is
the swarm simulation testbed of Fečák (2026), *A Digital Twin Framework for
Trust Evaluation of Autonomous Drones*
([repository](https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones),
commit `bf42003`): five recorded AirSim swarm sessions (12 attacked nodes, 266
trustworthy node-sessions), streamed as live telemetry. MIT licensed.

---

## Quick start (ML-first)

```bash
# 1. data: the testbed recordings (not committed)
git clone https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones bsc-reference

# 2. dependencies (Python 3.12)
pip install -r requirements.txt

# 3. broker
docker compose up -d

# 4. the whole thesis run: synthetic data (train seed 2026, test seed 2028),
#    5 models, live Kafka runs, fault tolerance, scaling, everything to S3 or a folder
bash tools/mlfirst_run.sh s3://<bucket>      # EC2, about 5-6 h
QUICK=1 bash tools/mlfirst_run.sh /tmp/mlf   # smoke test, NOT thesis numbers

# 5. one lane by hand (bundles come from step 4, folder bundles/)
UAV_LANE=knn python detect.py --contract --ml-first bundles/knn.joblib
UAV_LANE=knn python respond.py --model bundles/knn.joblib --decision-window 15
python sink.py --s3 s3://<bucket>/uav-mlfirst/<run> --decisions --lanes rf,xgb,svm,knn,lr
python produce.py --speed 1                  # 1 = real time

# 6. dashboard (kNN decides, the other four shown as shadows)
UAV_LANE=knn UAV_COMPARE_LANES=rf,xgb,svm,knn,lr \
  streamlit run app.py --server.address 0.0.0.0 --server.port 8501

# 7. tests
python -m pytest tests/ -q
```

Trained bundles (`*.joblib`), caches and Parquet are not committed
(`.gitignore`); the run script writes them, with SHA-256 hashes, to the archive.

## ML-first files

| File | Purpose |
|---|---|
| `mlfirst.py` | ML-first stage: per-node 15 s windows, P(attack) and attack type, and the trust states (SPRT; anomaly detectors are off in the deployed bundles, CUSUM h = inf). |
| `train_mlfirst.py` | Builds window caches from synthetic or recorded flights and fits a deployable bundle (`fit --model rf|xgb|svm|knn|lr`). |
| `synth.py` | Synthetic swarm sessions per scenario (Clean, CriticalNode, MITM, DataManipulation, Sybil, Interference), seeded. |
| `detect.py --ml-first` | The consumer: contract → data quality → rule labels → ML score, written to `uav.verdict.<lane>`. |
| `respond.py --model` | Trust states and automatic isolation after the 15 s pending window, written to `uav.action.<lane>`. |
| `sink.py --decisions --lanes` | Archives telemetry, verdicts and every lane's decisions to S3 Parquet. |
| `tools/mlfirst_run.sh` | The AWS runbook: phases `gate env data select test live eval ft scale trainscale report`, plus `inject anomaly` and `soda` extra runs. Writes a SHA-256 `MANIFEST.json` after every phase. |
| `tools/model_select.py`, `tools/final_eval.py` | Model selection on seed 2026; one untouched test on seed 2028 (online and offline scoring). |
| `tools/mlfirst_live_eval.py` | Scores a live run from the S3 archive: detection, false isolations, delay (attack onset to the decision, flight clock). |
| `tools/mlfirst_inject_eval.py` | Attacks injected into the held-out clean recorded flight at three strengths. |
| `tools/mlfirst_ft_eval.py`, `tools/scale_test.py --ml-first`, `tools/train_scale_mlfirst.py` | Fault tolerance (detector killed, broker restarted), throughput scaling, training cost. |
| `tools/mlfirst_soda.py`, `dq_crosscheck.py` | Soda Core against our contract check on the archived Parquet. |
| `feed.py`, `app.py`, `dashboard/` | Streamlit dashboard: pipeline map, per-step views, trust states, the five-lane comparison (`dashboard/compare_mlfirst.py`, data in `results_mlfirst_aws/`). |

## Results on AWS (ML-first)

All numbers below come from the archived AWS runs (EC2 c7i.2xlarge), scored from
S3 by the tools above. Result files: `results_mlfirst_aws/`.

| Run | Commit | What |
|---|---|---|
| `20261213T045352Z` | `d278c44` | training, seed 2028 test, live Kafka runs, fault tolerance, scaling |
| `20261213T111656Z` | `836defe` | attacks injected into the clean recorded flight; anomaly detectors alone |
| `20261213T142029Z` | `4f048bb` | Soda Core cross-check of the archived recorded flights |

**Recorded testbed flights, live on Kafka at 1x** (12 attacked nodes, 266 trustworthy):

| Model | Role | Attackers isolated | False isolations |
|---|---|---|---|
| k-Nearest Neighbours | decider | 12 / 12 | 3 / 266 |
| Random Forest | shadow | 12 / 12 | 84 / 266 |
| XGBoost | shadow | 12 / 12 | 73 / 266 |
| SVM | shadow | 12 / 12 | 113 / 266 |
| Logistic Regression | shadow | 11 / 12 | 0 / 266 |

**Synthetic test, seed 2028 (never used for fitting), kNN online:** Critical Node
35/40, data manipulation 33/40, MITM 10/40, Sybil 211/211; 2 false isolations
of 8,697 trustworthy nodes. **Attacks injected into the clean recorded flight:**
kNN 0 false isolations; SVM is the only model with any (96 of 5,112 offline,
4 of 213 live). **Soda Core vs our contract:** 24 of 24 checks agree.

Why kNN decides: it has the fewest false isolations on every test. Known
limits: kNN is weak on MITM (seed 2028: 10/40, against RF 21/40); an attacker
only a shadow model sees is not isolated; the models are trained on synthetic
data and tested on recorded flights. Reported delays run from attack onset to
the decision; the isolation itself follows 15 s later.

---

# Earlier design: rules first (commit `27a31c3`, kept for the record)

Everything below describes the pipeline as it was on `main` at commit
`27a31c3`: rules isolate, a Random Forest cascade handles the nodes no rule
caught, and an operator could override. It is no longer the deployed design;
its files, results and scripts stay in the repository unchanged.

Cloud-native streaming pipeline for data quality and trust classification of
autonomous UAV telemetry: data quality checks, then one cheap deterministic
rule per attack type, then two machine learning models for the drones no
rule has caught, run on every drone as its telemetry arrives. Every alert
names the attack type and the stage that caught it, and a responder acts on
alerts by itself while an operator can override.

```
produce.py ─► Kafka uav.telemetry (4 partitions, keyed by drone)
                 │
                 ▼
           detect.py --ml   data quality ─► rules (Sybil, Critical Node, ─► ML per 15 s window,
                 │                          data manipulation, MITM)     only for drones no rule caught
                 │                                                       (Isolation Forest + multiclass RF)
                 ▼
           Kafka uav.verdict ─► respond.py ─► Kafka uav.action   (auto-isolation)
                 │                   ▲
                 ├─► app.py ─────────┴── Kafka uav.operator      (human override)
                 └─► sink.py ─► S3 Parquet
```

Master's thesis, Masaryk University FI. Uses the testbed recordings (Fečák, 2026, *A Digital Twin Framework for
Trust Evaluation of Autonomous Drones*) as its data source, streaming the
recorded session logs and replacing post-flight
batch analysis with in-flight stream processing.

MIT licensed.

---

### Quick start

```bash
# 1. reference data (gitignored -- ~5 MB of session CSVs)
git clone https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones bsc-reference

# 2. dependencies
pip install -r requirements.txt

# 3. does the data look right?
python tools/analysis3.py

# 4. does the detection logic work? (no broker needed)
python detect.py --offline CriticalNode

# 5. tests -- the leakage suite is the important one
python -m pytest tests/ -v

# 6. the broker
docker compose up -d
docker compose ps                     # redpanda healthy, init-topics exited 0

# 7. end to end: consumer in one terminal, producer in another
python detect.py
python produce.py              # every recorded flight in turn; no attack is named
# python produce.py CriticalNode   # debugging: one recording only
```

Redpanda Console on <http://localhost:8080> shows the messages.

---

### What's here

| File | Purpose |
|---|---|
| `config.py` | Every column name, path and constant. Nothing else hard-codes a column name. |
| `replay.py` | CSVs → ordered message stream. Handles onset construction and role re-keying. |
| `produce.py` | Stream → Kafka, keyed by the drone under evaluation. `--speed` paces it, `--fault` injects benign faults, `--dry-run` needs no broker. |
| `dq.py` | Stage 1: data quality. Five dimensions per record, thresholds fitted on the clean baseline, quarantine for unusable records. |
| `rules.py` | Track A: one rule per attack type, as streaming state -- Sybil (unregistered identity), Critical Node (suppression streak), data manipulation (physically impossible telemetry), MITM (link failing both ways, slow answers). |
| `detect.py` | The consumer: data quality → rules → ML (`--ml`, only for drones no rule caught) → verdicts to `uav.verdict`, each with `attack_type` and `stage`. |
| `ml.py` | Track B live: per-drone 15 s windows built inside the pipeline, Isolation Forest + multiclass Random Forest (normal or attack type), explained alerts. One feature code path for training and serving. |
| `train_ml.py` | Trains and evaluates the live models (leave-one-attack-out, held-out clean recording) and compares rules only, ML only and the cascade (accuracy, per-class P/R/F1, confusion matrices); writes `models/ml.joblib`. |
| `respond.py` | Autonomous responder: isolates a drone on a rule alert after a grace period unless an operator holds it; classifier alerts wait for an operator. Writes `uav.action`. |
| `inject.py` | Attack injection: MITM, Critical Node, data manipulation and Sybil applied to a clean recording at a chosen strength, mirroring Fečák's simulator. |
| `faults.py` | Benign fault definitions (noise, out-of-range, corrupt trust, dropout, duplicate, position jump). |
| `features.py` | 15-second windows and features for the models; reproduces the windowing used with the testbed recordings (Fečák, 2026) for comparison. |
| `sink.py` | Storage: Parquet, locally or to S3, partitioned by session. |
| `feed.py`, `app.py`, `dashboard/` | Operator dashboard (Streamlit), built as the pipeline at run time: a left control panel (load data from a local folder or the S3 raw zone, press Start and every recorded flight is played in turn; data source, single flight, sensor fault and ML switch under Test options, Start / Pause / Reset, or Live from Kafka), a clickable seven-step pipeline map with live counters and the rule bypass, an Overview of the current picture only (counts per trust state, isolations waiting with their 15 s countdown, drones under watch with their evidence, isolated drones with Release, recent events), and a view per step; every section and step has an (i) explaining it. Per-drone detail sits under step 6. Replay runs the real pipeline code step by step (`feed.Player`). |
| `evaluate.py` | Detection delay, per-stage processing latency, compute-only throughput. |
| `tools/scale_test.py` | Scalability and latency through Kafka: consumers, swarm size, paced latency. |
| `tools/anomaly.py` | Isolation Forest on the observer windows of the testbed recordings (Fečák, 2026) (comparison). |
| `tools/train_scale.py` | Training scalability: the ML retrained on 1×–30× the data. |
| `tools/fault_inject.py` | How the data quality layer handles each benign fault. |
| `tools/live_demo.sh` | The whole pipeline live: broker, detector with ML, responder, dashboard, producer. |
| `tools/run_experiments.sh` | The broker-free experiments in one go. |
| `tools/analysis3.py` | Data diagnostics — the go/no-go test on the raw CSVs. |
| `tools/simulate.py` | Replays through simulated partitioned consumers. Proves the architecture before Kafka. |
| `tools/sweep_streak.py` | Threshold sensitivity sweep + the max-streak separation table. |
| `tools/inject_test.py` | Detection and false alarms against attack strength on the held-out flight: rules, forest, cascade, Isolation Forest (`results_injection.json`, `docs/injection/`). |
| `tools/storage_check.py` | Storage evidence: archives every session to S3 (or a folder) through the detector, reads it back, checks rows, alerts and partition pruning (`results_storage.json`). |
| `docs/aws_setup.md` | How the AWS deployment is set up: S3 bucket, least-privilege IAM instance role, security group, EC2 instance, software. |
| `docs/aws_final_run.md` | The final thesis run on AWS in one script (`tools/aws_final_run.sh`): live Kafka results scored from the S3 archive (`tools/live_eval.py`), scaling, training scaling, confidence intervals, expected output, cost. |
| `swarm.py` | Optional swarm comparison: each drone against its peers in the same window (robust z of RI trust and unanswered share). Watch-level. |
| `tools/fit_dq.py` | Re-derives the data quality statistics from the clean baseline (`results_dq_fit.json`). |
| `tools/confidence.py` | 95% confidence intervals for the reported metrics from the committed results (`results_confidence.json`). |
| `docs/design_rationale.md` | Why each component, setting and method was chosen, with alternatives, sources and limitations. |
| `tools/sweep_rules.py` | Threshold sensitivity of the Sybil, data manipulation and MITM rules (`results_rule_sweep.json`). |
| `sources.py`, `tools/upload_raw.py` | Raw data source: local folder or an S3 `raw/` prefix (`--source`, `UAV_SOURCE`), downloaded once and checked against a SHA-256 manifest. |
| `trust_state.py` | Three trust states (Trustworthy, Monitor, Malicious) decided automatically by a sequential probability ratio test over four detectors, with a 15 s override window (`respond.py --policy states`, the default when the bundle has SPRT parameters). |
| `unsup.py`, `graph.py` | One-Class SVM next to the Isolation Forest; PageRank and eigenvector centrality on each window's communication graph (`train_ml.py --unsupervised` / `--states`). |
| `contracts/`, `contract.py` | ODCS v3.2.0 data contract for the raw telemetry, checked at ingest with `detect.py --contract`. |
| `observability.py` | Feed checks: freshness, volume, schema drift. |
| `tools/odcs_to_soda.py`, `tools/soda_check.py` | The same contract as Soda Core 4 checks over the archived Parquet (own venv, `requirements-soda.txt`; `results_soda.json`). |
| `dq_crosscheck.py` | Our contract check against Soda Core, check by check, on the same archive; shown live in the dashboard's Data quality tab. |
| `tools/dq_report.py` | Data quality score 0–100 with Passing / Warning / Failing bands per session and drone (`results_dq_score.json`). |
| `tools/compare_models.py` | Random Forest, SVM, 1D-CNN and unsupervised detectors on identical splits (`requirements-compare.txt`; `results_model_comparison.json`, `docs/model_comparison/`). |
| `tools/eval_states.py` | Trust-state policy against the earlier policy: recorded sessions and injected held-out runs (`results_states.json`). |
| `tests/test_leakage.py` | Asserts ground truth never reaches the operational path. |
| `legacy/` | First-phase files kept for the record (old Track B trainer, its results and log); nothing current uses them. See `legacy/README.md`. |
| `tests/test_rules.py` | Each rule ignores ground truth, catches its own attack and nothing else; ML is gated by the rules; the classifier names the attack. |

---

### Live demo

```bash
bash tools/live_demo.sh                  # clean Critical Node session at 10x
bash tools/live_demo.sh trust_corrupt    # with a benign fault on 5% of records
```

Starts the broker, the detector (rule + DQ + ML), the responder and the
dashboard (port 8501) with a simpler dashboard next to it (`app_simple.py`,
port 8502, the same data on seven pages: Overview, Stream, Data quality,
Rules, ML votes, Trust states, Results), trains the models if `models/ml.joblib` is missing,
resets the topics, then replays the session. In the dashboard's top bar choose
*Source: Live* → *Start from: New messages only* → *Connect* before starting the
replay.

The dashboard follows the pipeline left to right, so a demo can walk it in
order: a strip with one box per stage (Ingest, Data quality, Rules, ML,
Response, Evaluation, each with an ⓘ that says what it does), then an
Overview tab (alerts with attack type and the layer that caught it, the
selected drone's trust and evidence, the swarm) and one tab per stage. In a
recorded session every alert is also marked right or wrong against ground
truth. Statuses are always an icon plus a word, never colour alone.
With nobody touching anything, the attacked drone is isolated about 10 s
after the rule's alert; `GRACE=20` lengthens the override window.

### Session report

One page at the end of a run, for the team to discuss: how many drones
were under attack and by which attack type, how many were isolated, the
data quality issues with their counts, when each attack started and was
stopped, and four lines of analysis. The detail (a report per flight with
the alerts, trust states and every issue, and the JSON) is in an appendix
next to it. Built from the archive only, so it also works later from S3.

**After a live run (the thesis pipeline).** In a Codespaces terminal,
from the repo root with the venv active:

```bash
python train_ml.py --unsupervised --states --no-eval --out /tmp/ml.json   # once: models with trust states

docker compose up -d                       # Redpanda, topics with 4 partitions

# terminal 1: the sink consumes from Kafka and archives (10 minutes here)
python sink.py --local out/ --seconds 600 --contract --quarantine --events

# terminal 2: the producer streams every recorded flight, no attack named
python produce.py --speed 10 --fault trust_corrupt

# when the sink has stopped
python tools/session_report.py --archive out/
# -> reports/report.html  the one page (open in the browser, or print to PDF)
#    reports/report.md
#    reports/appendix/    one detailed report per flight, index.html
```

Each flight is archived as its own session (`session=live-flight-1/`, ...),
with its own events and run card; the page sums them up. Example:
docs/session_report/live_all_flights/report.md.

Optional, one flight on its own (debugging):
`python produce.py MITM --speed 10` with
`python sink.py ... --name live-mitm`, then
`python tools/session_report.py --archive out/ --session live-mitm`.

The sink's consumer group (`uav-sink`) carries on where its last run
stopped, so each message is archived once; the first time, it starts at
the beginning of the topic. Start it just before the producer. Detect,
respond and the dashboard can run beside it as in the live demo; the sink
is an independent consumer group, so it sees every message. Give each run
its own folder (`--local out/run2/`) or its own `--name`, or a new run
overwrites the earlier one's files. With S3: `--s3 s3://<bucket>/uav/` on
the sink and `--archive s3://<bucket>/uav/` on the report.

**Replay, no broker** (quick check, same report):

```bash
python sink.py --local out/ --from-replay DataManipulation --contract \
    --quarantine --events --fault trust_corrupt
python tools/session_report.py --archive out/ --session DataManipulation
```

`--events` is what lets the report show ML alerts, trust states and the
run card; without it the report still works with what the archive holds.
Why each part is there: docs/design_rationale.md, section 20.

---

### Experiments

```bash
bash tools/run_experiments.sh                               # tests, faults, anomaly, ML
python tools/train_scale.py                                 # training at 1x-30x data
python tools/scale_test.py swarm --copies 1 8 32 --ml       # throughput with ML on
python tools/scale_test.py consumers --copies 64 --consumers 1 2 4 --reps 3
python tools/scale_test.py swarm --copies 1 2 4 8 16 32 64 --reps 3
python tools/scale_test.py latency
python evaluate.py
```

The scaling and latency runs need the broker (`docker compose up -d`). On a
machine with more cores, give the broker more room so it is never the
bottleneck: `REDPANDA_SMP=2 REDPANDA_MEMORY=4G docker compose up -d`.
Redpanda refuses to start with *fewer* cores than its data was created with,
so before going back to the defaults run `docker compose down` first (this
deletes the stored messages, which the experiments do not need).

---

### Three design decisions worth knowing

**Each CSV row becomes two messages.** The suppression rule needs, for one
drone, both its timeouts as *target* and its successes as *initiator*. No
single partition key delivers both to one consumer — keying by
`ContactedDrone` scatters the proof-of-life evidence, keying by `Requester`
scatters the timeout evidence. So every row is emitted twice, each copy
keyed by the drone it is *about*. Both copies for a drone then hash to the
same partition. `tests/test_leakage.py` asserts this property holds.

**The replay concatenates a baseline session before the attack session.**
Every recorded attack session has the attack already running in its first
second, so there is no onset and detection delay cannot be measured. The
replay plays the whole no-attack baseline first; the join is a known, exact
onset. Everything before it is genuine clean traffic and doubles as a
false-positive test.

**The rule counts a streak, not a rate.** The obvious formulation — share of
target exchanges in the last 15 seconds that timed out — does not work. The
baseline timeout rate is around 50%, so "3 of 3 timed out" happens by
chance, and over a session every drone eventually produces one all-timeout
window (measured: 46–52 false positives per session). What separates the
victim is persistence: it never answers again. So the statistic is
consecutive unanswered requests, reset by any successful response — one
integer of state per drone, and something a per-row batch analysis has
nowhere to put.

---

### Results added after the 2026-12-06 review

Details and caveats: `docs/design_rationale.md`, sections 14 to 19.

* **Trust states, fully automatic** (`results_states.json`): on the recorded
  sessions with the attack type held out, all 5 attacks were isolated and
  named by their rule, with 0 false isolations; the held-out clean flight
  had 0 false isolations. Injected into the held-out flight, 20 of 32 were
  isolated (0.63, 95% CI 0.45–0.77), 0 false isolations, the same as the
  earlier policy. MITM there is still missed (0 of 8).
* **Model comparison** (`results_model_comparison.json`): macro F1 Random
  Forest 0.75 [0.66, 0.84], 1D-CNN 0.75 [0.67, 0.81], SVM 0.66 [0.55, 0.71].
  The forest stays deployed.
* **Live run** (`tools/live_demo.sh`, screenshots in `docs/dashboard/pipeline_*.png`): Sybil
  with a benign trust-corruption fault through Redpanda; all 8 ghost identities
  isolated automatically after the 15 s window, 2 honest drones in Monitor and
  cleared, and our contract and Soda agreed on 24 of 24 checks over the live
  archive (same failing-row counts).
* **Data contract and Soda**: no recorded record breaks a format clause;
  Soda passes 22 of 24 checks on the archive, and the 2 warnings are the
  data manipulation attacks (`results_soda.json`).

### Final results on AWS (2026-12-08)

One run of `tools/aws_final_run.sh` on a `c7i.2xlarge` in eu-north-1 (run
`20261208T011441Z`, code commit `af5910c`), described in
`docs/aws_final_run.md`; logs in `docs/aws_final/logs/`. Every number
below is read from the committed results files, and the intervals are 95%
(`results_confidence.json`, `results_live_aws_20261208.json`).

**Live pipeline through Kafka** (`results_live_aws_20261208.json`). `produce.py` streamed
all 5 recorded flights into Redpanda at 10× with no attack named; the
pipeline (contract, data quality, rules, ML, SPRT trust states) ran on the
topic, the responder acted, and `sink.py` archived everything to S3. The
scores were then read back from the S3 archive. Done twice, clean and with
5% benign trust-value corruption:

| Flight | Attack (ground truth) | Attacked drones isolated | Type named | Isolation delay | Honest isolated | Honest in Monitor at end | Quarantined (with faults) |
|---|---|---|---|---|---|---|---|
| 1 | Critical Node | 1 of 1 | yes | 34 s | 0 | 2 | 195 |
| 2 | MITM | 1 of 1 | yes | 48 s (45 s) | 0 | 1 (2) | 196 |
| 3 | Data manipulation | 1 of 1 | yes | 22 s | 0 | 0 | 195 |
| 4 | Data manipulation | 1 of 1 | yes | 17 s | 0 | 6 | 201 |
| 5 | Sybil | 8 of 8 | yes | 15 s | 0 | 0 (1) | 219 |

Values in brackets are the faulty run where it differs. In both runs:
12 of 12 attacked drones isolated (95% CI 0.76–1.00), the attack type named
correctly in 5 of 5 flights, 0 of 266 honest drones isolated (upper bound
1.4%), median isolation delay 22 s after the attack started (15–48 s).
Honest drones left in Monitor at the end: 9 of 266 (clean) and 11 of 266
(faults); none was isolated. The benign faults were quarantined by data
quality (1,006 records) and caused no isolation.

Caveat (also in the file): the forest and the SPRT were trained on the
recorded sessions with Critical Node held out, so for the other four types
this run shows the deployed system working end to end, not generalisation
to an unseen attack type. That is measured in `results_states.json` and
`results_ml.json` (attack type held out), above and below.

**Repeat at real speed (2026-12-09).** The live run was repeated on the same
instance type at `--speed 1` (run `20261209T180115Z`, `results_live.json`,
now the main live results file). Every isolation, attack type and delay is
the same as above. The only difference is in the faulty run: 3 honest drones
in Monitor at the end of flight 1 instead of 2 (12 of 266 in total, none
isolated). The archive holds 60 objects (4.1 MB) and 71,770 rows were read back.

**Storage on S3** (`results_live_aws_20261208.json`, `storage`): 50 objects, 4.0 MB,
10 sessions, 71,770 rows read back, every rule alert stored with its attack
type. Reading one session takes 0.20 s against 2.04 s for all ten, so a
session read touches only its partition.

**Scaling, latency and training cost** are in the sections below, all from
the same run.

### Measured results

#### Detection (Track A): the Critical Node rule

Critical Node session, replayed through simulated partitioned consumers
with only per-drone local state:

| | |
|---|---|
| Victim | `Drone18` (ground truth) |
| Detected | yes, 19 s after onset |
| False positives | 0, across all 5 attack sessions and both baselines |
| Victim's max streak | 302 consecutive unanswered requests |
| Worst honest drone | 69 |
| Clean threshold range | 70 – 300 (a 4× plateau, not a fitted constant) |
| Per-message cost | p99 0.003 ms |

The rule is deliberately Critical-Node-specific; the other four sessions
serve as specificity tests, and it stays silent on all of them. Sybil ghosts
reach streaks of 669 but are excluded by the proof-of-life clause — they
never initiate, because they do not exist.

#### Rules per attack type and the cascade

`python train_ml.py` (development machine, pinned versions), `results_ml.json`
→ `cascade`. Every alert now carries the attack type; a drone a rule has
caught is not sent to the models.

Rules on their own, every recording replayed after the clean baseline:

| Attack | Rule | Attacked drone(s) caught | Delay | Honest drones flagged |
|---|---|---|---|---|
| Sybil | identity not in the fleet registry, never answers or sends | 8 of 8 ghosts | 0 s | 0 |
| Critical Node | suppression streak (unchanged) | 1 of 1 | 19 s | 0 |
| Data manipulation | 5 reports in a row that break physics (rotors stopped while airborne, declared speed vs distance moved) | 1 of 1, both recordings | 7 s, 2 s | 0 |
| MITM | ≥75% unanswered in both directions over 100 exchanges, answers ≥1 s slow | 1 of 1 | 33 s | 0 |

No rule fires on the held-out clean recording. Rule cost is negligible
(p99 0.03 ms per message, throughput unchanged).

Comparison, every (drone, 15 s window) labelled normal or attack type.
Known attack types: blocked 5-fold cross-validation over time (each time
block predicted by a forest trained on the other blocks), plus the held-out
clean recording; 1,585 windows, mean of 5 seeds.

| Method | Accuracy | Macro F1 | Attack vs normal F1 | F1 Critical Node | F1 Data manip. | F1 MITM | F1 Sybil |
|---|---|---|---|---|---|---|---|
| Rules only | 0.999 | 0.99 | 1.00 | 1.00 | 1.00 | 0.97 | 1.00 |
| Random Forest only | 0.983 | 0.78 | 0.94 | 0.43 | 0.92 | 0.53 | 0.97 |
| Rules, then RF | 0.996 | 0.97 | 0.98 | 1.00 | 1.00 | 0.84 | 1.00 |

Cascade confusion matrix (rows truth, columns predicted):

| | normal | Critical Node | Data manip. | MITM | Sybil |
|---|---|---|---|---|---|
| normal | 1420 | 0 | 0 | 6 | 0 |
| Critical Node | 0 | 6 | 0 | 0 | 0 |
| Data manip. | 0 | 0 | 14 | 0 | 0 |
| MITM | 1 | 0 | 0 | 18 | 0 |
| Sybil | 0 | 0 | 0 | 0 | 120 |

In the cascade the forest scores 1,427 windows; the rules settle 158. The
six false MITM windows come from the forest (two honest drones in the MITM
session), which is why the cascade's MITM F1 is below the rule's.

Attack types the forest never saw (leave one type out, attack vs normal F1):
rules 0.97–1.00 on every type; forest 1.00 on Critical Node and Sybil but
0.00 on MITM and data manipulation; cascade 0.97–1.00. Rules need no
training data, which is where they matter most.

**Read these with care.** There are very few attacked windows (Critical
Node 6, data manipulation 14, MITM 19, Sybil 120), so one window moves a
per-class F1 by 0.1–0.3. The rule thresholds were chosen by looking at these
same recordings; `tools/sweep_rules.py` shows how wide each clean range is.
Data manipulation (any run length from 2 to 20) and Sybil (any request
count) are robust. The MITM rule is the weakest: it is clean only for a
narrow band of settings and there is one MITM recording, so its zero false
positives are optimistic. Benign faults (`tools/fault_inject.py`): at a 5%
corruption rate no rule's output changes; at 20%, 250 m position jumps make
2–3 honest drones look like data manipulation and corrupted trust values
make one look like MITM.

#### Injected attacks: where each detector stops working

`python tools/inject_test.py` (≈3 min), `results_injection.json`, plots in
`docs/injection/`. The recorded sessions hold each attack once, at one
strength. `inject.py` re-applies each attack to a clean recording at
strengths from far below to above the recorded one, following how Fečák's
simulator implements it (MITM delay and loss on the victim's frames,
Critical Node reply suppression, data manipulation of speed / position /
rotor fields, Sybil ghosts that may partly answer), including Brno.py's rule
that a timeout is only logged above 50% loss and its trust formulas.

* **Test flight:** the held-out clean recording, never used for training or
  for choosing any threshold. 8 runs per setting, random target (any drone
  asked for data at least 20 times after the onset) and random onset.
* **Rules:** thresholds frozen exactly as committed before this test.
* **Random Forest:** trained on the recorded sessions plus attacks injected
  into the *other* clean flight (different seeds, targets, onsets).
  **Caveat:** training and test attacks come from the same injector, so
  this forest has learned the injector's fingerprint; its curves are an
  upper bound. **RF (recorded)** is the forest trained on the recordings
  only, the honest test of generalisation.

Detected share of attacked drones (honest drones flagged per run in
brackets). With no attack at all, no method flags the randomly chosen
target; the injection-trained forest flags the same 2 honest drones in
every run of this flight.

| Attack, strength | Rules | RF (recorded) | RF | Rules → RF | Isolation Forest |
|---|---|---|---|---|---|
| MITM, loss 0.05 → 0.6 (delay 1.5 s) | 0 → 0 | 0 → 0.12 | 0.50 → 0.88 (2) | same as RF | 0 |
| MITM, delay 0.2 → 2 s (loss 0.4) | 0 | 0 | 0.75 → 0.88 (2) | same as RF | 0 |
| Critical Node, 25% → 100% of replies suppressed | 0 | 0 → 0.88 | 0.50 → 0.88 (2) | same as RF | 0 → 0.88 |
| Data manipulation, all fields, 10% → 100% | 0 → 1.00 (from 75%) | 0 → 1.00 (only at 100%) | 1.00 (2) | 1.00, faster | 0 → 0.25 |
| Data manipulation, speed only | 0 → 0.12 | 0 | 0.50 → 1.00 (2) | same as RF | 0 |
| Data manipulation, position only | 0 | 0 | 0.50 → 0.88 (2) | same as RF | 0 |
| Sybil, 1–10 silent ghosts | 1.00 | 1.00 | 1.00 (2) | 1.00, faster | 1.00 |
| Sybil, 5 ghosts answering 0% → 60% | 1.00 → 0.03 | 1.00 → 0 | 1.00 (2) | 1.00 | 1.00 → 0 |

What this says:

* **The frozen rules do not transfer.** The Critical Node and MITM rules
  never fire on the held-out flight, not even at the recorded strength:
  that flight carries about a third of the traffic of the attack sessions,
  so 80 unanswered requests in a row (Critical Node) or 50+ exchanges in
  each direction (MITM) never accumulate, and most targets send no requests
  of their own (proof of life). Even on the two busiest drones
  (`busy target` sweeps) they stay silent. The data manipulation rule needs
  75% of the recorded strength; the Sybil rule is perfect for silent ghosts
  and collapses as soon as ghosts answer one request in ten.
* **The forest trained on the recordings alone** only recognises attacks
  close to the recorded strength, and names the wrong type for Critical
  Node and Sybil.
* **A forest that has seen varied strengths** (here, injected into another
  flight) detects most attacks at every strength tested, but slowly (median
  about 2 minutes for MITM and Critical Node), names the Critical Node type
  poorly, and costs 2 false alarms per run on this flight. It is an upper
  bound, for the reason above.
* **Rules → RF** equals the forest almost everywhere; the rules only make
  blatant data manipulation and silent Sybil faster.
* So for this thesis: machine learning is the core detector, rules are a
  cheap fast path for blatant, well-defined attacks, and rule thresholds
  tuned on one traffic regime should not be expected to hold in another.

#### Known weak spots of the ML, and what was tried

**The 2 honest drones the injection-trained forest flags.** They are the
same two drones in every run of the held-out flight, `Drone34` and
`Drone49`, flagged at the same moment whatever is injected and wherever,
at t = 45 s (before any attack starts) and t = 210 s. Both are quiet drones
(4 and 8 scored windows in the whole flight), and each alert comes from a
single window where P(attack) is only just over the 0.5 threshold (0.64 and
0.61); the windows before it score 0.32 and 0.43. A drone alert built on one
borderline window is the problem, so `tools/inject_test.py` also scores the
same forest with **2 attack windows in a row** before a drone is flagged
(the rule the Isolation Forest already uses; the value 2 was fixed before
looking at the results, not tuned on the test flight):

| Attack (sweep) | RF, 1 window: detected (honest flagged) | RF, 2 in a row | Median delay, 1 → 2 |
|---|---|---|---|
| No attack (control) | 0 (2.0) | 0 (**0**) | |
| MITM, loss 0.05 → 0.6 | 0.50 → 0.88 (2.0) | 0.25 → 0.50 (**0**) | 125 → 140 s |
| MITM, busy target | 0.75 → 1.00 (2.0) | 0.75 → 0.88 (**0**) | 126 → 140 s |
| Critical Node, 25% → 100% | 0.50 → 0.88 (2.0) | 0.12 → 0.88 (**0**) | 111 → 127 s |
| Data manipulation, all fields | 1.00 (2.0) | 0.75 → 0.88 (**0**) | 50 → 123 s |
| Data manipulation, position only | 0.50 → 0.88 (2.0) | 0.38 (**0**) | 102 → 115 s |
| Sybil, any | 1.00 (2.0) | 1.00 (**0**) | 9 → 42 s |

Requiring two windows removes every false alarm and names the attack type
more often (Critical Node 13% → 75% at full strength), but misses more weak
MITM and position-only manipulation and alerts 15–75 s later. Both are
reported; which one to deploy is an operating-point choice. The live
pipeline keeps the 1-window alert, because classifier alerts are never
acted on automatically: they wait for an operator (`respond.py`).

**The Isolation Forest misses injected MITM entirely.** On the held-out
flight the attacked drone's windows score 0.42–0.58 against a threshold of
0.59 (the top 1% of clean windows). The attack does move the drone: its
median unanswered rate goes from 0 to 0.25 and its mean RI trust from 0.89
to 0.62. But those are 2–3 of 47 features, the rest look normal, and a
detector that only knows "normal" cannot weight the few that matter. Two
fixes were tried, both calibrated on clean data only:

* *Score relative to the drone's own recent history* (change detection):
  honest drones drift by up to 0.15 in anomaly score over the clean flight,
  more than MITM's rise of 0.05–0.10, so it detects nothing.
* *One Isolation Forest per feature group* (link, trust, kinematics, data
  quality): at the same 1% false-positive budget it detects no MITM; at 8%
  it detects 12% of MITM targets while flagging about one honest drone per
  run.

Neither is worth deploying. The Isolation Forest stays what the results
show it is: a training-free safety net for blatant deviations (silent
drones, silent ghosts, full-strength manipulation), while subtle link
attacks need the supervised forest, which has seen what they look like.

**The forest trained on the recordings alone** only recognises attacks
near the recorded strength (table above). The remedy is training data at
varied strengths, as the injection-trained forest shows, with the caveat
that its training and test attacks come from the same injector.

Data manipulation, recording 1 → recording 2 and back (forest trained on
the clean baseline, the other three attack types and one data manipulation
recording; window-level F1 for the data manipulation class): rules 1.00 /
1.00, forest 0.95 / 0.75, rules → forest 0.95 / 1.00.

#### Alert rule and swarm comparison (options added later, defaults unchanged)

Two options were added on top of the work above. Both are off by default,
so the live pipeline and every number above are unchanged. Every setting
was chosen by a rule stated in advance, on data the test never touches.
`docs/design_rationale.md` gives the reasons and sources for each one.

* **k of the last n windows** (`train_ml.py --rf-k 3 --rf-n 4`). The
  forest alerts on a drone only when 3 of its last 4 windows are over the
  threshold. This is the M-of-N rule from radar detection (Schwartz 1956).
  k and n were chosen by leaving one recorded attack session out at a
  time, from the grid 1/1, 2/2, 2/3, 3/3, 3/4. The rule: fewest honest
  drones flagged in the left-out recording, then most attacked drones
  caught, then smaller k.
* **Swarm comparison** (`swarm.py`, `train_ml.py --swarm`). In every
  window, each drone's RI trust and unanswered share are compared with
  its peers' through a robust z-score (median and MAD; Leys et al. 2013).
  The threshold is the 95th percentile on the clean training flight. That
  is the most sensitive setting that flags no honest drone there. The
  swarm comparison is a watch-level signal, like the Isolation Forest.
* **Combined** = rules → forest with 3 of 4, plus the swarm comparison.

Held-out flight, the same injection test as above (`results_injection.json`;
8 runs per setting; 95% confidence intervals from `tools/confidence.py`).
"Mean" averages every strength of every sweep, including deliberately weak
attacks.

| Method | Mean detected [95% CI] | Honest drones flagged per run | Median delay |
|---|---|---|---|
| Forest, 1 window (default) | 0.89 [0.86, 0.91] | 2.0 | 107 s |
| Forest, 2 in a row (fixed earlier) | 0.68 [0.64, 0.72] | 0 | |
| Forest, 3 of 4 (validated) | 0.54 [0.50, 0.58] | 0 | 139 s |
| Swarm comparison alone | 0.34 [0.32, 0.37] | 0 | |
| **Combined** | **0.61 [0.58, 0.65]** | **0** | 127 s |
| Isolation Forest | 0.16 [0.15, 0.17] | 0 | |

With 0 false alarms in every run of a test, the exact 95% upper bound on
the share of runs with a false alarm is 1%.

Per attack, combined (detected share, weakest → strongest setting):

* MITM over loss 0.12 → 0.62, over delay 0.12 → 0.50.
* MITM on a busy target 0.75 → 1.00.
* Critical Node 0 → 0.88, and 0.38 → 1.00 on a busy target.
* Data manipulation of all fields 0.38 → 1.00.
* Speed-only manipulation 0.12 → 0.50.
* Position-only manipulation 0.25 → 0.38.
* Sybil 1.00.

The swarm comparison adds the most on MITM and Critical Node, which the
rules and the Isolation Forest never catch on this flight.

**Why "2 in a row" scores higher here but was not chosen.** On the five
recorded attack sessions (leave one out) it flags 6 honest drones against
2 for 3 of 4. Picking it because it does better on the test flight would be
tuning on the test (Cawley & Talbot 2010). Both are reported.

**Training on quieter copies of the training flight**
(`tools/inject_test.py --augment thin`, `results_injection_thin.json`).
The forest also trains on copies of the training flight that keep 50% and
33% of the exchanges, with injected attacks. This is random down-sampling,
an established time-series augmentation (Le Guennec et al. 2016; Iwana &
Uchida 2021). It targets the one known difference between the flights:
the held-out flight carries about a third of the traffic. Validation still
picks 3 of 4.

| Method | Mean detected [95% CI] | Honest flagged per run |
|---|---|---|
| Forest, 1 window | 0.82 [0.78, 0.86] | 5.8 |
| Forest, 3 of 4 | 0.63 [0.59, 0.67] | 0 |
| **Combined** | **0.69 [0.65, 0.72]** | **0** |

Using the attack recordings as extra host flights raised honest flags on
unseen recordings from 2 to 14, so validation rejected it.

**Limits of the swarm comparison.**
* It catches no MITM on the busy training flight, where lost replies are
  normal.
* In the recorded attack sessions it watch-lists 3 to 7 honest drones that
  the attack disturbs.
* For both reasons it never triggers an action.

**Data quality thresholds** can be re-derived with `tools/fit_dq.py`
(`results_dq_fit.json`). The values come close to the ones in `dq.py`, and
every constant keeps its margin.

**Public datasets.** None records drone-to-drone trust exchanges, so
generalisation is shown within this format only. The search and the
closest candidate (VeReMi Extension) are covered in
`docs/design_rationale.md`.

**Confidence intervals** for the cascade comparison (`tools/confidence.py`,
`results_confidence.json`). These come from a bootstrap over windows.
Windows are correlated in time, so the true uncertainty is larger.

| | Accuracy | Macro F1 |
|---|---|---|
| Rules | 0.999 [0.998, 1.000] | 0.995 [0.979, 1.000] |
| ML only | 0.984 [0.977, 0.989] | 0.769 [0.673, 0.848] |
| Cascade | 0.996 [0.992, 0.998] | 0.967 [0.936, 0.988] |

The macro F1 intervals of ML only and the cascade do not overlap.
Throughput with 4 consumers is 274k msg/s, 95% CI [211k, 338k], from only
3 repetitions. The AWS re-run should use `--reps 5`.

#### Scalability and latency through Kafka

AWS EC2 `c7i.2xlarge` (8 vCPUs, 4 physical cores), Redpanda with 2 cores,
4 partitions, final code (run `20261208T011441Z`, 5 repetitions each).
Swarm grown by cloning the recorded session under new drone names; the rule
must fire once per clone of the victim, and did in every run.

| Consumers | Throughput (msg/s, mean of 5, 95% CI) | Speedup |
|---|---|---|
| 1 | 60,062 [59,751, 60,373] | 1.00× |
| 2 | 116,622 [113,747, 119,496] | 1.94× |
| 4 | 211,867 [196,274, 227,461] | 3.53× |

One consumer, swarm grown from 54 to 3,456 drones (1× to 64×): per-message
processing p99 stays between 0.025 and 0.027 ms, and throughput levels at
about 60,000 msg/s (60,434 [59,858, 61,010] at 64×) once runs are long
enough to amortise start-up (41,925 at 1×, a 0.3 s run).

Send-to-verdict latency, producer and consumer running concurrently at a
paced rate, one consumer: median 1.3–1.4 ms and p99 under 2.9 ms at 1,000,
5,000 and 20,000 msg/s. At 50,000 msg/s one consumer is near its limit of
about 60,000 msg/s, so the queue grows during the 10 s run: median 812 ms,
p99 1.18 s. A second consumer removes that (the table above). The recorded
swarm produces about 25 msg/s.

The earlier AWS numbers (code before the four rules, 3 repetitions) were
83,467 / 160,244 / 274,324 msg/s for 1 / 2 / 4 consumers; the section below
explains the difference.

#### Scaling after the rules and cascade change

The earlier AWS numbers were measured before three rules and the
multiclass forest were added. To see what the change costs, the old code
(`main` before the change) and the new code were run back to back on the
same machine (a 4-CPU cloud container, Python 3.12, Redpanda in docker),
`docs/scaling_rerun/old_vs_new_same_machine.json`. Only the ratio between
old and new is meaningful here, not the absolute values.

| Measurement | Old | New | Change |
|---|---|---|---|
| Kafka, 1 consumer (msg/s) | 81,270 | 61,632 | −24% |
| Kafka, 4 consumers (msg/s, speedup) | 217,974 (2.68×) | 188,763 (3.06×) | −13% |
| Offline, 1 consumer (msg/s) | 95,082 | 71,719 | −25% |
| Offline, 4 consumers (speedup) | 3.78× | 3.62× | near-linear in both |
| Offline, 1,728 drones (msg/s, p99 per message) | 95,000, 0.016 ms | 72,200, 0.027 ms | −24% |
| Offline + ML, 1,728 drones (msg/s) | 44,734 | 38,311 | −14% |
| Latency at 20,000 msg/s (median, p99) | 1.3 ms, 3.2 ms | 1.4 ms, 12 ms | median unchanged |
| Latency at 50,000 msg/s (median, p99) | 1.7 ms, 97 ms | 110 ms, 509 ms | one consumer saturated |
| Training, feature extraction at 30× | 39.5 s | 49.3 s | +25% |
| Training, RF fit and peak memory at 30× | 1.1 s, 396 MB | 1.0 s, 409 MB | unchanged |

The rules cost about a quarter of single-consumer throughput, because every
message now goes through four rules instead of one. Adding consumers still
scales close to linearly, every verdict check passed, and one consumer
still handles about 60,000 msg/s, over 2,000× what the recorded swarm
produces (about 25 msg/s). The cost shows up only near saturation: at
50,000 msg/s a single consumer is now close to its limit, so queues grow
and latency rises; a second consumer removes that. The final AWS run above confirms it on the
official machine: one consumer went from 83,467 to 60,062 msg/s (−28%),
four consumers still scale 3.53×.

#### Storage

`python tools/storage_check.py <s3://bucket/prefix/ | folder>`, setup in
`docs/aws_setup.md`. Every recorded session is archived through the
detector as Parquet under `session=<name>/`, one row per exchange with
telemetry, trust metrics, data quality score, verdict, attack type and the
stage that caught it (ground truth only under a `gt_` prefix). Checked on
the development machine against a local folder and against an
S3-compatible server (moto): 5 sessions, 35,885 rows, 10 objects, 1.7 MB,
every row and every rule alert read back, and a one-session read touches
only that partition. On AWS S3 with the instance role, the final run's
live archive was read back the same way (see "Final results on AWS":
71,770 rows, every rule alert with its type, one session 0.20 s against
2.04 s for all).

#### Machine learning in the stream (Track B)

`python train_ml.py` on the AWS instance (scikit-learn 1.5.2, as pinned).
Per drone, per 15 s window, 47 features, built by the live pipeline itself.
Every number is for data the model was not trained on.

| Attack | Isolation Forest AUC | attacked drone alerted | Random Forest AUC (attack session unseen) | F1 | attacked drone alerted |
|---|---|---|---|---|---|
| Critical Node | 0.94 | yes, 25 s | 1.00 | 1.00 | yes, 25 s |
| MITM | 0.91 | yes, 85 s | 0.79 | 0.00 | no |
| Data manipulation | 0.89 | yes, 25 s | 0.93 | 0.71 | yes, 10 s |
| Data manipulation 2 | 0.96 | yes, 25 s | 1.00 | 0.96 | yes, 10 s |
| Sybil | 1.00 | 8 of 8, 25 s | 1.00 | 1.00 | 8 of 8, 10 s |

The Random Forest is now multiclass (normal, Critical Node, data
manipulation, MITM, Sybil); its P(compromised) is 1 − P(normal). The table
above is the leave-one-session-out view (development machine, pinned
versions; the Isolation Forest numbers are identical to the earlier AWS run).
These columns describe the models on their own; in the pipeline they only
see drones no rule caught (see the cascade section).

False alarms on a second clean recording: 0 windows, 0 drones (both
models), and no alert in any session before its attack began. A 10 s delay
means the alert came from the 15 s window in which the attack started.
The anomaly detector also puts 0–6 honest drones per attack session
on the watch list — drones disturbed by the attack — which is why it never
triggers an action on its own. The deployed classifier is trained without
Critical Node, so the live demo shows it on a recording it never saw.

#### Training scalability

`python tools/train_scale.py` on the AWS instance, final run
(`c7i.2xlarge`, 8 vCPUs, pinned versions). The swarm is cloned as in the
swarm experiment; accuracy is measured on the same original-size test data
at every size.

| Data | Messages | Windows | Feature extraction | RF fit | Peak memory | RF AUC (unseen attack, mean) |
|---|---|---|---|---|---|---|
| 1× | 83,906 | 3,146 | 4.6 s | 0.62 s | 213 MB | 0.95 |
| 3× | 251,718 | 9,438 | 8.3 s | 0.62 s | 232 MB | 0.93 |
| 10× | 839,060 | 31,460 | 20 s | 0.63 s | 287 MB | 0.92 |
| 30× | 2,517,180 | 94,380 | 59 s | 0.87 s | 473 MB | 0.92 |

30× the data costs 13× the feature extraction time (linear in messages
once start-up is amortised), 1.4× the fit time (the forest uses all 8
cores) and 2.2× the memory; AUC stays within 0.92–0.95. The earlier run on
an `m7i-flex.large` (2 vCPUs, older code) took 42 s and 2.8 s at 30×, so
fit times are not comparable across the two machines. Clones add no new
information, so this shows the training path scales, not that more data
improves the models. The Isolation Forest's fit time is nearly constant by
design: each tree is built from a fixed 256-sample subsample.

#### Cost of the ML stage in the stream

`python tools/scale_test.py swarm --offline --copies 1 8 32 [--ml]`, one
consumer, development machine (2 CPUs):

| Swarm | Rule + DQ (msg/s) | + ML (msg/s) |
|---|---|---|
| 54 drones | 58,000 | 8,500 |
| 432 drones | 60,000 | 25,000 |
| 1,728 drones | 61,000 | 32,000 |

Through Kafka on AWS (final run, `c7i.2xlarge`, one consumer, mean of 5,
`results_scaling_swarm_ml.json`): with ML on, 8,591 msg/s at 54 drones,
17,868 at 432 and 20,853 at 1,728, against about 42,000–60,000 without.

The ML stage scores every drone's window in one batch per 15 s boundary, so
its cost per message falls as the swarm grows. The recorded swarm produces
about 25 messages per second in real time, so even the smallest case runs
with over 300× headroom. Suppression verdicts equal the number of victim
clones in every run.

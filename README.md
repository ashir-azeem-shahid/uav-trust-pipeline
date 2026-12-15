# uav-trust-pipeline

A cloud-native streaming pipeline for UAV swarm telemetry. It checks every
telemetry record against a data contract and five data-quality dimensions,
scores every node of the swarm with a machine-learning model in 15 s windows,
and decides with a sequential test whether each node is still trustworthy.
A node judged malicious is isolated automatically. No step waits for a person.

The pipeline runs on AWS: one EC2 instance hosts a single-node Redpanda broker
(Kafka API compatible, in Docker) and the Python services, which run directly
on the host. Amazon S3 stores the archived telemetry, every decision and the
run archives. A Streamlit dashboard shows the pipeline step by step.

This repository is the implementation of the Master's thesis *Cloud-Based
Trustworthy Telemetry Pipeline for Autonomous UAV Systems* (Masaryk
University, Faculty of Informatics, 2026). The telemetry comes from the swarm
simulation testbed of Fečák (2026), *A Digital Twin Framework for Trust
Evaluation of Autonomous Drones*
([repository](https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones)).
Released under the MIT license (see `LICENSE`).

**Contents:** [How it works](#how-it-works) ·
[Repository layout](#repository-layout) · [Data](#data) ·
[Setup](#setup) · [Running](#running) · [Outputs](#outputs) ·
[Results](#results) · [Earlier rules-first design](#earlier-rules-first-design) ·
[Limits](#limits)

---

## How it works

Each record of the testbed says that one node asked another node for its
state, whether the answer came, and the trust values the asking node
computed. The pipeline treats these records as a live telemetry stream.

```
 testbed recordings (CSV)              synthetic sessions (synth.py)
            └──────────────────┬──────────────────┘
                               ▼
 produce.py       each record becomes two messages, one keyed by each node it
                  concerns; ground-truth labels are removed before sending
                               │
                               ▼
 Redpanda broker  topic uav.telemetry, 4 partitions, message key = node
                               │   five model lanes read the same stream:
                               │   knn, rf, xgb, svm, lr  (set by UAV_LANE)
                               ▼
 detect.py        one detector per lane
   1 data contract   ODCS v3.2.0; a record that breaks an error-level clause
                     is quarantined
   2 data quality    completeness, validity, timeliness, uniqueness,
                     consistency, scored per record
   3 labelling rules one rule per attack type names the likely type once per
                     node; rules never isolate
   4 ML scoring      every node gets 47 features per 15 s window; the lane's
                     classifier gives the probability of normal and of each
                     of the four attacks
                               │   topic uav.verdict.<lane>
                               ▼
 respond.py       one responder per lane
                  a sequential probability ratio test (SPRT) per node adds up
                  the window evidence (alpha 0.01, beta 0.05, at most 8
                  windows): TRUSTWORTHY, MONITOR or MALICIOUS. A MALICIOUS
                  node gets ISOLATE_PENDING, which becomes ISOLATED 15 s later
                               │   topic uav.action.<lane>
                               ▼
 sink.py          one sink for all lanes: telemetry as Parquet, plus every
                  lane's verdicts and actions, to S3 (or a local folder)
                               │
                               ▼
 app.py           Streamlit dashboard; tools/mlfirst_*_eval.py score a run
                  from the archive
```

**Five lanes, side by side.** k-Nearest Neighbours (`knn`), Random Forest
(`rf`), XGBoost (`xgb`), Support Vector Machine (`svm`) and Logistic
Regression (`lr`) each run as their own lane: one detector and one responder
with their own consumer groups and their own topics `uav.verdict.<lane>` and
`uav.action.<lane>`, all reading the one `uav.telemetry` stream. Every lane
decides and isolates nodes on its own. The lanes never combine. The dashboard
follows the kNN lane and shows the other four for comparison (its screens call
them shadow lanes, although each of them isolates nodes on its own topic).

**What isolation means here.** An isolation is a published action on
`uav.action.<lane>`. In this repository the sink archives it and the
dashboard shows it; nothing else acts on it. The responder also reads
`uav.operator.<lane>`: a message there (the dashboard's buttons send one) can
apply a pending isolation at once, cancel it during the 15 s hold, or release
an isolated node. The AWS runs sent no such message: all 7,255 actions in
their 26 responder logs were automatic.

**The four attacks** are those of the testbed. In a Critical Node attack,
the node most central to the swarm falls silent and stops answering requests.
In a Data Manipulation attack, a node falsifies its own telemetry. In a
Man-in-the-Middle (MITM) attack, an attacker intercepts the messages of a
target node, dropping some and delaying the rest. In a Sybil attack, fake
nodes broadcast their positions near a target but never answer requests.

**Anomaly detectors.** Each window also gets Isolation Forest, One-Class SVM
and PageRank scores. They are computed for every window, but their alarm
limit is infinite in every trained bundle, so they never change a decision.

**Labels stay out of the stream.** The producer strips the ground-truth block
and the attack onset from every message before it reaches the broker. The
evaluation tools read the truth from `labels/recorded.json` (recorded
sessions) or from the JSON file next to each synthetic session.

---

## Repository layout

Entries marked *(GitHub only)* are not in the copy attached to the thesis
in the Masaryk University information system, which holds only the ML-first
pipeline (see [Earlier rules-first design](#earlier-rules-first-design)).

```
.
├── config.py              paths, column names, Kafka settings (broker address, topics, lanes, 15 s window)
├── sources.py             reads the recordings from a local folder or an S3 prefix (hash-checked)
├── replay.py              turns the CSV recordings into an ordered message stream (two messages per record)
├── produce.py             sends the stream to uav.telemetry (--speed, --synthetic DIR, --fault, --dry-run)
├── faults.py              data-quality errors for testing: sensor_noise, out_of_range, trust_corrupt,
│                          dropout, duplicate, position_jump
├── detect.py              the detector (--ml-first BUNDLE --contract): contract, data quality, rule labels, ML scoring
├── contract.py            checks each record against contracts/uav_telemetry.odcs.yaml
├── observability.py       feed checks: freshness, volume, schema drift
├── dq.py                  the five data-quality dimensions per record
├── rules.py               the four labelling rules (Sybil, Critical Node, Data Manipulation, MITM)
├── rules_extra.py         optional extra rules (--extra-rules; off by default and in every thesis run)
├── ml.py                  per-node 15 s windows and their 47 features
├── graph.py               the communication graph of each window and its PageRank
├── unsup.py               One-Class SVM helper for the anomaly scores
├── mlfirst.py             ML-first scoring (MLFirstScorer) and trust states with the SPRT (MLFirstStates)
├── trust_state.py         the three trust states, the SPRT constants and the 15 s hold
├── respond.py             the responder (--model BUNDLE --decision-window 15)
├── sink.py                archives telemetry, verdicts and actions as Parquet (--s3 or --local)
├── synth.py               generates synthetic swarm sessions from a seed
├── inject.py              puts an attack, at a chosen strength, into a clean recording (the runbook uses the held-out one)
├── train_mlfirst.py       builds window caches (cache, cache-recorded) and fits one bundle per model (fit)
├── dq_crosscheck.py       compares the pipeline's own contract check with Soda Core
├── provenance.py          the provenance block of the result files (code commit, package versions, machine)
├── session_events.py      session report data, imported by sink.py (only used with --events)
├── app.py                 the Streamlit dashboard
├── feed.py                the dashboard's data layer (reads the Kafka topics of every lane)
├── method_compare.py, swarm.py   helpers the dashboard imports
├── dashboard/             dashboard pages: pipeline map, step views, trust states, five-lane comparison
│                          (compare_mlfirst.py reads results_mlfirst_aws/), Soda Core runs (soda_runs.py)
├── .streamlit/config.toml dashboard theme
├── contracts/
│   ├── uav_telemetry.odcs.yaml       the data contract (ODCS v3.2.0)
│   ├── odcs-json-schema-v3.2.0.json  the ODCS JSON schema (the tests validate the contract against it)
│   └── uav_telemetry.soda.yaml       the same contract as Soda Core checks (made by tools/odcs_to_soda.py)
├── labels/recorded.json   attack type, attacked nodes and onset of each recorded session (evaluation only)
├── docs/
│   ├── testbed_manifest.json  testbed commit and SHA-256 of the seven recording files used
│   └── aws_setup.md           (GitHub only) older setup notes; their run commands are from the earlier design
├── tools/
│   ├── mlfirst_run.sh         THE RUNBOOK: every experiment of the thesis in phases, archived with a manifest
│   ├── model_select.py        5-fold model selection on the training seed; saves all five bundles
│   ├── export_thresholds.py   writes the decision parameters of each bundle as JSON
│   ├── final_eval.py          the one-shot test on the untouched test seed (online and offline scoring)
│   ├── grid5.py               result grids of that test
│   ├── recorded_eval.py       scoring helpers imported by final_eval.py
│   ├── mlfirst_live_eval.py   scores one live run from the archive: detections, false isolations, delays
│   ├── mlfirst_clean_eval.py  the clean held-out session: every isolation there is false
│   ├── mlfirst_inject_eval.py attacks injected into the clean session at three strengths
│   ├── mlfirst_anomaly_eval.py the anomaly detectors on their own
│   ├── mlfirst_ft_eval.py     fault tolerance: lost and duplicated records, missing windows
│   ├── scale_test.py          throughput and latency of the detector stage (--ml-first BUNDLE)
│   ├── train_scale_mlfirst.py training time and peak memory as the training data grows
│   ├── mlfirst_soda.py        Soda Core and the pipeline's contract on the archived Parquet
│   ├── soda_check.py          runs Soda Core in its own virtual environment (called by dq_crosscheck.py)
│   ├── odcs_to_soda.py        regenerates contracts/uav_telemetry.soda.yaml from the ODCS contract
│   ├── mlfirst_report.py      summary table and figure of a run
│   ├── fit_dq.py              re-derives the data-quality constants of dq.py from the clean recording
│   ├── sweep_rules.py, sweep_streak.py   threshold sweeps behind the constants of rules.py
│   ├── fit_extra_rules.py     fits the constants of rules_extra.py
│   ├── make_labels.py         writes labels/recorded.json from the recordings
│   ├── synth_fidelity.py      compares clean synthetic sessions with the clean recordings
│   ├── upload_raw.py          puts the recordings and their SHA-256 manifest into S3 (read by sources.py)
│   ├── simulate.py, live_eval.py, confidence.py, session_report.py, report_page.py, storage_check.py
│   │                          helpers that the tests and the scripts above import
│   └── (24 more scripts)      (GitHub only) earlier rules-first experiments
├── results_mlfirst_aws/   result files of the three AWS runs, and their manifests (SHA-256 of every file)
├── results_soda_mlfirst_*.json, results_dq_crosscheck_mlfirst_*.json   Soda Core cross-check results
├── figs/mlfirst_aws_20261213/   figures drawn from the result files (PDF, SVG, PNG) and their scripts
├── tests/                 pytest suite
├── legacy/                (GitHub only) the earlier rules-first design, not used
├── docker-compose.yml     the Redpanda broker (v24.2.7), topic set-up and the Redpanda console
├── requirements.txt       pinned Python packages of the pipeline
├── requirements-soda.txt  Soda Core, installed in a separate environment
└── requirements-compare.txt  (GitHub only) optional PyTorch for an earlier model comparison
```

Not in the repository (see `.gitignore`): the testbed recordings
(`bsc-reference/`), trained bundles (`*.joblib`), window caches (`*.pkl`) and
Parquet archives. The runbook writes them to the run archive.

---

## Data

**Recorded sessions.** The five attack recordings and two clean recordings of
the testbed. Clone the testbed into `bsc-reference/` in the repository root
and check out the commit the thesis used:

```bash
git clone https://github.com/MattFechack/Digital-Twin-framework-for-trust-evaluation-of-autonomous-drones bsc-reference
git -C bsc-reference checkout bf4200348b22eb9302dfcfcf1ad7b05dc7b2776c
(cd bsc-reference/simulation/sessions && sha256sum *.csv)   # compare with docs/testbed_manifest.json
```

`produce.py` streams the five attack recordings one after another. Each one
is preceded by the clean recording `baseline.csv`, so every session starts
without an attack. The second clean recording,
`20260510_123058_Baseline.csv`, is held out: it is never used for fitting and
is streamed on its own to count false isolations.

**Synthetic sessions.** `synth.py` generates swarm sessions from a seed. The
runbook uses six scenarios (Clean, CriticalNode, MITM, DataManipulation,
Sybil, Interference), 40 sessions each: seed 2026 for training and model
selection, seed 2028 for the one-shot test. The models are trained only on
synthetic sessions.

---

## Setup

### On AWS

The thesis runs used one EC2 `c7i.2xlarge` instance (8 vCPUs, 16 GB) in
`eu-north-1` with Ubuntu 24.04, Docker and Python 3.12.3, and one S3 bucket.
The steps below set up the same environment.

1. **S3 bucket**: create one private bucket (block all public access).
2. **IAM role** for the instance, allowed to list, read and write that one
   bucket (`s3:ListBucket` on the bucket, `s3:GetObject` and `s3:PutObject`
   on its objects). Use this instance role instead of access keys stored on
   the machine; the runbook checks it with `aws sts get-caller-identity`.
3. **Instance**: Ubuntu 24.04, `c7i.2xlarge`, about 30 GB disk, the IAM role
   attached. Open only SSH (22) to your own IP. For the dashboard, either open
   8501 to your own IP or use an SSH tunnel (`ssh -L 8501:localhost:8501 ...`).
   Do not open the Kafka port 19092.
4. **Software**:

```bash
sudo apt-get update
sudo apt-get install -y git docker.io docker-compose-v2 python3.12-venv tmux
sudo snap install aws-cli --classic
sudo usermod -aG docker $USER && newgrp docker

git clone https://github.com/ashir-azeem-shahid/uav-trust-pipeline
cd uav-trust-pipeline
# testbed recordings into bsc-reference/ (see Data above)

python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
```

The runbook activates `.venv` by itself when it exists, and creates the
separate Soda Core environment `.venv-soda` when its `soda` phase runs.

### On a local machine

A Linux machine with Docker, Docker Compose and Python 3.12 is enough for the
smoke test, the dashboard and the tests. Install as in step 4 above,
without the AWS CLI. Without `bsc-reference/`, the runbook skips the recorded
sessions on a local run and stops on an S3 run.

---

## Running

### 1. The whole thesis run

```bash
tmux                                          # the run takes hours: keep it in tmux
bash tools/mlfirst_run.sh s3://<bucket>       # everything under s3://<bucket>/uav-mlfirst/<UTC time>/
```

The runbook starts the broker itself (`docker compose up -d redpanda`, 2 CPU
cores and 2 GB for Redpanda) and recreates the topics before every live run.
Its phases, in order:

| Phase | What it does |
|---|---|
| `gate` | stops if tracked files are modified; records the commit |
| `env` | records Python, `pip freeze`, the machine, the EC2 type and the SHA-256 of the recordings |
| `data` | synthetic seeds 2026 and 2028, window caches, the recorded caches (clean and with `trust_corrupt` errors on 5% of records) |
| `select` | 5-fold model selection on seed 2026; saves the five bundles and their SHA-256 |
| `test` | the one-shot test on seed 2028 with 47 and with 19 features (without the trust-value features) |
| `live` | four live runs through the broker, all five lanes at once: 5 synthetic test sessions per scenario at 5x, the recorded sessions at 1x, the same with data-quality errors, the clean held-out session at 1x |
| `eval` | scores every live run from the archive (`tools/mlfirst_live_eval.py`, `tools/mlfirst_clean_eval.py`) |
| `ft` | fault tolerance on the kNN lane: the detector is killed at 120 s and restarted 20 s later, the broker is restarted at 280 s |
| `scale` | throughput and latency of the detector stage with 1, 2 and 4 consumers and larger swarms |
| `trainscale` | training time of the five models on 1, 2, 4 and 8 copies of the training data |
| `report` | summary table and figure |

Run it from a git clone: the `gate` phase records the commit and stops in a
folder without `.git` (such as the unpacked thesis attachment), so there,
leave `gate` out of `PHASES`.

After every phase the work folder (`~/mlfirst_<UTC time>/`) is copied to the
archive with a `MANIFEST.json` that holds the SHA-256 of every file. The first
thesis run took about 3 h 20 min on the instance above. Settings can be
changed through environment variables, listed at the top of
`tools/mlfirst_run.sh` (for example `MODELS`, `PRIMARY`, `PER`, `SPEED_REC`).

The two extra runs of the thesis reuse the bundles of the first run, checked
against their SHA-256, without refitting:

```bash
# attacks injected into the clean held-out session (offline and live), and the anomaly detectors alone
PREV=~/mlfirst_<UTC time of the first run> PHASES="gate env reuse inject anomaly" \
  bash tools/mlfirst_run.sh s3://<bucket>

# Soda Core and the pipeline's contract on the archived recorded sessions of the first run
PHASES="gate env soda" SODA_ARCHIVE=s3://<bucket>/uav-mlfirst/<UTC time of the first run> \
  bash tools/mlfirst_run.sh s3://<bucket>
```

### 2. Quick smoke test (not the thesis numbers)

```bash
QUICK=1 bash tools/mlfirst_run.sh /tmp/mlf
```

`QUICK=1` uses 5 synthetic sessions per scenario, one live session per
scenario at 20x and short scaling tests. A folder as the destination keeps
everything local, with no AWS account needed. The `ft` phase runs only with
the recordings in `bsc-reference/`, and the `scale` phase stops without them,
so without the recordings run
`QUICK=1 PHASES="gate env data select test live eval trainscale report" bash tools/mlfirst_run.sh /tmp/mlf`.

### 3. One lane by hand

```bash
docker compose up -d                          # broker, topics, console on :8080
# bundles: bundles/<model>.joblib in a run's work folder
UAV_LANE=knn python detect.py --contract --ml-first <work>/bundles/knn.joblib
UAV_LANE=knn python respond.py --model <work>/bundles/knn.joblib --decision-window 15
python sink.py --local /tmp/archive --name live-rec --seconds 3600 --decisions --lanes knn
python produce.py --speed 1                   # the recorded sessions in real time
```

Each command runs in its own terminal. A lane needs its own topics:
`docker compose up -d` creates only `uav.telemetry`, `uav.verdict`,
`uav.operator` and `uav.action`, so create the lane topics first, as the
runbook does:

```bash
for t in uav.verdict.knn; do docker exec redpanda rpk topic create $t -p 4 -r 1; done
for t in uav.action.knn uav.operator.knn; do docker exec redpanda rpk topic create $t -p 1 -r 1; done
```

`python produce.py --dry-run --limit 20` prints messages without a broker.
`UAV_BOOTSTRAP` points every script at another broker (default
`localhost:19092`).

### 4. Dashboard

```bash
UAV_LANE=knn UAV_COMPARE_LANES=rf,xgb,svm,knn,lr \
  streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

Open `http://<host>:8501`, press **Connect**, then start the lanes and the
producer (sections 1 or 3). **Compare models** (top right) also shows the AWS
results from `results_mlfirst_aws/` without a broker.

### 5. Tests

```bash
python -m pytest tests/ -q
```

Many tests read the testbed recordings. Without `bsc-reference/` some of them
skip and the others fail with `FileNotFoundError`, so clone it first (see
Data).

---

## Outputs

A run under `s3://<bucket>/uav-mlfirst/<UTC time>/` (or the local folder)
contains:

```
session=<run name>-flight-<n>/part-*.parquet      archived telemetry, one folder per session
_decisions/session=<run name>-flight-<n>/part-00000.parquet   every lane's verdicts and actions
run/                                               the work folder: MANIFEST.json, settings.env,
                                                   git_state.txt, commands.txt, phases.txt, env/,
                                                   data/ (synthetic CSVs, caches), bundles/,
                                                   logs/ (one log per process), results/
mlfirst_results.tar.gz                             the whole work folder at the end (S3 runs; a local
                                                   run leaves ~/mlfirst_<UTC time>.tar.gz)
```

`results_mlfirst_aws/` holds the result files of the three thesis runs and
their manifests. The figures in `figs/mlfirst_aws_20261213/` are drawn from
these files by the scripts in `figs/mlfirst_aws_20261213/scripts/`; the
per-node delay figures (G6) also need the run's bundles, caches and
`_decisions` Parquet, which are not in the repository.

---

## Results

All results come from three runs on the EC2 instance above: the first trained
and tested the models and made the live, fault-tolerance and scaling runs;
the second injected attacks into the clean held-out session and tested the
anomaly detectors alone; the third cross-checked the archived recorded
sessions with Soda Core. Chapter 7 of the thesis reports every lane and
experiment.

Recorded testbed sessions streamed live through the broker at 1x (12 attacked
nodes and 266 trustworthy nodes over the five sessions):

| Lane | Attacked nodes isolated | False isolations |
|---|---|---|
| k-Nearest Neighbours | 12 / 12 | 3 / 266 |
| Random Forest | 12 / 12 | 84 / 266 |
| XGBoost | 12 / 12 | 73 / 266 |
| SVM | 12 / 12 | 113 / 266 |
| Logistic Regression | 11 / 12 | 0 / 266 |

Synthetic test, seed 2028 (240 sessions, never used for fitting), kNN lane
scored in stream order: Critical Node 35/40, Data Manipulation 33/40, MITM
10/40, Sybil 211/211, with 2 false isolations among 8,697 trustworthy nodes.

---

## Earlier rules-first design

The work started with a rules-first design, in which deterministic rules were
the main way a node got isolated. The ML-first design replaced it in December
2026, and no result in the thesis comes from it. What is left of it here:

* `legacy/`: its result files, run logs and notes (`legacy/v1/`) and the
  first training scripts (`legacy/*.py`). Nothing in the pipeline imports
  them.
* The rules-isolate mode of `detect.py` (run without `--ml-first`) and
  `respond.py --policy operator`. The runbook never uses them.
* Earlier scripts that the runbook, the dashboard and the tests do not use:
  `train_ml.py`, `evaluate.py`, `features.py`, `app_simple.py`,
  `dashboard/evaluation.py`, `requirements-compare.txt`,
  `docs/aws_setup.md`, and 24 scripts in `tools/` (among them
  `live_demo.sh`, `aws_final_run.sh`, `run_experiments.sh` and
  `synth_run.sh`).

The copy attached to the thesis leaves out `legacy/` and these earlier
scripts. The rules-isolate mode stays in `detect.py` and `respond.py`,
because the ML-first pipeline uses the same files.

---

## Limits

* One broker with one copy of each message: a broker failure stops the
  pipeline.
* The detector and the responder keep each node's state in memory only.
* The anomaly detectors never change a decision, and no attack type outside
  the four trained ones was tested.
* The models are trained on synthetic sessions only. On the synthetic test,
  MITM is the weakest attack for every lane.
* The scaling tests measure the detector stage only, without the contract,
  the responder and the sink.

Chapter 8 of the thesis discusses these limits.

## License

MIT, see `LICENSE`.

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
never act.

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

# Provenance of these figures

Data: AWS run 20261213T045352Z (EC2 c7i.2xlarge, eu-north-1, pipeline commit d278c44).
Built in a Claude container, not on AWS; only the plotting ran there.

## JSON-only figures (G1-G5, C1-C7)
Scripts `grids.py`, `grid_f1.py`, `comps.py` read only `results_mlfirst_aws/` (byte-identical copies of the run's results, SHA-256 in `results_mlfirst_aws/manifests/20261213T045352Z/MANIFEST.json`).
Rerun from the repo root: `python figs/mlfirst_aws_20261213/scripts/grids.py` (same for grid_f1.py, comps.py); needs matplotlib, numpy. Set `UAV_FIG_OUT=<dir>` to write elsewhere.
Check 2026-12-13 (matplotlib 3.11.2): every text label in the regenerated SVGs equals the committed SVGs for 16 of 17 figures; C6 differs only in log-axis tick labels (library version). Footers name the archive paths (`final_s28/...`) of the AWS run.

## G6 (over time) needs two large inputs that are NOT committed
| Input | Where | Bytes | SHA-256 |
|---|---|---|---|
| Trained bundles (`mlfirst_20261213T045352Z/bundles/`, 6 x .joblib + thresholds + SHA256SUMS) | `s3://<bucket>/uav-mlfirst/20261213T045352Z/bundles/`; project file `bundles_20261213.tar` | 36,176,515 | 4d4428fd66a70043dcbac65b1143af3f8d5c8e7f9c148145088e59dcf2c688b5 |
| `_decisions` Parquet, 42 sessions (`dec_20261213/`) | S3 archive of the run; project upload `decisions_20261213` (tar.gz) | 584,580 | b5a4e6e8cb162ab4255f0b7cb573af7105b0443cc9a30815e0eb73ea242c7721 |
| `data/cache_rec.pkl` | S3 archive `data/` | 565,847 | e888efb5a0787633eb7817b08f4617d7c8303da1c6a921d31462a581234558b3 |
| `data/cache_live_s28.pkl` | S3 archive `data/` | 1,728,732 | 240ad73a03c9a3b945bf2612c8df43fda70e4aa60d4ab11ba9b6ed1189d459e7 |
| `data/cache_recfault.pkl` | S3 archive `data/` | 565,429 | d8d9b98435c7c83cbbd2553934cebea85a974ff14d51aed2d89d6e17c958418f |

Order: put the caches in `$UAV_G6_WORK`, then `UAV_DECISIONS=<dec_20261213> python scripts/verify_dec.py` (live outcomes, checks them against the run JSONs), `UAV_BUNDLES=<bundles> python scripts/offline_rec.py` (offline outcomes), then `python scripts/overtime.py`. Per-node delays: `G6_delays.json`. G6 was not regenerated in this commit.

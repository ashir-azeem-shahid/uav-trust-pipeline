# legacy/

Files from the first phase of the thesis (September 2026), kept for the
record and for the comparison with the bachelor thesis. Nothing in the
current pipeline imports or reads them. Run scripts from the repository
root.

| File | What it was |
|---|---|
| `train.py` | Track B, first version: supervised Random Forest / SVM per attack session with feature-group ablation, reproducing the bachelor thesis's per-session windowing. Superseded by `train_ml.py` (multiclass forest in the stream, cascade with the rules). |
| `results_trackB.json`, `results_trackB_quick.json` | Output of `train.py` (full and `--quick` grid). |
| `results_sessionmode.json` | Output of `train.py --window-mode session`. |
| `results_final.json` | Final run of `train.py` (5 sessions, full grid, 5 seeds). |
| `train_final.log`, `train_final.err` | Console output of that run. The log stops during MITM, but `results_final.json` holds all five sessions, so the run itself finished. |
| `inspect_data.py` | First fact-finding script on the raw CSVs. Superseded by `tools/analysis3.py`. |

The headline numbers in the main README come from `train_ml.py`,
`tools/inject_test.py`, `tools/scale_test.py` and `tools/train_scale.py`,
not from these files.

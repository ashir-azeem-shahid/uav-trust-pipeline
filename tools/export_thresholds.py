"""Readable proof of what a trained ML-first bundle decides with: every
threshold and constant, the model's hyperparameters and the bundle's SHA-256.
Usage: python tools/export_thresholds.py BUNDLE.joblib [...] --out DIR
Writes DIR/thresholds_<stem>.json per bundle."""
import argparse, hashlib, json, math, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import mlfirst as F   # noqa: E402


def _num(x):
    x = float(x)
    return x if math.isfinite(x) else str(x)


def _params(est) -> dict:
    try:
        return {k: (v if isinstance(v, (int, float, str, bool, type(None)))
                    else (repr(v) if len(repr(v)) <= 200 else f"<{type(v).__name__}>"))
                for k, v in est.get_params(deep=False).items()}
    except Exception:                       # noqa: BLE001
        return {"repr": repr(est)}


def export(path: Path) -> dict:
    b = F.load(path)
    clf = b.clf
    inner = getattr(clf, "calibrated_classifiers_", None)
    base = inner[0].estimator if inner else clf
    import numpy as np
    cal = {d: {"n_clean_scores": int(len(v)),
               "p01": _num(np.quantile(v, 0.01)), "p50": _num(np.quantile(v, 0.5)),
               "p99": _num(np.quantile(v, 0.99))} for d, v in b.cal.items()}
    a_up = math.log((1 - b.beta) / b.alpha)
    a_lo = math.log(b.beta / (1 - b.alpha))
    return {
        "bundle": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "features": {"n": len(b.names), "names": list(b.names)},
        "classes": list(b.classes),
        "classifier": {"type": type(clf).__name__, "params": _params(clf),
                       "base_type": type(base).__name__, "base_params": _params(base)},
        "anomaly_detectors": {d: {"type": type(est).__name__, "params": _params(est)}
                              for d, est in b.detectors.items()},
        "conformal_calibration_scores": cal,
        "sprt": {"alpha": b.alpha, "beta": b.beta, "upper_ln": a_up, "lower_ln": a_lo,
                 "max_windows": b.max_windows, "l_max_step": _num(b.l_max),
                 "log_prior_odds": _num(b.log_prior_odds)},
        "cusum_unknown_path": {"kappa": _num(b.kappa), "h": _num(b.h),
                               "tau_type": _num(b.tau_type),
                               "note": "h = inf and tau_type = 0 mean the open-set path is off"},
        "info": b.info,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("bundles", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    for p in a.bundles:
        d = export(p)
        (a.out / f"thresholds_{p.stem}.json").write_text(json.dumps(d, indent=1, default=str))
        print(f"  {p.name}: sha256 {d['sha256'][:12]}  SPRT upper {d['sprt']['upper_ln']:.3f}"
              f"  l_max {d['sprt']['l_max_step']}")

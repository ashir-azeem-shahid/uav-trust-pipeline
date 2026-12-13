"""dashboard/compare_mlfirst.py: the committed ML-first AWS results it reads."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "results_mlfirst_aws"
MODELS = ["knn", "rf", "xgb", "svm", "lr"]


def _j(name):
    return json.loads((ROOT / name).read_text())


def test_recorded_live_results_have_what_the_page_shows():
    for m in MODELS:
        d = _j(f"results_mlfirst_live_{m}_rec.json")
        assert d["lane"] == m and d["provenance"]["commit"] == "d278c44"
        x = d["live"]
        assert {"detection_rate", "false_isolations_total", "honest_nodes_total",
                "delay_s_all", "per_class_ml_type"} <= set(x)
        assert "macro_f1" in d["window"]
    knn = _j("results_mlfirst_live_knn_rec.json")["live"]
    assert (knn["false_isolations_total"], knn["honest_nodes_total"]) == (3, 266)


def test_s28_results_have_online_and_offline_for_every_model():
    d = _j("results_s28_all.json")
    for m in MODELS:
        for mode in ("online", "offline"):
            assert "detection_rate" in d["models"][m][mode]
        assert _j(f"results_mlfirst_live_{m}_s28.json")["live"]["honest_nodes_total"] == 1127
    assert d["models"]["knn"]["online"]["false_isolations_total"] == 2

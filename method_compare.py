"""
method_compare.py
=================
Live comparison of the detection methods, for the dashboards.

During a flight the topic carries no ground truth, so the dashboards can only
show what each method says: which drones it flags, and where the methods agree.
When a flight ends, its labels (labels/recorded.json, read by the evaluators
only, never by a detector) are joined with what each method said, and every
method is scored on that flight: accuracy, precision, recall, F1 and the
confusion matrix. The scores build up flight by flight into a leaderboard.

The unit is the drone in one flight (was this drone attacked, did the method
flag it at least once), the question the operator asks. The offline tables
(results_ml.json, results_model_comparison.json) count 15 s windows instead;
the dashboards label the two so they are never mixed.

What each method is, as the live pipeline runs it (detect.py --ml):

  Rules            a rule alert (track A): Sybil, Critical Node, data
                   manipulation, man-in-the-middle
  Random Forest    a window the multiclass RF called an attack ("compromised")
  Isolation Forest a window above the IF anomaly threshold
  One-Class SVM    a window outside the One-Class SVM boundary
  Graph            a window whose PageRank is below the clean flight's floor
  Cascade          Rules, then RF for the drones no rule caught (the deployed
                   order): flagged by either
  Trust states     the decision: the SPRT made the drone Malicious (isolation
                   pending or done)

The four window detectors run only on drones no rule has caught (the cascade
skips ML for those), so on their own they are the ML stage of the cascade, not
stand-alone detectors on every drone. The dashboards say so.

Reads verdicts and actions only. Changes nothing in the pipeline.
"""

from __future__ import annotations

import json
import os
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LABELS = Path(os.environ.get("UAV_LABELS", ROOT / "labels" / "recorded.json"))

# method -> the SCORE verdict field that carries its window vote
WINDOW_METHODS = {"Random Forest": "compromised", "Isolation Forest": "anomalous",
                  "One-Class SVM": "ocsvm_anomalous", "Graph (PageRank)": "graph_flag"}
METHODS = ["Rules", "Random Forest", "Cascade", "Isolation Forest", "One-Class SVM",
           "Graph (PageRank)", "Trust states"]
SHORT = {"Rules": "Rules", "Random Forest": "RF", "Cascade": "Cascade",
         "Isolation Forest": "IF", "One-Class SVM": "OCSVM", "Graph (PageRank)": "Graph",
         "Trust states": "Trust"}


class MethodTally:
    """What each method has said about each drone in the current flight."""

    def __init__(self) -> None:
        # drone -> method -> first flight-clock second it flagged the drone
        self.first: dict[str, dict[str, int]] = defaultdict(dict)
        # drone -> method -> windows flagged; drone -> windows scored
        self.windows: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self.scored: dict[str, int] = defaultdict(int)
        # behaviour: drone -> [(t, P(attack))]; drone -> 15 s bin -> [sum, n] of
        # the reported trust score (every answered exchange, so ghosts too)
        self.p_hist: dict[str, list] = defaultdict(list)
        self.trust_bins: dict[str, dict[int, list]] = defaultdict(dict)

    def on_trust(self, drone: str, t, score: float) -> None:
        b = self.trust_bins[drone].setdefault(int(t or 0) // 15 * 15, [0.0, 0])
        b[0] += float(score)
        b[1] += 1

    def _hit(self, drone: str, method: str, t) -> None:
        self.first[drone].setdefault(method, int(t or 0))

    def on_verdict(self, v: dict) -> None:
        drone = v.get("drone")
        if not drone or v.get("track") == "OBS":
            return
        t = v.get("t_session", 0)
        if v.get("verdict") == "SCORE":
            self.scored[drone] += 1
            if v.get("p_compromised") is not None:
                self.p_hist[drone].append((t, float(v["p_compromised"])))
            for m, key in WINDOW_METHODS.items():
                if v.get(key):
                    self.windows[drone][m] += 1
                    self._hit(drone, m, t)
                    if m == "Random Forest":
                        self._hit(drone, "Cascade", t)
            return
        if v.get("track") == "A":
            self._hit(drone, "Rules", t)
            self._hit(drone, "Cascade", t)

    def on_action(self, a: dict) -> None:
        if a.get("action") in ("ISOLATE_PENDING", "ISOLATED") or a.get("state") == "MALICIOUS":
            if a.get("drone"):
                self._hit(a["drone"], "Trust states", a.get("t_session"))

    def flagged(self, drone: str) -> set[str]:
        return set(self.first.get(drone, {}))

    def agreement(self, drones: list[str]) -> list[dict]:
        """Drones at least one method flags, with each method's say. Live, no labels."""
        rows = []
        for d in sorted(drones, key=_sort_key):
            f = self.flagged(d)
            if not f:
                continue
            rows.append({"Drone": d, **{SHORT[m]: ("⚑" if m in f else "·") for m in METHODS},
                         "Methods flagging": len(f)})
        rows.sort(key=lambda r: -r["Methods flagging"])
        return rows


def _sort_key(name: str):
    import re
    m = re.match(r"([A-Za-z]+)(\d+)$", name)
    return (m.group(1), int(m.group(2))) if m else (name, 0)


def load_labels(path: Path | str | None = None) -> dict:
    p = Path(path) if path else LABELS
    if not p.exists():
        return {}
    return {str(k): v for k, v in json.loads(p.read_text()).get("flights", {}).items()}


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    n = tp + fp + fn + tn
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (2 * prec * rec / (prec + rec)) if prec and rec else (0.0 if tp + fp and tp + fn else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "accuracy": (tp + tn) / n if n else None,
            "precision": prec, "recall": rec, "f1": f1}


def score_flight(tally: MethodTally, drones: list[str], label: dict,
                 flight=None) -> dict:
    """Each method against one flight's labels. drones: every drone seen."""
    attackers = set(label.get("attackers") or [])
    universe = sorted(set(drones) | attackers, key=_sort_key)
    out = {"flight": flight if flight is not None else label.get("flight"),
           "attack_type": label.get("attack_type"),
           "attackers": sorted(attackers, key=_sort_key),
           "onset_s": label.get("onset_s"), "drones": len(universe), "methods": {}}
    for m in METHODS:
        tp = fp = fn = tn = 0
        delays = []
        for d in universe:
            hit = m in tally.flagged(d)
            att = d in attackers
            tp += hit and att
            fp += hit and not att
            fn += (not hit) and att
            tn += (not hit) and not att
            if hit and att and label.get("onset_s") is not None:
                delays.append(tally.first[d][m] - label["onset_s"])
        r = metrics(tp, fp, fn, tn)
        r["first_delay_s"] = min(delays) if delays else None
        out["methods"][m] = r
    out["behaviour"] = behaviour(tally, lambda d: "Attacked" if d in attackers else "Honest")
    return out


def behaviour(tally: MethodTally, group) -> list[dict]:
    """Mean trust score and mean RF P(attack) per 15 s bin, per group(drone)."""
    rows = []
    acc: dict = defaultdict(lambda: [0.0, 0])
    for d, bins in tally.trust_bins.items():
        for t, (sm, n) in bins.items():
            a = acc[("Trust score", group(d), t)]
            a[0] += sm
            a[1] += n
    for d, pts in tally.p_hist.items():
        for t, p in pts:
            a = acc[("RF P(attack)", group(d), int(t) // 15 * 15)]
            a[0] += p
            a[1] += 1
    for (metric, g, t), (sm, n) in sorted(acc.items()):
        rows.append({"metric": metric, "group": g, "t": t, "value": sm / n})
    return rows


def leaderboard(flights: list[dict]) -> list[dict]:
    """All scored flights pooled, per method (counts summed, then metrics)."""
    rows = []
    for m in METHODS:
        c = {k: sum(f["methods"][m][k] for f in flights) for k in ("tp", "fp", "fn", "tn")}
        r = metrics(**c)
        rows.append({"Method": m, **{k.capitalize() if k != "f1" else "F1": r[k]
                                     for k in ("accuracy", "precision", "recall", "f1")},
                     "TP": c["tp"], "FP": c["fp"], "FN": c["fn"], "TN": c["tn"]})
    return rows


def per_attack(flights: list[dict]) -> list[dict]:
    """F1 per attack type and method, flights of the same type pooled."""
    by: dict[str, list] = defaultdict(list)
    for f in flights:
        by[f.get("attack_type") or "?"].append(f)
    rows = []
    for at, fs in by.items():
        for m in METHODS:
            c = {k: sum(f["methods"][m][k] for f in fs) for k in ("tp", "fp", "fn", "tn")}
            r = metrics(**c)
            rows.append({"Attack": at, "Method": m, "F1": r["f1"], "Recall": r["recall"],
                         "Precision": r["precision"], "Flights": len(fs)})
    return rows

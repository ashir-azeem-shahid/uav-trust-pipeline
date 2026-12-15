"""
dashboard/compare_mlfirst.py
============================
The Compare methods page of the ML-first pipeline (UAV_LANE / UAV_COMPARE_LANES
set): the five model lanes; the dashboard follows one (kNN by default) and
compares the other four. Every lane decides and isolates on its own topics.

  1. This stream: what each lane decided on the flights played so far, scored
     against labels/recorded.json only after each flight has ended
     (dashboard/summary.build, the same numbers as step 7).
  2. AWS, recorded flights live on Kafka at 1x: run 20261213T045352Z, commit
     d278c44 (results_mlfirst_aws/results_mlfirst_live_<model>_rec.json).
  3. AWS, synthetic seed 2028 final test: online (the live decision rule,
     replayed window by window) against offline (post hoc, the whole flight
     at once), 240 flights, no Kafka (results_s28_all.json); plus the live
     Kafka subset of 30 flights at 5x (results_mlfirst_live_<model>_s28.json).

The files are copies of the S3 archive s3://uav-thesis-ashir-2026/uav-mlfirst/
20261213T045352Z/results/; UAV_MLFIRST_RESULTS points to another folder.
Reporting only: nothing here changes a decision. Delays are onset to the
decision (ISOLATE_PENDING); the isolation follows 15 s later.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from dashboard.common import lane, lanes, section
from dashboard.theme import _chart

ROOT = Path(__file__).resolve().parent.parent
RESULTS = Path(os.environ.get("UAV_MLFIRST_RESULTS", ROOT / "results_mlfirst_aws"))
RUN = "AWS run 20261213T045352Z, commit d278c44, EC2 c7i.2xlarge"
ORDER = ["knn", "rf", "xgb", "svm", "lr"]
ATTACKS = [("CriticalNode", "Critical Node"), ("DataManipulation", "Data manipulation"),
           ("MITM", "MITM"), ("Sybil", "Sybil")]


@st.cache_data(show_spinner=False)
def _load(name: str) -> dict | None:
    try:
        return json.loads((RESULTS / name).read_text())
    except (OSError, ValueError):
        return None


def _names() -> dict:
    from feed import MODEL_NAMES
    return MODEL_NAMES


def _role(m: str) -> str:
    dec = lane() or "knn"
    return "dashboard lane" if m == dec else ""


def _model(m: str) -> str:
    r = _role(m)
    return f"{_names().get(m, m)} ({r})" if r else _names().get(m, m)


def _models() -> list[str]:
    """Every model lane: the feed's compare lanes, else UAV_COMPARE_LANES, else all five."""
    f = st.session_state.get("feed")
    shown = list(getattr(f, "lane_actions", None) or {}) or [
        x for x in os.environ.get("UAV_COMPARE_LANES", "").split(",") if x] or lanes()
    have = [m for m in ORDER if m in shown] if len(shown) > 1 else ORDER
    dec = lane() or "knn"
    return sorted(have, key=lambda m: (m != dec, ORDER.index(m) if m in ORDER else 9))


def _det(x: dict, key: str) -> str:
    d = (x.get("detection_rate") or {}).get(key)
    return f"{d['detected']} / {d['attacked']}" if d else "—"


def _secs(v) -> str:
    return "—" if v is None else f"{v:.0f}"


def _delay(x: dict) -> str:
    return _secs((x.get("delay_s_all") or {}).get("median"))


# ---------------------------------------------------------------------
# 1 this stream
# ---------------------------------------------------------------------
def _this_stream(feed) -> None:
    import method_compare as MC
    from dashboard.summary import build
    with st.container(border=True):
        section("This stream: the five lanes on the flights played so far",
                "Every model scores the same live stream in its own Kafka lane, with its own "
                "trust test, and decides and isolates on its own topics; all lanes are "
                "archived and never combine. A flight is scored only after "
                "it has ended, from labels/recorded.json. Decided = isolated or pending.")
        s = build(feed, MC.load_labels(), _names()) if feed is not None else None
        if not s:
            st.caption("No flight has ended yet. A flight is scored when the next one starts, "
                       "or when the stream has been quiet for 20 s (the last flight).")
            return
        res = ([s["decider"]] if s["decider"] else []) + list(s["shadow"])
        rows = [{"Model": r['model'] + (" (dashboard lane)" if i == 0 and s['decider'] else ""),
                 "Attackers decided": f"{r['caught']} / {r['attackers']}",
                 "False isolations": r["false"],
                 "Median decision after onset (s)": _secs(r["delay_s"])} for i, r in enumerate(res)]
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
        st.caption(f"Flights scored: {', '.join(str(f) for f in s['flights'])}. A demo replay, "
                   "not thesis evidence: the thesis numbers are the AWS results below.")


# ---------------------------------------------------------------------
# 2 AWS, recorded flights live
# ---------------------------------------------------------------------
def _aws_recorded() -> None:
    with st.container(border=True):
        section("AWS: the recorded testbed flights, live on Kafka (1x)",
                f"{RUN}. The five recorded attack flights (12 attacked nodes, 266 trustworthy "
                "nodes) streamed once at real speed; all five lanes ran at the same time on "
                "the same stream. Node macro-F1 scores each node's final state with the ML's type (5 classes). "
                "Window macro-F1 scores every 15 s window on its own.")
        rows = []
        for m in _models():
            d = _load(f"results_mlfirst_live_{m}_rec.json")
            if not d:
                continue
            x = d["live"]
            det = sum(v["detected"] for v in x["detection_rate"].values())
            att = sum(v["attacked"] for v in x["detection_rate"].values())
            rows.append({"Model": _model(m), "Attackers isolated": f"{det} / {att}",
                         **{n: _det(x, k) for k, n in ATTACKS},
                         "False isolations": f"{x['false_isolations_total']} / "
                                             f"{x['honest_nodes_total']}",
                         "Median delay (s)": _delay(x),
                         "Node macro-F1": x["per_class_ml_type"]["macro_f1"],
                         "Window macro-F1": d["window"]["macro_f1"]})
        if not rows:
            st.caption(f"Result files not found in {RESULTS}.")
            return
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True,
                     column_config={"Node macro-F1": st.column_config.NumberColumn(format="%.2f"),
                                    "Window macro-F1": st.column_config.NumberColumn(format="%.2f")})
        st.caption("Delay = attack onset to the decision (ISOLATE_PENDING), median over the "
                   "isolated attackers; the isolation itself follows 15 s later. Four models "
                   "isolate all 12 attackers and Logistic Regression 11; of the four, kNN has by "
                   "far the fewest false isolations.")


# ---------------------------------------------------------------------
# 3 AWS, synthetic seed 2028
# ---------------------------------------------------------------------
def _aws_s28() -> None:
    d = _load("results_s28_all.json")
    with st.container(border=True):
        section("AWS: synthetic final test, seed 2028 (untouched)",
                f"{RUN}. 240 synthetic flights the models never trained on (training: seed "
                "2026), 47 features, open set off, run once with no tuning. Online applies the "
                "live decision rule window by window as the flight streams; offline decides "
                "once from the whole flight. This harness replays the flights without Kafka.")
        if not d:
            st.caption(f"results_s28_all.json not found in {RESULTS}.")
            return
        mode = st.radio("Decision", ["Online (as deployed)", "Offline (post hoc)"],
                        horizontal=True, key="cmp_s28_mode")
        key = "online" if mode.startswith("Online") else "offline"
        rows, long = [], []
        for m in _models():
            x = (d["models"].get(m) or {}).get(key)
            if not x:
                continue
            rows.append({"Model": _model(m), **{n: _det(x, k) for k, n in ATTACKS},
                         "False isolations": f"{x['false_isolations_total']} / "
                                             f"{x['honest_nodes_total']}",
                         "Median delay (s)": _delay(x),
                         "Node macro-F1": x["per_class_ml_type"]["macro_f1"],
                         "Window macro-F1": (d["models"][m].get("window") or {}).get("macro_f1")})
            for k, n in ATTACKS:
                r = x["detection_rate"].get(k)
                if r:
                    long.append({"model": _names().get(m, m), "attack": n, "rate": r["rate"]})
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True,
                     column_config={"Node macro-F1": st.column_config.NumberColumn(format="%.2f"),
                                    "Window macro-F1": st.column_config.NumberColumn(format="%.2f")})
        if long:
            names = [_names().get(m, m) for m in _models()]
            _chart(alt.Chart(pd.DataFrame(long)).mark_bar(cornerRadiusEnd=2).encode(
                y=alt.Y("attack:N", sort=[n for _k, n in ATTACKS], title=None),
                yOffset=alt.YOffset("model:N", sort=names),
                x=alt.X("rate:Q", title="Attacked nodes isolated (share)",
                        scale=alt.Scale(domain=[0, 1]), axis=alt.Axis(tickCount=5, format=".1f")),
                color=alt.Color("model:N", sort=names, scale=alt.Scale(
                    domain=names, range=["#3b4fd8", "#e0a100", "#0e9384", "#c11574", "#5b6478"]),
                    legend=alt.Legend(orient="top", title=None)),
                tooltip=["model", "attack", alt.Tooltip("rate:Q", format=".2f")],
            ).properties(height=340), use_container_width=True)
        _aws_s28_live()


def _aws_s28_live() -> None:
    rows = []
    for m in _models():
        d = _load(f"results_mlfirst_live_{m}_s28.json")
        if not d:
            continue
        x = d["live"]
        rows.append({"Model": _model(m), **{n: _det(x, k) for k, n in ATTACKS},
                     "False isolations": f"{x['false_isolations_total']} / "
                                         f"{x['honest_nodes_total']}",
                     "Median delay (s)": _delay(x)})
    if rows:
        st.markdown("**The same models live on Kafka**: 30 of the seed 2028 flights (5 per "
                    "scenario), streamed at 5x.")
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True,
                     column_config={})
        st.caption("At 5x the 15 s pending window (wall clock) spans 75 s of flight time; the "
                   "delays above stop at the decision, so they are not affected.")


# ---------------------------------------------------------------------
# 4 injection into the held-out clean recorded flight (AWS 20261213T111656Z)
# ---------------------------------------------------------------------
LEVELS = ("light", "medium", "full")


def _aws_inject() -> None:
    d = _load("results_mlfirst_inject.json")
    with st.container(border=True):
        section("Attacks injected into a clean recorded flight",
                "inject.py adds each attack at three strengths (light, medium, full) "
                "to the held-out clean testbed flight, 8 seeds each, and every model "
                "decides on it. AWS run 20261213T111656Z (commit 836defe). "
                "Detected = isolated by the model's trust test; Sybil counts "
                "ghost identities.")
        if not d:
            st.caption(f"No injection results in {RESULTS}.")
            return
        mode = st.radio("Scoring", ["online", "offline"], horizontal=True,
                        key="cmp_inj_mode",
                        format_func=lambda v: {"online": "Online (as each window "
                                               "arrives)", "offline": "Offline "
                                               "(post-hoc, whole flight)"}[v])
        rows = []
        for m in _models():
            res = (d.get("models") or {}).get(m)
            if not res:
                continue
            row, fi, hn = {"Model": _model(m)}, 0, 0
            for k, n in ATTACKS:
                cells = []
                for lv in LEVELS:
                    x = (res.get(f"{k}/{lv}") or {}).get(mode) or {}
                    r = (x.get("detection_rate") or {}).get(k)
                    cells.append(f"{r['detected']}/{r['attacked']}" if r else "—")
                    fi += x.get("false_isolations_total") or 0
                    hn += x.get("honest_nodes_total") or 0
                row[n] = " · ".join(cells)
            row["False isolations"] = f"{fi} / {hn:,}"
            rows.append(row)
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
        st.caption("Each attack cell: light · medium · full. False isolations: "
                   "trustworthy node-flights isolated, summed over the 12 attack "
                   "settings. Offline harness on EC2 (detect.Pipeline, contract on), "
                   "no Kafka.")
        live = []
        for m in _models():
            y = _load(f"results_mlfirst_live_{m}_inject.json")
            if not y:
                continue
            x = y["live"]
            live.append({"Model": _model(m), **{n: _det(x, k) for k, n in ATTACKS},
                         "False isolations": f"{x['false_isolations_total']} / "
                                             f"{x['honest_nodes_total']}",
                         "Median delay (s)": _delay(x)})
        if live:
            st.markdown("**The same injected flights live on Kafka** at 1x: one session "
                        "per attack, full strength.")
            st.dataframe(pd.DataFrame(live), hide_index=True, use_container_width=True)


def _caveats() -> None:
    with st.expander("Limits of this comparison"):
        st.markdown(
            "- kNN is weak on MITM (seed 2028 online 10 of 40, against RF 21 and SVM 25). The "
            "lanes never combine: a drone that only another lane isolates is not isolated "
            "on the kNN lane.\n"
            "- The models are trained on synthetic flights (seed 2026) and tested on the "
            "recorded testbed flights: a synthetic-to-real gap.\n"
            "- The recorded set is small: 12 attacked nodes in 5 flights.\n"
            "- Isolation Forest, One-Class SVM and PageRank are off in the deployed bundles "
            "(CUSUM h = inf): they never change a decision, so they are not compared here.\n"
            "- The frozen pipeline (commit 27a31c3: rules, Random Forest cascade) is not shown "
            "on this page.")


def page(state, feed) -> None:
    _this_stream(feed)
    _aws_recorded()
    _aws_s28()
    _aws_inject()
    _caveats()

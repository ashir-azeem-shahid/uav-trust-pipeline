"""
dashboard/evaluation.py
=======================
Tab 6: this run against ground truth, and the offline results.

Split out of app.py; the code is unchanged.
"""

from __future__ import annotations

from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

import config as C
from feed import LiveState
from dashboard.theme import METHOD, SESSION_LABEL, _chart
from dashboard.common import _attack, _load_json, _tiles, section

ROOT = Path(__file__).resolve().parent.parent


# =====================================================================
# 6 Evaluation
# =====================================================================
def _confusion(cm: dict) -> alt.Chart:
    short = {"normal": "Normal", "CriticalNode": "Critical Node",
             "DataManipulation": "Data manip.", "MITM": "MITM", "Sybil": "Sybil"}
    labels = [short.get(x, x) for x in cm["labels"]]
    rows = []
    for i, row in enumerate(cm["rows_true_cols_predicted"]):
        total = sum(row) or 1
        for j, n in enumerate(row):
            rows.append({"true": labels[i], "pred": labels[j], "n": n,
                         "share": n / total})
    base = alt.Chart(pd.DataFrame(rows)).encode(
        # two-word labels on two lines, so neighbours never run together
        # ("Critical NodeData manip.") at narrow widths
        x=alt.X("pred:N", sort=labels, title="Predicted",
                axis=alt.Axis(labelAngle=0, labelLimit=120,
                              labelExpr="split(datum.label, ' ')", labelPadding=4)),
        y=alt.Y("true:N", sort=labels, title="True", axis=alt.Axis(labelLimit=120)))
    heat = base.mark_rect(stroke="#fff", strokeWidth=2).encode(
        color=alt.Color("share:Q", legend=None,
                        scale=alt.Scale(domain=[0, 1], range=["#f5f7fb", "#3b4fd8"])),
        tooltip=["true", "pred", alt.Tooltip("n:Q", title="Windows"),
                 alt.Tooltip("share:Q", title="Share of row", format=".1%")])
    text = base.mark_text(fontSize=12, fontWeight=600).encode(
        text="n:Q", color=alt.condition("datum.share > 0.5", alt.value("#ffffff"),
                                        alt.value("#1d2433")))
    return (heat + text).properties(height=250)


def _tab_eval(state: LiveState) -> None:
    sc = state.run_scorecard()
    with st.container(border=True):
        section("This run", "The alerts of this run checked against the recording's "
                "ground truth. Ground truth is never shown to the detectors.")
        if sc is None:
            st.caption("The live topic carries no ground truth, so alerts are not "
                       "marked right or wrong while flights stream. The live run is "
                       "scored afterwards against a separate labels file "
                       "(results_live.json, shown under Offline results).")
        else:
            n = len(sc["attacked"])
            _tiles([("Attackers caught", f"{len(sc['caught'])} / {n}"),
                    ("Attack type named right", f"{len(sc['named'])} / {n}"),
                    ("False alerts", f"{len(sc['false_alerts'])}"),
                    ("False anomaly watches", f"{len(sc['false_watches'])}")])
            if sc["false_alerts"]:
                st.caption("False alerts: " + ", ".join(sc["false_alerts"]) + ".")

    res = _load_json("results_ml.json")
    casc = (res or {}).get("cascade")
    with st.container(border=True):
        section("Rules vs ML vs cascade", "Offline evaluation over all recorded "
                "sessions with blocked cross-validation over time: the models never "
                "see a window from the block they predict.")
        if not casc:
            st.caption("results_ml.json has no cascade section. Run "
                       "`python train_ml.py` to produce it.")
            return
        known = casc["known_attack_types"]
        st.caption(f"{known['n_windows']:,} drone windows of {C.WINDOW_SECONDS} s, "
                   f"{known['folds']}-fold blocked cross-validation. In the cascade, "
                   f"{known['ml_windows_scored_in_cascade']['skipped_by_rules']:,} "
                   f"windows skipped the ML stage because a rule had already caught "
                   f"the drone.")
        table = []
        for m in ("rules", "ml", "cascade"):
            r, avn = known[m], known[m]["attack_vs_normal"]
            table.append({"Method": METHOD[m], "Accuracy": r["accuracy"],
                          "Macro F1 (type)": r["macro_f1"],
                          "Precision": avn["precision"], "Recall": avn["recall"],
                          "F1 (attack vs normal)": avn["f1"]})
        st.dataframe(pd.DataFrame(table), hide_index=True, use_container_width=True,
                     column_config={c: st.column_config.NumberColumn(format="%.3f")
                                    for c in table[0] if c != "Method"})
        left, right = st.columns(2, gap="medium")
        with left:
            m = st.radio("Confusion matrix", ["cascade", "rules", "ml"],
                         horizontal=True, format_func=METHOD.get)
            _chart(_confusion(known[m]["confusion_matrix"]),
                            use_container_width=True)
            st.caption("Rows: true class. Columns: what the method said. Numbers are "
                       "windows; shading is the share of the row.")
        with right:
            per = []
            for m_ in ("rules", "ml", "cascade"):
                for cls, v in known[m_]["per_class"].items():
                    if cls != "normal":
                        per.append({"Attack": _attack(cls), "Method": METHOD[m_],
                                    "F1": v["f1"], "Windows": v["support"]})
            order = list(METHOD.values())
            section("F1 per attack type", "F1 of each method on each attack type, over all recorded sessions (blocked 5-fold cross-validation: consecutive time blocks, so no window is scored by a model that saw its neighbours). Higher is better; 1 is perfect.")
            _chart(alt.Chart(pd.DataFrame(per)).mark_bar(height=9).encode(
                y=alt.Y("Attack:N", title=None, axis=alt.Axis(labelLimit=160)),
                yOffset=alt.YOffset("Method:N", sort=order),
                x=alt.X("F1:Q", scale=alt.Scale(domain=[0, 1])),
                color=alt.Color("Method:N", title=None,
                                scale=alt.Scale(domain=order,
                                                range=["#9aa3b2", "#6941c6", "#3b4fd8"]),
                                legend=alt.Legend(orient="bottom")),
                tooltip=["Attack", "Method", alt.Tooltip("F1:Q", format=".3f"),
                         alt.Tooltip("Windows:Q", title="Attacked windows")],
            ).properties(height=250), use_container_width=True)
        unseen = casc.get("unseen_attack_type") or {}
        if unseen:
            with st.expander("Unseen attack type: ML trained without the type it is "
                             "tested on"):
                rows = [{"Session": SESSION_LABEL.get(k, k),
                         **{METHOD[m_]: v[m_]["f1"] for m_ in METHOD if m_ in v}}
                        for k, v in unseen.items()]
                st.dataframe(pd.DataFrame(rows), hide_index=True,
                             use_container_width=True,
                             column_config={c: st.column_config.NumberColumn(
                                 f"{c} F1", format="%.2f") for c in METHOD.values()})
                st.caption("Rules need no training, so a new attack type costs them "
                           "nothing; a classifier cannot name a type it has never "
                           "seen.")
        if casc.get("caveats"):
            with st.expander("Caveats"):
                st.markdown("\n".join(f"- {c}" for c in casc["caveats"]))

    inj = _load_json("results_injection.json")
    plots = [ROOT / p for p in (inj or {}).get("plots", []) if (ROOT / p).exists()]
    if plots:
        with st.container(border=True):
            section("Injected attacks of increasing strength",
                    "Attacks injected into a clean flight the models never trained "
                    "on, at increasing strength: how often each method detects them.")
            names = {p: p.stem.replace("injection_", "") for p in plots}
            pick = st.selectbox("Attack", plots, format_func=lambda p: _attack(names[p]))
            st.image(str(pick), use_column_width=True)

    _model_comparison()


MODEL = {"rf": "Random Forest (deployed)", "cnn": "1D-CNN, 4 windows",
         "rf_seq": "RF, 4 windows", "svm_seq": "SVM, 4 windows", "svm": "SVM (RBF)"}
# short column headers for the narrow tables (full names are in the chart above)
MODEL_SHORT = {"rf": "RF (deployed)", "cnn": "1D-CNN ×4", "rf_seq": "RF ×4",
               "svm_seq": "SVM ×4", "svm": "SVM (RBF)"}
UNSUP = {"iforest": "Isolation Forest", "ocsvm": "One-Class SVM",
         "eigenvector": "Low eigenvector centrality", "pagerank": "Low PageRank"}


def _model_comparison() -> None:
    """Random Forest, SVM and 1D-CNN on identical splits (tools/compare_models.py)."""
    res = _load_json("results_model_comparison.json")
    with st.container(border=True):
        section("Model comparison: Random Forest, SVM, 1D-CNN",
                "The same blocked cross-validation folds and the same leave-one-type-out "
                "splits for every model. Whiskers: 95% bootstrap confidence interval "
                "of macro F1 over windows. Settings were fixed before the run.")
        if not res:
            st.caption("No results_model_comparison.json. Run "
                       "`python tools/compare_models.py` (needs requirements-compare.txt).")
            return
        known = res["known_attack_types"]
        ms = [m for m in MODEL if m in known]
        st.caption(f"{res['n_test_windows']:,} windows, {res['folds']}-fold blocked CV, "
                   f"{res['seeds']} seeds. Attacked windows per class: " + ", ".join(
                       f"{_attack(k)} {v}" for k, v in res["class_support"].items()
                       if k != "normal") + ".")
        rows = [{"Model": MODEL[m], "F1": known[m]["macro_f1"],
                 "lo": known[m]["macro_f1_ci95_bootstrap"][0],
                 "hi": known[m]["macro_f1_ci95_bootstrap"][1],
                 "Accuracy": known[m]["accuracy"],
                 "F1 attack/normal": known[m]["attack_vs_normal"]["f1"],
                 "ms / 54 win.": res["score_ms_per_54_windows"].get(m)}
                for m in ms]
        df = pd.DataFrame(rows)
        left, right = st.columns([1.15, 1], gap="medium")
        with left:
            order = [MODEL[m] for m in ms]
            base = alt.Chart(df).encode(y=alt.Y("Model:N", sort=order, title=None,
                                                axis=alt.Axis(labelLimit=180)))
            bars = base.mark_bar(height=16, cornerRadiusEnd=3).encode(
                x=alt.X("F1:Q", title="Macro F1 (attack type)", scale=alt.Scale(domain=[0, 1])),
                color=alt.condition(alt.datum.Model == MODEL["rf"], alt.value("#3b4fd8"),
                                    alt.value("#9aa3b2")),
                tooltip=["Model", alt.Tooltip("F1:Q", format=".3f"),
                         alt.Tooltip("lo:Q", title="CI low", format=".3f"),
                         alt.Tooltip("hi:Q", title="CI high", format=".3f")])
            err = base.mark_rule(strokeWidth=2, color="#1d2433").encode(x="lo:Q", x2="hi:Q")
            _chart((bars + err).properties(height=210), use_container_width=True)
        with right:
            m = st.selectbox("Confusion matrix", ms, format_func=MODEL.get, key="cmp_cm")
            _chart(_confusion(known[m]["confusion_matrix"]), use_container_width=True)
        # tables full width: in half a column their last columns were cut off
        st.dataframe(df.drop(columns=["lo", "hi"]).rename(columns={"F1": "Macro F1"}),
                     hide_index=True, use_container_width=True,
                     column_config={
                         **{c: st.column_config.NumberColumn(format="%.3f")
                            for c in ("Macro F1", "Accuracy", "F1 attack/normal")},
                         "ms / 54 win.": st.column_config.NumberColumn(
                             format="%.1f", help="Scoring time in milliseconds for 54 "
                                                 "windows (one window per drone)")})
        section("Unseen attack type", "Each model trained without one attack type, then tested on it: can it still tell attack from normal? F1 attack vs normal.")
        un = res["unseen_attack_type"]
        st.dataframe(pd.DataFrame([{"Held out": SESSION_LABEL.get(t, _attack(t)),
                                    **{MODEL_SHORT[m]: v[m]["f1"] for m in ms if m in v}}
                                   for t, v in un.items()]),
                     hide_index=True, use_container_width=True,
                     column_config={MODEL_SHORT[m]: st.column_config.NumberColumn(
                         format="%.2f", help=MODEL[m]) for m in ms})
        section("Unsupervised detectors", "Detectors trained on clean flights only, with no attack labels: Isolation Forest, One-Class SVM and graph centrality.")
        us = res["unsupervised"]
        st.dataframe(pd.DataFrame([{"Detector": UNSUP[k], "F1": v["f1"], "AUC": v["auc"],
                                    "Flags": v["flagged_rate"]} for k, v in us.items()
                                   if k in UNSUP]),
                     hide_index=True, use_container_width=True,
                     column_config={"F1": st.column_config.NumberColumn(format="%.2f"),
                                    "AUC": st.column_config.NumberColumn(format="%.2f"),
                                    "Flags": st.column_config.NumberColumn(
                                        "Share flagged", format="%.2f")})
        st.caption("The forest stays deployed: as accurate as the CNN (intervals overlap), "
                   "cheaper to train and explain, and it needs one window instead of four. "
                   "PageRank was fixed as the trust-state graph reading before this run; "
                   "eigenvector centrality separated better here and is reported, not "
                   "switched to.")

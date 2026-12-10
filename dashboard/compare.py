"""
dashboard/compare.py
====================
The live method comparison page, shared by app.py and app_simple.py.

While a flight streams: what each method says about each drone, and where the
methods agree (no labels exist yet). When a flight ends: every method scored
against that flight's labels (method_compare.py), building a leaderboard, a
confusion-matrix grid, F1 per attack type and the behaviour of attacked and
honest drones. Beside it, the offline window-level comparison of the models
(RF, SVM, 1D-CNN), labelled as such.
"""

from __future__ import annotations

import json
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

import method_compare as MC
from dashboard.common import _text_table, section
from dashboard.theme import _chart, esc

ROOT = Path(__file__).resolve().parent.parent
COLORS = ["#9aa3b2", "#3b4fd8", "#1d2a8f", "#6941c6", "#c11574", "#0e9384", "#e8452c"]

TIP_UNIT = ("Unit: one drone in one flight. A method counts a drone as flagged if it "
            "flagged it at least once. Positive = the labels name the drone as an "
            "attacker. The offline tables count 15 s windows instead.")
TIP_GATE = ("RF, Isolation Forest, One-Class SVM and Graph score only the drones no rule "
            "has caught, as the deployed cascade runs them. They are the ML stage of the "
            "cascade, not stand-alone detectors on every drone.")


def _fmt(v):
    return "—" if v is None else f"{v:.2f}"


def page(state, feed) -> None:
    flights = list(getattr(feed, "flight_scores", []) or []) if feed is not None else []
    cur = getattr(feed, "flight", None) if feed is not None else None
    _agreement(state, cur)
    if flights:
        _leaderboard(flights)
        _behaviour(state, flights)
    else:
        with st.container(border=True):
            section("Scored against the labels", TIP_UNIT)
            st.caption("No flight has ended yet. Each flight is scored when the next one "
                       "starts, or when the stream has been quiet for 20 s (the last "
                       "flight). Only then are its labels (labels/recorded.json) read.")
        _behaviour(state, [])
    _offline()


def _agreement(state, cur) -> None:
    t = state.methods
    seen = [n for n, d in state.drones.items() if d.n_target]
    rows = t.agreement(seen)
    with st.container(border=True):
        section(f"Method agreement{f' · flight {cur}' if cur else ''} (live, no labels)",
                "What each method says about each drone in the flight on screen, as the "
                "messages arrive. ⚑ = flagged at least once. Nothing here is checked "
                "against ground truth; the score comes when the flight ends. " + TIP_GATE,
                len(rows))
        counts = {m: sum(1 for d in seen if m in t.flagged(d)) for m in MC.METHODS}
        st.markdown('<div class="uv-tiles">' + "".join(
            f'<div><span>{esc(m)}</span><strong>{counts[m]}</strong></div>'
            for m in MC.METHODS) + '</div>', unsafe_allow_html=True)
        st.caption(f"Drones flagged by each method in this flight, of {len(seen)} seen.")
        if rows:
            all_agree = sum(1 for r in rows if r["Methods flagging"] >= 3)
            st.caption(f"{len(rows)} drones flagged by at least one method; "
                       f"{all_agree} by three or more.")
            _text_table(pd.DataFrame(rows[:25]), [], wrap="", max_height=360)
        else:
            st.caption("No method has flagged a drone in this flight yet.")


def _leaderboard(flights: list[dict]) -> None:
    lb = MC.leaderboard(flights)
    with st.container(border=True):
        section("Leaderboard: every method on the flights played so far", TIP_UNIT + " "
                + TIP_GATE, len(flights))
        st.caption("Flights scored: " + ", ".join(
            f"{f['flight']} ({f['attack_type']})" for f in flights) + ".")
        df = pd.DataFrame(lb).sort_values("F1", ascending=False, na_position="last")
        show = df.copy()
        for c in ("Accuracy", "Precision", "Recall", "F1"):
            show[c] = show[c].map(_fmt)
        _text_table(show, [], wrap="")
        if True:
            st.markdown('<div class="uv-label">Confusion matrix per method (drones)</div>',
                        unsafe_allow_html=True)
            cm = []
            for r in lb:
                for true, pred, k in (("Attacked", "Flagged", "TP"), ("Attacked", "Not flagged", "FN"),
                                      ("Honest", "Flagged", "FP"), ("Honest", "Not flagged", "TN")):
                    cm.append({"Method": MC.SHORT[r["Method"]], "True": true,
                               "Predicted": pred, "n": r[k],
                               "good": k in ("TP", "TN")})
            cdf = pd.DataFrame(cm)
            base = alt.Chart(cdf).encode(
                x=alt.X("Predicted:N", title=None, sort=["Flagged", "Not flagged"],
                        axis=alt.Axis(labelAngle=0, labelFontSize=10)),
                y=alt.Y("True:N", title=None, sort=["Attacked", "Honest"]))
            heat = base.mark_rect(stroke="#fff", strokeWidth=2, cornerRadius=3).encode(
                color=alt.condition("datum.good", alt.value("#dfe5fb"), alt.value("#fbe3e0")),
                tooltip=["Method", "True", "Predicted", "n"])
            txt = base.mark_text(fontSize=12, fontWeight=600, color="#18204a").encode(text="n:Q")
            _chart((heat + txt).properties(width=118, height=78).facet(
                facet=alt.Facet("Method:N", sort=[MC.SHORT[m] for m in MC.METHODS],
                                title=None, header=alt.Header(labelFontWeight=600)),
                columns=7, spacing=14), use_container_width=False)
        if True:
            st.markdown('<div class="uv-label">F1 per attack type</div>',
                        unsafe_allow_html=True)
            pa = pd.DataFrame(MC.per_attack(flights)).dropna(subset=["F1"])
            if len(pa):
                _chart(alt.Chart(pa).mark_bar(height=7, cornerRadiusEnd=2).encode(
                    y=alt.Y("Attack:N", title=None, axis=alt.Axis(labelLimit=160)),
                    yOffset=alt.YOffset("Method:N", sort=MC.METHODS),
                    x=alt.X("F1:Q", scale=alt.Scale(domain=[0, 1])),
                    color=alt.Color("Method:N", sort=MC.METHODS, title=None,
                                    scale=alt.Scale(domain=MC.METHODS, range=COLORS),
                                    legend=alt.Legend(orient="bottom", columns=4)),
                    tooltip=["Attack", "Method", alt.Tooltip("F1:Q", format=".2f"),
                             alt.Tooltip("Recall:Q", format=".2f"),
                             alt.Tooltip("Precision:Q", format=".2f"), "Flights"],
                ).properties(height=60 * pa["Attack"].nunique() + 40),
                    use_container_width=True)
        with st.expander("Per flight: each method's result and first-alert delay"):
            rows = []
            for f in flights:
                for m in MC.METHODS:
                    r = f["methods"][m]
                    rows.append({"Flight": f["flight"], "Attack": f["attack_type"],
                                 "Method": m, "TP": r["tp"], "FP": r["fp"], "FN": r["fn"],
                                 "TN": r["tn"], "F1": _fmt(r["f1"]),
                                 "First alert after onset (s)": r["first_delay_s"]})
            _text_table(pd.DataFrame(rows), [], wrap="", max_height=420)


def _behaviour(state, flights: list[dict]) -> None:
    with st.container(border=True):
        section("Behaviour over time: trust and P(attack)",
                "Means per 15 s. Trust score: the trust model's score in every answered "
                "exchange (Fečák's digital twin). RF P(attack): the Random Forest's "
                "probability, only for drones the rules passed on. Live: drones the trust "
                "states made Malicious or Monitor against the rest (no labels). After a "
                "flight ends: attacked against honest drones, from the labels. Sybil ghost "
                "identities never answer, so they have no trust readings.")
        opts = ["Flight on screen (live)"] + [f"Flight {f['flight']} ({f['attack_type']})"
                                              for f in flights]
        c1, c2 = st.columns([2, 1])
        pick = c1.selectbox("Flight", opts, key="cmp_behaviour")
        metric = c2.radio("Measure", ["Trust score", "RF P(attack)"], horizontal=True,
                          key="cmp_metric")
        if pick == opts[0]:
            sus = {d for d, a in state.trust_states.items()
                   if a.get("state") in ("MALICIOUS", "MONITOR")}
            dom = ["Flagged by trust states", "Trusted"]
            rows = MC.behaviour(state.methods, lambda d: dom[0] if d in sus else dom[1])
        else:
            rows = flights[opts.index(pick) - 1]["behaviour"]
            dom = ["Attacked", "Honest"]
        df = pd.DataFrame([r for r in rows if r["metric"] == metric])
        if not len(df):
            st.caption("No readings yet for this measure.")
            return
        onset = None if pick == opts[0] else flights[opts.index(pick) - 1].get("onset_s")
        line = alt.Chart(df).mark_line(point=alt.OverlayMarkDef(size=28), strokeWidth=2.2).encode(
            x=alt.X("t:Q", title="Flight time (s)"),
            y=alt.Y("value:Q", title=f"Mean {metric}", scale=alt.Scale(domain=[0, 1])),
            color=alt.Color("group:N", title=None,
                            scale=alt.Scale(domain=dom, range=["#e8452c", "#3b4fd8"]),
                            legend=alt.Legend(orient="top")),
            tooltip=["group", "t", alt.Tooltip("value:Q", format=".2f")])
        if onset is not None:
            rule = alt.Chart(pd.DataFrame([{"t": onset, "lab": "attack onset"}])).mark_rule(
                strokeDash=[5, 4], color="#525c7a").encode(x="t:Q", tooltip=["lab"])
            line = line + rule
        _chart(line.properties(height=240), use_container_width=True)


def _offline() -> None:
    p = ROOT / "results_model_comparison.json"
    if not p.exists():
        return
    res = json.loads(p.read_text())
    names = {"rf": "Random Forest (deployed)", "cnn": "1D-CNN, 4 windows",
             "rf_seq": "RF, 4 windows", "svm_seq": "SVM, 4 windows", "svm": "SVM (RBF)"}
    k = res.get("known_attack_types", {})
    rows = [{"Model": names[m], "Accuracy": _fmt(k[m]["accuracy"]),
             "Macro F1 (attack type)": _fmt(k[m]["macro_f1"]),
             "F1 attack vs normal": _fmt(k[m]["attack_vs_normal"]["f1"])}
            for m in names if m in k]
    with st.container(border=True):
        section("Offline model comparison (windows, cross-validated)",
                "RF, SVM and 1D-CNN on identical blocked cross-validation folds of the "
                "recorded flights (tools/compare_models.py). Counted per 15 s window, not "
                "per drone, so not directly comparable with the live leaderboard above. "
                "SVM and 1D-CNN do not run in the live pipeline.")
        _text_table(pd.DataFrame(rows), [], wrap="")

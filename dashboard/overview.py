"""
dashboard/overview.py
=====================
The Overview tab: alerts, the selected drone and the swarm.

Split out of app.py; the code is unchanged.
"""

from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from feed import LiveState
from dashboard.theme import INFO, SERIES_COLOR, STATUS, _chart, esc, info
from dashboard.common import mlfirst_mode, _actions, _alerts_df, _attack, _caught, _evidence, _status_chip, _table, _truth, section

ss = st.session_state

# =====================================================================
# Overview
# =====================================================================
def _drone_panel(state: LiveState) -> None:
    names = [r["drone"] for r in state.swarm_table()]
    if not names:
        st.caption("No drones yet.")
        return
    first_alerts = sorted((i for i in state.incidents.values()
                           if i.severity == "alert"), key=lambda i: i.alert_t)
    prev = ss.get("drone_pick") or (first_alerts[0].drone if first_alerts else None)
    pick = st.selectbox("Selected drone", names,
                        index=names.index(prev) if prev in names else 0,
                        help="Alerted drones are listed first.")
    ss.drone_pick = pick
    d = state.drones[pick]
    inc = state.incidents.get(pick)
    alerted = inc is not None and inc.severity == "alert"
    truth = _truth(state, pick) if inc else None
    chips = _status_chip(d.band)
    if truth:
        chips += (' <span class="uv-chip c-ok">✓ Real attacker</span>'
                  if truth.startswith("✓") else
                  ' <span class="uv-chip c-warn">✗ Honest drone</span>')
    dq_mean = (sum(d.dq) / len(d.dq)) if d.dq else None
    first = (f"t = {inc.alert_t} s" + (f" ({inc.alert_delay_s} s after start)"
                                        if inc.alert_delay_s is not None else "")
             if inc else "—")
    st.markdown(
        f'<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">{chips}'
        f'</div><div class="uv-kv">'
        f'<div><span>Attack type</span><strong>{esc(_attack(inc.attack_type) if alerted else "—")}</strong></div>'
        f'<div><span>Caught by</span><strong>{esc(_caught(inc.caught_by) if inc else "—")}</strong></div>'
        f'<div><span>First alert</span><strong>{esc(first)}</strong></div>'
        f'<div><span>DQ score</span><strong>{esc(f"{dq_mean:.2f}" if dq_mean is not None else "—")}'
        f' · {d.dq_flagged} flagged</strong></div></div>', unsafe_allow_html=True)

    st.markdown(f'<div class="uv-label">Trust over time{info(INFO["trust"])}</div>',
                unsafe_allow_html=True)
    if d.trust:
        df = pd.DataFrame({"t": list(d.times), "Trust": list(d.trust)})
        if d.dq and len(d.dq) == len(d.trust):
            df["DQ score"] = list(d.dq)
        long = df.melt("t", var_name="series", value_name="value")
        if d.ml_hist:
            mlh = pd.DataFrame(list(d.ml_hist), columns=["t", "value"])
            mlh["series"] = "ML score"
            long = pd.concat([long, mlh], ignore_index=True)
        lines = alt.Chart(long).mark_line(strokeWidth=1.8, interpolate="step-after").encode(
            x=alt.X("t:Q", title="Session time (s)"),
            y=alt.Y("value:Q", title=None, scale=alt.Scale(domain=[0, 1.05])),
            color=alt.Color("series:N", legend=None,
                            scale=alt.Scale(domain=list(SERIES_COLOR),
                                            range=list(SERIES_COLOR.values()))),
            tooltip=[alt.Tooltip("t:Q", title="t (s)"), alt.Tooltip("series:N"),
                     alt.Tooltip("value:Q", format=".2f")])
        layers = [lines]
        marks = []
        if state.onset is not None:
            marks.append({"t": state.onset, "label": "Attack start", "c": "#b42318"})
        if alerted:
            marks.append({"t": inc.alert_t, "label": "Alert", "c": "#3b4fd8"})
        if marks:
            layers.append(alt.Chart(pd.DataFrame(marks)).mark_rule(
                strokeDash=[4, 3], strokeWidth=1.4).encode(
                x="t:Q", color=alt.Color("c:N", scale=None),
                tooltip=["label:N", alt.Tooltip("t:Q", title="t (s)")]))
        _chart(alt.layer(*layers).properties(height=170),
                        use_container_width=True)
        st.markdown(
            '<div class="uv-legend"><span><i style="background:#3b4fd8"></i>Trust</span>'
            '<span><i style="background:#6941c6"></i>ML score</span>'
            '<span><i style="background:#9aa3b2"></i>DQ score</span>'
            '<span style="color:#b42318"><i class="dash"></i>Attack start</span>'
            '<span style="color:#3b4fd8"><i class="dash"></i>Alert</span></div>',
            unsafe_allow_html=True)
    else:
        st.caption("No answered exchanges for this drone yet: it has no trust score.")

    if inc:
        st.markdown('<div class="uv-label">Evidence</div>', unsafe_allow_html=True)
        _evidence(inc)
        _actions(state, inc, "ov")


def _tab_overview(state: LiveState, s: dict, live: bool) -> None:
    left, right = st.columns([1.75, 1], gap="medium")
    with left:
        with st.container(border=True):
            section("Alerts", INFO["alerts"], len(s["alerts"]),
                    ('<span class="uv-chip c-ml">ML</span> decides; '
                     '<span class="uv-chip c-rule">Rule</span> label names the type'
                     if mlfirst_mode() else
                     '<span class="uv-chip c-rule">Rule</span> fast, explainable '
                     '<span class="uv-chip c-ml">ML</span> catches what rules miss'))
            alerts = sorted(s["alerts"], key=lambda i: (i.alert_t, i.drone))
            if alerts:
                _table(_alerts_df(state, alerts), ["Ground truth", "Status"],
                       height=min(38 + 35 * len(alerts), 330))
            else:
                st.caption("No drone flagged yet." if live
                           else "No drone flagged in this session.")
        with st.container(border=True):
            rows = state.swarm_table()
            n_watch = len(s["watch"])
            section("Swarm", INFO["swarm"], f"{len(rows)} drones",
                    f'<span class="uv-chip c-info">◉ {n_watch} on anomaly watch</span>'
                    if n_watch and not mlfirst_mode() else "")
            if rows:
                df = pd.DataFrame(rows)
                short = {"Man-in-the-middle": "MITM", "Data manipulation": "Data manip."}
                df["Detected as"] = [
                    f"{short.get(a, a)} · {_caught(c)}" if a else
                    ("Unusual traffic (ML)" if c else "—")
                    for a, c in zip(df["attack_type"], df["caught_by"])]
                df["Status"] = [STATUS[b][0] for b in df["band"]]
                out = pd.DataFrame({
                    "Drone": df["drone"], "Status": df["Status"],
                    "Detected as": df["Detected as"], "Trust": df["trust"],
                    "ML score": df["p_compromised"], "DQ score": df["mean_dq"]})
                _table(out, ["Status"], height=360, full_width=False, config={
                    "Detected as": st.column_config.TextColumn(
                        "Detected as", width="medium",
                        help="Attack type named, and the layer that caught it."),
                    "Trust": st.column_config.ProgressColumn(
                        "Trust", min_value=0.0, max_value=1.0, format="%.2f",
                        help="Trust score of the drone's last answered exchange."),
                    "ML score": st.column_config.ProgressColumn(
                        "ML score", min_value=0.0, max_value=1.0, format="%.2f",
                        help=("P(attack) of the deciding model, latest 15 s window."
                              if mlfirst_mode() else
                              "Random Forest P(compromised), latest window. Stops "
                              "updating once a rule has caught the drone.")),
                    "DQ score": st.column_config.NumberColumn(
                        "DQ score", format="%.2f",
                        help="Mean data quality score of the drone's records."),
                })
    with right:
        with st.container(border=True):
            section("Drone", INFO["drone"])
            _drone_panel(state)

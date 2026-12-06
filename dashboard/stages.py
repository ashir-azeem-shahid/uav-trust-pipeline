"""
dashboard/stages.py
===================
Tabs 1 to 5: Ingest, Data quality, Rules, ML, Response.

Split out of app.py; the code is unchanged.
"""

from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

import config as C
from feed import DQ_DIMENSIONS, LiveState
from dashboard.theme import DIM_HELP, INFO, RULES, _chart, esc, icon, info
from dashboard.common import _actions, _attack, _caught, _status_word, _table, _tiles, _truth, section

ss = st.session_state

# =====================================================================
# 1 Ingest
# =====================================================================

def _tab_ingest(state: LiveState, live: bool) -> None:
    with st.container(border=True):
        section("Stream", INFO["ingest"])
        n_drones = sum(1 for d in state.drones.values() if d.n_target)
        _tiles([("Messages", f"{state.messages:,}"), ("Drones", f"{n_drones}"),
                ("Session clock", f"t = {state.clock} s"),
                ("Read rate", f"{state.rate() or 0:,.0f} msg/s" if live else "—"),
                ("Peak read rate", f"{state.peak_rate:,.0f} msg/s" if live else "—"),
                ("Kafka partitions", f"{len(state.partitions)} of {C.N_PARTITIONS}"
                 if live else f"{C.N_PARTITIONS} configured")])
        st.caption("Each exchange arrives twice, once keyed by each drone it concerns, "
                   "so all evidence about a drone lands on one partition and is "
                   "processed in order. The read rate is the replay speed, not the "
                   "pipeline's capacity (see the scalability experiments).")
    with st.container(border=True):
        section("Messages per Kafka partition",
                "How the stream spreads across the topic's partitions. Even bars "
                "mean the load is shared evenly between consumers.")
        if live and state.partitions:
            parts = pd.DataFrame(sorted(state.partitions.items()),
                                 columns=["partition", "messages"])
            parts["partition"] = parts["partition"].astype(str)
            _chart(alt.Chart(parts).mark_bar(color="#2457c5").encode(
                x=alt.X("partition:N", title="Partition", axis=alt.Axis(labelAngle=0)),
                y=alt.Y("messages:Q", title="Messages"),
                tooltip=["partition", alt.Tooltip("messages:Q", format=",")],
            ).properties(height=220), use_container_width=True)
        else:
            st.caption("Shown in live mode. A recorded session is replayed straight "
                       "through the pipeline code, without Kafka.")


# =====================================================================
# 2 Data quality
# =====================================================================
def _tab_dq(state: LiveState) -> None:
    dqs = state.dq_summary()
    with st.container(border=True):
        section("Data quality checks", INFO["dq"])
        _tiles([("Records checked", f"{dqs['checked']:,}"),
                ("Flagged", f"{dqs['flagged']:,} ({dqs['flagged_pct']:.1f}%)"),
                ("Quarantined", f"{dqs['quarantined']:,}")])
        left, right = st.columns([1, 1.25], gap="medium")
        with left:
            dims = pd.DataFrame(dqs["dimensions"])
            dims["what"] = dims["dimension"].map(DIM_HELP)
            _chart(alt.Chart(dims).mark_bar(color="#556070",
                                                     cornerRadiusEnd=3).encode(
                y=alt.Y("dimension:N", sort=DQ_DIMENSIONS, title=None),
                x=alt.X("records_failing:Q", title="Records failing"),
                tooltip=[alt.Tooltip("dimension:N", title="Check"),
                         alt.Tooltip("records_failing:Q", title="Failing", format=","),
                         alt.Tooltip("what:N", title="What it checks")],
            ).properties(height=210), use_container_width=True)
            st.caption("Hover a bar for what the check does. Thresholds were fitted "
                       "on the clean baseline.")
        with right:
            dqt = [r for r in state.dq_table() if r["flagged"]][:10]
            if dqt:
                st.dataframe(pd.DataFrame(dqt)[["drone", "mean_dq", "flagged",
                                                "quarantined", "main_issue"]],
                             hide_index=True, use_container_width=True, height=250,
                             column_config={
                                 "drone": "Drone",
                                 "mean_dq": st.column_config.ProgressColumn(
                                     "Mean DQ", min_value=0.0, max_value=1.0,
                                     format="%.3f"),
                                 "flagged": "Flagged", "quarantined": "Quarantined",
                                 "main_issue": "Most common issue"})
            else:
                st.caption("No drone has a flagged record.")
    with st.container(border=True):
        section("Recent issues", "The latest records that failed a check, with the "
                "exact check that failed.")
        issues = list(state.recent_dq_issues)[-10:][::-1]
        if issues:
            df = pd.DataFrame(issues)[["t", "drone", "dimension", "quarantined", "rule"]]
            df["quarantined"] = df["quarantined"].map({True: "⊘ Quarantined",
                                                       False: "⚑ Flagged"})
            df.columns = ["t (s)", "Drone", "Check", "Outcome", "Detail"]
            st.dataframe(df, hide_index=True, use_container_width=True,
                         column_config={"Detail": st.column_config.TextColumn(
                             "Detail", width="large")})
        else:
            st.caption("No data quality issues so far. Run a session with a benign "
                       "fault to see this stage work.")
    bands = [(d.drone, d.dq_band, d.dq_pct) for d in state.drones.values() if d.dq_band]
    if bands or state.feed_findings:
        with st.container(border=True):
            section("Data quality score and feed checks",
                    "Score = passing checks / active checks x 100 for each drone's "
                    "latest 15 s window: Passing 90-100, Warning 76-89, Failing 0-75 "
                    "(the scoring of industry data quality tools). Feed checks "
                    "(freshness, volume, schema drift) watch the input as a whole; "
                    "they run with detect.py --contract.")
            if bands:
                from collections import Counter as _C
                cnt = _C(b for _d, b, _p in bands)
                _tiles([(b, str(cnt.get(b, 0))) for b in ("Passing", "Warning", "Failing")])
                low = sorted((p, d, b) for d, b, p in bands if b != "Passing")[:10]
                if low:
                    st.dataframe(pd.DataFrame([{"Drone": d, "Score": p, "Band": b}
                                               for p, d, b in low]),
                                 hide_index=True, use_container_width=True)
            if state.feed_findings:
                st.dataframe(pd.DataFrame([{"t (s)": f["t_session"],
                                            "Check": f["verdict"], "Level": f["severity"],
                                            "Detail": f["reason"]}
                                           for f in state.feed_findings[-10:][::-1]]),
                             hide_index=True, use_container_width=True)


# =====================================================================
# 3 Rules
# =====================================================================
def _tab_rules(state: LiveState, s: dict) -> None:
    hits = {}
    for i in s["rule"]:
        v = next(v for v in i.signals if v.track == "A")
        hits.setdefault(v.attack_type, []).append((i, v))
    cards = []
    for key, name, desc in RULES:
        h = hits.get(key, [])
        drones = ", ".join(i.drone for i, _ in h[:3]) + (f" +{len(h) - 3}"
                                                         if len(h) > 3 else "")
        delays = [v.detection_delay_s for _, v in h if v.detection_delay_s is not None]
        cards.append(
            f'<div class="uv-rc{" hit" if h else ""}"><div class="t"><span class="uv-ic">'
            f'{icon("rules")}</span>{esc(name)}</div><p>{esc(desc)}</p>'
            f'<div class="s"><span>Fired on</span><b>{esc(drones) if h else "none"}</b></div>'
            f'<div class="s"><span>Delay after attack start</span>'
            f'<b>{f"{min(delays)} s" if delays else "—"}</b></div></div>')
    st.markdown(f'<div class="uv-ch"><h3>Four rules, one per attack type</h3>'
                f'{info(INFO["rules"])}</div><div class="uv-rules">{"".join(cards)}</div>',
                unsafe_allow_html=True)
    st.write("")
    with st.container(border=True):
        section("Rule alerts", "Every drone a rule caught, with the rule's own "
                "explanation.", len(s["rule"]))
        if s["rule"]:
            rows = []
            for i in sorted(s["rule"], key=lambda i: i.alert_t):
                v = next(v for v in i.signals if v.track == "A")
                row = {"Drone": i.drone, "Rule": _attack(v.attack_type),
                       "At (s)": v.t_session, "Delay (s)": v.detection_delay_s}
                if state.has_ground_truth:
                    row["Ground truth"] = _truth(state, i.drone)
                row["Why"] = v.reason.split(":", 1)[-1].strip()
                rows.append(row)
            _table(pd.DataFrame(rows), ["Ground truth"], config={
                "Why": st.column_config.TextColumn("Why", width="large")})
        else:
            st.caption("No rule has fired.")


# =====================================================================
# 4 ML
# =====================================================================
def _tab_ml(state: LiveState, s: dict) -> None:
    with st.container(border=True):
        section("What the rules passed on", INFO["ml"])
        if not state.ml_windows:
            st.caption("The ML stage is off for this run. Turn on “ML” in the "
                       "top bar and run the session again.")
            return
        gated = "—" if state.ml_gated is None else f"{state.ml_gated:,}"
        boxes = [
            ("", "Skipped: drone already caught by a rule", gated),
            ("", "Windows scored by the models", f"{state.ml_windows:,}"),
            ("ml", f"Classifier alerts ({len(s['ml_only'])} not caught by rules)",
             f"{len(s['ml_any'])} drone{'s' if len(s['ml_any']) != 1 else ''}"),
            ("", "Anomaly watch (informational)",
             f"{len(s['watch'])} drone{'s' if len(s['watch']) != 1 else ''}"),
        ]
        st.markdown('<div class="uv-funnel">' + '<span class="uv-arrow">→</span>'.join(
            f'<div class="uv-fbox {c}"><span>{esc(a)}</span><strong>{esc(b)}</strong>'
            f'</div>' for c, a, b in boxes) + '</div>', unsafe_allow_html=True)
    with st.container(border=True):
        section("Classifier alerts", "Drones whose 15 s window the Random Forest "
                "scored at P(compromised) >= 0.5, with the attack type it found most "
                "likely. These always wait for an operator.", len(s["ml_any"]))
        if s["ml_any"]:
            rows = []
            for i in sorted(s["ml_any"], key=lambda i: i.alert_t):
                v = next(v for v in i.signals if v.track == "B-RF")
                row = {"Drone": i.drone, "Most likely": _attack(v.attack_type),
                       "P(compromised)": v.p_compromised, "At (s)": v.t_session,
                       "Delay (s)": v.detection_delay_s,
                       "Also caught by a rule": "Yes" if i in s["rule"] else "No"}
                if state.has_ground_truth:
                    row["Ground truth"] = _truth(state, i.drone)
                rows.append(row)
            _table(pd.DataFrame(rows), ["Ground truth"], config={
                "P(compromised)": st.column_config.NumberColumn(format="%.2f")})
        else:
            st.caption("The classifier has not raised an alert.")
    with st.container(border=True):
        section("Anomaly watch list", "Drones only the Isolation Forest found "
                "unusual for consecutive windows. Often a side effect of an attack "
                "nearby rather than proof, so nothing is done automatically.",
                len(s["watch"]))
        if s["watch"]:
            rows = [{"Drone": i.drone, "From (s)": i.first_t,
                     **({"Ground truth": _truth(state, i.drone)}
                        if state.has_ground_truth else {}),
                     "Why": i.signals[0].reason.split(":", 1)[-1].strip()}
                    for i in sorted(s["watch"], key=lambda i: i.first_t)]
            _table(pd.DataFrame(rows), ["Ground truth"], config={
                "Why": st.column_config.TextColumn("Why", width="large")})
        else:
            st.caption("No drone on the watch list.")


# =====================================================================
# 5 Response
# =====================================================================
def _tab_response(state: LiveState, s: dict, live: bool) -> None:
    with st.container(border=True):
        section("Response policy", INFO["response"])
        if state.trust_states:
            st.markdown(
                '<div class="uv-funnel">'
                '<div class="uv-fbox"><span><span class="uv-chip c-crit">Malicious</span>'
                '</span><strong style="font-size:15px">Rule alert, or the evidence '
                'crossed the limit: isolated 15 s later unless overruled</strong></div>'
                '<div class="uv-fbox"><span><span class="uv-chip c-info">Monitor</span>'
                '</span><strong style="font-size:15px">Evidence leans to an attack; '
                'decided automatically within 8 windows</strong></div>'
                '<div class="uv-fbox"><span><span class="uv-chip c-ok">Trustworthy'
                '</span></span><strong style="font-size:15px">No evidence, or the '
                'evidence cleared it</strong></div></div>', unsafe_allow_html=True)
        else:
            st.markdown(
                '<div class="uv-funnel">'
                '<div class="uv-fbox"><span><span class="uv-chip c-rule">Rule</span> alert'
                '</span><strong style="font-size:15px">Isolate after a 10 s countdown'
                '</strong></div>'
                '<div class="uv-fbox"><span><span class="uv-chip c-ml">ML</span> alert'
                '</span><strong style="font-size:15px">Wait for an operator</strong></div>'
                '<div class="uv-fbox"><span><span class="uv-chip c-info">Anomaly</span> '
                'watch</span><strong style="font-size:15px">No action, shown only'
                '</strong></div></div>', unsafe_allow_html=True)
        if not live:
            st.caption("Automatic isolation runs in live mode (respond.py). In a "
                       "recorded session you can still isolate or dismiss by hand.")
    if state.trust_states:
        with st.container(border=True):
            section("Trust states", "Every drone that is not plainly trustworthy, with "
                    "the evidence behind its state. The evidence is a log-likelihood "
                    "ratio: it grows with each window in which detectors agree, and the "
                    "drone becomes Malicious when it reaches the limit (trust_state.py).",
                    len(state.trust_states))
            rows = []
            for drone, a in sorted(state.trust_states.items()):
                ev = a.get("evidence") or {}
                if a["state"] == "TRUSTWORTHY" and a["action"] in ("CLEARED",):
                    continue
                last = (ev.get("recent") or [{}])[-1]
                up = ev.get("upper") or 1
                rows.append({
                    "Drone": drone,
                    "State": {"MALICIOUS": "⛔ Malicious", "MONITOR": "◉ Monitor",
                              "TRUSTWORTHY": "✓ Trustworthy"}[a["state"]],
                    "Evidence": max(0.0, min(1.0, (ev.get("llr") or 0) / up)),
                    "Windows": ev.get("windows"),
                    "Detectors (last window)": ", ".join(
                        n for n, k in (("IF", "anomalous"), ("OC-SVM", "ocsvm_anomalous"),
                                       ("PageRank", "graph_flag"), ("RF", "compromised"))
                        if last.get(k)) or "—",
                    "Attack type": _attack(a.get("attack_type"))
                    if a.get("attack_type") != "unknown anomaly" else "Unknown anomaly",
                    "Named by": {"rule": "Rule", "ml": "ML (unconfirmed)"}.get(
                        a.get("type_source"), "—"),
                    "Last action": a["action"].replace("_", " ").title()})
            if rows:
                st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True,
                             column_config={"Evidence": st.column_config.ProgressColumn(
                                 "Evidence to limit", min_value=0.0, max_value=1.0,
                                 format="%.2f")})
            else:
                st.caption("Every drone is trustworthy.")
    with st.container(border=True):
        section("Action queue", "Every alert and what has been done about it.",
                len(s["alerts"]))
        alerts = sorted(s["alerts"], key=lambda i: (i.alert_t, i.drone))
        if not alerts:
            st.caption("Nothing to act on.")
            return
        rows = []
        for i in alerts:
            rows.append({"Drone": i.drone, "Attack type": _attack(i.attack_type),
                         "Caught by": _caught(i.caught_by), "Status": _status_word(i),
                         "Decided by": {"auto": "Automatic", "operator": "Operator"}
                         .get(i.action_by or i.decided_by, "—"),
                         "Alert to action (s)": i.seconds_to_action})
        _table(pd.DataFrame(rows), ["Status"])
        names = [i.drone for i in alerts]
        prev = ss.get("resp_pick")
        c1, c2 = st.columns([1.6, 1], vertical_alignment="bottom")
        with c1:
            pick = st.selectbox("Act on", names,
                                index=names.index(prev) if prev in names else 0)
            ss.resp_pick = pick
        with c2:
            _actions(state, state.incidents[pick], "rs")

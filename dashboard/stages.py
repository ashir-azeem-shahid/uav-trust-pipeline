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
from dashboard.common import (_actions, _attack, _caught, _status_word, _table, _text_table,
                              _tiles, _truth, all_lanes, mlfirst_mode, model_name, models_text, section)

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
                   "processed in order. The read rate follows the sender's playback speed "
                   "(produce.py --speed), not the pipeline's capacity (see the "
                   "scalability experiments).")
    with st.container(border=True):
        section("Messages per Kafka partition",
                "How the stream spreads across the topic's partitions. Even bars "
                "mean the load is shared evenly between consumers.")
        if live and state.partitions:
            parts = pd.DataFrame(sorted(state.partitions.items()),
                                 columns=["partition", "messages"])
            parts["partition"] = parts["partition"].astype(str)
            _chart(alt.Chart(parts).mark_bar(color="#3b4fd8").encode(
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
                             hide_index=True, use_container_width=False, height=250,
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
    with st.expander("Cross-check after the flight: our data contract against Soda Core"):
        _dq_crosscheck()


# =====================================================================
# 3 Rules
# =====================================================================
def _tab_rules_mlfirst(state: LiveState) -> None:
    """ML-first: the four rules only name the attack type. Which drone each
    rule labelled, when, why, and what the ML decision did with it."""
    labs = state.rule_labels
    hits: dict = {}
    for drone, x in labs.items():
        hits.setdefault(x["attack_type"], []).append((drone, x))
    cards = []
    for key, name, desc in RULES:
        h = sorted(hits.get(key, []), key=lambda dx: dx[1].get("t_session") or 0)
        drones = ", ".join(d for d, _ in h[:3]) + (f" +{len(h) - 3}" if len(h) > 3 else "")
        first = h[0][1].get("t_session") if h else None
        cards.append(
            f'<div class="uv-rc{" hit" if h else ""}"><div class="t"><span class="uv-ic">'
            f'{icon("rules")}</span>{esc(name)}</div><p>{esc(desc)}</p>'
            f'<div class="s"><span>Labelled</span><b>{esc(drones) if h else "none"}</b></div>'
            f'<div class="s"><span>First label at</span>'
            f'<b>{f"t {first} s" if first is not None else "—"}</b></div></div>')
    st.markdown(f'<div class="uv-ch"><h3>Four rules, one per attack type: labels only</h3>'
                f'{info(INFO["rules_mlfirst"])}</div><div class="uv-rules">{"".join(cards)}</div>',
                unsafe_allow_html=True)
    st.write("")
    with st.container(border=True):
        section("Type labels", "Every drone a rule labelled, the rule's own explanation, and "
                "the decision the ML evidence test reached for it. A label alone never "
                "isolates a drone.", len(labs))
        if labs:
            rows = []
            for drone, x in sorted(labs.items(), key=lambda kv: kv[1].get("t_session") or 0):
                ts = state.trust_states.get(drone) or {}
                row = {"Drone": drone, "Label": _attack(x["attack_type"]),
                       "At (s)": x.get("t_session"),
                       "ML decision": {"MALICIOUS": "Malicious", "MONITOR": "Monitor"}.get(
                           ts.get("state"), "Trustworthy (no action)"),
                       "Why": str(x.get("reason", "")).split(":", 1)[-1].strip()}
                if state.has_ground_truth:
                    row["Ground truth"] = _truth(state, drone)
                rows.append(row)
            _text_table(pd.DataFrame(rows), ["Ground truth"])
        else:
            st.caption("No rule has labelled a drone.")


def _tab_rules(state: LiveState, s: dict) -> None:
    if mlfirst_mode():
        _tab_rules_mlfirst(state)
        return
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
            _text_table(pd.DataFrame(rows), ["Ground truth"])
        else:
            st.caption("No rule has fired.")


# =====================================================================
# 4 ML
# =====================================================================
def _tab_ml_mlfirst(state: LiveState) -> None:
    """ML-first: every drone is scored; the readings feed the trust test."""
    lat = state.ml_latest
    hot = {d: r for d, r in lat.items() if (r.get("p_attack") or 0) >= 0.5}
    with st.container(border=True):
        section(f"ML step: {model_name()}", INFO["ml_mlfirst"])
        if not state.ml_windows:
            st.caption("No ML reading yet: the first windows close 20 s into the flight.")
            return
        boxes = [("", "Windows scored (every drone" + (", every model)" if all_lanes() else ")"),
                  f"{state.ml_windows:,}"),
                 ("", "Drones scored", f"{len(lat):,}"),
                 ("ml", "Latest window P(attack) >= 0.5",
                  f"{len(hot)} drone{'s' if len(hot) != 1 else ''}"),
                 ("", "Any window P(attack) >= 0.5 this flight",
                  f"{sum(1 for v in getattr(state, 'ml_peak', {}).values() if v >= 0.5)}"
                  " drones"),
                 ("", "Decided Malicious by the trust test",
                  f"{sum(1 for t in state.trust_states.values() if t.get('state') == 'MALICIOUS')}")]
        st.markdown('<div class="uv-funnel">' + '<span class="uv-arrow">→</span>'.join(
            f'<div class="uv-fbox {c}"><span>{esc(a)}</span><strong>{esc(b)}</strong>'
            f'</div>' for c, a, b in boxes) + '</div>', unsafe_allow_html=True)
    with st.container(border=True):
        section("Drones the models lean to attack" if all_lanes() else
                "Drones the model leans to attack", "Latest 15 s window per drone with "
                "P(attack) >= 0.5" + (" in at least one model (the highest is shown, with every "
                "model at or above 0.5)" if all_lanes() else "") + ": the most likely attack type, the window's evidence step "
                "for the trust test, the rule label if any, and the current state. The "
                "trust test, not one window, decides.", len(hot))
        if hot:
            rows = []
            for d, r in sorted(hot.items(), key=lambda kv: -(kv[1].get("p_attack") or 0)):
                ts = state.trust_states.get(d) or {}
                lab = state.rule_labels.get(d)
                row = {"Drone": d, "P(attack)": r.get("p_attack"),
                       "ML type": _attack(r.get("type")), "Evidence step": r.get("L"),
                       **({"Highest": models_text([r["model"]]).split(" (")[0],
                           "Models >= 0.5": models_text(r.get("models_hot"))}
                          if r.get("model") else {}),
                       "Rule label": _attack(lab["attack_type"]) if lab else "",
                       "State": (ts.get("state") or "TRUSTWORTHY").title(), "At (s)": r.get("t")}
                if state.has_ground_truth:
                    row["Ground truth"] = _truth(state, d)
                rows.append(row)
            _table(pd.DataFrame(rows), ["Ground truth"], config={
                "P(attack)": st.column_config.NumberColumn(format="%.2f"),
                "Evidence step": st.column_config.NumberColumn(format="%+.2f")})
        else:
            st.caption("No drone's latest window leans to an attack.")


def _tab_ml(state: LiveState, s: dict) -> None:
    if mlfirst_mode():
        _tab_ml_mlfirst(state)
        return
    with st.container(border=True):
        section("What the rules passed on", INFO["ml"])
        if not state.ml_windows:
            st.caption("The ML stage is off for this run. Turn on “ML” in the "
                       "top bar and run the session again.")
            return
        # the live feed does not know how many windows the detector gated,
        # so the box is shown only when the count exists (audit 2026-12-09)
        boxes = ([("", "Skipped: drone already caught by a rule", f"{state.ml_gated:,}")]
                 if state.ml_gated is not None else []) + [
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
            _text_table(pd.DataFrame(rows), ["Ground truth"])
        else:
            st.caption("No drone on the watch list.")
    with st.expander("Unsupervised and graph readings per drone (detail)"):
        _ml_unsupervised(state)


def _ml_unsupervised(state: LiveState) -> None:
    """One-Class SVM and communication-graph readings of each drone's latest window."""
    ds = [d for d in state.drones.values() if d.pagerank is not None or d.ocsvm_score is not None]
    with st.container(border=True):
        section("Unsupervised and graph readings",
                "Methods that need no attack labels, for each drone's latest 15 s window. "
                "One-Class SVM: how far the window lies outside the clean data "
                "(Schölkopf et al. 2001). PageRank and eigenvector centrality: how much "
                "the swarm relies on the drone in the communication graph of who "
                "answers whom (scaled so 1 = an average drone). A drone below the clean "
                "flight's 1% floor is flagged. These feed the trust states.",
                sum(1 for d in ds if d.ocsvm_flag or d.graph_flag))
        if not ds:
            st.caption("The model bundle has no unsupervised readings. Train with "
                       "`python train_ml.py --states` and run again.")
            return
        rows = []
        for d in sorted(ds, key=lambda d: (not (d.ocsvm_flag or d.graph_flag),
                                           d.pagerank if d.pagerank is not None else 9)):
            row = {"Drone": d.drone,
                   "One-Class SVM": "⚑ outside" if d.ocsvm_flag else "inside",
                   "PageRank": d.pagerank, "Eigenvector": d.eigenvector,
                   "Graph": "⚑ below floor" if d.graph_flag else "ok",
                   "Isolation Forest": "⚑ unusual" if d.ml_anomalous else "normal",
                   "RF P(compromised)": d.ml_p}
            if state.has_ground_truth:
                row["Ground truth"] = _truth(state, d.drone)
            rows.append(row)
        df = pd.DataFrame(rows).rename(columns={"RF P(compromised)": "RF P(attack)"})
        left, right = st.columns([1.9, 1], gap="medium")
        with left:
            st.caption("One-Class SVM is a watch-only signal: it marks any window unlike "
                       "the clean flight, so many honest drones read \"outside\" (about a "
                       "third of windows in the evaluation). On its own it never makes a "
                       "drone Malicious; the trust-state test weighs it with the other "
                       "detectors.")
            _table(df.head(15), ["Ground truth"], height=330, config={
                "PageRank": st.column_config.NumberColumn(format="%.2f"),
                "Eigenvector": st.column_config.NumberColumn(format="%.2f"),
                "RF P(attack)": st.column_config.NumberColumn(
                    format="%.2f", help="Random Forest probability that the window is "
                                        "compromised")})
        with right:
            pts = pd.DataFrame([{"drone": d.drone, "PageRank": d.pagerank,
                                 "Eigenvector": d.eigenvector,
                                 "flag": "Flagged" if d.graph_flag else "Not flagged"}
                                for d in ds if d.pagerank is not None])
            if len(pts):
                _chart(alt.Chart(pts).mark_circle(size=70, opacity=.85).encode(
                    x=alt.X("PageRank:Q", title="PageRank (1 = average)"),
                    y=alt.Y("Eigenvector:Q", title="Eigenvector (1 = average)"),
                    color=alt.Color("flag:N", scale=alt.Scale(
                        domain=["Not flagged", "Flagged"], range=["#9aa3b2", "#d1453b"]),
                        legend=alt.Legend(orient="top", title=None)),
                    tooltip=["drone", alt.Tooltip("PageRank:Q", format=".2f"),
                             alt.Tooltip("Eigenvector:Q", format=".2f"), "flag"],
                ).properties(height=300), use_container_width=True)
                st.caption("Each dot is a drone in its latest window. Ghost identities "
                           "and cut-off drones sit at the bottom left.")


# =====================================================================
# 5 Response
# =====================================================================
def _tab_response(state: LiveState, s: dict, live: bool) -> None:
    with st.container(border=True):
        section("Response policy", INFO["response_mlfirst" if mlfirst_mode() else "response"])
        if state.trust_states:
            st.markdown(
                '<div class="uv-funnel">'
                '<div class="uv-fbox"><span><span class="uv-chip c-crit">Malicious</span>'
                '</span><strong style="font-size:15px">'
                + ("The ML evidence crossed the limit, or still leans to attack after "
                   "8 windows" if mlfirst_mode()
                   else "Rule alert, or the evidence crossed the limit")
                + ': isolated automatically 15 s later</strong></div>'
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
        if not live and not mlfirst_mode():
            st.caption("Automatic isolation runs in live mode (respond.py). In a "
                       "recorded session you can still isolate or dismiss by hand.")
    if state.trust_states:
        with st.container(border=True):
            rows = []
            mlf = mlfirst_mode()
            for drone, a in sorted(state.trust_states.items()):
                ev = (state.evidence(drone) if mlf and hasattr(state, "evidence")
                      else a.get("evidence")) or {}
                if a["state"] == "TRUSTWORTHY" and a["action"] in ("CLEARED",):
                    continue
                last = (ev.get("recent") or [{}])[-1]
                up = ev.get("upper") or 1
                by_rule = a.get("type_source") == "rule" and not ev.get("windows")
                if mlf:
                    lat = state.ml_latest.get(drone) or {}
                    at = a.get("attack_type")
                    rows.append({
                        "Drone": drone,
                        "State": {"MALICIOUS": "⛔ Malicious", "MONITOR": "◉ Monitor",
                                  "TRUSTWORTHY": "✓ Trustworthy"}[a["state"]],
                        "Evidence": max(0.0, min(1.0, (ev.get("llr") or 0) / up)),
                        "LLR": ev.get("llr"),
                        "Windows": ev.get("windows"),
                        "Last P(attack)": lat.get("p_attack"),
                        "Attack type": (_attack(at) if at and at != "unknown anomaly"
                                        else "Unknown anomaly" if at
                                        else "Named at the decision"),
                        "Named by": {"rule": "Rule label", "ml": "ML classifier"}.get(
                            a.get("type_source"), "—"),
                        "Last action": a["action"].replace("_", " ").title()})
                    continue
                rows.append({
                    "Drone": drone,
                    "State": {"MALICIOUS": "⛔ Malicious", "MONITOR": "◉ Monitor",
                              "TRUSTWORTHY": "✓ Trustworthy"}[a["state"]],
                    "Evidence": None if by_rule else max(0.0, min(1.0, (ev.get("llr") or 0) / up)),
                    "Windows": ev.get("windows"),
                    "Detectors (last window)": ", ".join(
                        n for n, k in (("IF", "anomalous"), ("OC-SVM", "ocsvm_anomalous"),
                                       ("PageRank", "graph_flag"), ("RF", "compromised"))
                        if last.get(k)) or ("rule alert" if by_rule else "—"),
                    "Attack type": _attack(a.get("attack_type"))
                    if a.get("attack_type") != "unknown anomaly" else "Unknown anomaly",
                    "Named by": {"rule": "Rule", "ml": "ML (unconfirmed)"}.get(
                        a.get("type_source"), "—"),
                    "Last action": a["action"].replace("_", " ").title()})
            section("Trust states", "Every drone that is not plainly trustworthy, with "
                    "the evidence behind its state. The evidence is a log-likelihood "
                    "ratio (LLR): " + (
                        "each 15 s window adds a step from the ML reading. The drone "
                        "becomes Malicious when the LLR reaches the upper limit, or "
                        "still leans to attack after 8 windows, and is cleared at the "
                        "lower limit (mlfirst.py). Rules never decide; their label "
                        "only names the type." if mlf else
                        "it grows with each window in which detectors agree, and the "
                        "drone becomes Malicious when it reaches the limit "
                        "(trust_state.py). A rule alert makes a drone Malicious at "
                        "once, without evidence windows."), len(rows))
            if rows:
                # use_container_width=False: in Streamlit 1.38 a progress column in a
                # stretched grid re-measures forever (React error #185)
                st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=False,
                             column_config={"Evidence": st.column_config.ProgressColumn(
                                 "Evidence to limit", min_value=0.0, max_value=1.0,
                                 format="%.2f"),
                                 "LLR": st.column_config.NumberColumn(format="%+.2f"),
                                 "Last P(attack)": st.column_config.NumberColumn(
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
            row = {"Drone": i.drone, "Attack type": _attack(i.attack_type),
                   "Caught by": _caught(i.caught_by), "Status": _status_word(i),
                   "Decided by": {"auto": "Automatic", "operator": "Operator"}
                   .get(i.action_by or i.decided_by, "—")}
            if not mlfirst_mode():
                # ML-first isolates every decision after the fixed 15 s window
                row["Alert to action (s)"] = i.seconds_to_action
            rows.append(row)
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


def _dq_crosscheck() -> None:
    """Our contract against Soda Core on the newest finished run, found on its own."""
    import dq_crosscheck as X
    from dashboard import soda_runs as R
    with st.container(border=True):
        section("Cross-check: our contract against Soda Core",
                "Both engines check the archived Parquet against the same data "
                "contract (ODCS v3.2.0). Ours is the code that runs at ingest "
                "(contract.py). Soda Core is an independent open-source engine, "
                "run in its own environment. Matching counts on every check show "
                "the in-pipeline check does what the contract says. Soda is not in "
                "the live path: it audits a run's archive once the sink has closed "
                "every flight of the run.")
        c1, c2 = st.columns([4, 1], gap="small")
        if c2.button("Look for new runs", use_container_width=True):
            _soda_runs.clear()
        runs, problems = _soda_runs()
        for p_ in problems:
            st.caption(f"Could not read {p_}")
        found = {r.id: r for r in runs}
        opts = [r.id for r in runs] + [k for k in R.COMMITTED if k not in found]
        if not opts:
            st.caption("No archived run found (UAV_S3_ARCHIVE, UAV_ARCHIVE).")
            return
        latest = R.latest_done(runs)
        default = latest.id if latest else opts[0]

        def name(i):
            r = found.get(i)
            lab = r.label if r else f"{i.split('_', 1)[1]} · {i[:8]} (committed AWS result)"
            if r and not r.done:
                lab += " · still streaming"
            return ("Latest finished run: " if latest and i == latest.id else "") + lab
        pick = c1.selectbox("Run", opts, index=opts.index(default), format_func=name,
                            label_visibility="collapsed", key="xc_run")
        run, got = found.get(pick), R.load(pick)
        if got is None and run is not None and run.done:
            with st.spinner(f"The run has ended: checking {len(run.flights)} flights "
                            "with our contract and Soda Core..."):
                got = R.check(run)
        if got is None:
            st.info(f"Waiting for the flight to end: {len(run.closed)} of "
                    f"{len(run.flights)} flights closed by the sink. The check runs "
                    "by itself once the last one is closed (press Look for new runs).")
            return
        _xc_show(*got, committed=pick in R.COMMITTED)


@st.cache_data(ttl=30, show_spinner=False)
def _soda_runs():
    from dashboard import soda_runs as R
    return R.find_runs()


def _xc_show(s: dict | None, xc: dict, committed: bool) -> None:
    import time as _time
    sm = (s or {}).get("summary", {})
    agree = xc.get("agree")
    _tiles([("Records", f"{xc['ours']['rows']:,}"),
            ("Checks that agree", f"{agree} of {xc['checks']}" if agree is not None
             else "Soda not run"),
            ("Soda: passed", str(sm.get("passed", "—"))),
            ("Soda: warned", str(sm.get("warned", "—"))),
            ("Soda: failed", str(sm.get("failed", "—"))),
            ("Checked", _time.strftime("%d %b %Y %H:%M UTC", _time.gmtime(s["at"]))
             if s else "—")])
    st.caption(f"Archive: {xc['archive']} ({xc['ours']['files']} Parquet files)"
               + (". Committed AWS result (archived run; files in the repo root)." if committed else
                  ", saved in results_soda_runs/."))
    if s is None:
        st.caption("Soda Core's own environment (.venv-soda) is not installed where "
                   "the dashboard runs, so only our side is shown: "
                   "`python -m venv .venv-soda && .venv-soda/bin/pip install -r "
                   "requirements-soda.txt`.")
    if xc["rows"]:
        _xc_table(xc["rows"])
    elif xc["ours"].get("failing"):
        st.dataframe(pd.DataFrame([{"Check": k, "Ours: failing rows": v}
                                   for k, v in sorted(xc["ours"]["failing"].items())]),
                     hide_index=True, use_container_width=True)


def _xc_table(rows: list[dict]) -> None:
    mark = {"pass": "✓ pass", "warn": "⚠ warn", "fail": "✗ fail"}
    df = pd.DataFrame([{
        "Check": r["check"], "Column": r["column"], "Severity": r["severity"],
        "Ours: failing rows": r["ours_failing"], "Ours": mark.get(r["ours"], r["ours"]),
        "Soda: failing rows": r["soda_failing"], "Soda": mark.get(r["soda"], r["soda"]),
        "Agree": ("—" if r["agree"] is None else "✓" if r["agree"] else "✗ differs")}
        for r in rows])
    df = df.sort_values(["Agree", "Ours: failing rows"], ascending=[False, False])
    df = pd.concat([df[df["Agree"] != "✓"], df[df["Agree"] == "✓"]])
    left, right = st.columns([1.6, 1], gap="medium")
    with left:
        st.dataframe(df, hide_index=True, use_container_width=True, height=330)
    with right:
        hit = [r for r in rows if (r["ours_failing"] or 0) + (r["soda_failing"] or 0) > 0
               and r["kind"] == "rows"]
        if hit:
            long = pd.DataFrame([{"check": r["check"], "engine": e, "rows": v}
                                 for r in hit for e, v in (("Ours", r["ours_failing"]),
                                                           ("Soda", r["soda_failing"] or 0))])
            _chart(alt.Chart(long).mark_bar(cornerRadiusEnd=3).encode(
                y=alt.Y("check:N", title=None),
                yOffset="engine:N",
                x=alt.X("rows:Q", title="Failing rows"),
                color=alt.Color("engine:N", scale=alt.Scale(
                    domain=["Ours", "Soda"], range=["#3b4fd8", "#1baf7a"]),
                    legend=alt.Legend(orient="top", title=None)),
                tooltip=["check", "engine", alt.Tooltip("rows:Q", format=",")],
            ).properties(height=max(120, 60 * len(hit))), use_container_width=True)
            st.caption("Checks that found something, rows per engine. Error "
                       "checks are format breaks: those records are quarantined. "
                       "Warning checks are plausibility only, so values such as a "
                       "data manipulation attack still reach the rules.")
        else:
            st.caption("Neither engine found a failing row.")


def _quarantine_rows(archive: str) -> int:
    """Rows in the quarantine zone next to the archive (sink.py --quarantine)."""
    from pathlib import Path as _P
    n = 0
    for f in _P(archive).glob("quarantine/session=*/*.parquet"):
        try:
            import pyarrow.parquet as pq
            n += pq.ParquetFile(f).metadata.num_rows
        except Exception:                                # noqa: BLE001
            pass
    return n

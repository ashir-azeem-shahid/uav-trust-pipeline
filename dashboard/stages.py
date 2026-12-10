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
                              _tiles, _truth, section)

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
    with st.expander("Cross-check: our data contract against Soda Core (verification)"):
        _dq_crosscheck()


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
            _text_table(pd.DataFrame(rows), ["Ground truth"])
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
            rows = []
            for drone, a in sorted(state.trust_states.items()):
                ev = a.get("evidence") or {}
                if a["state"] == "TRUSTWORTHY" and a["action"] in ("CLEARED",):
                    continue
                last = (ev.get("recent") or [{}])[-1]
                up = ev.get("upper") or 1
                by_rule = a.get("type_source") == "rule" and not ev.get("windows")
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
                    "ratio: it grows with each window in which detectors agree, and the "
                    "drone becomes Malicious when it reaches the limit (trust_state.py). "
                    "A rule alert makes a drone Malicious at once, without evidence "
                    "windows.", len(rows))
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


def _dq_crosscheck() -> None:
    """Our contract against Soda Core, check by check, on the same archive."""
    import os
    import time as _time
    from pathlib import Path as _P
    import dq_crosscheck as X
    with st.container(border=True):
        section("Cross-check: our contract against Soda Core",
                "Both engines check the archived Parquet against the same data "
                "contract (ODCS v3.2.0). Ours is the code that runs at ingest "
                "(contract.py). Soda Core is an independent open-source engine, "
                "run in its own environment. Matching counts on every check show "
                "the in-pipeline check does what the contract says. Refresh while "
                "the sink is writing to see the live archive.")
        c1, c2, c3 = st.columns([2.2, 1, 1], gap="small")
        archive = c1.text_input("Archive folder (sink.py output)",
                                value=ss.get("xc_archive", os.environ.get("UAV_ARCHIVE", "out")),
                                key="xc_archive_in")
        ss["xc_archive"] = archive
        files = sorted(_P(archive).glob("session=*/*.parquet")) if archive else []
        sig = (archive, len(files), max((f.stat().st_mtime for f in files), default=0))
        if c2.button("Refresh our check", use_container_width=True) or (
                files and ss.get("xc_sig") != sig):
            ss["xc_ours"], ss["xc_sig"] = X.ours(archive), sig
        has_soda = X.soda_python() is not None
        if c3.button("Re-run Soda", use_container_width=True, disabled=not (has_soda and files),
                     help="Runs Soda Core on the archive as it is now (a few seconds)."
                     if has_soda else "Off: Soda Core's own environment (.venv-soda) is "
                     "not installed here. See the note below the buttons."):
            with st.spinner("Soda Core is checking the archive..."):
                r = X.run_soda(archive)
            if not r["ok"]:
                st.error(r["error"])
            ss["xc_ours"], ss["xc_sig"] = X.ours(archive), sig   # same rows as Soda
        if not has_soda:
            st.caption("Re-run Soda is off because Soda Core runs in its own Python "
                       "environment, which is not installed here (it is kept apart so its "
                       "packages cannot change the pipeline's pinned ones). "
                       "`bash tools/live_demo.sh` creates it; by hand: "
                       "`python -m venv .venv-soda` then "
                       "`.venv-soda/bin/pip install -r requirements-soda.txt`. "
                       "Until then the Soda columns show the last saved Soda run.")
        o, s = ss.get("xc_ours"), X.load_soda()
        if not files or o is None:
            st.caption(f"No archive under {archive}/session=*/. Write one with "
                       "`python sink.py --local out/ --from-replay all`, or point "
                       "this at the live sink's folder.")
            return
        rows = X.compare(o, s)
        same = bool(s) and s.get("rows") == o["rows"]
        if not same:          # different rows: a count difference says nothing
            for r in rows:
                r["agree"] = None
        agree = sum(bool(r["agree"]) for r in rows)

        def ago(t):
            if not t:
                return "—"
            m = int((_time.time() - t) // 60)
            return (f"{m} min ago" if m < 120 else f"{m // 60} h ago" if m < 48 * 60
                    else f"{m // 1440} days ago")
        _tiles([("Rows, ours", f"{o['rows']:,}"),
                ("Rows, Soda", f"{s['rows']:,}" if s else "—"),
                ("Checks that agree", f"{agree} of {len(rows)}" if rows and same
                 else "not compared" if rows else "—"),
                ("Our check", f"{o.get('seconds', 0):.1f} s, {ago(o['at'])}"),
                ("Soda run", ago(s["at"]) if s else "never"),
                ("Quarantine zone", f"{_quarantine_rows(archive):,} rows")])
        if s and not same:
            st.warning(f"Not compared yet: the saved Soda run ({ago(s['at'])}) checked "
                       f"{s['rows']:,} rows, our check covers the archive as it is now "
                       f"({o['rows']:,} rows). Failing-row counts only mean something on "
                       "the same rows. "
                       + ("Press Re-run Soda to check the current archive."
                          if has_soda else "Install Soda's environment (note above) to "
                          "re-run it on the current archive."))
        if not rows:
            st.caption("No Soda result yet (results_soda.json). Run "
                       "`.venv-soda/bin/python tools/soda_check.py out/`.")
            return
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

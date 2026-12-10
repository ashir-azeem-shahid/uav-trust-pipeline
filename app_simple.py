"""
app_simple.py
=============
A simpler view of the same live pipeline, kept next to app.py so the two
can be compared (Ashir and Danish, 2026-12-09). Both read the same Kafka
topics with their own consumer group, so they can run at the same time:

    streamlit run app.py        --server.port 8501   # the full dashboard
    streamlit run app_simple.py --server.port 8502   # this one

Seven pages, one question each:

  Overview      where every drone stands now, and why
  Stream        what arrives from Kafka: messages, rate, partitions, flights
  Data quality  which records failed which check, and what was quarantined
  Rules         which rule fired on which drone, with the condition it saw
  ML votes      the four ML detectors' yes/no per 15 s window, how many said
                yes (k) and what that adds to the trust test
  Trust states  the trust test's evidence per drone against its limits,
                isolations waiting (15 s override) and isolations made
  Results       the live run scored against the labels file
                (results_live.json), with where each number comes from

Only live (Kafka) data. Nothing here is computed differently from app.py:
the pages read feed.LiveState, the same read model the full dashboard uses.

Run:  streamlit run app_simple.py --server.port 8502
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

import config as C
from feed import LiveState

st.set_page_config(page_title="UAV Trust Pipeline (simple)", layout="wide")

from dashboard.theme import esc, inject_css  # noqa: E402
from dashboard.common import _text_table, section  # noqa: E402
from dashboard.pipeline import decision_cards  # noqa: E402

inject_css()
ROOT = Path(__file__).resolve().parent
ss = st.session_state
ss.setdefault("state", LiveState())
ss.setdefault("feed", None)
ss.setdefault("player", None)
ss.setdefault("last_error", None)
ss.setdefault("page", "Overview")

PAGES = ["Overview", "Stream", "Data quality", "Rules", "ML votes", "Trust states",
         "Compare methods", "Results"]
STATE_WORD = {"TRUSTWORTHY": "✓ Trustworthy", "MONITOR": "◉ Monitor", "MALICIOUS": "⛔ Malicious"}
DET_NAME = {"anomalous": "Isolation Forest", "ocsvm_anomalous": "One-Class SVM",
            "graph_flag": "Graph (PageRank)", "compromised": "Random Forest"}


@st.cache_data(show_spinner=False)
def sprt_params() -> dict | None:
    """The trust test's limits and step per k from the deployed model bundle."""
    try:
        import joblib
        from ml import MODEL_PATH
        b = joblib.load(MODEL_PATH)
        s = b.get("sprt")
        if not s:
            return None
        import trust_state as TS
        sp = TS.SPRT.from_dict(s)
        return {"upper": sp.upper, "lower": sp.lower, "max_windows": sp.max_windows,
                "step": [sp.step(k) for k in range(TS.K_MAX + 1)],
                "alpha": sp.alpha, "beta": sp.beta}
    except Exception:                                  # noqa: BLE001
        return None


def load(name: str) -> dict | None:
    p = ROOT / name
    return json.loads(p.read_text()) if p.exists() else None


def who_decided(state: LiveState, drone: str) -> str:
    """Rule, or the trust test on the ML readings (feed.Incident.caught_by)."""
    inc = state.incidents.get(drone)
    if inc is None:
        return "—"
    c = inc.caught_by
    return "ML trust test" if c.startswith("ML") else c


def why(state: LiveState, drone: str, a: dict) -> str:
    """The reason the responder or a rule gave, kept after the isolation
    (an ISOLATED action itself carries no reason)."""
    if a.get("reason"):
        return a["reason"]
    inc = state.incidents.get(drone)
    sigs = inc.signals if inc else []
    rule = [v for v in sigs if v.track == "A" and v.reason]
    if rule:                              # a rule decided: its own condition
        return rule[0].reason
    sig = [v for v in sigs if v.reason]
    return sig[-1].reason if sig else "—"


# =====================================================================
# left panel
# =====================================================================
with st.sidebar:
    st.markdown("### UAV Trust Pipeline")
    st.caption("Simple view · live Kafka only")
    start = st.selectbox("Start from", ["New messages only", "Beginning of topics"],
                         help="Beginning of topics reads again everything Kafka still holds.")
    if st.button("Connect", type="primary", use_container_width=True):
        try:
            from feed import KafkaFeed
            ss.feed = KafkaFeed(group=f"uav-dashboard-simple-{int(time.time())}",
                                start="latest" if start.startswith("New") else "earliest")
            ss.state, ss.last_error = LiveState(), None
        except Exception as e:                         # noqa: BLE001
            ss.feed, ss.last_error = None, f"Could not connect to {C.BOOTSTRAP}: {e}"
        st.rerun()
    st.radio("Page", PAGES, key="page")
    st.caption("Sender: `python produce.py --speed 1` streams every recorded flight "
               "with no attack name and no labels. detect.py and respond.py decide.")


# =====================================================================
# pages
# =====================================================================
def page_overview(state: LiveState) -> None:
    ts = state.trust_states
    counts = {k: sum(1 for a in ts.values() if a.get("state") == k) for k in STATE_WORD}
    seen = len([d for d in state.drones if d])
    isolated = sum(1 for a in ts.values() if a.get("action") == "ISOLATED")
    cols = st.columns(5)
    cols[0].metric("Drones seen", seen)
    cols[1].metric("Trustworthy", seen - counts["MONITOR"] - counts["MALICIOUS"])
    cols[2].metric("Monitor", counts["MONITOR"])
    cols[3].metric("Malicious", counts["MALICIOUS"])
    cols[4].metric("Isolated", isolated)
    st.markdown(
        "**Pipeline** · Producer → Kafka (4 partitions) → Data quality and contract → "
        "Rules → ML (4 detectors, 15 s windows) → Trust test (SPRT) → 15 s override → "
        "Isolate · archive to S3 Parquet")
    section("Drones not trustworthy", "Every drone the responder moved out of "
            "Trustworthy, with who decided and the latest reason it published.")
    rows = [{"Drone": d, "State": STATE_WORD.get(a.get("state"), a.get("state")),
             "Last action": a.get("action"), "Decided by": who_decided(state, d),
             "Attack type": a.get("attack_type") or "—",
             "Why": why(state, d, a)}
            for d, a in sorted(ts.items()) if a.get("state") != "TRUSTWORTHY"]
    if rows:
        _text_table(pd.DataFrame(rows), ["State"])
    else:
        st.caption("Every drone is Trustworthy.")


def page_stream(state: LiveState) -> None:
    rate = state.rate()
    cols = st.columns(4)
    cols[0].metric("Messages", f"{state.messages:,}")
    cols[1].metric("Rate", f"{rate:,.0f}/s" if rate else "—")
    cols[2].metric("Flight now", getattr(ss.feed, "flight", None) or "—")
    cols[3].metric("Flight clock", f"{state.clock} s")
    section("Messages per partition", "Each drone is keyed to one partition, so its "
            "messages stay in order. Four partitions let up to four detectors share the work.")
    if state.partitions:
        st.bar_chart(pd.Series(dict(sorted(state.partitions.items())), name="messages"))
    log = getattr(ss.feed, "flight_log", None)
    if log:
        section("Flights finished", "One row per flight once the next flight starts. "
                "Monitor at end counts drones still in Monitor when the flight ended.")
        _text_table(pd.DataFrame(log), [])


def page_dq(state: LiveState) -> None:
    s = state.dq_summary()
    cols = st.columns(3)
    cols[0].metric("Records checked here", f"{s['checked']:,}")
    cols[1].metric("Records with a failed check", f"{s['flagged']:,} ({s['flagged_pct']:.1f}%)")
    cols[2].metric("Quarantined (not passed on)", f"{s['quarantined']:,}")
    section("The five checks (ISO/IEC 25012)", "Share of records failing each dimension. "
            "A record that breaks the data contract is quarantined and never reaches the "
            "rules or the ML.")
    _text_table(pd.DataFrame([{"Dimension": d["dimension"],
                               "Records failing": d["records_failing"],
                               "Share failing (%)": round(d["failing_pct"], 2)}
                              for d in s["dimensions"]]), [])
    if state.recent_dq_issues:
        section("Latest failed checks", "Newest first.")
        rows = list(state.recent_dq_issues)[::-1][:30]
        _text_table(pd.DataFrame(rows), [])


def page_rules(state: LiveState) -> None:
    section("Rule alerts", "A rule names the attack and is enough for the responder to "
            "decide Malicious. The text is the condition the rule saw, as detect.py "
            "published it on uav.verdict.")
    rows = [{"t (s)": v.t_session, "Drone": v.drone, "Rule": v.attack_type or "—",
             "Condition seen": v.reason}
            for v in state.verdicts if v.track == "A"]
    if rows:
        df = pd.DataFrame(rows).drop_duplicates(["Drone", "Rule"])
        _text_table(df, [], wrap="Condition seen")
    else:
        st.caption("No rule has fired.")


def page_ml(state: LiveState) -> None:
    sp = sprt_params()
    section("What one window adds to the trust test", "Each 15 s window of a drone is "
            "read by four detectors. k = how many said yes. The trust test adds the step "
            "for that k to the drone's evidence (log-likelihood ratio). The steps come "
            "from the model bundle, fitted on the training recordings only.")
    if sp:
        st.markdown(" · ".join(f"k = {k}: **{s:+.2f}**" for k, s in enumerate(sp["step"]))
                    + f" · Malicious at ≥ {sp['upper']:.2f}, cleared at ≤ {sp['lower']:.2f}")
    log = list(state.ml_log)[::-1]
    flagged = [r for r in log if r["k"] > 0]
    st.caption(f"{state.ml_windows:,} windows read; {len(flagged)} of the last "
               f"{len(log)} had at least one yes. Showing those, newest first.")
    rows = [{"t (s)": r["t"], "Drone": r["drone"],
             **{DET_NAME[n]: ("yes" if r[n] else "·") for n in DET_NAME},
             "k": r["k"],
             "Step": (f"{sp['step'][r['k']]:+.2f}" if sp else "—")}
            for r in flagged[:60]]
    if rows:
        _text_table(pd.DataFrame(rows), [], wrap="")
    else:
        st.caption("No window has had a yes from any detector yet.")


def page_trust(state: LiveState) -> None:
    sp = sprt_params()
    decision_cards(state)
    section("Evidence per drone", "The trust test's running evidence against its limits "
            + (f"({sp['lower']:.2f} clears, {sp['upper']:.2f} decides Malicious, at most "
               f"{sp['max_windows']} windows; error rates {sp['alpha']:.0%} false isolation, "
               f"{sp['beta']:.0%} miss)." if sp else "."))
    rows = []
    for d, a in sorted(state.trust_states.items()):
        ev = a.get("evidence") or {}
        rows.append({"Drone": d, "State": STATE_WORD.get(a.get("state"), a.get("state")),
                     "Evidence (LLR)": ev.get("llr"), "Windows": ev.get("windows"),
                     "Decided by": who_decided(state, d), "Last action": a.get("action"),
                     "Why": why(state, d, a)})
    if rows:
        _text_table(pd.DataFrame(rows), ["State"])
    else:
        st.caption("No drone has left Trustworthy, so the responder has published nothing.")


def page_results() -> None:
    res = load("results_live.json")
    if not res:
        st.caption("results_live.json not found.")
        return
    section("Live run, scored against the labels file",
            "The topic carries no ground truth. tools/live_eval.py joins the archived "
            "run with labels/recorded.json (the simulator's Attack_Type and "
            "Attack_Target, the Sybil ghosts, onset where the attack recording starts).")
    st.caption(esc(res.get("what", "")))
    prov = res.get("provenance") or {}
    if prov:
        st.caption(f"Commit {prov.get('commit')} · {(prov.get('machine') or {}).get('platform', '')}"
                   f" · stamped {prov.get('stamped', '')}")
    for name, run in (res.get("runs") or {}).items():
        s = run["summary"]
        fault = run.get("fault")
        fault = fault if isinstance(fault, str) else (fault or {}).get("name", "none")
        st.markdown(f"#### {name} · fault: {fault} · speed {run.get('producer_speed') or '—'}×")
        a, fi = s["attacked_drones_isolated"], s["honest_drones_falsely_isolated"]
        c = st.columns(4)
        c[0].metric("Attackers isolated", f"{a['k']} / {a['n']}")
        c[1].metric("Attack type named", f"{s['attack_type_named_correctly']['k']} / {s['flights']}")
        c[2].metric("Honest isolated", f"{fi['k']} / {fi['n']}")
        c[3].metric("Honest in Monitor at end", f"{s['honest_drones_in_monitor_at_end']['k']}")
        rows = [{"Flight": f["session"].rsplit("-", 1)[-1], "Attack": f["attack_type"],
                 "Attackers": ", ".join(f["attacked"]) if len(f["attacked"]) < 4
                 else f"{len(f['attacked'])} ghosts",
                 "Isolated": f"{len(f['attacked_isolated'])}/{len(f['attacked'])}",
                 "Decided by": ", ".join(f.get("isolations_decided_by") or []) or "—",
                 "First alert (s)": f.get("first_alert_delay_s"),
                 "Isolated after (s)": f.get("isolation_delay_s"),
                 "Honest isolated": len(f["honest_isolated"]),
                 "Monitor at end": len(f["honest_monitor_at_end"]),
                 "Same as archive copy": ("yes" if f["agreement"]["same"] else
                                          "no: " + ", ".join(f["agreement"]["differs_in"]))
                 if "agreement" in f else "—"}
                for f in run["flights"]]
        _text_table(pd.DataFrame(rows), [], wrap="")
    st.caption("Delays are on the flight clock from the attack onset. Scored from "
               "respond.py's published actions when the run recorded them "
               "(sink.py --decisions).")


# =====================================================================
def render() -> None:
    state: LiveState = ss.state
    if ss.feed is not None:
        try:
            ss.feed.drain(state)
            ss.feed.finish_if_idle(state)
        except Exception as e:                         # noqa: BLE001
            ss.last_error = f"Kafka read failed: {e}"
    st.markdown(f"## {esc(ss.page)}")
    if ss.last_error:
        st.error(ss.last_error)
    if ss.page == "Results":
        page_results()
        return
    if ss.feed is None:
        st.info("Press **Connect**, then start the sender: `python produce.py --speed 1`.")
        return
    if ss.page == "Compare methods":
        from dashboard.compare import page as compare_page
        compare_page(state, ss.feed)
        return
    {"Overview": page_overview, "Stream": page_stream, "Data quality": page_dq,
     "Rules": page_rules, "ML votes": page_ml, "Trust states": page_trust}[ss.page](state)


st.fragment(run_every=1.0 if ss.feed is not None else None)(render)()

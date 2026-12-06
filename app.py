"""
app.py
======
Operator dashboard for the UAV telemetry trust pipeline. Streamlit.

Two sources, one view:
  Live stream      consumes uav.telemetry, uav.verdict and uav.action from
                   Kafka as they arrive -- the pipeline at runtime
  Recorded session rebuilds the same state from the recorded CSVs with no
                   broker, optionally with benign faults injected (faults.py).
                   Alerts are then marked right or wrong against ground truth.

The page follows the pipeline, left to right, so a demo can walk it in order:

  pipeline strip   one box per stage with its key number and an (i) that
                   says what the stage does
  Overview         alerts, the selected drone (trust over time, evidence,
                   isolate / dismiss) and the swarm
  1 Ingest         messages, rate and Kafka partitions
  2 Data quality   the five DQ checks -- separate from trust on purpose
  3 Rules          the four rules, one per attack type, and what they caught
  4 ML             what the rules passed on, and what the models found
  5 Response       the action queue: automatic isolation and operator calls
  6 Evaluation     this run against ground truth, and the offline results

Statuses are always an icon plus a word, never colour alone (WCAG 1.4.1).

Code layout: this file holds the top bar, the session state and the main
view. The tabs live in dashboard/ -- theme.py (labels, icons, stylesheet),
common.py (shared pieces), overview.py, stages.py (tabs 1-5) and
evaluation.py (tab 6).

Run:  streamlit run app.py
      (on a server: --server.address 0.0.0.0 --server.port 8501)
"""

from __future__ import annotations

import time

import streamlit as st

import config as C
from feed import LiveState, build_offline
from ml import MODEL_PATH

st.set_page_config(page_title="UAV Trust Pipeline", layout="wide",
                   initial_sidebar_state="collapsed")

# after set_page_config: importing dashboard.theme registers the chart theme
from dashboard.theme import FAULT_LABEL, SESSION_LABEL, esc, icon, inject_css  # noqa: E402
from dashboard.common import _pipeline_strip, _summary  # noqa: E402
from dashboard.overview import _tab_overview  # noqa: E402
from dashboard.stages import _tab_dq, _tab_ingest, _tab_ml, _tab_response, _tab_rules  # noqa: E402
from dashboard.evaluation import _tab_eval  # noqa: E402

inject_css()

# =====================================================================
# state
# =====================================================================
ss = st.session_state
ss.setdefault("state", LiveState())
ss.setdefault("feed", None)
ss.setdefault("source", "Recorded")
ss.setdefault("loaded", None)            # (session, fault, rate) in recorded mode
ss.setdefault("last_error", None)

# =====================================================================
# top bar: brand + controls (no sidebar)
# =====================================================================
live_mode = ss.source == "Live" and ss.feed is not None
auto, interval = False, 1.0
bar = st.columns([3.0, 1.1, 1.6, 1.35, 1.1, 1.05], vertical_alignment="bottom")
with bar[0]:
    st.markdown(f'<div class="uv-brand"><span class="uv-logo">{icon("drone", 18)}'
                f'</span><span>UAV Telemetry Trust Pipeline</span></div>',
                unsafe_allow_html=True)
with bar[1]:
    source = st.selectbox("Source", ["Recorded", "Live"],
                          index=0 if ss.source == "Recorded" else 1,
                          help="Recorded: replay a simulator session through the same "
                               "pipeline code, no broker needed. Live: read the Kafka "
                               "topics while the producer and detector run.")
if source == "Recorded":
    with bar[2]:
        session = st.selectbox("Session", list(C.ATTACK_SESSIONS),
                               format_func=lambda s: SESSION_LABEL.get(s, s),
                               help="A clean baseline recording followed by this "
                                    "attack session, as one stream.")
    with bar[3]:
        fault = st.selectbox("Benign fault", list(FAULT_LABEL),
                             format_func=lambda f: FAULT_LABEL[f],
                             help="Corrupt 5% of records with a realistic sensor "
                                  "fault (not an attack) to see the data quality "
                                  "stage catch it.")
    with bar[4]:
        have_model = MODEL_PATH.exists()
        use_ml = st.toggle("ML", value=have_model, disabled=not have_model,
                           help="Run the ML stage on drones the rules have not "
                                "caught. Needs models/ml.joblib (python train_ml.py).")
    with bar[5]:
        if st.button("Run session", type="primary", use_container_width=True):
            with st.spinner("Replaying the session through the pipeline..."):
                ss.state = build_offline(session, fault=fault, fault_rate=0.05,
                                         ml=use_ml)
            ss.feed, ss.source, ss.loaded = None, "Recorded", (session, fault, 0.05)
            ss.pop("drone_pick", None)
            st.rerun()
else:
    with bar[2]:
        start = st.selectbox("Start from", ["New messages only", "Beginning of topics"],
                             help="New messages only: show what arrives after you "
                                  "connect (use this for a demo). Beginning: replay "
                                  "everything already on the topics.")
    with bar[3]:
        interval = st.selectbox("Refresh", [0.5, 1.0, 2.0, 5.0], index=1,
                                format_func=lambda v: f"every {v:g} s")
    with bar[4]:
        auto = st.toggle("Auto", value=True, help="Pull new messages and redraw.")
    with bar[5]:
        if st.button("Connect", type="primary", use_container_width=True):
            try:
                from feed import KafkaFeed
                ss.feed = KafkaFeed(start="latest" if start.startswith("New")
                                    else "earliest")
                ss.state, ss.source, ss.loaded = LiveState(), "Live", None
                ss.last_error = None
                ss.pop("drone_pick", None)
            except Exception as e:                       # noqa: BLE001
                ss.feed = None
                ss.last_error = f"Could not connect to {C.BOOTSTRAP}: {e}"
            st.rerun()



# =====================================================================
# main view
# =====================================================================
def render() -> None:
    """Below the top bar. In live mode this reruns every `interval` seconds as a
    fragment, so only the content refreshes."""
    if ss.feed is not None:
        try:
            ss.feed.drain(ss.state)
        except Exception as e:                           # noqa: BLE001
            ss.last_error = f"Kafka read failed: {e}"
    state: LiveState = ss.state
    live = ss.source == "Live" and ss.feed is not None

    sub = []
    if ss.loaded:
        sess, flt, rt = ss.loaded
        sub.append(f"Session: {SESSION_LABEL.get(sess, sess)}")
        if flt:
            sub.append(f"benign fault: {FAULT_LABEL[flt].lower()} on {rt:.0%} of "
                       f"records")
    elif live:
        sub.append(f"Kafka {C.BOOTSTRAP}")
    n_drones = sum(1 for d in state.drones.values() if d.n_target)
    if state.messages:
        sub.append(f"{n_drones} drones")
        if state.onset is not None:
            sub.append(f"attack starts at t = {state.onset} s")
        sub.append(f"clock t = {state.clock} s")
    mode = ('<span class="uv-mode live"><span class="d"></span>Live stream</span>'
            if live else
            '<span class="uv-mode"><span class="d"></span>Recorded session</span>')
    st.markdown(f'<div class="uv-sub">{mode}&nbsp; {esc(" · ".join(sub))}</div>',
                unsafe_allow_html=True)
    if ss.last_error:
        st.error(ss.last_error)

    if not state.messages:
        if live:
            st.info("Connected. Waiting for messages: start the producer "
                    "(`python produce.py CriticalNode --speed 10`) and the detector "
                    "(`python detect.py --ml`).")
        else:
            st.info("Choose an attack session in the top bar and press **Run "
                    "session**. Or switch the source to Live to read from Kafka.")
        return

    s = _summary(state)
    _pipeline_strip(state, s, live)
    tabs = st.tabs(["Overview", "1  Ingest", "2  Data quality", "3  Rules", "4  ML",
                    "5  Response", "6  Evaluation"])
    with tabs[0]:
        _tab_overview(state, s, live)
    with tabs[1]:
        _tab_ingest(state, live)
    with tabs[2]:
        _tab_dq(state)
    with tabs[3]:
        _tab_rules(state, s)
    with tabs[4]:
        _tab_ml(state, s)
    with tabs[5]:
        _tab_response(state, s, live)
    with tabs[6]:
        _tab_eval(state)


_every = interval if (live_mode and auto) else None
if hasattr(st, "fragment"):
    st.fragment(run_every=_every)(render)()
else:                                   # Streamlit < 1.37: reload the page
    render()
    if _every:
        time.sleep(_every)
        st.rerun()

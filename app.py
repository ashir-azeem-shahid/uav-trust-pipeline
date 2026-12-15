"""
app.py
======
Operator dashboard for the UAV telemetry trust pipeline. Streamlit.

The page is the pipeline at run time:

  left panel       run control: load the data (local folder or S3 raw zone),
                   pick a recorded flight (or all of them in turn), the speed,
                   optionally a test fault, then
                   Start / Pause / Reset. Or switch to Live and read Kafka.
  pipeline map     the seven steps, Replay -> Kafka -> Data quality -> Rules
                   -> ML -> Trust states -> S3 + scoring, each with a live
                   counter and health, the rule bypass (a drone a rule caught
                   skips ML) drawn under it. Click a step to open it.
  Overview         the current picture: counts per trust state, isolations
                   waiting (15 s, Confirm / Overrule), drones under watch,
                   isolated drones (Release), and what just happened.
  step views       what is happening inside the step right now.

Two sources, one view:
  Replay           plays a recorded session through the real pipeline code
                   (feed.Player) at a chosen speed: the classification you
                   watch is the pipeline's own, not a recording of it.
  Live             consumes uav.telemetry, uav.verdict and uav.action from
                   Kafka while produce.py, detect.py and respond.py run.

Statuses are always an icon plus a word, never colour alone (WCAG 1.4.1).

Code layout: this file holds the control panel and the main view;
dashboard/pipeline.py the map, the Overview and steps 1 and 7;
dashboard/stages.py, overview.py, evaluation.py the step views; theme.py
labels, icons and the stylesheet; common.py shared pieces.

Run:  streamlit run app.py
      (on a server: --server.address 0.0.0.0 --server.port 8501)
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import streamlit as st

import config as C
from feed import LiveState, Player
from ml import MODEL_PATH

st.set_page_config(page_title="UAV Trust Pipeline", layout="wide",
                   initial_sidebar_state="expanded")

# after set_page_config: importing dashboard.theme registers the chart theme
from dashboard.theme import FAULT_LABEL, esc, icon, info, inject_css  # noqa: E402
from dashboard.common import _summary  # noqa: E402
from dashboard.overview import _tab_overview  # noqa: E402
from dashboard.stages import _tab_dq, _tab_ingest, _tab_ml, _tab_response, _tab_rules  # noqa: E402
from dashboard.scenarios import scenario_of, session_label  # noqa: E402
from dashboard.pipeline import live_overview, pipeline_map, replay_view, storage_view  # noqa: E402

inject_css()

ss = st.session_state
ss.setdefault("state", LiveState())
ss.setdefault("player", None)          # replay mode: feed.Player
ss.setdefault("running", False)
ss.setdefault("feed", None)            # live mode: feed.KafkaFeed
ss.setdefault("source", "Live")        # the thesis pipeline; Replay is the offline test
ss.setdefault("run_info", {})
ss.setdefault("last_error", None)
ss.setdefault("step", "overview")
ss.setdefault("last_tick", time.time())
ss.setdefault("playlist", [])          # "All flights": the flights still to play
ss.setdefault("flight_log", [])        # results of flights already played

# The recordings. A normal run (Start, all flights) names them neutrally,
# "Flight 1 of 5". The "Play one flight only" test option names each by the
# scenario the simulator recorded, "Session 2: MITM scenario" (Ashir,
# 2026-12-07), so a single attack can be shown on purpose. Either way the
# pipeline is never told what a flight contains: ground truth stays in '_gt'
# and is used only for scoring, in step 7.
FLIGHTS = list(C.ATTACK_SESSIONS)
ALL = "__all__"


@st.cache_data(show_spinner=False)
def _scenarios(paths: tuple) -> dict:
    """Simulated attack per recording, for the test-option labels only
    (dashboard/scenarios.py says where it comes from and why the pipeline
    never reads it)."""
    return {k: scenario_of(k, Path(p)) for k, p in paths}


def flight_name(k: str) -> str:
    if k == ALL:
        return "All flights, one after another"
    sc = _scenarios(tuple((f, str(C.ATTACK_SESSIONS[f])) for f in FLIGHTS))
    return session_label(FLIGHTS.index(k) + 1, sc[k])

SPEEDS = [1, 5, 10, 20, 50]
TIP_LOAD = ("The pipeline reads every recorded swarm flight by itself: from the S3 raw zone "
            "when one is configured (UAV_SOURCE), otherwise from the local folder. The data "
            "is unlabelled; the pipeline is not told which drones attack.")
TIP_RUN = 'Start, pause or reset the replay. Speed sets session seconds per real second; the 15 s override window always runs in real seconds.'
TIP_KAFKA = 'Read the live Kafka topics while produce.py, detect.py and respond.py run in their own terminals.'
TIP_COMP = 'What this pipeline is built from, in the order the data passes through it.'
TIP_TEST = ('Options for demonstrating or debugging the pipeline: run offline without Kafka, choose the data source, play one flight only, inject a harmless sensor fault to show data quality at work, or switch ML off. A normal run needs none of them.')
TIP_PRODUCE = ("produce.py stands in for the drones: it sends the recorded flights into Kafka "
               "as if the swarm were flying now. In a real deployment the swarm itself is "
               "the sender. The messages carry no attack name; the pipeline finds out by "
               "itself. detect.py and respond.py must run too (tools/live_demo.sh starts "
               "all of them).")
# The same tip for the ML-first pipeline: tools/live_demo.sh starts the earlier
# rules-first pipeline, so it is not offered there.
TIP_PRODUCE_MLFIRST = ("produce.py stands in for the drones: it sends the recorded flights "
                       "into Kafka as if the swarm were flying now. In a real deployment the "
                       "swarm itself is the sender. The messages carry no attack name; the "
                       "pipeline finds out by itself. One detect.py and one respond.py per "
                       "model lane must run too, and sink.py archives them (README, Running).")
TIP_OFFLINE = ("Runs the same pipeline code on the recordings inside the dashboard, without "
               "Kafka. A fallback for when the broker is not running; the thesis pipeline is "
               "the live one.")
# The COMPONENTS list in the left panel, each with a one-line reason it is there.
COMPONENTS = [
    ("Redpanda (Kafka API), 4 partitions",
     "The message broker the telemetry streams through. Redpanda speaks the Kafka "
     "protocol. The topic is split into 4 partitions so up to 4 detector processes can "
     "share the work; each drone's messages always go to the same partition (keyed by "
     "drone), so their order is kept."),
    ("Data contract ODCS v3.2.0",
     "contracts/uav_telemetry.odcs.yaml, in the Open Data Contract Standard v3.2.0: "
     "every telemetry field, its type and allowed range, written down once. The data "
     "quality checks follow it, and the Soda Core checks are generated from it."),
    ("Data quality, 5 dimensions",
     "Every record is checked for completeness, validity, timeliness, uniqueness and "
     "consistency (ISO/IEC 25012). A faulty record is quarantined, so a broken sensor is "
     "not mistaken for an attack."),
    ("4 rules, STRIDE-tagged",
     "One rule per attack type: Sybil, suppression (Critical Node), data manipulation, "
     "MITM. Each is tagged with its STRIDE threat category (Spoofing, Tampering, Denial "
     "of service...), the standard threat model, so it is clear which threat it covers."),
    ("IF, One-Class SVM, RF, graph",
     "The ML step. Isolation Forest and One-Class SVM learn only normal flights and flag "
     "anything unusual, including attacks never seen in training. Random Forest is "
     "trained on labelled windows and gives the trust verdict. Graph: PageRank on who "
     "talks to whom, which shows a drone becoming oddly central."),
    ("Trust states: SPRT, 15 s pending window",
     "Each drone is Trustworthy, Monitor or Malicious. SPRT (Wald's sequential test) "
     "adds up the evidence window by window and decides as soon as there is enough, at "
     "set error rates (1% false isolation, 5% miss). An isolation is applied automatically "
     "15 s, one window, after the decision."),
    ("S3 Parquet + quarantine",
     "Every message is archived in S3 as Parquet with its verdict, so a run can be "
     "scored, reported and audited afterwards (step 7). Records that failed data quality "
     "keep the verdict QUARANTINE there and are also copied under a separate quarantine "
     "prefix, so the bad data can be inspected on its own."),
]
# ML-first pipeline (UAV_LANE / UAV_COMPARE_LANES set): rules label, ML decides
COMPONENTS_MLFIRST = {
    "4 rules, STRIDE-tagged": ("4 rules, type labels only",
        "One rule per attack type: Sybil, suppression (Critical Node), data manipulation, "
        "MITM, each tagged with its STRIDE threat category. In the ML-first pipeline a rule "
        "only names the attack type; it never isolates a drone."),
    "IF, One-Class SVM, RF, graph": ("ML: 5 model lanes, kNN lane shown",
        "The ML step scores every drone every 15 s window. Each model (Random Forest, "
        "XGBoost, SVM, k-Nearest Neighbours, Logistic Regression) runs in its own Kafka lane "
        "on the same stream, gives P(attack) and the likely type, and decides and isolates "
        "on its own lane. The dashboard follows the kNN lane and shows the other four for "
        "comparison; all five lanes are archived. Isolation "
        "Forest, One-Class SVM and PageRank are off in the deployed bundles (CUSUM h = inf), "
        "so they never change a decision."),
}
TIP_FLIGHT = ('A recorded swarm flight is the input, like a log file streamed again. The pipeline is not told which drones attack or how; ground truth is used only to score the run in step 7.')


# =====================================================================
# left panel: run control
# =====================================================================
def _new_player(session: str, fault: str | None, ml: bool, speed: int, src: str) -> None:
    note = None
    try:
        if src.startswith("s3://"):
            C.set_source(src)                        # raw zone in S3 (sources.py)
        ss.player = Player(session, fault=fault or None, fault_rate=0.05, ml=ml, speed=speed)
    except Exception as e:                           # noqa: BLE001
        local = C.ATTACK_SESSIONS.get(session)
        if src.startswith("s3://") and local is not None and local.exists():
            # S3 not reachable: fall back to the local copy, and say so
            note = f"S3 raw zone not reachable ({e}); playing the local folder instead."
            src = str(C.SESSIONS_DIR)
            ss.player = Player(session, fault=fault or None, fault_rate=0.05, ml=ml, speed=speed)
        else:
            ss.player, ss.running = None, False
            ss.last_error = f"Could not load the data from {src}: {e}"
            return
    ss.state, ss.feed, ss.last_error = ss.player.state, None, note
    import replay as R
    try:
        sm = R.summarise(session)
        total = sm["pre_attack_seconds"] + sm["attack_seconds"]
    except Exception:                                # noqa: BLE001
        total = None
    n = len(FLIGHTS) - len(ss.playlist)
    name = f"Flight {n} of {len(FLIGHTS)}" if ss.get("all_mode") else flight_name(session)
    ss.run_info = {"source": src, "scenario": name,
                   "fault": FAULT_LABEL.get(fault, "none") if fault else "none",
                   "speed": f"{speed}×", "total_s": total or ss.run_info.get("total_s"),
                   "key": (session, fault, ml, src)}
    ss.pop("drone_pick", None)


with st.sidebar:
    st.markdown(f'<div class="uv-brand"><span class="uv-logo">{icon("drone", 18)}</span>'
                f'<span>UAV Trust Pipeline</span></div>', unsafe_allow_html=True)
    # Live (Kafka) is the pipeline; Replay is the offline fallback under Test
    # options (2026-12-07: the thesis is the live pipeline).
    mode = "Replay" if ss.get("offline") else "Live"
    if mode != ss.source:
        ss.source, ss.running, ss.player, ss.feed = mode, False, None, None
        ss.state = LiveState()
    if mode == "Replay":
        s3_default = os.environ.get("UAV_SOURCE", "")
        have_model = MODEL_PATH.exists()
        # One RUN block (2026-12-07): the separate "1 · DATA" block repeated what
        # Test options > Data source already chooses, so it is now one line under RUN.
        st.markdown(f'<div class="sb-h">RUN{info(TIP_RUN)}</div>', unsafe_allow_html=True)
        # the test options are read first so this line can show their choice
        opts = st.container()
        run_box = st.container()
        with st.expander("Test options (demo and debugging)", expanded=True):
            st.markdown(f'<div class="sb-c">Not needed for a normal run{info(TIP_TEST)}</div>',
                        unsafe_allow_html=True)
            st.toggle("Offline replay, no Kafka", key="offline", help=TIP_OFFLINE)
            where = st.radio("Data source", ["Automatic", "Local folder", "S3 raw zone"],
                             help="Automatic: the S3 raw zone when UAV_SOURCE is set, "
                                  "otherwise the local folder.")
            if where == "S3 raw zone":
                src = st.text_input("S3 prefix", value=s3_default or "s3://<bucket>/uav/raw/",
                                    help="Downloaded once and checked against the SHA-256 "
                                         "manifest (tools/upload_raw.py writes it).")
            elif where == "Local folder" or not s3_default.startswith("s3://"):
                src = str(C.SESSIONS_DIR)
            else:
                src = s3_default
            session = st.selectbox("Play one flight only", [ALL] + FLIGHTS,
                                   format_func=flight_name,
                                   help="By default every recorded flight is played in turn. "
                                        "Pick one to show or debug a single recording. "
                                        "The scenario in each name is the simulator's ground "
                                        "truth (the attack it launched in that recording). "
                                        "Only this list shows it: the pipeline never reads it, "
                                        "and step 7 uses it only to score the run.")
            fault = st.selectbox("Inject a sensor fault", list(FAULT_LABEL),
                                 format_func=lambda f: FAULT_LABEL[f],
                                 help="Corrupts 5% of records with a realistic, harmless "
                                      "sensor fault (noise, dropout, GPS jump...). Shows that "
                                      "data quality catches faulty data without the pipeline "
                                      "calling the drone an attacker. 5% is a demonstration "
                                      "default, not a measured rate: field studies report from "
                                      "about 2% bad readings to over 25% dropouts, so "
                                      "tools/sweep_fault_rate.py tests 1, 5, 10, 20 and 50%.")
            use_ml = st.toggle("ML and trust states", value=have_model, disabled=not have_model,
                               help="On by default. Off runs data quality and rules only. "
                                    "Needs models/ml.joblib (python train_ml.py --states).")
        with opts:
            what = "all recorded flights" if session == ALL else flight_name(session)
            where_txt = "S3 raw zone" if src.startswith("s3://") else "local folder"
            st.markdown(f'<div class="sb-c" title="{esc(src)}">Plays {esc(what)} from the '
                        f'{esc(where_txt)}{info(TIP_LOAD)}</div>', unsafe_allow_html=True)
        with run_box:
            speed = st.select_slider("Speed", SPEEDS, value=10,
                                     format_func=lambda v: f"{v}×",
                                     help="Session seconds per real second. The 15 s override "
                                          "window always runs in real seconds.")
        with run_box:
            key = (session, fault, use_ml, src)
            b1, b2 = st.columns(2)
            p = ss.player
            label = "Pause" if ss.running else ("Resume" if p and not p.done
                                               and ss.run_info.get("key") == key else "Start")
            if b1.button(label, type="primary", use_container_width=True):
                if label == "Start":
                    ss.all_mode = session == ALL
                    ss.playlist = FLIGHTS[1:] if ss.all_mode else []
                    ss.flight_log = []
                    ss.play_args = (fault, use_ml, src, key)
                    _new_player(FLIGHTS[0] if ss.all_mode else session, fault, use_ml, speed, src)
                    ss.run_info["key"] = key
                    ss.running = ss.player is not None
                    ss.step = "overview"
                else:
                    ss.running = not ss.running
                ss.last_tick = time.time()
                st.rerun()
            if b2.button("Reset", use_container_width=True):
                ss.player, ss.running, ss.state, ss.run_info = None, False, LiveState(), {}
                ss.playlist, ss.flight_log = [], []
                st.rerun()
            if ss.player is not None:
                ss.player.speed = speed
                ss.run_info["speed"] = f"{speed}×"
                if not ss.player.done and st.button("Jump to end", use_container_width=True,
                                                    help="Process the rest at once."):
                    ss.player.advance(None)
                    ss.running = bool(ss.playlist)       # "All flights" goes on to the next
                    st.rerun()
    else:
        st.markdown(f'<div class="sb-h">KAFKA{info(TIP_KAFKA)}</div>', unsafe_allow_html=True)
        start = st.selectbox("Start from", ["New messages only", "Beginning of topics"],
                             help="New messages only: show what arrives from now on, the "
                                  "normal live view. Beginning of topics: read again "
                                  "everything Kafka still holds, for example after the "
                                  "dashboard was restarted in the middle of a run.")
        # ML-first: every model is its own lane (UAV_COMPARE_LANES lists them).
        # Every lane decides and isolates on its own topics. The dashboard follows
        # one lane (UAV_LANE, default kNN): its decisions drive the tiles and
        # drone states; the other lanes are archived too and are shown per drone
        # and in the model comparison. The lanes never combine. UAV_LANE=all keeps
        # the earlier combined view of all models.
        lanes = [x for x in os.environ.get("UAV_COMPARE_LANES", "").split(",") if x]
        lane = C.LANE
        if lanes:
            from feed import ALL_LANES, MODEL_NAMES, short_models
            lane = C.LANE or "knn"
            if lane == ALL_LANES:
                from feed import QUORUM
                q = max(1, min(QUORUM, len(lanes)))
                st.caption(f"Models: all {len(lanes)} together ({', '.join(lanes)}), "
                           f"each deciding on its own Kafka lane. A drone counts as isolated "
                           f"when at least {q} of {len(lanes)} models isolate it.")
            else:
                st.caption(f"Shown: {MODEL_NAMES.get(lane, lane)} lane (tiles and drone "
                           f"states). Compared: {short_models([m for m in lanes if m != lane])}. "
                           "Every lane decides and isolates on its own topics; all are archived.")
        if st.button("Connect", type="primary", use_container_width=True):
            try:
                from feed import KafkaFeed
                ss.lane = lane
                ss.feed = KafkaFeed(start="latest" if start.startswith("New") else "earliest",
                                    lane=lane, compare=lanes)
                ss.state, ss.last_error, ss.running = LiveState(), None, True
                ss.run_info = {"source": f"Kafka {C.BOOTSTRAP}"
                               + (f" · {MODEL_NAMES.get(lane, lane)} lane shown, "
                                  f"{len(lanes) - 1} more lanes compared"
                                  if lanes and lane != "all" else
                                  f" · all {len(lanes)} models" if lanes else
                                  f" · model {lane}" if lane else ""), "total_s": None}
                ss.flight_log = []
            except Exception as e:                   # noqa: BLE001
                ss.feed, ss.running = None, False
                ss.last_error = f"Could not connect to {C.BOOTSTRAP}: {e}"
            st.rerun()
        # What the stand-in sender broadcasts. Only picks the command below:
        # the dashboard sends nothing and the pipeline is never told.
        from dashboard.common import mlfirst_mode as _mlf_tip
        st.markdown(f'<div class="sb-h">SENDER'
                    f'{info(TIP_PRODUCE_MLFIRST if _mlf_tip() else TIP_PRODUCE)}</div>',
                    unsafe_allow_html=True)
        send = st.selectbox("Flights to send", [ALL] + FLIGHTS, format_func=flight_name,
                            help="All recorded flights is the normal run. One flight is for "
                                 "showing a single recording on demand. Either way this only "
                                 "chooses what the stand-in sender broadcasts: the messages "
                                 "carry no attack name, and the pipeline is never told.")
        cmd = "python produce.py" + ("" if send == ALL else f" {send}") + " --speed N"
        st.markdown(f'<div class="sb-c">Run in a terminal:<br><code>{esc(cmd)}</code><br>'
                    'N = playback speed: 1 is real time (the thesis run of the recorded '
                    'flights), 5 five times faster. Step 1 shows the speed it measures.</div>',
                    unsafe_allow_html=True)
        # Test options (the offline replay toggle) only when asked for: the
        # dashboard shows the live Kafka pipeline (Ashir, 2026-12-10)
        if os.environ.get("UAV_TEST_OPTIONS") == "1":
            with st.expander("Test options (demo and debugging)"):
                st.markdown(f'<div class="sb-c">Not needed for a normal run{info(TIP_TEST)}</div>',
                            unsafe_allow_html=True)
                st.toggle("Offline replay, no Kafka", key="offline", help=TIP_OFFLINE)
    st.markdown(f'<div class="sb-h">COMPONENTS{info(TIP_COMP)}</div>', unsafe_allow_html=True)
    st.markdown("".join(f'<div class="sb-c sb-li">● {esc(name)}{info(tip)}</div>'
                        for name, tip in (
                            [COMPONENTS_MLFIRST.get(n, (n, t)) for n, t in COMPONENTS]
                            if (C.LANE or os.environ.get("UAV_COMPARE_LANES")) else COMPONENTS)),
                unsafe_allow_html=True)


# =====================================================================
# main view (refreshes every second while running)
# =====================================================================
def _log_flight(state: LiveState) -> None:
    sc = state.run_scorecard() or {}
    ss.flight_log.append({
        "Flight": ss.run_info.get("scenario", "").split(" of ")[0],
        "Messages": state.messages,
        "Attackers caught": f"{len(sc.get('caught', []))} of {len(sc.get('attacked', []))}",
        "Honest drones raised": len(sc.get("false_alerts", [])),
        "Quarantined records": state.dq_quarantined})


def render() -> None:
    p = ss.player
    now = time.time()
    if ss.source == "Replay" and p is not None:
        if ss.running and (not p.done or ss.playlist):
            p.advance((now - ss.last_tick) * p.speed)
            if p.done and ss.playlist:               # "All flights": the next one
                _log_flight(p.state)
                fault, use_ml, src, key = ss.play_args
                _new_player(ss.playlist.pop(0), fault, use_ml, int(p.speed), src)
                ss.run_info["key"] = key
                ss.last_tick = now
                st.rerun()
            if p.done:                               # redraw the left panel too
                if ss.get("all_mode"):
                    _log_flight(p.state)
                    ss.all_mode = False
                ss.running = False
                ss.last_tick = now
                ss.state = p.state
                st.rerun()
        else:
            p.tick()                                 # countdowns still run when paused
        ss.last_tick = now
        ss.state = p.state
    elif ss.feed is not None:
        try:
            ss.feed.drain(ss.state)
            ss.feed.finish_if_idle(ss.state)          # the last flight: score it when quiet
            if getattr(ss.feed, "flight", None):     # all recorded flights: which one
                ss.run_info["scenario"] = f"Flight {ss.feed.flight}"
                ss.flight_log = ss.feed.flight_log
        except Exception as e:                       # noqa: BLE001
            ss.last_error = f"Kafka read failed: {e}"
    state: LiveState = ss.state
    running = ss.running and (p is None or not p.done)

    over = ss.feed is not None and bool(getattr(ss.feed, "session_over", False))
    if over:
        # the last flight is closed (stream quiet 20 s): the session has ended.
        # A new sender run needs Connect again (it restarts at flight 1).
        running = False
    if p is not None and p.done:
        pill = '<span class="uv-pill">■ Finished</span>'
    elif over:
        pill = (f'<span class="uv-pill">■ Finished · stream quiet since t = {state.clock} s'
                f'</span>')
    elif running:
        pill = (f'<span class="uv-pill run">● Running · t = {state.clock} s'
                f'{" · " + ss.run_info.get("speed", "") if ss.source == "Replay" else ""}</span>')
    elif state.messages:
        pill = f'<span class="uv-pill">❚❚ Paused at t = {state.clock} s</span>'
    else:
        pill = '<span class="uv-pill">Ready</span>'
    c1, c3, c2 = st.columns([3.4, 1.1, 1], vertical_alignment="center")
    with c3:
        from dashboard.common import mlfirst_mode as _mlf
        if st.button("Compare models" if _mlf() else "Compare methods", use_container_width=True,
                     type="primary" if ss.step == "compare" else "secondary",
                     help=("The five model lanes side by side: this stream, then the "
                           "ML-first AWS results" if _mlf() else
                           "Every detection method side by side: live agreement, then "
                           "scored against the labels when each flight ends")):
            ss.step = "compare"
            st.rerun()
    with c1:
        st.markdown(f'<div class="uv-head"><h2 style="margin:0;font-size:22px">Live pipeline</h2>'
                    f'{pill}<span class="uv-sub" style="margin:0">'
                    f'{esc(ss.run_info.get("scenario", ""))}'
                    f'{" · " + esc(ss.run_info.get("source", "")) if ss.run_info else ""}</span></div>',
                    unsafe_allow_html=True)
    with c2:
        if st.button("Overview", use_container_width=True,
                     type="primary" if ss.step == "overview" else "secondary"):
            ss.step = "overview"
            st.rerun()
    if ss.last_error:
        st.error(ss.last_error)

    s = _summary(state)
    pipeline_map(state, s, running, ss.run_info.get("total_s"))
    if not state.messages and ss.step == "overview":
        from dashboard.common import mlfirst_mode as _mlf_start
        if ss.feed is not None and _mlf_start():
            msg = ("Connected to Kafka. Waiting for messages: start one detector and one "
                   "responder per model lane (`UAV_LANE=knn python detect.py --contract "
                   "--ml-first <bundle>`, `UAV_LANE=knn python respond.py --model <bundle>`), "
                   "the sink, and then the sender, `python produce.py --speed 1`. The README "
                   "(Running) lists the commands; `bash tools/mlfirst_run.sh` starts them all "
                   "during a full run.")
        elif ss.feed is not None:
            msg = ("Connected to Kafka. Waiting for messages: start `python detect.py --ml "
                   "--contract`, `python respond.py` and the sender, `python produce.py "
                   "--speed 1`.")
        elif ss.source == "Live" and _mlf_start():
            msg = ("Press **Connect** in the left panel, then start the pipeline: one "
                   "detector and one responder per model lane, the sink, and the sender, "
                   "`python produce.py --speed 1`, which streams every recorded flight into "
                   "Kafka (README, Running). `bash tools/mlfirst_run.sh` starts all of them "
                   "during a full run.")
        elif ss.source == "Live":
            msg = ("Press **Connect** in the left panel, then start the sender: `python "
                   "produce.py --speed 1` streams every recorded flight into Kafka and the "
                   "pipeline classifies the drones as the messages arrive. "
                   "`bash tools/live_demo.sh` starts the broker, detector and responder too.")
        else:
            msg = ("Offline replay. Press **Start** in the left panel. Every recorded flight is "
                   "streamed through the pipeline in turn; drones are classified as their "
                   "messages flow through it.")
        st.info(msg)
        return
    step = ss.step
    if step == "compare":
        from dashboard.common import mlfirst_mode
        if mlfirst_mode():
            # ML-first pipeline: the five model lanes and the ML-first AWS results
            # (Ashir, 2026-12-13); the frozen pipeline's page is not shown here
            from dashboard.compare_mlfirst import page as compare_page
        else:
            from dashboard.compare import page as compare_page
        compare_page(state, ss.feed)
        return
    if step == "overview":
        live_overview(state, s)
    elif step == "replay":
        replay_view(state, ss.run_info)
    elif step == "kafka":
        _tab_ingest(state, ss.feed is not None)
    elif step == "dq":
        _tab_dq(state)
    elif step == "rules":
        _tab_rules(state, s)
    elif step == "ml":
        _tab_ml(state, s)
    elif step == "trust":
        _tab_response(state, s, True)
        with st.expander("Drone details: trust over time, evidence, the swarm"):
            _tab_overview(state, s, ss.feed is not None)
    elif step == "store":
        storage_view(state)
        from dashboard.common import mlfirst_mode as _mlf
        st.caption("The five models compared, on this stream and in the AWS runs: **Compare "
                   "models** (top right)." if _mlf() else
                   "Every method compared, live and offline: **Compare methods** (top right).")


_every = 1.0 if ss.running else (1.0 if any(
    i.action == "ISOLATE_PENDING" for i in ss.state.incidents.values()) else None)
st.fragment(run_every=_every)(render)()

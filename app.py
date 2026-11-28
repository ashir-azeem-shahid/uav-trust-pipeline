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

Run:  streamlit run app.py
      (on a server: --server.address 0.0.0.0 --server.port 8501)
"""

from __future__ import annotations

import html
import json
import time
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

import config as C
import rules as RL
from feed import ATTACK_LABEL, DQ_DIMENSIONS, LiveState, build_offline
from ml import MODEL_PATH

st.set_page_config(page_title="UAV Trust Pipeline", layout="wide",
                   initial_sidebar_state="collapsed")

ROOT = Path(__file__).resolve().parent


def _alt_theme() -> dict:
    """Charts on white cards: white background, quiet grid and axes."""
    axis = {"gridColor": "#eef0f3", "domainColor": "#e2e5ea", "tickColor": "#e2e5ea",
            "labelColor": "#556070", "titleColor": "#556070", "labelFontSize": 11,
            "titleFontSize": 11.5, "titleFontWeight": 500}
    return {"config": {"background": "#ffffff", "view": {"stroke": None},
                       "axis": axis, "legend": {"labelColor": "#556070"},
                       "font": "Inter, Segoe UI, system-ui, sans-serif"}}


alt.themes.register("uav", _alt_theme)
alt.themes.enable("uav")


def _chart(c, **kw):
    """Our chart theme, not Streamlit's (which would override it)."""
    return st.altair_chart(c, theme=None, **kw)

# =====================================================================
# vocabulary -- every label and explanation in one place
# =====================================================================
SESSION_LABEL = {
    "CriticalNode": "Critical Node",
    "MITM": "Man-in-the-middle",
    "DataManipulation": "Data manipulation",
    "DataManipulation2": "Data manipulation (2)",
    "Sybil": "Sybil",
}
FAULT_LABEL = {
    None: "None",
    "sensor_noise": "Sensor noise",
    "out_of_range": "Out-of-range value",
    "trust_corrupt": "Corrupt trust value",
    "dropout": "Sensor dropout",
    "duplicate": "Duplicate delivery",
    "position_jump": "GPS position jump",
}
# Stage explanations: the (i) tooltips. One or two sentences each.
INFO = {
    "ingest": "Every telemetry exchange between drones arrives through Kafka, "
              "keyed by drone so all evidence about one drone stays in order on "
              "one partition.",
    "dq": "Five checks score every record: completeness, validity, timeliness, "
          "uniqueness, consistency. Broken records are quarantined. Poor data is "
          "kept apart from trust: a faulty sensor is not an attacker.",
    "rules": "The fast first check. Four simple rules, one per attack type, each "
             "naming the attack and explaining why. Drones caught here skip the ML "
             "stage.",
    "ml": "Scores only drones the rules have not caught, once per "
          f"{C.WINDOW_SECONDS} s window. A Random Forest gives P(compromised) and the "
          "most likely attack type; an Isolation Forest flags unusual traffic for "
          "the watch list.",
    "response": "Rule alerts are isolated automatically after a short countdown, "
                "which the operator can hold. ML alerts wait for an operator. Every "
                "decision is published to Kafka.",
    "eval": "How well the pipeline did. This run is checked against the recording's "
            "ground truth; the offline results compare rules, ML and the cascade "
            "over all sessions.",
    "alerts": "Drones with an attack alert from a rule or the ML classifier, with "
              "the attack type named and the layer that caught it.",
    "swarm": "Every drone, alerted drones first, then lowest trust. Click a column "
             "header to sort.",
    "drone": "The selected drone: its trust, ML score and data quality over time, "
             "and the evidence behind any alert.",
    "trust": "Trust comes from the simulator's trust model, one dot per answered "
             "exchange. Timeouts carry no score.",
}
RULES = [
    ("Sybil", "Sybil",
     "An identity not in the fleet registry that receives requests but never "
     "sends anything itself."),
    ("CriticalNode", "Critical Node",
     f"{RL.DEFAULT_STREAK}+ requests in a row unanswered while the drone still "
     "completes its own: alive and in range, but refusing."),
    ("DataManipulation", "Data manipulation",
     "5 reports in a row that break physics, such as rotors stopped while the "
     "drone is in the air."),
    ("MITM", "Man-in-the-middle",
     "Most requests lost in both directions and answers delayed by a second or "
     "more."),
]
DIM_HELP = {
    "completeness": "Required fields present for this exchange type.",
    "validity": "Values inside physical envelopes fitted on the clean baseline.",
    "timeliness": "Time since this drone's previous report: degrades after 30 s, "
                  "fails at 120 s.",
    "uniqueness": "The same payload from the same requester in the same second.",
    "consistency": "Speed implied by consecutive positions is possible "
                   "(<= 15 m/s) and agrees with the declared speed.",
}
# Status = icon + word, so colour is never the only signal (WCAG 1.4.1).
STATUS = {
    "ISOLATED": ("⊘ Isolated", "#5b21b6"),
    "FLAGGED": ("⛔ Attack", "#b42318"),
    "WATCH": ("◉ Watch", "#0e6a8a"),
    "LOW": ("⚠ Low trust", "#a15c07"),
    "DEGRADED": ("◐ Degraded", "#7a5b00"),
    "TRUSTED": ("✓ Trusted", "#067647"),
    "UNKNOWN": ("– No data", "#556070"),
}
STATUS_RANK = {k: i for i, k in enumerate(STATUS)}
TEXT_COLOR = {label: color for label, color in STATUS.values()}
TEXT_COLOR.update({"✓ Attacker": "#067647", "✗ False alarm": "#a15c07",
                   "● Open": "#b42318", "⊘ Isolated": "#5b21b6",
                   "✗ Dismissed": "#556070", "↺ Released": "#556070",
                   "⏸ Waiting for operator": "#a15c07"})
METHOD = {"rules": "Rules only", "ml": "ML only", "cascade": "Cascade"}
SERIES_COLOR = {"Trust": "#2457c5", "ML score": "#6941c6", "Data quality": "#9aa3b2"}

# Simple line icons, drawn for this dashboard (24x24, stroke = currentColor)
_ICON = {
    "ingest": '<path d="M4 12a8 8 0 0 1 16 0"/><path d="M7.5 12a4.5 4.5 0 0 1 9 0"/>'
              '<path d="M12 14v6M9 17l3 3 3-3"/>',
    "dq": '<path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z"/>'
          '<path d="M9 12l2 2 4-4"/>',
    "rules": '<path d="M10 6h10M10 12h10M10 18h10"/><path d="M3.5 6l1.5 1.5L7.5 5'
             'M3.5 12l1.5 1.5L7.5 11M3.5 18l1.5 1.5L7.5 17"/>',
    "ml": '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" '
          'width="5" height="5" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3'
          'M3 15h3M18 9h3M18 15h3"/>',
    "response": '<circle cx="12" cy="12" r="8.5"/><path d="M8.5 8.5l7 7"/>',
    "eval": '<path d="M4 20h16"/><rect x="6" y="11" width="3" height="6" rx=".5"/>'
            '<rect x="11" y="7" width="3" height="10" rx=".5"/><rect x="16" y="13" '
            'width="3" height="4" rx=".5"/>',
    "drone": '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/>'
             '<circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="18" r="2.5"/>'
             '<rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M8 8l1.5 '
             '1.5M16 8l-1.5 1.5M8 16l1.5-1.5M16 16l-1.5-1.5"/>',
}


def icon(name: str, size: int = 16) -> str:
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" '
            f'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{_ICON[name]}</svg>')


def info(text: str) -> str:
    """An (i) with a tooltip. Hover or keyboard focus shows it."""
    t = html.escape(text)
    return (f'<span class="uv-info" tabindex="0" role="note" aria-label="{t}">i'
            f'<span class="uv-tip">{t}</span></span>')


def esc(x) -> str:
    return html.escape(str(x))


# =====================================================================
# styling: neutral surfaces, one accent, colour only for status.
# Text colours meet WCAG AA (4.5:1) on their backgrounds.
# =====================================================================
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
:root{--bg:#f5f6f8;--surface:#fff;--border:#e2e5ea;--text:#1d2433;--muted:#556070;
 --faint:#6b7483;--accent:#2457c5;--accent-bg:#eef3fc;--crit:#b42318;--crit-bg:#fef3f2;
 --warn:#a15c07;--warn-bg:#fffaeb;--ok:#067647;--ok-bg:#ecfdf3;--info:#0e6a8a;
 --info-bg:#ecf7fb;--ml:#6941c6;--ml-bg:#f4f1fd;--iso:#5b21b6;--iso-bg:#f3effd}
html, body, .stApp, [class*="css"] {font-family:"Inter","Segoe UI",system-ui,sans-serif;}
.stApp {background:var(--bg); color:var(--text);}
.block-container {padding-top:1.2rem; padding-bottom:2rem; max-width:1480px;}
header[data-testid="stHeader"] {background:transparent; height:0;}
div[data-testid="stToolbar"], .stDeployButton {display:none;}
div[data-testid="stStatusWidget"] {visibility:hidden;}
section[data-testid="stSidebar"], div[data-testid="collapsedControl"] {display:none;}
/* cards = bordered containers */
/* the innermost bordered container holding a section header is a card */
div[data-testid="stVerticalBlockBorderWrapper"]:has(.uv-ch):not(:has(div[data-testid="stVerticalBlockBorderWrapper"] .uv-ch)) {
  background:var(--surface); border:1px solid var(--border)!important; border-radius:10px;}
/* top bar */
.uv-brand {display:flex; align-items:center; gap:10px; font-weight:650;
  font-size:clamp(14px, 1.25vw, 17px); white-space:nowrap;
  height:40px;}
.uv-logo {width:30px; height:30px; border-radius:7px; background:var(--text); color:#fff;
  display:grid; place-items:center;}
.uv-mode {font-size:12px; font-weight:600; color:var(--muted); border:1px solid var(--border);
  border-radius:999px; padding:2px 10px; display:inline-flex; gap:6px; align-items:center;
  background:var(--surface);}
.uv-mode .d {width:7px; height:7px; border-radius:50%; background:var(--faint);}
.uv-mode.live {color:var(--ok);} .uv-mode.live .d {background:var(--ok);}
.uv-sub {color:var(--muted); font-size:13px; margin:2px 0 12px;}
/* (i) tooltip */
.uv-info {display:inline-grid; place-items:center; width:15px; height:15px; border-radius:50%;
  border:1.3px solid var(--faint); color:var(--faint); font:italic 700 9.5px/1 Georgia,serif;
  cursor:help; position:relative; vertical-align:middle; margin-left:4px; outline:none;}
.uv-info:focus-visible {box-shadow:0 0 0 2px var(--accent);}
.uv-tip {display:none; position:absolute; top:21px; left:-12px; width:270px; z-index:50;
  background:var(--text); color:#fff; font:400 12.5px/1.45 Inter,system-ui,sans-serif;
  padding:9px 11px; border-radius:6px; box-shadow:0 6px 20px rgba(0,0,0,.18);
  text-transform:none; letter-spacing:0; text-align:left;}
.uv-info:hover .uv-tip, .uv-info:focus .uv-tip {display:block;}
/* pipeline strip */
.uv-steps {display:grid; grid-template-columns:repeat(6,1fr); background:var(--surface);
  border:1px solid var(--border); border-radius:10px; margin-bottom:4px;}
.uv-step {padding:13px 15px; border-right:1px solid var(--border); position:relative; min-width:0;}
.uv-step:last-child {border-right:0;}
.uv-step:first-child {border-radius:10px 0 0 10px;} .uv-step:last-child {border-radius:0 10px 10px 0;}
.uv-sh {display:flex; align-items:center; gap:7px; font-size:12.5px; font-weight:600;
  color:var(--muted); white-space:nowrap;}
.uv-ic {width:26px; height:26px; border-radius:6px; display:grid; place-items:center;
  background:#f0f2f5; color:var(--text); flex:none;}
.uv-n {font-size:11px; color:var(--faint);}
.uv-v {font-size:22px; font-weight:650; margin-top:7px; letter-spacing:-.01em; white-space:nowrap;}
.uv-v.crit {color:var(--crit);} .uv-v.ml {color:var(--ml);}
.uv-d {font-size:12px; color:var(--muted); margin-top:1px; line-height:1.35;}
.uv-step .chev {position:absolute; right:-9px; top:50%; transform:translateY(-50%); z-index:2;
  width:18px; height:18px; border-radius:50%; background:#fff; border:1px solid var(--border);
  display:grid; place-items:center; color:var(--faint); font-size:10px;}
/* section header inside a card */
.uv-ch {display:flex; align-items:center; gap:8px; margin:-2px 0 8px;}
.uv-ch h3 {margin:0; padding:0; font-size:15px; font-weight:650; color:var(--text);}
.uv-count {font-size:12px; color:var(--muted); background:#f0f2f5; border-radius:999px; padding:1px 8px;}
.uv-right {margin-left:auto; font-size:12.5px; color:var(--muted); display:flex; gap:8px; align-items:center;}
/* chips (icon + word, never colour alone) */
.uv-chip {display:inline-flex; align-items:center; gap:4px; font-size:12px; font-weight:600;
  border-radius:5px; padding:2px 8px; white-space:nowrap;}
.c-crit{color:var(--crit);background:var(--crit-bg)} .c-warn{color:var(--warn);background:var(--warn-bg)}
.c-ok{color:var(--ok);background:var(--ok-bg)} .c-info{color:var(--info);background:var(--info-bg)}
.c-rule{color:var(--text);background:#eef0f3} .c-ml{color:var(--ml);background:var(--ml-bg)}
.c-iso{color:var(--iso);background:var(--iso-bg)} .c-mut{color:var(--muted);background:#f0f2f5}
/* key/value tiles */
.uv-kv {display:grid; grid-template-columns:1fr 1fr; gap:8px; margin:10px 0 6px;}
.uv-kv div {border:1px solid var(--border); border-radius:8px; padding:7px 10px; min-width:0;}
.uv-kv span {display:block; font-size:11.5px; color:var(--muted);}
.uv-kv strong {font-size:14.5px; font-weight:600;}
.uv-tiles {display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin:4px 0 10px;}
.uv-tiles div {border:1px solid var(--border); border-radius:8px; padding:9px 12px; background:var(--surface);}
.uv-tiles > div > span {display:block; font-size:12px; color:var(--muted);}
.uv-tiles strong {font-size:20px; font-weight:650;}
/* evidence */
.uv-ev {border-left:3px solid #1d2433; padding:6px 10px; margin:6px 0; font-size:12.8px;
  background:#fafbfc; border-radius:0 6px 6px 0;}
.uv-ev.ml {border-left-color:var(--ml);} .uv-ev.watch {border-left-color:var(--info);}
.uv-ev .h {font-weight:600; font-size:12px; margin-bottom:2px; display:flex; gap:6px; align-items:center;}
.uv-label {font-size:12.5px; font-weight:600; margin-top:8px;}
.uv-legend {display:flex; gap:14px; flex-wrap:wrap; font-size:11.5px; color:var(--muted); margin:-6px 0 4px;}
.uv-legend i {display:inline-block; width:12px; height:3px; border-radius:2px; margin-right:5px; vertical-align:middle;}
.uv-legend i.dash {background:repeating-linear-gradient(90deg,currentColor 0 3px,transparent 3px 5px)!important;}
/* rule cards */
.uv-rules {display:grid; grid-template-columns:repeat(4,1fr); gap:14px;}
.uv-rc {background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:14px 16px;}
.uv-rc.hit {border-color:var(--crit); box-shadow:inset 0 3px 0 var(--crit);}
.uv-rc .t {display:flex; gap:8px; align-items:center; font-weight:650;}
.uv-rc p {color:var(--muted); font-size:12.5px; margin:8px 0 10px; min-height:56px;}
.uv-rc .s {display:flex; justify-content:space-between; gap:8px; font-size:12.5px;
  padding:6px 0; border-top:1px solid #eef0f3;}
.uv-rc .s span {color:var(--muted);}
/* funnel */
.uv-funnel {display:flex; gap:8px; align-items:stretch; flex-wrap:wrap;}
.uv-fbox {flex:1 1 150px; border:1px solid var(--border); border-radius:8px; padding:9px 12px; background:var(--surface);}
.uv-fbox > span {display:block; font-size:12px; color:var(--muted);}
.uv-fbox strong {font-size:19px;}
.uv-fbox.ml {border-color:var(--ml);} .uv-fbox.ml strong {color:var(--ml);}
.uv-arrow {align-self:center; color:var(--faint);}
.uv-count-down {text-align:center; font-size:12.5px; color:var(--muted);}
.uv-count-down b {font-size:22px; color:var(--crit); display:block;}
/* tabs */
div[data-baseweb="tab-list"] {gap:4px; border-bottom:1px solid var(--border);}
button[data-baseweb="tab"] {padding:8px 12px; font-weight:550;}
button[data-baseweb="tab"] p {font-size:14px;}
div[data-baseweb="tab-highlight"] {background:var(--accent);}
button[data-baseweb="tab"][aria-selected="true"] p {color:var(--accent);}
/* buttons */
.stButton button[kind="primary"] {background:var(--accent); border-color:var(--accent);}
.stButton button[kind="primary"]:hover {background:#1d4aa8; border-color:#1d4aa8;}
</style>
""", unsafe_allow_html=True)


@st.cache_data
def _load_json(name: str) -> dict | None:
    try:
        return json.loads((ROOT / name).read_text())
    except (OSError, ValueError):
        return None


def _attack(t: str | None) -> str:
    return ATTACK_LABEL.get(t, t) if t else "—"


def _caught(c: str | None) -> str:
    return (c or "").replace(", then ", " → ")


def _color_text(v) -> str:
    c = TEXT_COLOR.get(v)
    return f"color:{c}; font-weight:600" if c else ""


def section(title: str, tip: str, count=None, right: str = "") -> None:
    cnt = f'<span class="uv-count">{esc(count)}</span>' if count is not None else ""
    r = f'<div class="uv-right">{right}</div>' if right else ""
    st.markdown(f'<div class="uv-ch"><h3>{esc(title)}</h3>{cnt}{info(tip)}{r}</div>',
                unsafe_allow_html=True)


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
# pieces
# =====================================================================
def _summary(state: LiveState) -> dict:
    incs = list(state.incidents.values())
    rule = [i for i in incs if any(v.track == "A" for v in i.signals)]
    ml_any = [i for i in incs if any(v.track == "B-RF" for v in i.signals)]
    ml_only = [i for i in ml_any if i not in rule]
    return {
        "incs": incs, "rule": rule, "ml_any": ml_any, "ml_only": ml_only,
        "alerts": [i for i in incs if i.severity == "alert"],
        "watch": [i for i in incs if i.severity == "watch"],
        "isolated": sum(1 for i in incs if i.action == "ISOLATED"),
        "dismissed": sum(1 for i in incs if i.action == "CANCELLED"
                         or i.decision == "REJECT"),
    }


def _pipeline_strip(state: LiveState, s: dict, live: bool) -> None:
    dqs = state.dq_summary()
    sc = state.run_scorecard()

    def step(n, key, name, value, detail, css="", last=False):
        chev = "" if last else '<span class="chev" aria-hidden="true">›</span>'
        return (f'<div class="uv-step"><div class="uv-sh"><span class="uv-ic">'
                f'{icon(key)}</span><span><span class="uv-n">{n}</span> {esc(name)}'
                f'</span>{info(INFO[key])}</div><div class="uv-v {css}">{esc(value)}'
                f'</div><div class="uv-d">{esc(detail)}</div>{chev}</div>')

    rule_types = sorted({_attack(i.attack_type) for i in s["rule"]})
    n_rule, n_ml = len(s["rule"]), len(s["ml_only"])
    open_n = len(s["alerts"]) - s["isolated"] - s["dismissed"]
    rate = f"{state.rate() or 0:,.0f} msg/s now" if live else "read from the recording"
    ml_detail = (f"caught only by ML · {state.ml_windows:,} windows scored"
                 if state.ml_windows else "ML stage off for this run")
    if sc:
        ev_v = f"{len(sc['caught'])} / {len(sc['attacked'])}"
        fa = len(sc["false_alerts"])
        ev_d = f"attackers caught · {fa} false alert{'s' if fa != 1 else ''}"
    else:
        ev_v, ev_d = "Offline", "no ground truth in live mode"
    html_ = "".join([
        step(1, "ingest", "Ingest", f"{state.messages:,}", f"messages · {rate}"),
        step(2, "dq", "Data quality", f"{dqs['flagged_pct']:.1f}%",
             f"records flagged · {dqs['quarantined']:,} quarantined"),
        step(3, "rules", "Rules", f"{n_rule} drone{'s' if n_rule != 1 else ''}",
             ", ".join(rule_types) or "no rule fired", "crit" if n_rule else ""),
        step(4, "ml", "ML", f"{n_ml} drone{'s' if n_ml != 1 else ''}", ml_detail,
             "ml" if n_ml else ""),
        step(5, "response", "Response", f"{max(open_n, 0)} open",
             f"{s['isolated']} isolated · {s['dismissed']} dismissed"),
        step(6, "eval", "Evaluation", ev_v, ev_d, last=True),
    ])
    st.markdown(f'<div class="uv-steps" role="list">{html_}</div>',
                unsafe_allow_html=True)


def _status_word(inc) -> str:
    if inc.action == "ISOLATE_PENDING" and inc.due_at:
        return f"⏳ Isolating in {max(0.0, inc.due_at - time.time()):.0f} s"
    if inc.action == "ISOLATED":
        return "⊘ Isolated"
    if inc.action == "RELEASED":
        return "↺ Released"
    if inc.action == "CANCELLED" or inc.decision == "REJECT":
        return "✗ Dismissed"
    if inc.action == "AWAITING_OPERATOR":
        return "⏸ Waiting for operator"
    return "● Open"


def _truth(state: LiveState, drone: str) -> str | None:
    t = state.is_attacker(drone)
    return None if t is None else ("✓ Attacker" if t else "✗ False alarm")


def _alerts_df(state: LiveState, incs: list) -> pd.DataFrame:
    rows = []
    for i in incs:
        row = {"Drone": i.drone, "Attack type": _attack(i.attack_type),
               "Caught by": _caught(i.caught_by), "At (s)": i.alert_t,
               "Delay (s)": i.alert_delay_s}
        if state.has_ground_truth:
            row["Ground truth"] = _truth(state, i.drone)
        row["Status"] = _status_word(i)
        rows.append(row)
    return pd.DataFrame(rows)


def _table(df: pd.DataFrame, color_cols: list, height=None, config=None,
           full_width: bool = True) -> None:
    # a Styler overrides column_config number formats, so format floats here
    floats = [c for c in df.columns if pd.api.types.is_float_dtype(df[c])]
    df = df.copy()
    for c in df.columns:
        if df[c].dtype == object:
            df[c] = df[c].where(df[c].notna(), "—")
    styled = (df.style.map(_color_text, subset=[c for c in color_cols if c in df])
              .format({c: ("{:.0f}" if c.endswith("(s)") else "{:.2f}")
                       for c in floats}, na_rep="—"))
    kw = {"height": height} if height else {}
    # full_width=False for grids with progress columns: in Streamlit 1.38 their
    # auto widths and a stretched container can chase each other forever
    # (React error #185)
    st.dataframe(styled, hide_index=True, use_container_width=full_width,
                 column_config=config or {}, **kw)


def _decide(state: LiveState, inc, decision: str) -> None:
    state.decide(inc.iid, decision)
    if ss.feed is not None:
        err = ss.feed.publish_decision(inc)
        ss.last_error = (f"Decision not delivered to uav.operator: {err}"
                         if err else None)


def _actions(state: LiveState, inc, where: str) -> None:
    """Isolate / dismiss controls, matching what respond.py is doing."""
    k = f"{where}-{inc.iid}"
    c = st.columns(2)
    if inc.action == "ISOLATE_PENDING" and inc.due_at:
        left_s = max(0.0, inc.due_at - time.time())
        st.markdown(f'<div class="uv-count-down">Isolating automatically in'
                    f'<b>{left_s:.0f} s</b></div>', unsafe_allow_html=True)
        if c[0].button("Isolate now", key=f"i{k}", type="primary",
                       use_container_width=True):
            _decide(state, inc, "ACCEPT")
            st.rerun()
        if c[1].button("Hold", key=f"h{k}", use_container_width=True,
                       help="Cancel the automatic isolation; the alert stays."):
            _decide(state, inc, "REJECT")
            st.rerun()
        return
    if inc.action == "ISOLATED":
        if c[0].button("Release", key=f"l{k}", use_container_width=True,
                       help="Trust the drone again."):
            _decide(state, inc, "RELEASE")
            st.rerun()
        return
    if inc.action in ("CANCELLED", "RELEASED") or inc.decision == "REJECT":
        st.caption("Closed by the operator.")
        return
    if c[0].button("Isolate drone", key=f"i{k}", type="primary",
                   use_container_width=True,
                   help="Stop trusting this drone. In live mode the decision goes to "
                        "uav.operator and the action to uav.action."):
        _decide(state, inc, "ACCEPT")
        st.rerun()
    if c[1].button("Dismiss", key=f"d{k}", use_container_width=True,
                   help="Mark as a false alarm."):
        _decide(state, inc, "REJECT")
        st.rerun()


def _evidence(inc) -> None:
    for v in inc.signals:
        if v.track == "A":
            css, chip = "", '<span class="uv-chip c-rule">Rule</span>'
        elif v.track == "B-RF":
            css, chip = "ml", '<span class="uv-chip c-ml">ML</span>'
        else:
            css, chip = "watch", '<span class="uv-chip c-info">Anomaly</span>'
        st.markdown(f'<div class="uv-ev {css}"><div class="h">{chip} t = {v.t_session}'
                    f' s</div>{esc(v.reason)}</div>', unsafe_allow_html=True)


def _status_chip(band: str) -> str:
    css = {"ISOLATED": "c-iso", "FLAGGED": "c-crit", "WATCH": "c-info", "LOW": "c-warn",
           "DEGRADED": "c-warn", "TRUSTED": "c-ok"}.get(band, "c-mut")
    return f'<span class="uv-chip {css}">{esc(STATUS[band][0])}</span>'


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
        f'<div><span>Data quality</span><strong>{esc(f"{dq_mean:.2f}" if dq_mean is not None else "—")}'
        f' · {d.dq_flagged} flagged</strong></div></div>', unsafe_allow_html=True)

    st.markdown(f'<div class="uv-label">Trust over time{info(INFO["trust"])}</div>',
                unsafe_allow_html=True)
    if d.trust:
        df = pd.DataFrame({"t": list(d.times), "Trust": list(d.trust)})
        if d.dq and len(d.dq) == len(d.trust):
            df["Data quality"] = list(d.dq)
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
            marks.append({"t": inc.alert_t, "label": "Alert", "c": "#2457c5"})
        if marks:
            layers.append(alt.Chart(pd.DataFrame(marks)).mark_rule(
                strokeDash=[4, 3], strokeWidth=1.4).encode(
                x="t:Q", color=alt.Color("c:N", scale=None),
                tooltip=["label:N", alt.Tooltip("t:Q", title="t (s)")]))
        _chart(alt.layer(*layers).properties(height=170),
                        use_container_width=True)
        st.markdown(
            '<div class="uv-legend"><span><i style="background:#2457c5"></i>Trust</span>'
            '<span><i style="background:#6941c6"></i>ML score</span>'
            '<span><i style="background:#9aa3b2"></i>Data quality</span>'
            '<span style="color:#b42318"><i class="dash"></i>Attack start</span>'
            '<span style="color:#2457c5"><i class="dash"></i>Alert</span></div>',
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
                    '<span class="uv-chip c-rule">Rule</span> fast, explainable '
                    '<span class="uv-chip c-ml">ML</span> catches what rules miss')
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
                    if n_watch else "")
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
                    "ML score": df["p_compromised"], "Data quality": df["mean_dq"]})
                _table(out, ["Status"], height=360, full_width=False, config={
                    "Detected as": st.column_config.TextColumn(
                        "Detected as", width="medium",
                        help="Attack type named, and the layer that caught it."),
                    "Trust": st.column_config.ProgressColumn(
                        "Trust", min_value=0.0, max_value=1.0, format="%.2f",
                        help="Trust score of the drone's last answered exchange."),
                    "ML score": st.column_config.ProgressColumn(
                        "ML score", min_value=0.0, max_value=1.0, format="%.2f",
                        help="Random Forest P(compromised), latest window. Stops "
                             "updating once a rule has caught the drone."),
                    "Data quality": st.column_config.NumberColumn(
                        "Data quality", format="%.2f",
                        help="Mean data quality score of the drone's records."),
                })
    with right:
        with st.container(border=True):
            section("Drone", INFO["drone"])
            _drone_panel(state)


# =====================================================================
# 1 Ingest
# =====================================================================
def _tiles(items: list[tuple[str, str]]) -> None:
    st.markdown('<div class="uv-tiles">' + "".join(
        f'<div><span>{esc(a)}</span><strong>{esc(b)}</strong></div>' for a, b in items)
        + '</div>', unsafe_allow_html=True)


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
        x=alt.X("pred:N", sort=labels, title="Predicted",
                axis=alt.Axis(labelAngle=0, labelLimit=120)),
        y=alt.Y("true:N", sort=labels, title="True", axis=alt.Axis(labelLimit=120)))
    heat = base.mark_rect(stroke="#fff", strokeWidth=2).encode(
        color=alt.Color("share:Q", legend=None,
                        scale=alt.Scale(domain=[0, 1], range=["#f5f7fb", "#2457c5"])),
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
            st.caption("Live mode has no ground truth. Run a recorded session to see "
                       "every alert marked right or wrong.")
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
            st.markdown("**F1 per attack type**")
            _chart(alt.Chart(pd.DataFrame(per)).mark_bar(height=9).encode(
                y=alt.Y("Attack:N", title=None, axis=alt.Axis(labelLimit=160)),
                yOffset=alt.YOffset("Method:N", sort=order),
                x=alt.X("F1:Q", scale=alt.Scale(domain=[0, 1])),
                color=alt.Color("Method:N", title=None,
                                scale=alt.Scale(domain=order,
                                                range=["#9aa3b2", "#6941c6", "#2457c5"]),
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

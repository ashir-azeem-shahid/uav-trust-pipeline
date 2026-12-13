"""
dashboard/theme.py
==================
Chart theme, labels, icons and the page stylesheet.

Split out of app.py; the code is unchanged.
"""

from __future__ import annotations

import html

import altair as alt
import streamlit as st

import config as C
import rules as RL


def _alt_theme() -> dict:
    """Charts take the card's colour (transparent background), so a chart never
    shows as a white box on a grey card; quiet grid and axes in the page palette."""
    axis = {"gridColor": "#edf0f7", "domainColor": "#dfe4f2", "tickColor": "#dfe4f2",
            "labelColor": "#525c7a", "titleColor": "#525c7a", "labelFontSize": 11,
            "titleFontSize": 11.5, "titleFontWeight": 500, "labelFont": "Inter",
            "titleFont": "Inter"}
    return {"config": {"background": "transparent", "view": {"stroke": None},
                       "axis": axis,
                       "legend": {"labelColor": "#525c7a", "labelFont": "Inter",
                                  "symbolType": "circle"},
                       "title": {"font": "Inter", "color": "#18204a"},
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
    # ML-first pipeline (UAV_LANE set): the texts the Rules, ML and response
    # steps show instead (dashboard/common.mlfirst_mode)
    "rules_mlfirst": "Four rules, one per attack type, run on every record. In the ML-first "
                     "pipeline a rule only names the attack type (a label) and explains why; "
                     "it never isolates a drone and never skips the ML step. The label is "
                     "used as the type if the ML decides the drone is Malicious.",
    "ml_mlfirst": "Every drone is scored, once per "
                  f"{C.WINDOW_SECONDS} s window: the classifier gives P(attack) and the most "
                  "likely attack type, and the anomaly detectors add conformal evidence. "
                  "These readings feed the trust test, which alone decides.",
    "response_mlfirst": "ML-first: the sequential test (SPRT) on the ML readings is the only "
                        "path to Malicious. A Malicious drone is isolated automatically 15 s "
                        "after the decision; an operator may confirm or overrule within that "
                        "window, and release it later. Every decision is published to this "
                        "model's own Kafka topic.",
    "response": "With the trust-state policy (respond.py, the default) a Malicious "
                "drone is isolated automatically 15 s after the decision; an operator "
                "may confirm or overrule within that window, and release it later. "
                "Without a trained SPRT the earlier policy applies: rule alerts after "
                "a 10 s countdown, ML alerts wait for an operator. Every decision is "
                "published to Kafka.",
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
SERIES_COLOR = {"Trust": "#3b4fd8", "ML score": "#6941c6", "DQ score": "#9aa3b2"}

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

def inject_css() -> None:
    """The page stylesheet; call once after st.set_page_config."""
    st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
:root{--bg:#f3f5fa;--surface:#fff;--border:#e4e8f2;--soft:#f7f8fc;
 --shadow:0 1px 2px rgba(16,24,64,.04),0 2px 8px rgba(16,24,64,.05);--text:#18204a;--muted:#525c7a;
 --faint:#6b7494;--accent:#3b4fd8;--accent-bg:#eef1fb;--navy:#1e2a5e;--teal:#4fc1c6;--crit:#b42318;--crit-bg:#fef3f2;
 --warn:#a15c07;--warn-bg:#fffaeb;--ok:#067647;--ok-bg:#ecfdf3;--info:#0e6a8a;
 --info-bg:#ecf7fb;--ml:#6941c6;--ml-bg:#f4f1fd;--iso:#5b21b6;--iso-bg:#f3effd}
html, body, .stApp, [class*="css"] {font-family:"Inter","Segoe UI",system-ui,sans-serif;}
.stApp {background:var(--bg); color:var(--text);}
.block-container {padding-top:1.2rem; padding-bottom:2rem; max-width:1480px;}
header[data-testid="stHeader"] {background:transparent; height:0;}
div[data-testid="stToolbar"], .stDeployButton {display:none;}
div[data-testid="stStatusWidget"] {visibility:hidden;}
section[data-testid="stSidebar"] {background:#fff; border-right:1px solid var(--border);}
section[data-testid="stSidebar"] .block-container, section[data-testid="stSidebar"] > div {padding-top:1rem;}
.sb-h {font-size:12px; font-weight:700; color:var(--muted); letter-spacing:.02em; margin:14px 0 2px;}
.sb-ok {font-size:12.5px; color:var(--ok);} .sb-c {font-size:12.5px; color:var(--muted); line-height:1.7;}
/* live pipeline map (dashboard/pipeline.py): fixed rows, equal columns, so every
   node, value and label lines up at any width; text is cut with an ellipsis, never wrapped
   into the next row */
.pl-wrap {container-type:inline-size;}
.pl-map {position:relative; display:grid; grid-template-columns:repeat(7,minmax(0,1fr));
  background:linear-gradient(180deg,#e6eafb,#eef1fb); border:1px solid #d3daf5; border-bottom:0;
  border-radius:12px 12px 0 0; padding:14px 8px 50px; color:var(--navy);}
.pl-cell {display:grid; grid-template-rows:22px 72px 28px 32px 18px; justify-items:center;
  align-items:center; position:relative; min-width:0; text-align:center; padding:0 4px;}
.pl-what {display:flex; align-items:center; justify-content:center; gap:2px; width:100%;
  min-width:0; font-size:12px; color:var(--muted);}
.pl-what > span:first-child {white-space:nowrap; overflow:hidden; text-overflow:ellipsis; min-width:0;}
.pl-what .uv-info {flex:none;}
.pl-cell:nth-child(n+5) .uv-tip {left:auto; right:-12px;}
.pl-node {width:52px; height:52px; border-radius:50%; display:grid; place-items:center;
  font-weight:800; font-size:20px; position:relative; z-index:2;}
.pl-cell.on .pl-node {outline:3px solid var(--accent); outline-offset:6px;}
.pl-link {position:absolute; top:56px; left:calc(50% + 34px); width:calc(100% - 68px);
  height:4px; z-index:1; border-radius:2px;}
.pl-link .pk {position:absolute; top:-3px; width:10px; height:10px; border-radius:50%;
  background:var(--accent); box-shadow:0 0 0 2px #fff; animation:plmove 1.4s linear infinite;}
.pl-link .pk.d2 {animation-delay:.7s;}
@keyframes plmove {from{left:0} to{left:calc(100% - 10px)}}
@media (prefers-reduced-motion: reduce) {.pl-link .pk {animation:none; display:none;}}
.pl-v {font-size:18px; font-weight:700; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:100%;}
.pl-sub {font-size:11.5px; color:var(--muted); line-height:1.35; align-self:start; max-width:100%;
  display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical; overflow:hidden;}
.pl-h {font-size:11px; font-weight:700; white-space:nowrap;}
.pl-bypass {position:absolute; left:8px; right:8px; bottom:6px; height:36px; pointer-events:none;}
.pl-bypass svg {position:absolute; left:0; top:0; width:100%; height:30px;}
.pl-bypass span {position:absolute; left:64.3%; transform:translateX(-50%); bottom:0;
  font-size:11.5px; color:#16777c; font-weight:600; white-space:nowrap; background:#eef1fb; padding:0 6px;}
/* narrower screens: smaller nodes and text, same grid */
@container (max-width: 820px) {
  .pl-cell {grid-template-rows:20px 58px 24px 32px 16px;}
  .pl-node {width:40px; height:40px; font-size:16px;}
  .pl-link {top:47px; left:calc(50% + 27px); width:calc(100% - 54px);}
  .pl-v {font-size:15px;} .pl-what, .pl-sub {font-size:10.5px;} .pl-h {font-size:10px;}
}
@container (max-width: 600px) {
  .pl-what > span:first-child, .pl-sub {display:none;}
  .pl-v {font-size:13px;}
}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) {background:#eef1fb; border:1px solid #d3daf5; border-top:0; border-radius:0 0 12px 12px;
  margin-top:-1rem; padding:0 6px 12px; gap:6px!important;}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) .stButton button {background:#fff; color:var(--navy);
  border:1px solid #cbd3f2; font-weight:650; min-height:42px;}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) .stButton button:hover {border-color:var(--accent); color:var(--accent);}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) .stButton button[kind="primary"] {background:var(--accent); color:#fff; border-color:var(--accent);}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) .stButton button p {font-size:13.5px;}
.pl-btn-mark {display:none;}
/* overview */
.ov-wrap {container-type:inline-size;}
.ov-tiles {display:grid; grid-template-columns:repeat(6,minmax(0,1fr)); gap:10px; margin:14px 0 12px;}
@container (max-width: 860px) {.ov-tiles {grid-template-columns:repeat(3,minmax(0,1fr));}
  .ov-t:nth-child(n+5) .uv-tip {left:-12px; right:auto;} .ov-t:nth-child(3n) .uv-tip {left:auto; right:-12px;}}
.ov-t > span {white-space:nowrap;}
.ov-t em {white-space:nowrap; overflow:hidden; text-overflow:ellipsis;}
.ov-t {background:var(--surface); border:1px solid var(--border); border-left:4px solid var(--accent); border-radius:10px; padding:10px 14px;}
.ov-t:nth-child(n+5) .uv-tip {left:auto; right:-12px;}
.ov-t > span {display:flex; align-items:center; font-size:12.5px; color:var(--muted); font-weight:600;}
.ov-t strong {font-size:28px; font-weight:700; color:var(--text);}
.ov-t em {display:block; font-style:normal; font-size:12px; color:var(--muted);}
.dg-grid {display:grid; grid-template-columns:repeat(auto-fill,minmax(46px,1fr)); gap:5px;}
.dg {height:42px; border-radius:6px; color:#fff; display:flex; flex-direction:column; align-items:center;
  justify-content:center; transition:background .6s; line-height:1.1;}
.dg b {font-size:12.5px;} .dg i {font-style:normal; font-size:11px; min-height:12px;}
.dg-leg {display:flex; gap:16px; flex-wrap:wrap; font-size:12.5px; color:var(--muted); margin-top:10px;}
.dg-leg i {display:inline-block; width:11px; height:11px; border-radius:3px; margin-right:5px; vertical-align:-1px;}
.dc {font-size:13px; margin:4px 0 8px; color:var(--muted);} .dc-h {display:flex; justify-content:space-between; align-items:center; color:var(--text); font-size:14px;} .dc-s {font-size:24px; font-weight:700; color:var(--crit);} .dc-bar {height:6px; background:#fbe3e0; border-radius:3px; margin-top:6px;}
.dc-bar i {display:block; height:6px; background:var(--crit); border-radius:3px; transition:width .9s linear;}
.evr {display:grid; grid-template-columns:54px minmax(0,1fr); gap:8px; font-size:13px; padding:5px 0; border-top:1px solid #eef0f3;}
.evr span:first-child {color:var(--muted);}
.evr .k.rule, .evr .k.isolate_pending {color:var(--crit); font-weight:600;}
.evr .k.isolated {color:var(--iso); font-weight:600;} .evr .k.monitor, .evr .k.feed {color:var(--warn);}
.evr .k.cleared, .evr .k.overruled, .evr .k.released {color:var(--ok);}
.uv-head {display:flex; align-items:center; gap:12px; flex-wrap:wrap; margin-bottom:10px;}
.uv-pill {font-size:12.5px; font-weight:600; border-radius:999px; padding:4px 12px; background:var(--accent-bg); color:var(--navy);}
.uv-pill.run {background:var(--ok-bg); color:var(--ok);}
/* cards = bordered containers */
/* the innermost bordered container holding a section header is a card */
div[data-testid="stVerticalBlockBorderWrapper"]:has(.uv-ch):not(:has(div[data-testid="stVerticalBlockBorderWrapper"] .uv-ch)) {
  background:var(--surface); border:1px solid var(--border)!important; border-radius:10px;}
/* top bar */
.uv-brand {display:flex; align-items:center; gap:10px; font-weight:650;
  font-size:clamp(14px, 1.25vw, 17px); white-space:nowrap;
  height:40px;}
.uv-logo {width:30px; height:30px; border-radius:7px; background:linear-gradient(135deg,#3b4fd8,#4fc1c6); color:#fff;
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
.uv-count {font-size:12px; color:var(--accent); background:var(--accent-bg); border-radius:999px; padding:1px 8px;}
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
/* chart fullscreen button: it floats outside the chart's top-right corner
   and covered the next column's labels and titles ("nfusion matrix") */
[data-testid="StyledFullScreenButton"] {display:none;}
/* buttons */
.stButton button p {white-space:nowrap;}   /* never "Relea / se" */
.stButton button[kind="primary"] {background:var(--accent); border-color:var(--accent);}
.stButton button[kind="primary"]:hover {background:#2f40b8; border-color:#2f40b8;}
/* overview panels */
.mw {padding:7px 0; border-top:1px solid #eef0f6;} .mw:first-of-type {border-top:0;}
.mw-h {display:flex; justify-content:space-between; gap:8px; font-size:13.5px;}
.mw-h span {color:var(--warn); font-weight:600; font-size:12.5px;}
.mw-bar {position:relative; height:6px; border-radius:3px; margin:6px 0 3px;
  background:linear-gradient(90deg,#d5f0e2,#fdf3c4 50%,#fbd9d3);}
.mw-bar i {position:absolute; top:-3px; width:4px; height:12px; border-radius:2px; background:var(--navy); transform:translateX(-2px);}
.mw em {font-style:normal; font-size:12px; color:var(--muted);}
.iso-r {font-size:13.5px; line-height:1.4;} .iso-r span {display:block; font-size:12.5px; color:var(--muted);}
.iso-r b {color:#3d4660;}
/* (i) tooltips that must stay inside their panel (2026-12-07 fix): in the left
   panel, in a card header and above a chart, the tooltip is anchored to the whole
   line it belongs to, not to the small (i), and is as wide as that line at most. The
   left panel clips anything wider than itself, which cut the "Not needed for a normal
   run" tooltip off; a card on the right of the page pushed its tooltip past the
   window edge. The (i) stays where it was, only the box under it moves. */
/* a tooltip never blocks the mouse: moving from one (i) to the next one under it works */
.uv-tip {white-space:normal; overflow-wrap:break-word; max-width:calc(100vw - 32px); pointer-events:none;}
section[data-testid="stSidebar"] .sb-li {margin:1px 0;}
/* the COMPONENTS list is the last thing in the panel: its tooltips open upwards */
section[data-testid="stSidebar"] .sb-li .uv-tip {top:auto; bottom:calc(100% + 6px);}
section[data-testid="stSidebar"] .sb-h, section[data-testid="stSidebar"] .sb-c,
.uv-ch, .uv-label {position:relative;}
section[data-testid="stSidebar"] .sb-h .uv-info, section[data-testid="stSidebar"] .sb-c .uv-info,
.uv-ch .uv-info, .uv-label .uv-info {position:static;}
section[data-testid="stSidebar"] .sb-h .uv-tip, section[data-testid="stSidebar"] .sb-c .uv-tip {
  left:0; right:0; width:auto; top:calc(100% + 6px);}
.uv-ch .uv-tip, .uv-label .uv-tip {left:0; right:auto; top:calc(100% + 6px); width:min(340px, 100%);}
section[data-testid="stSidebar"] {background:#fff;}

/* ---------------------------------------------------------------
   2026-12-09 visual refresh: one surface system, so nothing looks
   pasted on. Every card is white with the same radius, hairline
   border and soft shadow; anything inside a card (charts, tables,
   tiles, expanders, nested sections) is flat and takes the card's
   colour. A card is the block whose own header (.uv-ch) sits directly
   in it; a column holding several cards is not a card itself, and the block
   holding the pipeline map is the page, never a card.
   --------------------------------------------------------------- */
div[data-testid="stVerticalBlockBorderWrapper"]:has(> div > [data-testid="stVerticalBlock"] > .element-container .uv-ch):not(:has(.pl-wrap)) {
  background:var(--surface); border:1px solid var(--border)!important;
  border-radius:14px!important; box-shadow:var(--shadow); padding:16px 18px!important;}
div[data-testid="stVerticalBlockBorderWrapper"]:has(> div > [data-testid="stVerticalBlock"] > .element-container .uv-ch)
  div[data-testid="stVerticalBlockBorderWrapper"]:has(> div > [data-testid="stVerticalBlock"] > .element-container .uv-ch) {
  background:transparent; border:0!important; box-shadow:none; border-radius:0!important;
  padding:0!important;}
.uv-ch h3 {font-size:15.5px; font-weight:650; letter-spacing:-.005em;}
/* tables: rounded, hairline, header in the soft tint */
div[data-testid="stDataFrame"] {border:1px solid var(--border); border-radius:10px; overflow:hidden;}
/* expanders inside cards: flat rows, not boxes in boxes */
div[data-testid="stExpander"] details {border:1px solid var(--border); border-radius:10px; background:var(--soft);}
div[data-testid="stExpander"] summary:hover {color:var(--accent);}
/* tiles inside cards: soft tint, no border */
.uv-kv div, .uv-tiles div, .uv-fbox {background:var(--soft); border:1px solid transparent; border-radius:10px;}
.uv-fbox.ml {border-color:var(--ml);}
/* top KPI tiles and rule cards: same card language as the sections */
.ov-t, .uv-rc {border-radius:14px; box-shadow:var(--shadow); border-color:var(--border);}
.ov-t {border-left-width:4px;}
.ov-t strong {letter-spacing:-.02em;}
/* the pipeline map: the hero, softly lifted */
.pl-map {border-color:#d9e0f7; box-shadow:var(--shadow);}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) {border-color:#d9e0f7;}
div[data-testid="stHorizontalBlock"]:has(.pl-btn-mark) .stButton button {border-radius:10px;}
/* images (matplotlib figures) sit on the card without a frame */
div[data-testid="stImage"] img {border-radius:8px;}
/* inputs and buttons: one radius */
.stButton button, div[data-baseweb="select"] > div, div[data-baseweb="input"] {border-radius:10px!important;}
.stButton button:not([kind="primary"]) {background:#fff; border-color:var(--border);}
.stButton button:not([kind="primary"]):hover {border-color:var(--accent); color:var(--accent);}
section[data-testid="stSidebar"] {border-right:1px solid var(--border);}
/* data-source flow (Producer step) */
.uv-flow {list-style:none; counter-reset:f; margin:6px 0 0; padding:0; display:grid;
  grid-template-columns:repeat(3,minmax(0,1fr)); gap:10px;}
.uv-flow li {counter-increment:f; background:var(--soft); border-radius:10px; padding:10px 12px 10px 42px;
  position:relative; font-size:12.8px; color:var(--muted); line-height:1.45;}
.uv-flow li::before {content:counter(f); position:absolute; left:12px; top:10px; width:22px; height:22px;
  border-radius:50%; background:var(--accent); color:#fff; font-weight:700; font-size:12px;
  display:grid; place-items:center;}
.uv-flow li b {display:block; color:var(--text); font-size:13.5px; margin-bottom:2px;}
@media (max-width:1100px) {.uv-flow {grid-template-columns:repeat(2,minmax(0,1fr));}}
/* plain tables with a wrapping text column (rule alerts, anomaly watch list) */
.uv-table {overflow:auto; border:1px solid var(--border); border-radius:10px;}
.uv-table table {width:100%; border-collapse:collapse; font-size:13.5px;}
.uv-table th {position:sticky; top:0; background:var(--soft); color:var(--muted); font-weight:500;
  text-align:left; padding:8px 12px; border-bottom:1px solid var(--border); white-space:nowrap;}
.uv-table td {padding:8px 12px; border-bottom:1px solid #eef0f6; white-space:nowrap; vertical-align:top;}
.uv-table tr:last-child td {border-bottom:0;}
.uv-table td.n {text-align:right; font-variant-numeric:tabular-nums;}
.uv-table td.w {white-space:normal; width:100%; min-width:260px; line-height:1.45;}
</style>
""", unsafe_allow_html=True)

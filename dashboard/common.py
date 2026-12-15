"""
dashboard/common.py
===================
Pieces shared by the tabs: loaders, section headers, the pipeline strip, alert tables and operator actions.

Split out of app.py; the code is unchanged.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st

from feed import ATTACK_LABEL, LiveState
from dashboard.theme import INFO, STATUS, TEXT_COLOR, esc, icon, info

ss = st.session_state

ROOT = Path(__file__).resolve().parent.parent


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


def lane() -> str:
    """The model lane this view follows (ML-first), or "" (single-lane pipeline)."""
    import config as C
    f = st.session_state.get("feed")
    return getattr(f, "lane", None) or st.session_state.get("lane") or C.LANE


def mlfirst_mode() -> bool:
    """ML-first pipeline (2026-12-13): rules only label the attack type; the ML
    evidence test (SPRT in respond.py --model) alone decides and isolates."""
    return bool(lane())


def all_lanes() -> bool:
    """The combined view: every model lane together, no main model."""
    from feed import ALL_LANES
    return lane() == ALL_LANES


def lanes() -> list[str]:
    f = st.session_state.get("feed")
    return list(getattr(f, "lanes", None) or [lane()])


def quorum() -> int:
    """Combined view: models that must hold a decision before it shows."""
    f = st.session_state.get("feed")
    return int(getattr(f, "quorum", 1) or 1)


def shadow_text(drones) -> str:
    """One-lane view: what the other model lanes decided on these drones in the
    current flight, e.g. "Other lanes isolating: RF 1/1, XGBoost 1/1, SVM 0/1, LR 0/1"
    (drones that lane isolated or is isolating / drones). Every lane isolates on
    its own topic; this shows whether the other lanes agree with the lane shown."""
    from feed import ALL_LANES, short_models
    f = st.session_state.get("feed")
    acts = getattr(f, "lane_actions", None) or {}
    dec = getattr(f, "lane", None)
    if not acts or dec in (None, "", ALL_LANES) or len(acts) < 2:
        return ""
    drones = list(drones)
    cur = getattr(f, "flight", None)
    parts = []
    for m in [x for x in acts if x != dec]:
        per = acts[m]
        flights = [cur] if cur is not None else sorted(per)[-1:]
        hit = sum(1 for d in drones
                  if any(per.get(fl, {}).get(d) in ("ISOLATED", "ISOLATE_PENDING") for fl in flights))
        parts.append(f"{short_models([m])} {hit}/{len(drones)}")
    return "Other lanes isolating: " + ", ".join(parts)


def models_text(models) -> str:
    """Short model names, e.g. "RF, kNN (2 of 5)" in the combined view."""
    from feed import short_models
    if not models:
        return ""
    n = len(lanes())
    return short_models(models) + (f" ({len(models)} of {n})" if all_lanes() and n > 1 else "")


def model_name(m: str | None = None) -> str:
    from feed import ALL_LANES, MODEL_NAMES, short_models
    m = m if m is not None else lane()
    if m == ALL_LANES:
        return f"{len(lanes())} models: {short_models(lanes())}"
    return MODEL_NAMES.get(m, m.upper() if m else "")


def section(title: str, tip: str, count=None, right: str = "") -> None:
    cnt = f'<span class="uv-count">{esc(count)}</span>' if count is not None else ""
    r = f'<div class="uv-right">{right}</div>' if right else ""
    st.markdown(f'<div class="uv-ch"><h3>{esc(title)}</h3>{cnt}{info(tip)}{r}</div>',
                unsafe_allow_html=True)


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
        step(2, "dq", "Records flagged", f"{dqs['flagged_pct']:.1f}%",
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
    if inc.action in ("CANCELLED", "OVERRULED") or inc.decision == "REJECT":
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


def _text_table(df: pd.DataFrame, color_cols: list, wrap: str = "Why",
                max_height: int = 420) -> None:
    """A plain table whose long text column wraps, for explanations that
    st.dataframe (Streamlit 1.38) would cut off: every word stays readable."""
    def cell(c, v):
        if v is None or (isinstance(v, float) and v != v):
            txt, num = "—", False
        else:
            num = pd.api.types.is_number(v) and not isinstance(v, bool)
            txt = (f"{v:.0f}" if num and isinstance(v, float) else str(v))
        cls = " ".join(x for x in ("n" if num else "", "w" if c == wrap else "") if x)
        style = _color_text(v) if c in color_cols else ""
        return f'<td class="{cls}" style="{style}">{esc(txt)}</td>'
    head = "".join(f"<th>{esc(c)}</th>" for c in df.columns)
    body = "".join("<tr>" + "".join(cell(c, v) for c, v in r.items()) + "</tr>"
                   for r in df.to_dict("records"))
    st.markdown(f'<div class="uv-table" style="max-height:{max_height}px"><table>'
                f'<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>',
                unsafe_allow_html=True)


def _decide(state: LiveState, inc, decision: str) -> None:
    state.decide(inc.iid, decision)
    if ss.get("player") is not None:                 # replay: tell the trust states
        ss.player.operator(inc.drone, decision)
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
        if c[0].button("Confirm, isolate now", key=f"i{k}", type="primary",
                       use_container_width=True):
            _decide(state, inc, "ACCEPT")
            st.rerun()
        if c[1].button("Overrule", key=f"h{k}", use_container_width=True,
                       help="Cancel the automatic isolation. With no click the "
                            "isolation happens when the countdown ends."):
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
    if mlfirst_mode():
        # ML-first: only the trust test isolates (mlfirst.py); a manual isolate or
        # dismiss here would change the screen only, never the pipeline
        st.caption("Decided automatically by the trust test; no manual action.")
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
        elif v.track == "S":
            css, chip = "ml", '<span class="uv-chip c-ml">Trust state</span>'
        else:
            css, chip = "watch", '<span class="uv-chip c-info">Anomaly</span>'
        st.markdown(f'<div class="uv-ev {css}"><div class="h">{chip} t = {v.t_session}'
                    f' s</div>{esc(v.reason)}</div>', unsafe_allow_html=True)


def _status_chip(band: str) -> str:
    css = {"ISOLATED": "c-iso", "FLAGGED": "c-crit", "WATCH": "c-info", "LOW": "c-warn",
           "DEGRADED": "c-warn", "TRUSTED": "c-ok"}.get(band, "c-mut")
    return f'<span class="uv-chip {css}">{esc(STATUS[band][0])}</span>'



def _tiles(items: list[tuple[str, str]]) -> None:
    st.markdown('<div class="uv-tiles">' + "".join(
        f'<div><span>{esc(a)}</span><strong>{esc(b)}</strong></div>' for a, b in items)
        + '</div>', unsafe_allow_html=True)

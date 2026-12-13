"""
dashboard/pipeline.py
=====================
The live pipeline view: the control panel (sidebar), the seven-step
pipeline map with live counters, and the Overview that shows every drone
being classified as the stream runs.

Layout ideas taken from industry streaming dashboards: a left-to-right map of
the pipeline whose nodes carry live throughput and health and open a detail
view on click (Datadog Data Streams Monitoring, Confluent Stream Designer,
Redpanda Connect's visual pipeline), stat panels whose colour follows a
threshold (Grafana), and a run-control panel on the left. Colour always
comes with a word or an icon (WCAG 1.4.1).
"""

from __future__ import annotations

import time

import streamlit as st

from feed import LiveState
from dashboard.theme import esc, info
from dashboard.common import (_attack, all_lanes, lanes as _lanes, mlfirst_mode, model_name, models_text,
                              quorum as _quorum, shadow_text)

ss = st.session_state

# (key, number, name, what it is, hand-off to the next step, colour)
STEPS = [
    ("replay", 1, "Producer", "Recordings", "2 msgs per row", "#3b4fd8"),
    ("kafka", 2, "Kafka", "4 partitions", "keyed by drone", "#3b4fd8"),
    ("dq", 3, "Data quality", "5 checks", "clean records", "#3b4fd8"),
    ("rules", 4, "Rules", "4 rules", "not caught", "#4fc1c6"),
    ("ml", 5, "ML", "4 detectors", "evidence", "#f7e463"),
    ("trust", 6, "Trust states", "SPRT, 15 s", "verdicts", "#e8452c"),
    ("store", 7, "S3 + scoring", "Parquet", "", "#a9b4f5"),
]

# what each step does, for its (i)
STEP_INFO = {
    "replay": "The producer (produce.py) reads the recorded AirSim flights (local folder or "
              "the S3 raw zone, checked against its SHA-256 manifest) and streams each row "
              "into Kafka as it happened, standing in for the drones. No attack is named and "
              "nothing is classified here: the raw data carries no labels.",
    "kafka": "Each exchange is published twice, keyed by both drones, so all evidence about "
             "one drone lands on one of 4 partitions in order.",
    "dq": "Every record is scored on five dimensions and checked against the ODCS data "
          "contract. Broken records are quarantined; a faulty sensor is not an attacker.",
    "rules": "Four fast rules, one per attack type. A drone caught here gets its attack "
             "type named and skips the ML step (the dashed bypass).",
    "ml": "For drones no rule caught: Isolation Forest, One-Class SVM and graph centrality "
          "flag unusual drones, the Random Forest names the likely attack, every 15 s window.",
    "trust": "Turns evidence into Trustworthy, Monitor or Malicious with a sequential test "
             "(SPRT). Malicious drones are isolated after a 15 s override window.",
    "store": "Every record is written to S3 as Parquet with its quality score and verdict "
             "(quarantined ones also to quarantine/), and the run is scored against ground "
             "truth.",
}

# ML-first (UAV_LANE set): rules label only, every drone goes through the ML
# step, and the trust test is the only isolator.
STEP_INFO_MLFIRST = {
    "rules": "Four rules, one per attack type, on every record. A rule only names the "
             "attack type (a label); it never isolates and never skips the ML step.",
    "ml": "Every drone, every 15 s window: the classifier gives P(attack) and the likely "
          "type. {model}.",
    "trust": "The only decision step: a sequential test (SPRT) on the ML readings turns "
             "evidence into Trustworthy, Monitor or Malicious. Malicious drones are "
             "isolated automatically after a 15 s pending window.",
}


def steps() -> list[tuple]:
    if not mlfirst_mode():
        return STEPS
    out = []
    for st_ in STEPS:
        if st_[0] == "rules":
            st_ = ("rules", 4, "Rules", "4 rules · label only", "type label", st_[5])
        elif st_[0] == "ml":
            st_ = ("ml", 5, "ML", (f"{len(_lanes())} models" if all_lanes() else
                                   f"{_short(model_name_key())} decides"),
                   "evidence", st_[5])
        out.append(st_)
    return out


def model_name_key() -> str:
    from dashboard.common import lane
    return lane() or ""


def _short(m: str) -> str:
    from feed import short_models
    return short_models([m]) if m else ""


def step_info(key: str) -> str:
    if mlfirst_mode() and key in STEP_INFO_MLFIRST:
        model = (f"Models, each in its own lane with its own trust test: {model_name()}. "
                 f"A drone shows the strongest decision that at least {_quorum()} of "
                 f"{len(_lanes())} models hold, with the models that hold it; fewer "
                 "models keep it on Monitor" if all_lanes() else f"Model: {model_name()}")
        return STEP_INFO_MLFIRST[key].format(model=model)
    return STEP_INFO[key]


STATE_COLOUR = {"Trustworthy": "#1f9d63", "Monitor": "#e0a100", "Malicious": "#e8452c",
                "Isolated": "#5b6478"}
STATE_ICON = {"Trustworthy": "✓", "Monitor": "◉", "Malicious": "⛔", "Isolated": "⊘"}


def drone_states(state: LiveState) -> dict[str, str]:
    """Every drone seen so far -> Trustworthy / Monitor / Malicious / Isolated."""
    out = {}
    names = {n for n, d in state.drones.items() if d.n_target} | set(state.trust_states)
    for n in names:
        d = state.drones[n]
        ts = state.trust_states.get(n) or {}
        inc = state.incidents.get(n)
        if d.isolated or ts.get("action") == "ISOLATED":
            out[n] = "Isolated"
        elif ts.get("state") == "MALICIOUS" or (not ts and d.flagged):
            out[n] = "Malicious"
        # Monitor is the trust-state test's decision. When the responder runs the
        # states policy (it has published any state), a drone it never moved to
        # Monitor is Trustworthy, even if the classifier once put it on its watch
        # list: the test weighed that flag and it did not tip the evidence. The
        # watch flag alone counts only when no states policy is running.
        elif ts.get("state") == "MONITOR" or (not state.trust_states and d.watch
                                               and inc is not None):
            out[n] = "Monitor"
        else:
            out[n] = "Trustworthy"
    return out


def _sort_key(name: str):
    import re
    m = re.match(r"([A-Za-z]+)(\d+)$", name)
    return (m.group(1) != "Drone", m.group(1), int(m.group(2))) if m else (True, name, 0)


# =====================================================================
# the map
# =====================================================================
def pipeline_map(state: LiveState, s: dict, running: bool, total_s: int | None) -> None:
    dqs = state.dq_summary()
    counts = {k: 0 for k in STATE_COLOUR}
    for v in drone_states(state).values():
        counts[v] += 1
    n_rule = len(s["rule"])
    mlf = mlfirst_mode()
    n_lab = len(state.rule_labels)
    ml_flag = len(s["ml_any"]) + len(s["watch"])
    sc = state.run_scorecard()
    rate = state.rate()
    vals = {
        "replay": (f"t = {state.clock} s", f"of {total_s} s" if total_s else "live stream", "ok"),
        "kafka": (f"{state.messages:,}", f"msgs · {rate:,.0f}/s" if rate else "messages", "ok"),
        "dq": (f"{100 - dqs['flagged_pct']:.1f}%", f"clean · {dqs['quarantined']:,} quarantined",
               "warn" if dqs["quarantined"] else "ok"),
        "rules": ((f"{n_lab} labelled",
                   ", ".join(sorted({_attack(x["attack_type"]) for x in state.rule_labels.values()}))
                   or "no label yet", "ok")
                  if mlf else
                  (f"{n_rule} drone{'s' if n_rule != 1 else ''}",
                   ", ".join(sorted({_attack(i.attack_type) for i in s["rule"]})) or "watching",
                   "crit" if n_rule else "ok")),
        "ml": ((f"{state.ml_windows:,}", f"windows · {counts['Monitor']} on Monitor"
                if state.ml_windows else "no window yet", "warn" if counts["Monitor"] else "ok")
               if mlf else
               (f"{state.ml_windows:,}", f"windows · {ml_flag} flagged" if state.ml_windows
                else "ML off", "warn" if ml_flag else "ok")),
        "trust": (f"{counts['Malicious'] + counts['Isolated']} · {counts['Monitor']}",
                  "malicious · monitor",
                  "crit" if counts["Malicious"] + counts["Isolated"] else
                  ("warn" if counts["Monitor"] else "ok")),
        "store": ((f"{len(sc['caught'])}/{len(sc['attacked'])}" if sc else f"{state.dq_checked:,}"),
                  ("attackers caught" if sc else
                   "records checked (archived by the sink)" if mlf else "records checked here"),
                  "ok"),
    }
    ring = {"ok": "#1f9d63", "warn": "#e0a100", "crit": "#e8452c"}
    ink = {"ok": "#067647", "warn": "#8a5100", "crit": "#b42318"}
    word = {"ok": "healthy", "warn": "attention", "crit": "alert"}
    sel = ss.get("step", "overview")
    cells = []
    stp = steps()
    for i, (key, n, name, what, hand, col) in enumerate(stp):
        v, sub, health = vals[key]
        link = ""
        if hand:
            dot = '<i class="pk"></i><i class="pk d2"></i>' if running else ""
            link = (f'<div class="pl-link" title="hands on: {esc(hand)}" style="background:'
                    f'linear-gradient(90deg,#8291f0,{stp[i + 1][5]})">{dot}</div>')
        cells.append(
            f'<div class="pl-cell{" on" if sel == key else ""}">'
            f'<div class="pl-what"><span>{esc(what)}</span>{info(step_info(key))}</div>'
            f'<div class="pl-node" style="background:{col};color:'
            f'{"#fff" if col in ("#3b4fd8", "#e8452c") else "#18204a"};'
            f'box-shadow:0 0 0 4px #fff,0 0 0 7px {ring[health]}"'
            f' title="{esc(word[health])}"><b>{n}</b></div>{link}'
            f'<div class="pl-v">{esc(v)}</div><div class="pl-sub">{esc(sub)}</div>'
            f'<div class="pl-h" style="color:{ink[health]}">● {word[health]}</div></div>')
    bypass = "" if mlf else (f'<div class="pl-bypass"><svg viewBox="0 0 700 34" preserveAspectRatio="none" '
              f'aria-hidden="true"><path d="M350,2 C350,32 550,32 550,2" fill="none" '
              f'stroke="#4fc1c6" stroke-width="2" stroke-dasharray="6 6"/></svg>'
              f'<span>caught by a rule: skips ML ({n_rule} drone{"s" if n_rule != 1 else ""})'
              f'</span></div>')
    st.markdown(f'<div class="pl-wrap"><div class="pl-map{" run" if running else ""}" role="list"'
                f' aria-label="Pipeline steps with live counters">{"".join(cells)}{bypass}</div>'
                f'</div>',
                unsafe_allow_html=True)
    # the clickable step names, one under each node
    cols = st.columns(len(stp))
    for c, (key, n, name, *_r) in zip(cols, stp):
        with c:
            st.markdown('<span class="pl-btn-mark"></span>', unsafe_allow_html=True)
            if st.button(name, key=f"step_{key}", use_container_width=True,
                         type="primary" if sel == key else "secondary",
                         help=f"Open step {n}: what is happening inside it now"):
                ss.step = key
                st.rerun()


# =====================================================================
# overview: the current picture only (no per-drone grid)
# =====================================================================
TILE_INFO = {
    "seen": "Drones that have sent or been asked for telemetry so far in this run.",
    "Trustworthy": "No signal against these drones: no rule fired and the evidence, if any, "
                   "was cleared.",
    "Monitor": "Unusual but not proven. The trust-state test (SPRT) adds evidence every 15 s "
               "window and resolves each drone automatically, to Trustworthy or Malicious, "
               "within 8 windows.",
    "Malicious": "Decided Malicious, by a rule or by enough evidence. Each is isolated "
                 "automatically 15 s after the decision.",
    "Malicious_mlfirst": "Decided Malicious by the ML evidence test (rules only label the type). "
                         "Each is isolated automatically 15 s after the decision.",
    "Isolated": "Cut off from the swarm: its messages are no longer trusted.",
    "dq": "Share of records that pass all five data quality checks. Broken records go to "
          "quarantine and never reach the detectors.",
}


def _tile(label: str, value, tip: str, colour: str, sub: str = "") -> str:
    return (f'<div class="ov-t" style="border-left-color:{colour}"><span>{esc(label)}'
            f'{info(tip)}</span><strong>{esc(value)}</strong>'
            f'{f"<em>{esc(sub)}</em>" if sub else ""}</div>')


def live_overview(state: LiveState, s: dict) -> None:
    from dashboard.common import section
    ds = drone_states(state)
    counts = {k: sum(1 for v in ds.values() if v == k) for k in STATE_COLOUR}
    dqs = state.dq_summary()
    tiles = _tile("Drones seen", len(ds), TILE_INFO["seen"], "#3b4fd8",
                  f"{state.messages:,} messages")
    subs = {"Trustworthy": "no signal", "Monitor": "collecting evidence",
            "Malicious": "isolation pending", "Isolated": "cut off"}
    for k, c in STATE_COLOUR.items():
        tip = TILE_INFO.get(f"{k}_mlfirst") if mlfirst_mode() else None
        tiles += _tile(f"{STATE_ICON[k]} {k}", counts[k], tip or TILE_INFO[k], c, subs[k])
    tiles += _tile("Clean records", f"{100 - dqs['flagged_pct']:.1f}%", TILE_INFO["dq"],
                   "#4fc1c6", f"{dqs['quarantined']:,} quarantined")
    st.markdown(f'<div class="ov-wrap"><div class="ov-tiles">{tiles}</div></div>',
                unsafe_allow_html=True)
    if ss.get("flight_log"):
        with st.container(border=True):
            section("Flights played",
                    "Each recorded flight the sender broadcast, handled as its own mission "
                    "with a fresh pipeline. Live mode reads no ground truth, so this counts "
                    "the pipeline's decisions." if ss.get("source") == "Live" else
                    "All flights mode: each recording is played in turn "
                    "as its own swarm, through a fresh pipeline. Scored against ground truth "
                    "only after each flight ends.", len(ss.flight_log))
            st.dataframe(ss.flight_log, hide_index=True, use_container_width=True)
    feed = ss.get("feed")
    if feed is not None and getattr(feed, "lane_actions", None):
        with st.container(border=True):
            lanes_panel(feed)
    left, right = st.columns([1.25, 1], gap="medium")
    with left:
        with st.container(border=True):
            decision_cards(state)
        with st.container(border=True):
            monitor_panel(state, ds)
    with right:
        with st.container(border=True):
            isolated_panel(state)
        with st.container(border=True):
            ev = _grouped_events(state)
            section("What just happened", "The latest pipeline events, newest first: "
                    + ("rule type labels, " if mlfirst_mode() else "rules firing, ")
                    + "trust-state decisions, isolations, overrides and data quality "
                    "milestones. Events of one kind in the same second are merged.", len(ev))
            if not ev:
                st.caption("Events appear here as the pipeline runs.")
            else:
                st.markdown("".join(
                    f'<div class="evr"><span>t {t}</span><span class="k {k}">{esc(txt)}</span></div>'
                    for t, k, txt in ev[:9]), unsafe_allow_html=True)


def lanes_panel(feed) -> None:
    """ML-first: every model runs as its own lane on the same stream. Per model and
    flight: drones isolated, and, once a flight has ended, how many of them were
    the attackers of labels/recorded.json (read only after the flight)."""
    import pandas as pd
    import method_compare as MC
    from dashboard.common import section
    from feed import MODEL_NAMES
    labels = MC.load_labels()
    cur = getattr(feed, "flight", None)
    flights = sorted({fl for per in feed.lane_actions.values() for fl in per} | ({cur} if cur else set()))
    rows = []
    for m, per in feed.lane_actions.items():
        row = {"Model": MODEL_NAMES.get(m, m) + (" (decider)" if m == feed.lane else
                                                 " (shadow)" if feed.lane in feed.lane_actions else "")}
        caught = total_bad = false = 0
        for fl in flights:
            acts = per.get(fl, {})
            iso = {d for d, a in acts.items() if a == "ISOLATED"}
            pend = {d for d, a in acts.items() if a == "ISOLATE_PENDING"}
            dec = iso | pend      # decided Malicious, as the AWS evaluation counts it
            lab = labels.get(str(fl))
            cell = f"{len(iso)}" + (f" +{len(pend)}" if pend else "")
            ended = fl in (getattr(feed, "_scored", None) or set()) or (cur is not None and fl < cur)
            if lab and ended:                             # scored only once the flight ended
                bad = set(lab.get("attackers") or [lab.get("attack_target")])
                caught += len(bad & dec)
                total_bad += len(bad)
                false += len(dec - bad)
                cell += f" ({len(bad & dec)}/{len(bad)})"
            row[f"Flight {fl}"] = cell
        if total_bad:
            row["Attackers caught"] = f"{caught} of {total_bad}"
            row["False isolations"] = false
        rows.append(row)
    section("Model comparison", "All models score the same live stream, each in its own "
            "lane (own Kafka topics), so their decisions can be compared directly. Only the "
            "decider's lane isolates; the shadow lanes decide on their own topics and never "
            "act. A flight "
            "cell reads: drones isolated, +pending, and (attackers decided / attackers). "
            "Decided = isolated or pending, as the AWS evaluation counts it. Attackers and "
            "false isolations are counted only after a flight ends (the next flight starts, or "
            "the stream is quiet for 20 s), from labels/recorded.json; a running flight shows "
            "counts only.",
            len(feed.lane_actions))
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
        st.caption("Each flight cell: drones isolated, +pending, (attackers decided / "
                   "attackers) once the flight has ended. Decided = isolated or pending. Same "
                   "stream for every model. The totals equal the Session summary in step 7.")
    else:
        st.caption("No model has isolated a drone yet.")


def monitor_panel(state: LiveState, ds: dict[str, str]) -> None:
    """Drones in Monitor, most evidence first, with how close each is to a decision."""
    from dashboard.common import section
    mon = [n for n, v in ds.items() if v == "Monitor"]
    section("Under watch (Monitor)", ("Drones whose ML evidence leans to an attack but has "
            "not reached the limit yet. " if mlfirst_mode() else
            "Drones with an unusual signal that no rule confirms. ") +
            "The bar shows the evidence collected so far against the bound that makes a "
            "drone Malicious; evidence below the lower bound clears it. Nobody needs to act: "
            "the decision is automatic.", len(mon))
    weighed = sorted((n for n, d in state.drones.items()
                      if d.watch and state.trust_states and n not in state.trust_states
                      and ds.get(n) == "Trustworthy"), key=_sort_key)
    note = (f"{len(weighed)} drone{'s' if len(weighed) != 1 else ''} "
            f"({', '.join(weighed[:4])}{', …' if len(weighed) > 4 else ''}) had a classifier "
            "flag that the trust test weighed and did not count against "
            f"{'them' if len(weighed) != 1 else 'it'}: still Trustworthy.") if weighed else ""
    if not mon:
        st.caption("No drone under watch right now." + (f" {note}" if note else ""))
        return
    rows = []
    for n in mon:
        ev = (state.evidence(n) if hasattr(state, "evidence")
              else (state.trust_states.get(n) or {}).get("evidence") or {})
        llr, up = ev.get("llr"), ev.get("upper")
        rows.append((llr if llr is not None else -1e9, n, ev,
                     (state.trust_states.get(n) or {}).get("attack_type")))
    by = {n: models_text((state.decided_by.get(n) or {}).get("models")) for n in mon}
    rows.sort(key=lambda r: (-r[0], _sort_key(r[1])))
    html = []
    for llr, n, ev, at in rows[:6]:
        up, lo = ev.get("upper"), ev.get("lower")
        if up and llr > -1e9:
            pct = max(0.0, min(1.0, (llr - lo) / (up - lo))) * 100 if lo is not None else 0
            detail = (f"evidence {llr:+.1f} (clears at {lo:.1f}, Malicious at {up:.1f}) · "
                      f"{ev.get('windows', 0)} of {ev.get('max_windows', 8)} windows")
        else:
            pct, detail = 0, "flagged by the classifier; no trust-test evidence yet"
        kind = (_attack(at) if at and at != "unknown anomaly" else
                ("Type named at the decision" if mlfirst_mode() and not at else "Unknown anomaly"))
        if by.get(n):
            kind += f" · {by[n]}"
        sh = shadow_text([n])
        if sh:
            detail += f" · {sh}"
        # no bar without evidence: an empty bar at the far left reads as broken
        bar = (f'<div class="mw-bar"><i style="left:{pct:.0f}%"></i></div>'
               if up and llr > -1e9 else "")
        html.append(f'<div class="mw"><div class="mw-h"><b>{esc(n)}</b><span>{esc(kind)}</span>'
                    f'</div>{bar}<em>{esc(detail)}</em></div>')
    st.markdown("".join(html), unsafe_allow_html=True)
    if note:
        st.caption(note)
    if len(rows) > 6:
        st.caption(f"{len(rows) - 6} more in step 6, Trust states.")


def isolated_panel(state: LiveState) -> None:
    """Isolated drones grouped by attack type, each group with Release."""
    from dashboard.common import _decide, section
    iso = [i for i in state.incidents.values() if i.action == "ISOLATED"]
    section("Isolated drones", "Drones cut off from the swarm, grouped by attack type. "
            "Isolation is automatic. Release is an optional manual override, "
            "logged next to the automatic decision.", len(iso))
    if not iso:
        st.caption("No drone isolated yet.")
        return
    groups: dict = {}
    for i in iso:
        models = tuple((state.decided_by.get(i.drone) or {}).get("models") or ())
        groups.setdefault((i.attack_type, models), []).append(i)
    for (atype, models), incs in sorted(groups.items(), key=lambda kv: (-len(kv[0][1]), -len(kv[1]))):
        by = {"operator": "by the operator"}.get(incs[0].action_by or "", "automatically")
        if models and by == "automatically":
            by = f"by {models_text(models)}"
        c1, c2 = st.columns([2.2, 1], vertical_alignment="center")
        c1.markdown(f'<div class="iso-r"><b>⊘ {esc(_names([i.drone for i in incs]))}</b>'
                    f'<span>{esc(_attack(atype) if atype else "Unknown anomaly")} · isolated '
                    f'{esc(by)}</span>'
                    + (f'<span>{esc(shadow_text([i.drone for i in incs]))}</span>'
                       if shadow_text([i.drone for i in incs]) else "")
                    + '</div>', unsafe_allow_html=True)
        if c2.button("Release", key=f"rel-{atype}-{'-'.join(models)}", use_container_width=True,
                     help="Trust these drones again. Logged as an operator override."):
            for i in incs:
                _decide(state, i, "RELEASE")
            st.rerun()


def _names(drones: list[str]) -> str:
    ds = sorted(drones, key=_sort_key)
    if len(ds) <= 6:
        return ", ".join(ds)
    return f"{', '.join(ds[:5])} and {len(ds) - 5} more ({len(ds)} drones)"


def _grouped_events(state: LiveState) -> list[tuple[int, str, str]]:
    """Newest first; events of one kind in the same second merged into one line."""
    groups: dict[tuple, list] = {}
    order: list[tuple] = []
    for t, k, txt in state.events:
        drone, _sp, rest = txt.partition(" ")
        key = (t, k, rest) if k in ("rule", "isolate_pending", "isolated", "monitor",
                                    "cleared", "overruled", "released") else (t, k, txt, len(order))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(drone.rstrip(":"))
    res = []
    for key in order:
        t, k = key[0], key[1]
        if len(key) == 3:
            res.append((t, k, f"{_names(groups[key])}{'' if key[2].startswith(':') else ' '}{key[2]}"))
        else:
            res.append((t, k, key[2]))
    return res[::-1]


def decision_cards(state: LiveState) -> None:
    """Pending isolations, one card per group decided together, with Confirm / Overrule."""
    from dashboard.common import _decide
    pending = [i for i in state.incidents.values() if i.action == "ISOLATE_PENDING" and i.due_at]
    groups: dict[tuple, list] = {}
    for i in pending:
        groups.setdefault((i.attack_type, round(i.due_at),
                           tuple((state.decided_by.get(i.drone) or {}).get("models") or ())),
                          []).append(i)
    from dashboard.common import section
    section("Isolations waiting", "A drone decided Malicious is isolated automatically "
            "when its 15 s countdown ends; drones decided together are grouped into one "
            "card. Confirm, Overrule and Release are optional manual overrides; no run used them.",
            len(pending))
    if not pending:
        st.caption("Nothing waiting. A Malicious drone is isolated automatically 15 s after "
                   "the decision.")
        return
    for (atype, due, models), incs in sorted(groups.items(), key=lambda kv: kv[0][1]):
        left_s = max(0.0, due - time.time())
        by = "rule" if any(v.track == "A" for i in incs for v in i.signals) else "evidence (SPRT)"
        if models:
            by += f" of {models_text(models)}"
        st.markdown(
            f'<div class="dc"><div class="dc-h"><b>Isolate {esc(_names([i.drone for i in incs]))}'
            f'</b><span class="dc-s">{left_s:.0f} s</span></div><div>{esc(_attack(atype) if atype else "Unknown anomaly")}'
            f' · decided by {by} · applied automatically when the countdown ends'
            + (f' · {esc(shadow_text([i.drone for i in incs]))}' if shadow_text([i.drone for i in incs]) else "")
            + '</div>'
            f'<div class="dc-bar"><i style="width:{left_s / 15 * 100:.0f}%"></i></div></div>',
            unsafe_allow_html=True)
        c1, c2 = st.columns(2)
        k = f"{atype}-{due}-{'-'.join(models)}"
        if c1.button("Confirm, isolate now", key=f"gc{k}", type="primary", use_container_width=True):
            for i in incs:
                _decide(state, i, "ACCEPT")
            st.rerun()
        if c2.button("Overrule", key=f"go{k}", use_container_width=True,
                     help="Keep trusting these drones. Logged next to the automatic decision."):
            for i in incs:
                _decide(state, i, "REJECT")
            st.rerun()


# =====================================================================
# step 1 and step 7 extras
# =====================================================================
def replay_view(state: LiveState, info: dict) -> None:
    from dashboard.common import section
    live = ss.get("source") != "Replay"
    with st.container(border=True):
        section("Producer: the recorded flights stream into Kafka" if live else
                "Offline replay (test): the recording enters the pipeline", STEP_INFO["replay"])
        total = info.get("total_s") or 0
        st.progress(min(1.0, state.clock / total) if total else 0.0,
                    text=f"Session clock t = {state.clock} s of {total} s" if total
                    else f"Session clock t = {state.clock} s")
        if live:
            spd = state.playback_speed() if hasattr(state, "playback_speed") else None
            rows = [("Broker", info.get("source", "—")),
                    ("Playback speed (measured)", f"about {spd:.0f}x (produce.py --speed)"
                     if spd else "measured once the stream runs"),
                    ("Flights", "every recording in turn, no attack named"),
                    ("Messages so far", f"{state.messages:,}"),
                    ("Raw zone", "unlabelled CSV; nothing is classified here")]
        else:
            rows = [("Source", info.get("source", "—")), ("Flight", info.get("scenario", "—")),
                    ("Test fault", info.get("fault", "none")), ("Speed", info.get("speed", "—")),
                    ("Messages so far", f"{state.messages:,}"),
                    ("Raw zone", "unlabelled CSV; nothing is classified here")]
        st.markdown('<div class="uv-kv">' + "".join(
            f'<div><span>{esc(a)}</span><strong>{esc(b)}</strong></div>' for a, b in rows)
            + '</div>', unsafe_allow_html=True)
        st.caption("Each CSV row is one exchange between two drones. It is sent twice, keyed "
                   "by each drone it concerns, so all evidence about a drone lands on one "
                   "Kafka partition, in order. S3 files are checked against their SHA-256 "
                   "manifest before use.")
    if live:
        _data_source()


DATA_STEPS = [
    ("Recorded testbed flights",
     "The swarm simulation testbed recordings (Fečák, 2026): AirSim swarm sessions, "
     "one clean baseline and one flight per attack type, logged as CSV, one row per "
     "data exchange between two drones."),
    ("Onset",
     "Each attack recording starts with the attack already running, so the clean "
     "baseline is streamed first and the attack recording after it: the attack starts "
     "at a known second (t = 275 s)."),
    ("Two messages per row",
     "Each row becomes two messages, keyed by each drone it concerns (requester and "
     "contacted drone), so one consumer holds a drone's whole history on one of the "
     "4 partitions, in order. An ingest sequence number is added, because timestamps "
     "repeat within a second."),
    ("Labels removed",
     "Attack type, attack target and onset are stripped before sending. A message "
     "carries what a drone would report, plus a neutral flight number. The labels are "
     "kept in labels/recorded.json, read only to score a flight after it ends."),
    ("Paced like a real flight",
     "produce.py sends each message at its recorded time (--speed 1 is real time, "
     "--speed 10 ten times faster), all flights one after another, into the Kafka topic "
     "uav.telemetry."),
    ("Synthetic flights, same path",
     "synth.py re-implements the simulator's flight plan, radio, data exchange and trust "
     "formulas and writes new flights in the same CSV schema. Seed 2026 flights train the "
     "five models; seed 2028 flights, never used in training or tuning, are the final test. "
     "produce.py --synthetic <folder> streams them through the same Kafka pipeline "
     "(tools/mlfirst_run.sh)."),
]


def _data_source() -> None:
    from dashboard.common import section
    with st.container(border=True):
        section("Data source: from simulated flights to a live Kafka stream",
                "How the recorded testbed data becomes the unlabelled live stream the "
                "pipeline classifies (replay.py, produce.py, synth.py).")
        st.markdown('<ol class="uv-flow">' + "".join(
            f'<li><b>{esc(t)}</b><span>{esc(d)}</span></li>' for t, d in DATA_STEPS)
            + '</ol>', unsafe_allow_html=True)


def storage_view(state: LiveState) -> None:
    from dashboard.common import section
    if getattr(ss.get("feed"), "lane_actions", None) is not None:
        from dashboard.summary import summary_view
        summary_view(ss.get("feed"))
    with st.container(border=True):
        section("S3 archive and scoring", STEP_INFO["store"])
        mlf = mlfirst_mode()
        st.markdown('<div class="uv-kv">' + "".join(
            f'<div><span>{esc(a)}</span><strong>{esc(b)}</strong></div>' for a, b in [
                ("Records checked here (the sink archives each with its verdict)"
                 if mlf else "Records with a verdict", f"{state.dq_checked:,}"),
                ("Quarantined (verdict QUARANTINE in the archive)" if mlf else
                 "Quarantined (also in quarantine/)", f"{state.dq_quarantined:,}"),
                ("Layout", "Parquet, partitioned by session"),
                ("Writer", "sink.py --s3 s3://<bucket>/uav-mlfirst/<run> --decisions "
                 "--lanes rf,xgb,svm,knn,lr" if mlf else
                 "sink.py --s3 s3://<bucket>/uav/ --quarantine")]) + '</div>',
            unsafe_allow_html=True)
        st.caption("Every record is archived with its data quality score and verdict, so any "
                   "decision can be audited later. The Soda cross-check of the archive is in "
                   "step 3, Data quality.")

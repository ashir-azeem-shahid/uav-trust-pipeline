"""
tools/session_report.py
=======================
The report at the end of a pipeline run, built only from the archive
sink.py wrote (local folder or S3):

  reports/report.html   one page for the team (tools/report_page.py)
  reports/appendix/     one detailed report per session (flight), below

  session=<name>/            the records with their verdicts (always there)
  quarantine/session=<name>/ not needed: quarantined rows are also in the
                             records, with the reason
  _events/session=<name>/    ML alerts, trust-state changes, contract
                             warnings (sink.py --events)
  _runs/session=<name>/      the run card, run.json (sink.py --events)

Without _events/ and _runs/ the report still works, with the sections that
need them marked as not recorded.

The report is reporting only: it changes no verdict and nothing in the
archive. Each section and each listed issue has a stated rule (ISSUE_RULES
below; docs/design_rationale.md section 20).

Sections of a detailed report (appendix)
-----------------------------------------
  title       the finding in one line, then key figures
  run         run id, times, source, contract, models, code commit, settings
  timeline    per drone: rule and ML alerts, trust states, contract
              warnings; traffic and quarantine per 15 s under it
  issues      exceptions only, each with the rule that listed it
  data quality  dimension pass rates and band (as tools/dq_report.py),
              quarantine grouped by contract clause or DQ rule
  ground truth  only when the archive holds gt_* columns: end state of
              each drone against the label, first alert and isolation delay
  alert log   alerts in time order, alerts of one layer at one time grouped

Usage (Codespaces terminal)
---------------------------
  python sink.py --local out/ --from-replay DataManipulation --contract \\
      --quarantine --events --fault trust_corrupt
  python tools/session_report.py --archive out/ --session DataManipulation
      -> reports/report.html and .md, reports/appendix/DataManipulation.html

  python tools/session_report.py --archive s3://bucket/uav/ --session live
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dq as DQ                 # noqa: E402

BIN_S = 15                      # one ML window (config.WINDOW_S); stated rule
BURST_FACTOR = 3.0              # a 15 s bin with 3x the run's quarantine rate is a burst
BURST_MIN_RECORDS = 50          # ... judged only on bins with enough traffic
MAX_LANES = 12                  # timeline rows before "and N more"
LOGGED_STATES = ("ISOLATED", "MONITOR", "CLEARED", "RELEASED", "OVERRULED")
GHOST = "ghost"                 # Sybil: the attacked identities are the fabricated
                                # Ghost drones, the label rule of ml.label

ISSUE_RULES = {
    "monitor_at_end":   "a drone is still in Monitor when the session ends",
    "false_isolation":  "a drone was isolated that ground truth calls honest",
    "missed_attack":    "ground truth marks a drone as attacked and it never left Trustworthy",
    "ml_on_honest":     "an ML alert on a drone that ground truth calls honest",
    "ml_unconfirmed":   "an ML alert on a drone no rule or trust state confirmed (no ground truth)",
    "warning_unflagged": "contract warnings on a drone no detector flagged",
    "warning_flagged":  "contract warnings on a drone a detector also flagged",
    "quarantine":       "quarantined records, grouped by break reason and compared with traffic",
    "feed":             "a feed-level finding (freshness, volume, schema) during the run",
    "dq_band":          "the session's data quality score is below the Passing band",
}


# ---------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------
def _join(root: str, *parts: str) -> str:
    return "/".join([root.rstrip("/"), *parts])


def _exists(path: str) -> bool:
    if path.startswith("s3://"):
        import fsspec
        fs, p = fsspec.core.url_to_fs(path)
        return fs.exists(p)
    return Path(path).exists()


def _read_rows(path: str):
    """All parts of one session. Reads part by part when an older archive
    has a part whose empty columns were stored with the "null" type, which
    a single dataset read refuses (sink.py now declares the types)."""
    import pandas as pd
    try:
        return pd.read_parquet(path)
    except Exception:
        import fsspec
        fs, p = fsspec.core.url_to_fs(path)
        parts = sorted(f for f in fs.find(p) if f.endswith(".parquet"))
        proto = "s3://" if path.startswith("s3://") else ""
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            return pd.concat([pd.read_parquet(proto + f) for f in parts], ignore_index=True)


def load(archive: str, session: str) -> dict:
    import pandas as pd
    rows_p = _join(archive, f"session={session}")
    if not _exists(rows_p):
        raise FileNotFoundError(f"no archive for session {session!r} at {rows_p}")
    rows = _read_rows(rows_p)
    ev_p = _join(archive, "_events", f"session={session}")
    events = pd.read_parquet(ev_p) if _exists(ev_p) else None
    run_p = _join(archive, "_runs", f"session={session}", "run.json")
    manifest = None
    if _exists(run_p):
        if run_p.startswith("s3://"):
            import fsspec
            with fsspec.open(run_p) as f:
                manifest = json.load(f)
        else:
            manifest = json.loads(Path(run_p).read_text())
    return {"session": session, "archive": archive, "rows": rows,
            "events": events, "manifest": manifest}


def sessions_in(archive: str) -> list[str]:
    if archive.startswith("s3://"):
        import fsspec
        fs, p = fsspec.core.url_to_fs(archive)
        names = [n.rstrip("/").split("/")[-1] for n in fs.ls(p)]
    else:
        names = [n.name for n in Path(archive).iterdir() if n.is_dir()]
    return sorted(n.split("=", 1)[1] for n in names if n.startswith("session="))


# ---------------------------------------------------------------------
# analysis (pure: dataframes in, a JSON-ready dict out)
# ---------------------------------------------------------------------
def _clause(reason: str) -> str:
    return reason.split(":", 1)[0].strip()


def _num(x):
    try:
        if x != x:          # NaN
            return None
    except TypeError:
        pass
    return x


def analyse(data: dict, labels: dict | None = None) -> dict:
    """labels: this flight's ground truth from a separate labels file
    (replay.recording_labels / labels/*.json: attack_type, attackers,
    onset_s). Since 2026-12-09 the live topic carries no ground truth, so a
    live archive is scored with labels; older archives still carry gt_*
    columns and are read as before."""
    rows, events, man = data["rows"], data["events"], data["manifest"] or {}
    rows = rows.sort_values("t_session", kind="stable")
    t_end = float(rows["t_session"].max()) if len(rows) else 0.0
    onset = man.get("onset_second")
    drones = sorted(set(rows["contacted"].dropna()))
    attacked, attack_type = set(), None
    if labels is not None:
        has_gt = True
        attack_type = labels.get("attack_type")
        attacked = set(labels.get("attackers") or [])
        if labels.get("onset_s") is not None:
            onset = float(labels["onset_s"])
    else:
        has_gt = "gt_attack_target" in rows and rows["gt_attack_target"].notna().any()
        if onset is None and has_gt:
            onset = float(rows.loc[rows["gt_attack_target"].notna(), "t_session"].min())
        if has_gt:
            attack_type = rows["gt_attack_type"].dropna().mode().iat[0]
            if str(attack_type).lower() == "sybil":
                attacked = {d for d in drones if GHOST in d.lower()}
            else:
                attacked = set(rows["gt_attack_target"].dropna())

    # -- alerts ----------------------------------------------------------
    alerts = []
    for r in rows[rows["verdict_stage"] == "rule"].itertuples():
        alerts.append({"t": float(r.t_session), "drone": r.contacted, "layer": "Rule",
                       "verdict": r.verdict, "attack_type": r.verdict_attack_type,
                       "reason": r.verdict_reason})
    states_log, warnings, feed = [], [], []
    recorded = events is not None
    if recorded:
        for e in events.sort_values("t_session", kind="stable").itertuples():
            item = {"t": float(e.t_session), "drone": e.drone, "verdict": e.verdict,
                    "attack_type": _num(e.attack_type), "reason": _num(e.reason)}
            if e.kind == "ml":
                alerts.append({**item, "layer": "ML" + (f" ({e.layer})" if e.layer else "")})
            elif e.kind == "state":
                states_log.append({**item, "state": e.state})
            elif e.kind == "contract_warning":
                warnings.append(item)
            elif e.kind == "feed":
                feed.append({**item, "severity": _num(e.severity)})
    alerts.sort(key=lambda a: a["t"])

    # trust states exist only when the run loaded a model bundle with an SPRT
    states_on = bool(states_log) or bool((man.get("models") or {}).get("has_trust_states"))
    final = {d: "TRUSTWORTHY" for d in drones} if states_on else {}
    for s in states_log:
        final[s["drone"]] = s["state"]
    isolated = {}
    for s in states_log:
        if s["verdict"] == "ISOLATED" and s["drone"] not in isolated:
            isolated[s["drone"]] = s["t"]

    # -- quarantine ------------------------------------------------------
    q = rows[rows["verdict"] == "QUARANTINE"]
    by_clause = defaultdict(lambda: [0, set()])
    for r in q.itertuples():
        for part in str(r.verdict_reason or "unknown").split("; "):
            c = by_clause[_clause(part)]
            c[0] += 1
            c[1].add(r.contacted)
    clauses = sorted(([k, n, len(ds)] for k, (n, ds) in by_clause.items()),
                     key=lambda x: (-x[1], x[0]))
    nbins = int(t_end // BIN_S) + 1
    traffic, quar = [0] * nbins, [0] * nbins
    for t in rows["t_session"]:
        traffic[int(t // BIN_S)] += 1
    for t in q["t_session"]:
        quar[int(t // BIN_S)] += 1
    q_by_drone = Counter(q["contacted"]).most_common(5)

    # -- data quality ----------------------------------------------------
    card = man.get("dq_scorecard")
    if card:
        dq = {"score": card["score"], "band": card["band"], "source": "scorecard",
              "dims": [[k, v["score"]] for k, v in card["monitors"].items()],
              "drones_by_band": card.get("drones_by_band", {})}
    else:
        m = float(rows["dq_score"].dropna().mean() * 100) if rows["dq_score"].notna().any() else None
        dq = {"score": round(m, 2) if m is not None else None, "band": DQ.band(m),
              "source": "mean record score", "dims": [], "drones_by_band": {}}

    rep = {"session": data["session"], "archive": data["archive"],
           "run": man, "recorded": recorded, "onset": onset, "t_end": t_end,
           "drones": len(drones), "records": int(len(rows)),
           "messages": (man.get("pipeline") or {}).get("messages"),
           "quarantined": int(len(q)), "clauses": clauses,
           "q_by_drone": q_by_drone, "traffic": traffic, "quar": quar,
           "alerts": alerts, "states_log": states_log, "warnings": warnings,
           "feed": feed, "final": final, "states_on": states_on, "isolated": isolated, "dq": dq,
           "has_gt": bool(has_gt), "attacked": sorted(attacked),
           "attack_type": attack_type}
    rep["truth"] = _truth(rep) if has_gt else None
    rep["issues"] = _issues(rep)
    rep["title"] = _title(rep)
    return rep


def _truth(r: dict) -> dict:
    att = set(r["attacked"])
    states = ("TRUSTWORTHY", "MONITOR", "MALICIOUS")
    matrix = {"attacked": dict.fromkeys(states, 0), "honest": dict.fromkeys(states, 0)}
    alerted = {a["drone"] for a in r["alerts"]}
    for d in (set(r["final"]) | att) if r["states_on"] else set():
        matrix["attacked" if d in att else "honest"][r["final"].get(d, "TRUSTWORTHY")] += 1
    onset = r["onset"] or 0
    first = [a["t"] for a in r["alerts"] if a["drone"] in att and a["t"] >= onset]
    iso = [t for d, t in r["isolated"].items() if d in att and t >= onset]
    types = sorted({str(a["attack_type"]) for a in r["alerts"]
                    if a["drone"] in att and a["attack_type"]})
    return {"matrix": matrix if r["states_on"] else None,
            "alerted_attacked": sorted(alerted & att),
            "alerted_honest": sorted(alerted - att),
            "first_alert_delay": (min(first) - onset) if first else None,
            "isolation_delay": (min(iso) - onset) if iso else None,
            "types_named": types}


def _issue(level, rule, title, text) -> dict:
    return {"level": level, "rule": rule, "because": ISSUE_RULES[rule],
            "title": title, "text": text}


def _drones(ds) -> str:
    ds = sorted(ds)
    return ", ".join(ds) if len(ds) <= 8 else ", ".join(ds[:8]) + f" and {len(ds) - 8} more"


def _issues(r: dict) -> list[dict]:
    out = []
    att, gt = set(r["attacked"]), r["has_gt"]
    last = {}
    for s in r["states_log"]:
        last[s["drone"]] = s
    mon = sorted(d for d, st in r["final"].items() if st == "MONITOR")
    if 0 < len(mon) <= 2:
        for d in mon:
            s = last.get(d, {})
            truth = ""
            if gt:
                truth = (" Ground truth says it was attacked: the session ended before a decision."
                         if d in att else " Ground truth says it is honest.")
            out.append(_issue("review", "monitor_at_end", f"{d} ended the run in Monitor.",
                              f"Entered Monitor at {s.get('t', 0):.0f} s: {s.get('reason') or 'no reason recorded'}."
                              + truth))
    elif mon:
        ts = [last[d]["t"] for d in mon if d in last]
        truth = ""
        if gt:
            honest = [d for d in mon if d not in att]
            truth = f" Ground truth: {len(honest)} of {len(mon)} are honest."
        out.append(_issue("review", "monitor_at_end", f"{len(mon)} drones ended the run in Monitor.",
                          f"{_drones(mon)}, entering Monitor "
                          + (f"at {min(ts):.0f} s " if min(ts) == max(ts) else f"between {min(ts):.0f} and {max(ts):.0f} s ")
                          + f"(first reason: {last[mon[0]].get('reason') or 'none recorded'})." + truth))
    if gt:
        for d, t in sorted(r["isolated"].items()):
            if d not in att:
                out.append(_issue("review", "false_isolation", f"{d} was isolated but is honest.",
                                  f"Isolated at {t:.0f} s. Check which alert led to it in the alert log."))
        alerted = {a["drone"] for a in r["alerts"]}
        for d in sorted(att):
            if d not in alerted and r["final"].get(d, "TRUSTWORTHY") == "TRUSTWORTHY":
                out.append(_issue("review", "missed_attack", f"Attack on {d} was not caught.",
                                  "No rule or ML alert named it and no trust state moved it out of Trustworthy."))
    groups = defaultdict(list)
    confirmed = {a["drone"] for a in r["alerts"] if a["layer"] == "Rule"} | \
                {d for d, s in r["final"].items() if s != "TRUSTWORTHY"}
    for a in r["alerts"]:
        if not a["layer"].startswith("ML"):
            continue
        if gt and a["drone"] not in att:
            groups[("ml_on_honest", a["t"])].append(a)
        elif not gt and a["drone"] not in confirmed:
            groups[("ml_unconfirmed", a["t"])].append(a)
    for (rule, t), items in sorted(groups.items(), key=lambda x: x[0][1]):
        ds = {a["drone"] for a in items}
        stayed = [d for d in ds if r["final"].get(d) == "TRUSTWORTHY"]
        tail = (f" {len(stayed)} of {len(ds)} stayed Trustworthy: the trust states did not act on this alone."
                if r["states_on"] else "")
        out.append(_issue("review", rule,
                          f"ML flagged {len(ds)} {'honest ' if gt else ''}drone{'s' if len(ds) > 1 else ''} at {t:.0f} s.",
                          f"{_drones(ds)}. First reason: {items[0]['reason']}.{tail}"))
    flagged = {a["drone"]: a["t"] for a in reversed(r["alerts"])}
    for d, s in r["final"].items():
        if s != "TRUSTWORTHY":
            flagged.setdefault(d, min(x["t"] for x in r["states_log"] if x["drone"] == d))
    wg = defaultdict(list)
    for w in r["warnings"]:
        wg[(w["drone"], w["verdict"])].append(w)
    for (d, clause), ws in sorted(wg.items(), key=lambda x: x[1][0]["t"]):
        t0, t1, n = ws[0]["t"], ws[-1]["t"], len(ws)
        value = str(ws[0]["reason"] or "").split(" breaks", 1)[0]
        span = f"{t0:.0f}–{t1:.0f} s" if t1 > t0 else f"{t0:.0f} s"
        if d in flagged:
            lead = flagged[d] - t0
            if lead >= 0:
                out.append(_issue("confirmed", "warning_flagged", f"Data quality saw {d} first.",
                                  f"{clause} warnings began at {t0:.0f} s ({value}), {lead:.0f} s before the first "
                                  f"alert at {flagged[d]:.0f} s; {n} warnings in all."))
            else:
                out.append(_issue("info", "warning_flagged", f"{d}: contract warnings after the alert.",
                                  f"{n} {clause} warnings at {span} ({value}), after the first alert at {flagged[d]:.0f} s."))
        else:
            out.append(_issue("review", "warning_unflagged", f"{d}: {n} {clause} warning{'s' if n > 1 else ''} at {span}.",
                              f"First value: {value}. No detector flagged this drone; check whether the contract "
                              "envelope or the sensor is wrong."))
    if r["quarantined"]:
        n, recs = r["quarantined"], r["records"]
        rate = n / recs if recs else 0
        hot = [(i, q / t) for i, (q, t) in enumerate(zip(r["quar"], r["traffic"]))
               if t >= BURST_MIN_RECORDS]
        worst = max(hot, key=lambda x: x[1]) if hot else None
        top = ", ".join(f"{c} {k}" for c, k, _ in r["clauses"][:3])
        fault = ((r["run"].get("settings") or {}).get("fault"))
        if worst and rate and worst[1] > BURST_FACTOR * rate:
            a = worst[0] * BIN_S
            out.append(_issue("review", "quarantine", f"{n} records quarantined, concentrated at {a}–{a + BIN_S} s.",
                              f"{worst[1]:.1%} of that window's records against {rate:.1%} over the run. "
                              f"Most common reasons: {top}."))
        else:
            live = r["run"].get("mode") == "kafka"
            src = (f" The run injected {fault['name']} into {fault['rate']:.0%} of records, which explains them."
                   if fault else
                   " In a live run the sink cannot see whether the producer injected a fault: if it did "
                   "(produce.py --fault), that explains them; if not, check the source." if live
                   else " No fault was injected in this run: check the source.")
            out.append(_issue("info" if fault else "review", "quarantine",
                              f"{n} records quarantined ({rate:.1%}), spread evenly over the run.",
                              f"Most common reasons: {top}. No 15 s window exceeds {BURST_FACTOR:.0f}x the "
                              f"run's rate, so peaks follow traffic.{src}"))
    fg = defaultdict(list)
    for f in r["feed"]:
        fg[f["verdict"]].append(f)
    for v, fs in fg.items():
        out.append(_issue("review", "feed", f"Feed: {v} ({len(fs)}x, first at {fs[0]['t']:.0f} s).",
                          str(fs[0]["reason"])))
    if r["dq"]["band"] and r["dq"]["band"] != "Passing":
        out.append(_issue("review", "dq_band", f"Data quality {r['dq']['band']} ({r['dq']['score']}).",
                          "See the dimension bars for which check fails most."))
    order = {"review": 0, "confirmed": 1, "info": 2}
    return sorted(out, key=lambda i: order[i["level"]])


def _title(r: dict) -> str:
    parts = []
    onset = r["onset"]
    iso = r["isolated"]
    if iso:
        d, t = min(iso.items(), key=lambda x: x[1])
        more = f" and {len(iso) - 1} more" if len(iso) > 1 else ""
        parts.append(f"{d}{more} isolated" + (f" {t - onset:.0f} s after the attack began" if onset is not None and t >= onset else f" at {t:.0f} s"))
    else:
        rule = sorted({a["drone"] for a in r["alerts"] if a["layer"] == "Rule"})
        parts.append(f"{_drones(rule)} flagged by a rule" if rule else "No drone isolated")
    if r["quarantined"]:
        parts.append(f"{r['quarantined']:,} records quarantined")
    mon = [d for d, s in r["final"].items() if s == "MONITOR"]
    if mon:
        parts.append(f"{len(mon)} drone{'s' if len(mon) > 1 else ''} still under watch")
    missed = [i for i in r["issues"] if i["rule"] == "missed_attack"]
    if missed:
        parts.append(f"{len(missed)} attacked drone{'s' if len(missed) > 1 else ''} missed")
    return "; ".join(parts)


# ---------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------
E = html.escape
COL = {"MALICIOUS": "var(--red)", "MONITOR": "var(--amber)"}

CSS = """
:root{color-scheme:light dark;--bg:light-dark(#e9ecf5,#05070d);--paper:light-dark(#fff,#0d111c);--ink:light-dark(#111,#e8ebf3);--mute:light-dark(#5b6170,#9aa1b2);--rule:light-dark(#d7dbe6,#262c3b);--zone:light-dark(#eef2ff,#141a2c);--cobalt:#1240e0;--red:light-dark(#c8231b,#ff6b5e);--amber:light-dark(#b25e00,#ffb44d);--violet:light-dark(#6a3fd1,#b79bff);--green:light-dark(#1f7a3a,#5fd38a);--grey:light-dark(#9aa1b2,#4a5266)}
*{box-sizing:border-box;min-width:0}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);font:15px/1.5 Inter,"Segoe UI",system-ui,sans-serif;overflow-x:clip}
h1,h2,h3{font-weight:600;letter-spacing:-.01em;margin:0}
.sheet{max-width:1040px;margin:16px auto 28px;background:var(--paper);border:1px solid var(--rule)}
.strip{background:var(--cobalt);color:#fff;padding:20px clamp(16px,3vw,32px)}
.strip .kind{font-size:13.5px;opacity:.85;margin-bottom:6px}
.strip h1{font-size:clamp(22px,3vw,30px);line-height:1.15;max-width:34ch}
.sec{padding:16px clamp(16px,3vw,32px);border-top:1px solid var(--rule)}
.sec h2{font-size:18px;margin-bottom:10px}
.figs{display:grid;grid-template-columns:repeat(auto-fit,minmax(9.5em,1fr))}
.fig1{padding:12px 14px;border-right:1px solid var(--rule)}
.fig1 b{display:block;font-size:clamp(21px,2.5vw,26px);line-height:1.15;white-space:nowrap}
.fig1 span{font-size:13px;color:var(--mute)}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(21em,1fr));gap:2px 24px;font-size:14px;margin:0}
.meta div{display:flex;gap:10px;border-bottom:1px dotted var(--rule);padding:4px 0}
.meta dt{color:var(--mute);flex:none;width:6.8em}
.meta dd{margin:0;overflow-wrap:anywhere}
svg{display:block;width:100%;height:auto}
svg text{font:12px Inter,"Segoe UI",system-ui,sans-serif;fill:var(--ink)}
svg .m{fill:var(--mute)}
.key{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--mute);margin-top:6px}
.key i{display:inline-block;width:12px;height:12px;margin-right:6px;vertical-align:-1px}
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.two>.sec:first-child{border-right:1px solid var(--rule)}
.issues{margin:0;padding:0;list-style:none}
.issues li{display:grid;grid-template-columns:5.8em minmax(0,1fr);gap:10px;padding:8px 0;border-bottom:1px solid var(--rule)}
.issues li:last-child{border-bottom:0}
.tag{font-size:12.5px;font-weight:600;padding:2px 6px;border-radius:3px;height:fit-content;text-align:center;color:#fff}
.t-review{background:var(--amber)}.t-confirmed{background:var(--green)}.t-info{background:var(--grey)}
.why{display:block;font-size:13px;color:var(--mute);margin-top:2px}
.bars div{display:grid;grid-template-columns:10.5em minmax(0,1fr) 4em;gap:10px;align-items:center;font-size:14px;padding:3px 0}
.bars .tr{height:10px;background:var(--zone);position:relative}
.bars .tr i{position:absolute;inset:0 auto 0 0;background:var(--cobalt)}
.n,.bars .v{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}
th{font-weight:600;text-align:left;color:var(--mute);border-bottom:1px solid var(--ink);padding:5px 6px}
td{border-bottom:1px solid var(--rule);padding:5px 6px;vertical-align:top}
.cm td{text-align:center;font-size:18px;font-weight:600}
.cm td.h{font-size:14px;font-weight:500;text-align:left;color:var(--mute)}
.cm .hit{background:color-mix(in srgb,var(--green) 18%,transparent)}
.cm .warn{background:color-mix(in srgb,var(--amber) 18%,transparent)}
.small{font-size:13px;color:var(--mute);margin:8px 0 0}
@media(max-width:760px){.two{grid-template-columns:minmax(0,1fr)}.two>.sec:first-child{border-right:0}.fig1{border-bottom:1px solid var(--rule)}}
@media print{body{background:#fff}.sheet{border:0;margin:0}}
"""


def _timeline(r: dict) -> str:
    W, L, RM, T, LH = 1000, 96, 14, 30, 30
    end = max(r["t_end"], 1.0)
    first = defaultdict(lambda: float("inf"))
    for a in r["alerts"]:
        first[a["drone"]] = min(first[a["drone"]], a["t"])
    for s in r["states_log"]:
        first[s["drone"]] = min(first[s["drone"]], s["t"])
    for w in r["warnings"]:
        first[w["drone"]] = min(first[w["drone"]], w["t"])
    for d in r["attacked"]:
        first.setdefault(d, end)
    lanes = sorted(first, key=lambda d: (d not in r["attacked"], first[d], d))
    hidden = max(0, len(lanes) - MAX_LANES)
    lanes = lanes[:MAX_LANES]
    rows = len(lanes) + 2
    H = T + rows * LH + 26
    x = lambda t: L + (W - L - RM) * t / end  # noqa: E731
    o = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Timeline per drone">']
    step = 100 if end > 300 else 50 if end > 100 else 10
    t = 0
    while t <= end:
        o.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="{T}" y2="{H - 26}" stroke="var(--rule)"/>'
                 f'<text class="m" x="{x(t):.1f}" y="{H - 8}" text-anchor="middle">{t} s</text>')
        t += step
    if r["onset"] is not None:
        xo = x(r["onset"])
        o.append(f'<rect x="{xo:.1f}" y="{T}" width="{x(end) - xo:.1f}" height="{H - 26 - T}" fill="var(--zone)"/>'
                 f'<line x1="{xo:.1f}" x2="{xo:.1f}" y1="{T - 10}" y2="{H - 26}" stroke="var(--ink)" stroke-dasharray="3 3"/>'
                 f'<text x="{xo + 5:.1f}" y="{T - 12}">attack begins, {r["onset"]:.0f} s</text>')
    for i, d in enumerate(lanes):
        y = T + i * LH
        c = y + LH / 2
        bold = ' font-weight="600"' if d in r["attacked"] else ""
        o.append(f'<line x1="{L}" x2="{W - RM}" y1="{y + LH}" y2="{y + LH}" stroke="var(--rule)"/>'
                 f'<text x="{L - 8}" y="{c + 4:.1f}" text-anchor="end"{bold}>{E(d)}</text>')
        ss = [s for s in r["states_log"] if s["drone"] == d]
        for k, s in enumerate(ss):
            t1 = ss[k + 1]["t"] if k + 1 < len(ss) else end
            col = COL.get(s["state"])
            if not col or t1 <= s["t"]:
                continue
            if s["verdict"] == "ISOLATE_PENDING":
                o.append(f'<rect x="{x(s["t"]):.1f}" y="{c - 7:.1f}" width="{x(t1) - x(s["t"]):.1f}" height="14" fill="none" stroke="{col}" stroke-dasharray="2 2"/>')
            else:
                o.append(f'<rect x="{x(s["t"]):.1f}" y="{c - 7:.1f}" width="{x(t1) - x(s["t"]):.1f}" height="14" fill="{col}"/>')
                if x(t1) - x(s["t"]) > 120:
                    lab = "isolated" if s["state"] == "MALICIOUS" else s["state"].title()
                    o.append(f'<text x="{x(s["t"]) + 6:.1f}" y="{c + 4:.1f}" style="fill:#fff">{lab} {s["t"]:.0f} s</text>')
        for w in r["warnings"]:
            if w["drone"] == d:
                o.append(f'<rect x="{x(w["t"]) - 1:.1f}" y="{c + 9:.1f}" width="3" height="3" fill="var(--grey)"/>')
        for a in r["alerts"]:
            if a["drone"] != d:
                continue
            if a["layer"] == "Rule":
                o.append(f'<path d="M{x(a["t"]):.1f} {c - 8:.1f} l7 8 l-7 8 l-7 -8z" fill="var(--cobalt)" stroke="var(--paper)" stroke-width="1.5"/>')
            else:
                o.append(f'<circle cx="{x(a["t"]):.1f}" cy="{c:.1f}" r="5" fill="var(--violet)"/>')
    bw = x(BIN_S) - x(0) - 1
    for j, (name, vals, col) in enumerate((("Traffic", r["traffic"], "var(--grey)"),
                                           ("Quarantine", r["quar"], "var(--amber)"))):
        y = T + (len(lanes) + j) * LH
        top = max(vals) or 1
        o.append(f'<text class="m" x="{L - 8}" y="{y + LH / 2 + 4:.1f}" text-anchor="end">{name}</text>')
        for b, v in enumerate(vals):
            h = (LH - 6) * v / top
            if h > 0:
                o.append(f'<rect x="{x(b * BIN_S):.1f}" y="{y + LH - 3 - h:.1f}" width="{bw:.1f}" height="{h:.1f}" fill="{col}"/>')
    o.append("</svg>")
    note = f'<p class="small">And {hidden} more drones with events; see the alert log.</p>' if hidden else ""
    if not lanes:
        note += '<p class="small">No drone had an alert, a state change or a contract warning.</p>'
    return "".join(o) + note


def _meta(pairs) -> str:
    return '<dl class="meta">' + "".join(
        f"<div><dt>{E(k)}</dt><dd>{E(str(v))}</dd></div>" for k, v in pairs if v not in (None, "")) + "</dl>"


def _run_pairs(r: dict) -> list:
    m = r["run"] or {}
    st = m.get("settings") or {}
    p = m.get("pipeline") or {}
    mod = m.get("models") or {}
    code = m.get("code") or {}
    fault = st.get("fault")
    live = m.get("mode") == "kafka"
    return [
        ("Session", r["session"] + (f" (attack from {r['onset']:.0f} s)" if r["onset"] is not None else "")),
        ("Run id", m.get("run_id")),
        ("Started", (m.get("started_utc") or "").replace("T", " ").replace("+00:00", " UTC")),
        ("Mode", {"replay": "Recorded flight, offline replay", "kafka": "Live, from Kafka"}.get(m.get("mode"), m.get("mode"))),
        ("Flight time", f"{r['t_end']:.0f} s" + (
            "" if m.get("wall_seconds") is None
            else f", archived for {m['wall_seconds']:.0f} s" if live
            else f", processed in {m['wall_seconds']:.1f} s")),
        ("Drones", f"{r['drones']} in the run"),
        ("Input", st.get("input") or m.get("source")),
        ("Archive", r["archive"]),
        ("Fault injected", f"{fault['name']} on {fault['rate']:.0%} of records, seed {fault['seed']}" if fault
         else "set by the producer, not visible to the sink" if live else ("none" if m else None)),
        ("Contract", f"{m['contract']['file']} v{m['contract']['version']}" + ("" if st.get("contract_stage") else " (stage off)") if m.get("contract") else None),
        ("Models", (f"{mod.get('sha256')}, trained on {', '.join(mod.get('trained_on') or [])}" if mod else ("none loaded" if m else None))),
        ("Code", (f"commit {code.get('commit')}" + (" with local changes" if code.get("modified_files") else "")) if code.get("commit") else None),
        ("Partitions", m.get("partitions")),
        ("Latency", f"p50 {p['per_msg_ms_p50']:.3f} ms, p99 {p['per_msg_ms_p99']:.3f} ms per message" if "per_msg_ms_p50" in p else None),
    ]


DIM_NAME = {"contract_conformity": "Contract format", "contract_accuracy": "Contract plausibility"}


def render_html(r: dict) -> str:
    rule_n = sum(a["layer"] == "Rule" for a in r["alerts"])
    ml_n = len(r["alerts"]) - rule_n
    figs = [(f"{r['messages']:,}" if r["messages"] else f"{r['records']:,}",
             "messages" if r["messages"] else "records")]
    if r["dq"]["score"] is not None:
        figs.append((f"{r['dq']['score']:.1f}", f"data quality score, {r['dq']['band']}"))
    figs.append((f"{r['quarantined']:,}", f"records quarantined ({r['quarantined'] / max(r['records'], 1):.1%})"))
    figs.append((str(len(r["alerts"])), f"alerts: {rule_n} rule, {ml_n} ML"))
    if r["truth"]:
        att = set(r["attacked"])
        caught = len([d for d in att if d in r["isolated"]]) if r["states_on"] else len(set(r["truth"]["alerted_attacked"]))
        figs.append((f"{caught} of {len(att)}", "attacked drones " + ("isolated" if r["states_on"] else "alerted")))
        if r["states_on"]:
            figs.append((str(len([d for d in r["isolated"] if d not in att])), "honest drones isolated"))
    elif r["states_on"]:
        figs.append((str(len(r["isolated"])), "drones isolated"))
    h = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
         '<meta name="viewport" content="width=device-width, initial-scale=1">'
         f'<title>Session report {E(r["session"])}</title><style>{CSS}</style></head><body><article class="sheet">',
         f'<header class="strip"><div class="kind">Session report: {E(r["session"])}'
         + (f', run {E(r["run"]["run_id"])}' if r["run"] else "") + f'</div><h1>{E(r["title"])}</h1></header>',
         '<div class="figs">' + "".join(f'<div class="fig1"><b>{E(a)}</b><span>{E(b)}</span></div>' for a, b in figs) + "</div>",
         f'<section class="sec"><h2>Run</h2>{_meta(_run_pairs(r))}'
         + ("" if r["run"] else '<p class="small">No run card: archive written without sink.py --events.</p>') + "</section>",
         '<section class="sec"><h2>What happened, drone by drone</h2>' + _timeline(r)
         + '<div class="key"><span><i style="background:var(--red)"></i>Malicious (dashed: isolation pending)</span>'
           '<span><i style="background:var(--amber)"></i>Monitor</span><span><i style="background:var(--cobalt)"></i>Rule alert</span>'
           '<span><i style="background:var(--violet)"></i>ML alert</span><span><i style="background:var(--grey)"></i>Contract warning (record kept)</span></div>'
         + ("" if r["recorded"] else '<p class="small">ML alerts, trust states and contract warnings were not recorded (sink.py --events).</p>')
         + "</section>"]
    tags = {"review": "Review", "confirmed": "Confirmed", "info": "Explained"}
    items = "".join(f'<li><span class="tag t-{i["level"]}">{tags[i["level"]]}</span>'
                    f'<div><b>{E(i["title"])}</b> {E(i["text"])}<span class="why">Listed because: {E(i["because"])}.</span></div></li>'
                    for i in r["issues"])
    h.append('<section class="sec"><h2>Issues to review</h2>'
             + (f'<ul class="issues">{items}</ul>' if items else '<p>Nothing to review: no rule in this report listed an exception.</p>')
             + "</section>")
    dims = "".join(f'<div><span>{E(DIM_NAME.get(k, k.title()))}</span><span class="tr"><i style="width:{v or 0}%"></i></span>'
                   f'<span class="v">{v:.1f}</span></div>' for k, v in r["dq"]["dims"])
    if not dims:
        dims = f'<p class="small">Per-dimension results not recorded; {E(r["dq"]["source"])} shown above.</p>'
    qt = "".join(f'<tr><td>{E(c)}</td><td class="n">{n}</td><td class="n">{k}</td></tr>' for c, n, k in r["clauses"])
    qt = (f'<div class="scroll"><table><thead><tr><th>Break reason</th><th class="n">Records</th><th class="n">Drones</th></tr></thead><tbody>{qt}</tbody></table></div>'
          if qt else '<p class="small">No record was quarantined.</p>')
    most = ", ".join(f"{d} {n}" for d, n in r["q_by_drone"])
    left = (f'<section class="sec"><h2>Data quality by dimension</h2><div class="bars">{dims}</div>'
            f'<h3 style="font-size:16px;margin:14px 0 6px">Quarantined, by break reason</h3>{qt}'
            + (f'<p class="small">Most quarantined: {E(most)}.</p>' if most else "") + "</section>")
    if r["truth"]:
        tr = r["truth"]
        cm = ""
        if tr["matrix"]:
            def cells(row, good):
                return "".join(f'<td class="{"hit" if s == good else "warn" if (s == "MONITOR" and v) else ""}">{v}</td>'
                               for s, v in row.items())
            m = tr["matrix"]
            cm = ('<div class="scroll"><table class="cm"><thead><tr><th></th><th class="n">Trustworthy</th><th class="n">Monitor</th><th class="n">Malicious</th></tr></thead><tbody>'
                  f'<tr><td class="h">Attacked ({sum(m["attacked"].values())})</td>{cells(m["attacked"], "MALICIOUS")}</tr>'
                  f'<tr><td class="h">Honest ({sum(m["honest"].values())})</td>{cells(m["honest"], "TRUSTWORTHY")}</tr></tbody></table></div>'
                  '<p class="small">Trust state of each drone at the end of the run.</p>')
        right = (f'<section class="sec"><h2>Against ground truth</h2>{cm}'
                 + _meta([("Attack", r["attack_type"]),
                          ("Type named", ", ".join(tr["types_named"]) or "none"),
                          ("First alert", f"{tr['first_alert_delay']:.0f} s after onset" if tr["first_alert_delay"] is not None else "none"),
                          ("Isolated", f"{tr['isolation_delay']:.0f} s after onset" if tr["isolation_delay"] is not None else ("none" if r["states_on"] else None)),
                          ("Honest alerted", _drones(tr["alerted_honest"]) or "none")])
                 + '<p class="small">From the archived gt_* columns, which the pipeline never reads.</p></section>')
    else:
        right = '<section class="sec"><h2>Against ground truth</h2><p class="small">No labels in this archive (a live flight): this section is left out.</p></section>'
    h.append(f'<div class="two">{left}{right}</div>')
    grouped = []
    for a in r["alerts"]:
        g = grouped[-1] if grouped else None
        if g and g["t"] == a["t"] and g["layer"] == a["layer"] and g["verdict"] == a["verdict"] and a["layer"] != "Rule":
            g["drones"].append(a["drone"])
        else:
            grouped.append({**a, "drones": [a["drone"]]})
    def who(ds):
        return ds[0] if len(ds) == 1 else f"{len(ds)} drones"
    log = [(a["t"], f'<tr><td class="n">{a["t"]:.0f} s</td><td>{E(who(a["drones"]))}</td>'
                  f'<td>{E(a["layer"])}</td><td>{E(str(a["verdict"]))}</td><td>{E(str(a["reason"] or ""))}'
                  + (f' ({E(_drones(a["drones"]))})' if len(a["drones"]) > 1 else "") + "</td></tr>")
           for a in grouped]
    log += [(s["t"], f'<tr><td class="n">{s["t"]:.0f} s</td><td>{E(s["drone"])}</td><td>Trust state</td><td>{E(s["verdict"])}</td><td>{E(str(s["reason"] or ""))}</td></tr>')
            for s in r["states_log"] if s["verdict"] in LOGGED_STATES]
    log = "".join(row for _t, row in sorted(log, key=lambda x: x[0]))
    h.append('<section class="sec"><h2>Alert log</h2>'
             + (f'<div class="scroll"><table><thead><tr><th class="n">Time</th><th>Drone</th><th>Layer</th><th>Verdict</th><th>Reason</th></tr></thead><tbody>{log}</tbody></table></div>'
                if log else '<p class="small">No alerts.</p>')
             + '<p class="small">Alerts of one layer at the same time are grouped into one line. Generated by tools/session_report.py.</p></section>')
    h.append("</article></body></html>")
    return "\n".join(h)


# ---------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------
def render_md(r: dict) -> str:
    out = [f"# Session report: {r['session']}", "", f"**{r['title']}**", "", "## Run", ""]
    out += [f"- {k}: {v}" for k, v in _run_pairs(r) if v not in (None, "")]
    out += ["", "## Issues to review", ""]
    out += [f"- **{i['level'].title()}: {i['title']}** {i['text']} _(Listed because: {i['because']}.)_"
            for i in r["issues"]] or ["Nothing to review."]
    out += ["", "## Data quality", "",
            f"Score {r['dq']['score']} ({r['dq']['band']}, {r['dq']['source']}).", ""]
    if r["dq"]["dims"]:
        out += ["| Dimension | Pass % |", "|---|---:|"]
        out += [f"| {DIM_NAME.get(k, k.title())} | {v:.1f} |" for k, v in r["dq"]["dims"]]
        out.append("")
    if r["clauses"]:
        out += [f"{r['quarantined']} records quarantined:", "", "| Break reason | Records | Drones |", "|---|---:|---:|"]
        out += [f"| {c} | {n} | {k} |" for c, n, k in r["clauses"]]
        out.append("")
    if r["truth"]:
        tr = r["truth"]
        out += ["## Against ground truth", ""]
        if tr["matrix"]:
            out += ["| | Trustworthy | Monitor | Malicious |", "|---|---:|---:|---:|"]
            out += [f"| {k.title()} | " + " | ".join(str(v) for v in row.values()) + " |"
                    for k, row in tr["matrix"].items()]
            out.append("")
        out += [f"- First alert: {tr['first_alert_delay']} s after onset",
                f"- Isolated: {tr['isolation_delay']} s after onset",
                f"- Type named: {', '.join(tr['types_named']) or 'none'}", ""]
    out += ["## Alert log", "", "| Time | Drone | Layer | Verdict | Reason |", "|---:|---|---|---|---|"]
    rows = [(a["t"], a["drone"], a["layer"], a["verdict"], a["reason"]) for a in r["alerts"]]
    rows += [(s["t"], s["drone"], "Trust state", s["verdict"], s["reason"])
             for s in r["states_log"] if s["verdict"] in LOGGED_STATES]
    out += [f"| {t:.0f} s | {d} | {lay} | {v} | {str(why or '').replace('|', '/')} |"
            for t, d, lay, v, why in sorted(rows, key=lambda x: x[0])]
    return "\n".join(out) + "\n"


def to_json(r: dict) -> str:
    return json.dumps({k: v for k, v in r.items()}, indent=2, default=str)


def render_index(reps: list[dict], fmt: str) -> str:
    """One line per session, for an all-flights run (one report per flight)."""
    def flight_key(r):
        tail = r["session"].rsplit("-", 1)[-1]
        return (r["session"].rsplit("-", 1)[0], int(tail) if tail.isdigit() else 0, r["session"])
    reps = sorted(reps, key=flight_key)
    if fmt == "md":
        out = ["# Session reports", "", "| Session | Finding | To review |", "|---|---|---:|"]
        out += [f"| [{r['session']}]({r['session']}.md) | {r['title']} | "
                f"{sum(i['level'] == 'review' for i in r['issues'])} |" for r in reps]
        return "\n".join(out) + "\n"
    rows = "".join(f'<tr><td><a href="{E(r["session"])}.html">{E(r["session"])}</a></td><td>{E(r["title"])}</td>'
                   f'<td class="n">{sum(i["level"] == "review" for i in r["issues"])}</td></tr>' for r in reps)
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>Session reports</title><style>{CSS}</style></head><body><article class="sheet">'
            '<header class="strip"><div class="kind">Session reports</div>'
            f'<h1>{len(reps)} session{"s" if len(reps) != 1 else ""} in this archive</h1></header>'
            '<section class="sec"><div class="scroll"><table><thead><tr><th>Session</th><th>Finding</th>'
            f'<th class="n">To review</th></tr></thead><tbody>{rows}</tbody></table></div></section>'
            '</article></body></html>')


def main() -> None:
    ap = argparse.ArgumentParser(description="One-page report for a pipeline run.")
    ap.add_argument("--archive", required=True, help="folder or s3:// prefix sink.py wrote to")
    ap.add_argument("--session", default=None, action="append",
                    help="session name (session=<name>/), repeatable; default: every session "
                         "in the archive (an all-flights run archives each flight as a session)")
    ap.add_argument("--out", default="reports", help="folder for the report files")
    ap.add_argument("--labels", default=None,
                    help="ground truth by flight number (labels/recorded.json): a live "
                         "archive carries none since the topic has no labels")
    ap.add_argument("--format", default="html,md", help="any of html, md, json, comma-separated")
    a = ap.parse_args()
    import report_page as RP
    sessions = a.session or sessions_in(a.archive)
    if not sessions:
        ap.error(f"no session=<name>/ folder in {a.archive}")
    out = Path(a.out)
    app = out / "appendix"
    app.mkdir(parents=True, exist_ok=True)
    fmts = [f.strip() for f in a.format.split(",")]
    reps = []
    for session in sessions:
        labels = (json.loads(Path(a.labels).read_text())["flights"] if a.labels else {})
        lab = labels.get(session.rsplit("-flight-", 1)[-1]) if "-flight-" in session else None
        rep = analyse(load(a.archive, session), lab)
        reps.append(rep)
        for fmt in fmts:
            text = {"html": render_html, "md": render_md, "json": to_json}[fmt](rep)
            (app / f"{session}.{fmt}").write_text(text, encoding="utf-8")
    for fmt in fmts:
        if fmt in ("html", "md"):
            (app / f"index.{fmt}").write_text(render_index(reps, fmt), encoding="utf-8")
    summary = RP.summarise(reps)
    for fmt in fmts:
        text = {"html": lambda s: RP.render_html(s, "appendix"),
                "md": lambda s: RP.render_md(s, "appendix"),
                "json": lambda s: json.dumps(s, indent=2, default=str)}[fmt](summary)
        p = out / f"report.{fmt}"
        p.write_text(text, encoding="utf-8")
        print(f"  wrote {p}")
    print(f"  appendix: {len(reps)} detailed report(s) in {app}")
    for line in summary["analysis"]:
        print(f"  - {line}")


if __name__ == "__main__":
    main()

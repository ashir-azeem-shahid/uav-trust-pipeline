"""
tools/report_page.py
====================
The one-page run report: what a team reads together after a run.

  four numbers   drones under attack (and how many attack types), attackers
                 isolated, honest drones isolated, data quality score
  three charts   who was attacked, by attack type; data quality issues with
                 counts; when each attack started and when it was stopped
  analysis       up to four plain sentences, each written by a fixed rule
                 (ANALYSIS_RULES) from the numbers on the page

It summarises the per-session analysis of tools/session_report.py (one
session per flight in an all-flights run). The detailed per-flight reports
and the JSON stay available as an appendix; they are not on the page.

Without ground truth (a real flight, no labels) "under attack" cannot be
known: the page then counts the drones the pipeline isolated and the attack
types the rules named, and says so.
"""

from __future__ import annotations

import html
import re
from collections import defaultdict

E = html.escape

# Attack types in a fixed order; each keeps its colour on every page
# (categorical slots 1-4 of the validated default palette, dataviz skill).
TYPES = [("criticalnode", "Critical node", "cn"), ("mitm", "MITM", "mitm"),
         ("datamanipulation", "Data manipulation", "dm"), ("sybil", "Sybil", "syb")]
TYPE_OF = {k: (name, css) for k, name, css in TYPES}

FIELD = {"DT_RotorAvgSpeed": "Rotor speed", "DT_Heading_deg": "Heading",
         "DT_Speed_mps": "Speed", "DT_Pos_X": "Position", "DT_Pos_Y": "Position",
         "DT_Pos_Z": "Height", "Distance_m": "Distance", "DT_YawRate_rps": "Yaw rate",
         "DT_NearestNeighbor_m": "Nearest-neighbour distance",
         "DT_RelSpeedNearest_mps": "Relative speed"}

ANALYSIS_RULES = [
    "detection: whether every attacked identity was isolated, the range of "
    "times to isolation, and how many honest drones were isolated",
    "speed: the slowest and the fastest attack type to be stopped (two or more types)",
    "undecided: honest drones still in Monitor at the end of a flight, and the "
    "flight with the most",
    "data quality: the score, the share quarantined and its main reason, and "
    "the first warning on a drone no detector flagged",
]


def _key(t) -> str:
    return re.sub(r"[^a-z]", "", str(t or "").lower())


def _num(x: float) -> str:
    return f"{x:g}"


def issue_of(reason: str) -> tuple[str, str | None]:
    """A data quality reason in words a team uses: (issue, field)."""
    r = str(reason or "")
    m = re.search(r"\b(Trust_\w+|DT_\w+|Distance_m)\b", r)
    field = m.group(1) if m else None
    rng = re.search(r"outside \[\s*([-\d.]+)\s*,\s*([-\d.]+)\s*\]", r)
    low = r.lower()
    if field and field.startswith("Trust_") and ("in_range" in r or "outside" in low):
        return "Trust value outside 0 to 1", field
    if field and ("in_range" in r or "outside" in low):
        span = f" outside {_num(float(rng.group(1)))} to {_num(float(rng.group(2)))}" if rng else " out of range"
        return FIELD.get(field, field) + span, field
    if ".required" in r or "missing" in low:
        return "Missing fields", field
    if ".type" in r or "is not a" in low:
        return "Wrong data type", field
    if low.startswith("timeliness"):
        return "Late reports", field
    if low.startswith("uniqueness") or "duplicate" in low:
        return "Duplicate records", field
    return r.split(":", 1)[0].strip() or "Other", field


def summarise(reps: list[dict]) -> dict:
    """One run from the per-session analyses (tools/session_report.analyse)."""
    gt = all(r["has_gt"] for r in reps)
    flights, by_type = [], defaultdict(lambda: [0, 0])
    honest_iso, honest_mon = 0, defaultdict(int)
    q_issues = defaultdict(int)
    w_issues = defaultdict(lambda: {"n": 0, "attacked": 0, "drones": set(), "first": None})
    records = quarantined = 0
    dq_w = dq_n = 0.0
    for r in reps:
        att = set(r["attacked"])
        iso = r["isolated"]
        records += r["records"]
        quarantined += r["quarantined"]
        if r["dq"]["score"] is not None:
            dq_w += r["dq"]["score"] * r["records"]
            dq_n += r["records"]
        for c, n, _k in r["clauses"]:
            q_issues[issue_of(c)[0]] += n
        flagged = {a["drone"] for a in r["alerts"]} | {d for d, s in r["final"].items() if s != "TRUSTWORTHY"}
        for w in r["warnings"]:
            name, _f = issue_of(f"{w['verdict']} {w['reason']}")
            x = w_issues[name]
            x["n"] += 1
            x["attacked"] += w["drone"] in att if gt else w["drone"] in flagged
            if not (w["drone"] in att if gt else w["drone"] in flagged):
                x["drones"].add(w["drone"])
                if x["first"] is None:
                    x["first"] = (w["drone"], str(w["reason"] or "").split(" breaks", 1)[0], r["session"])
        if gt:
            tkey = _key(r["attack_type"])
            for d in att:
                by_type[tkey][0] += 1
                by_type[tkey][1] += d in iso
            honest_iso += sum(1 for d in iso if d not in att)
            honest_mon[r["session"]] = sum(1 for d, s in r["final"].items()
                                           if s == "MONITOR" and d not in att)
        else:
            for a in r["alerts"]:
                if a["layer"] == "Rule" and a["drone"] in iso:
                    by_type[_key(a["attack_type"])][0] += 1
                    by_type[_key(a["attack_type"])][1] += 1
            honest_mon[r["session"]] = sum(1 for s in r["final"].values() if s == "MONITOR")
        tr = r["truth"] or {}
        who = sorted(att) if gt else sorted(iso)
        flights.append({"session": r["session"], "end": r["t_end"], "onset": r["onset"],
                        "type": _key(r["attack_type"]) if gt else
                        (_key(next((a["attack_type"] for a in r["alerts"] if a["layer"] == "Rule"), "")) or None),
                        "first": tr.get("first_alert_delay"), "iso": tr.get("isolation_delay"),
                        "who": who, "missed": [d for d in att if d not in iso] if gt else []})
    n_att = sum(v[0] for v in by_type.values())
    n_iso = sum(v[1] for v in by_type.values())
    run = reps[0]["run"] if reps else {}
    s = {"gt": gt, "flights": flights, "by_type": dict(by_type), "n_attacked": n_att,
         "n_isolated": n_iso, "honest_isolated": honest_iso, "honest_monitor": dict(honest_mon),
         "records": records, "quarantined": quarantined,
         "dq_score": round(dq_w / dq_n, 1) if dq_n else None,
         "q_issues": sorted(q_issues.items(), key=lambda x: -x[1]),
         "w_issues": sorted(((k, {**v, "drones": sorted(v["drones"])}) for k, v in w_issues.items()),
                            key=lambda x: -x[1]["n"]),
         "messages": sum((r["messages"] or 2 * r["records"]) for r in reps),
         # median, so a Sybil flight's fake identities do not inflate it
         "drones": sorted(r["drones"] for r in reps)[len(reps) // 2] if reps else 0,
         "mode": (run or {}).get("mode"), "started": (run or {}).get("started_utc"),
         "fault": ((run or {}).get("settings") or {}).get("fault"),
         "sessions": [r["session"] for r in reps]}
    s["analysis"] = analysis(s)
    return s


def flight_name(session: str) -> str:
    """live-flight-3 -> Flight 3; other session names stay as they are."""
    m = re.search(r"flight-(\d+)$", session)
    return f"Flight {m.group(1)}" if m else session


def _tname(k) -> str:
    return TYPE_OF.get(k, (str(k or "unknown"),))[0]


def analysis(s: dict) -> list[str]:
    out = []
    fl = [f for f in s["flights"] if f["iso"] is not None]
    if s["gt"]:
        missed = s["n_attacked"] - s["n_isolated"]
        if fl:
            lo, hi = min(f["iso"] for f in fl), max(f["iso"] for f in fl)
            span = f"{lo:.0f} s" if lo == hi else f"{lo:.0f} to {hi:.0f} s"
        if missed == 0 and s["n_attacked"]:
            out.append(f"Every attack was caught: all {s['n_attacked']} attacked identities were isolated "
                       f"{span} after the attack began, and "
                       + ("no honest drone was isolated." if not s["honest_isolated"]
                          else f"{s['honest_isolated']} honest drone{'s were' if s['honest_isolated'] > 1 else ' was'} isolated too."))
        elif s["n_attacked"]:
            out.append(f"{missed} of {s['n_attacked']} attacked identities were not isolated "
                       f"({', '.join(d for f in s['flights'] for d in f['missed'])}); "
                       f"{s['honest_isolated']} honest drones were isolated.")
    else:
        out.append(f"No labels for this run: the pipeline isolated {s['n_isolated']} drones as attackers, "
                   f"across {len(s['by_type'])} attack types named by the rules.")
    by = defaultdict(list)
    for f in fl:
        by[f["type"]].append(f["iso"])
    if len(by) >= 2:
        slow = max(by, key=lambda k: max(by[k]))
        fast = min(by, key=lambda k: min(by[k]))
        out.append(f"{_tname(slow)} was the slowest to stop ({max(by[slow]):.0f} s) and "
                   f"{_tname(fast)} the fastest ({min(by[fast]):.0f} s).")
    mon = sum(s["honest_monitor"].values())
    if mon:
        worst = max(s["honest_monitor"], key=s["honest_monitor"].get)
        most = (f", {s['honest_monitor'][worst]} of them in {flight_name(worst).lower()}"
                if len(s["honest_monitor"]) > 1 and s["honest_monitor"][worst] > 1 else "")
        out.append(f"{mon} {'honest ' if s['gt'] else ''}drone{'s' if mon > 1 else ''} ended a flight in Monitor "
                   f"without a decision{most}. To discuss: is the Monitor threshold too eager?")
    if s["dq_score"] is not None:
        q = s["quarantined"]
        main = f", mostly {s['q_issues'][0][0].lower()}" if s["q_issues"] else ""
        txt = (f"Data quality {s['dq_score']}: {q:,} records ({q / max(s['records'], 1):.1%}) quarantined{main}"
               + (f", which matches the injected {s['fault']['name']} test fault" if s["fault"] else "") + ".")
        odd = next(((k, v) for k, v in s["w_issues"] if v["first"]), None)
        if odd:
            d, val, _sess = odd[1]["first"]
            f, _, v = val.partition("=")
            what = f"a {FIELD.get(f.strip(), f.strip()).lower()} of {v}" if v else val
            txt += f" One real issue: {d} reports {what}, outside the contract range; check the contract or the sensor."
        out.append(txt)
    return out[:4]


CSS = """
:root{color-scheme:light dark;--bg:light-dark(#eceef1,#0b0c0e);--paper:light-dark(#fff,#16181c);--ink:light-dark(#191919,#efefef);--mute:light-dark(#666,#9c9c9c);--rule:light-dark(#e3e5e8,#2c2f35);--track:light-dark(#f1f2f4,#22252a);--cn:light-dark(#257de0,#338ced);--mitm:light-dark(#f47230,#e76624);--dm:light-dark(#00b894,#00a888);--syb:light-dark(#f2a600,#d28e05);--q:light-dark(#4a4f57,#b8bcc4)}
*{box-sizing:border-box;min-width:0}
html,body{margin:0}
body{background:var(--bg);color:var(--ink);font:15px/1.5 Inter,"Segoe UI",system-ui,sans-serif;overflow-x:clip}
.page{max-width:900px;margin:16px auto 32px;background:var(--paper);border:1px solid var(--rule);padding:clamp(18px,4vw,44px)}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px 24px;border-bottom:2px solid var(--ink);padding-bottom:12px}
h1{font-size:clamp(22px,3vw,28px);line-height:1.15;letter-spacing:-.02em;margin:0;font-weight:700}
.sub{color:var(--mute);font-size:14px;margin-top:4px}
.when{color:var(--mute);font-size:13.5px;text-align:right}
.figs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));margin:18px 0 6px}
.fig{padding:2px 16px;border-left:1px solid var(--rule)}
.fig:first-child{border-left:0;padding-left:0}
.fig b{display:block;font-size:clamp(26px,3.6vw,34px);font-weight:700;letter-spacing:-.02em;line-height:1.1;white-space:nowrap}
.fig span{font-size:13px;color:var(--mute)}
h2{font-size:15.5px;margin:0 0 2px;font-weight:600}
.cap{font-size:13px;color:var(--mute);margin:0 0 10px}
.row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:36px;margin-top:22px}
.block{margin-top:22px}
.dots{display:grid;gap:10px}
.dl{display:grid;grid-template-columns:8.6em minmax(0,1fr) 3.2em;align-items:center;gap:10px;font-size:14px}
.dl .u{display:flex;flex-wrap:wrap;gap:4px}
.dl .u i{width:14px;height:14px;border-radius:3px;display:block}
.dl .u i.o{background:transparent!important;border:2px solid currentColor}
.dl .n{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
.bars{display:grid;gap:12px}
.bar{font-size:14px}
.bar .t{display:flex;justify-content:space-between;gap:10px}
.bar .t b{font-variant-numeric:tabular-nums;white-space:nowrap}
.bar .tr{height:10px;background:var(--track);border-radius:0 4px 4px 0;margin-top:4px}
.bar .tr i{display:block;height:100%;border-radius:0 4px 4px 0;background:var(--q)}
.bar small{display:block;color:var(--mute);font-size:12.5px;margin-top:2px}
svg{display:block;width:100%;height:auto}
svg text{font:12.5px Inter,"Segoe UI",system-ui,sans-serif;fill:var(--ink)}
svg .m{fill:var(--mute)}
.key{display:flex;flex-wrap:wrap;gap:4px 16px;font-size:12.5px;color:var(--mute);margin-top:6px}
.key i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
.analysis{margin-top:24px;border-top:1px solid var(--rule);padding-top:14px}
.analysis ol{margin:6px 0 0;padding-left:20px}
.analysis li{margin:4px 0;max-width:80ch}
footer{margin-top:18px;font-size:12.5px;color:var(--mute);display:flex;flex-wrap:wrap;justify-content:space-between;gap:6px 18px}
footer a{color:inherit}
.empty{color:var(--mute);font-size:14px}
@media(max-width:680px){.row{grid-template-columns:minmax(0,1fr)}.figs{grid-template-columns:repeat(2,minmax(0,1fr));row-gap:14px}.fig:nth-child(3){border-left:0;padding-left:0}.when{text-align:left}}
@media print{body{background:#fff}.page{border:0;margin:0;max-width:none}}
"""


def _timeline(s: dict) -> str:
    fl = s["flights"]
    if not fl:
        return '<p class="empty">No flights in this archive.</p>'
    W, L, R, T, RH, B = 820, 92, 120, 8, 40, 26
    H = T + RH * len(fl) + B
    mx = max(max(f["end"] for f in fl), 1)
    step = 100 if mx > 300 else 50
    x = lambda t: L + (W - L - R) * t / mx  # noqa: E731
    o = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="When each attack started and was stopped, per flight">']
    t = 0
    while t <= mx:
        o.append(f'<line x1="{x(t):.1f}" x2="{x(t):.1f}" y1="{T}" y2="{H - B}" stroke="var(--rule)"/>'
                 f'<text class="m" x="{x(t):.1f}" y="{H - 6}" text-anchor="middle">{t} s</text>')
        t += step
    for i, f in enumerate(fl):
        c = T + i * RH + RH / 2
        css = TYPE_OF.get(f["type"], ("", "q"))[1]
        label = flight_name(f["session"])
        o.append(f'<text x="{L - 10}" y="{c + 4:.1f}" text-anchor="end">{E(label)}</text>'
                 f'<rect x="{x(0):.1f}" y="{c - 9:.1f}" width="{x(f["end"]) - x(0):.1f}" height="18" fill="var(--track)" rx="2"/>')
        tip = f"{_tname(f['type'])}" + (f" on {', '.join(f['who'][:3])}{' and more' if len(f['who']) > 3 else ''}" if f["who"] else "")
        if f["onset"] is not None and f["iso"] is not None:
            o.append(f'<rect x="{x(f["onset"]):.1f}" y="{c - 9:.1f}" width="{max(x(f["onset"] + f["iso"]) - x(f["onset"]), 3):.1f}" '
                     f'height="18" fill="var(--{css})" rx="2"><title>{E(tip)}: attack from {f["onset"]:.0f} s, '
                     f'isolated +{f["iso"]:.0f} s</title></rect>')
            if f["first"] is not None:
                o.append(f'<circle cx="{x(f["onset"] + f["first"]):.1f}" cy="{c:.1f}" r="4.5" fill="var(--paper)" stroke="var(--ink)" stroke-width="1.5"/>')
            o.append(f'<text x="{x(f["onset"] + f["iso"]) + 8:.1f}" y="{c + 4:.1f}">+{f["iso"]:.0f} s {E(_tname(f["type"]))}</text>')
            o.append(f'<line x1="{x(f["onset"]):.1f}" x2="{x(f["onset"]):.1f}" y1="{c - 13:.1f}" y2="{c + 13:.1f}" stroke="var(--ink)" stroke-dasharray="3 2"/>')
        elif f["onset"] is not None:
            o.append(f'<rect x="{x(f["onset"]):.1f}" y="{c - 9:.1f}" width="{x(f["end"]) - x(f["onset"]):.1f}" height="18" '
                     f'fill="none" stroke="var(--{css})" stroke-width="2" rx="2"/>'
                     f'<text x="{x(f["end"]) + 8:.1f}" y="{c + 4:.1f}">not stopped</text>')
        else:
            o.append(f'<text class="m" x="{x(f["end"]) + 8:.1f}" y="{c + 4:.1f}">no attack</text>')
    o.append("</svg>")
    return "".join(o)


def _square(k, hollow: bool) -> str:
    css = TYPE_OF.get(k, ("", "q"))[1]
    cls = ' class="o"' if hollow else ""
    return f'<i style="background:var(--{css})"{cls}></i>'


def render_html(s: dict, appendix: str | None = None) -> str:
    types_seen = [k for k, _n, _c in TYPES if k in s["by_type"]] + \
                 [k for k in s["by_type"] if k not in TYPE_OF]
    dots = "".join(
        f'<div class="dl"><span>{E(_tname(k))}</span><span class="u" style="color:var(--{TYPE_OF.get(k, ("", "q"))[1]})">'
        + "".join(_square(k, j >= s["by_type"][k][1]) for j in range(s["by_type"][k][0]))
        + f'</span><span class="n">{s["by_type"][k][0]}</span></div>' for k in types_seen) \
        or '<p class="empty">No attack in this run.</p>'
    issues = ([(k, n, "Quarantined: the record is not used.") for k, n in s["q_issues"]]
              + [(k, v["n"], "Flagged, kept. " + (f"All on {'attacked' if s['gt'] else 'flagged'} drones."
                                                   if not v["drones"] else
                                                   f"On {', '.join(v['drones'][:3])}, which no detector flagged.")
                  ) for k, v in s["w_issues"]])[:4]
    mx = max((n for _k, n, _w in issues), default=1)
    bars = "".join(f'<div class="bar"><div class="t"><span>{E(k)}</span><b>{n:,}</b></div>'
                   f'<div class="tr"><i style="width:{max(1.5, 100 * n / mx):.1f}%"></i></div><small>{E(w)}</small></div>'
                   for k, n, w in issues) or '<p class="empty">No data quality issue.</p>'
    key = "".join(f'<span><i style="background:var(--{TYPE_OF[k][1]})"></i>{E(TYPE_OF[k][0])}</span>'
                  for k in types_seen if k in TYPE_OF)
    n_fl = len(s["flights"])
    mode = {"kafka": "Live run", "replay": "Replay"}.get(s["mode"], "Run")
    date = (s["started"] or "")[:10]
    try:
        from datetime import date as _d
        d = _d.fromisoformat(date)
        date = f"{d.day} {d:%b %Y}"
    except ValueError:
        pass
    names = [flight_name(x) for x in s["sessions"]]
    span = names[0] + (f" to {names[-1].replace('Flight ', '')}" if n_fl > 1 and names[0].startswith("Flight") else
                       f" to {names[-1]}" if n_fl > 1 else "") if names else ""
    gt = s["gt"]
    figs = [(str(s["n_attacked"]), f"drones under attack, {len(s['by_type'])} attack type{'s' if len(s['by_type']) != 1 else ''}"
             if gt else f"drones isolated as attackers, {len(s['by_type'])} attack types"),
            (f"{s['n_isolated']} of {s['n_attacked']}" if gt else str(sum(s['honest_monitor'].values())),
             "attackers isolated" if gt else "drones left in Monitor"),
            (str(s["honest_isolated"]) if gt else "n/a", "honest drones isolated" if gt else "no labels to check against"),
            (f"{s['dq_score']}" if s["dq_score"] is not None else "n/a", "data quality score (of 100)")]
    items = "".join(f"<li>{E(a)}</li>" for a in s["analysis"])
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>Pipeline run report</title><style>{CSS}</style></head><body><article class=\"page\">"
            f"<header><div><h1>Pipeline run report</h1><div class=\"sub\">{mode}, {n_fl} flight{'s' if n_fl != 1 else ''}, "
            f"{s['drones']} drones per flight, {s['messages']:,} messages</div></div>"
            f"<div class=\"when\">{E(date)}<br>{E(span)}</div></header>"
            "<div class=\"figs\">" + "".join(f'<div class="fig"><b>{E(a)}</b><span>{E(b)}</span></div>' for a, b in figs) + "</div>"
            "<div class=\"row\"><section><h2>Who was attacked, by attack type</h2>"
            f"<p class=\"cap\">One square per {'attacked drone or fake identity' if gt else 'isolated drone'}. Filled: isolated.</p>"
            f"<div class=\"dots\">{dots}</div></section>"
            f"<section><h2>Data quality issues</h2><p class=\"cap\">Records with a problem, out of {s['records']:,}.</p>"
            f"<div class=\"bars\">{bars}</div></section></div>"
            "<section class=\"block\"><h2>When each attack started and when it was stopped</h2>"
            "<p class=\"cap\">Seconds from the start of each flight. Coloured: attack under way until the drone was isolated. Dot: first alert.</p>"
            f"{_timeline(s)}<div class=\"key\">{key}</div></section>"
            f"<section class=\"analysis\"><h2>Analysis</h2><ol>{items}</ol></section>"
            "<footer><span>" + (f'Appendix: <a href="{E(appendix)}/index.html">one detailed report per flight</a>, and the data in JSON.'
                                if appendix else "Detail: one report per flight, and the data in JSON.")
            + "</span><span>tools/session_report.py</span></footer></article></body></html>")


def render_md(s: dict, appendix: str | None = None) -> str:
    out = ["# Pipeline run report", "",
           f"{len(s['flights'])} flight(s), {s['messages']:,} messages, {(s['started'] or '')[:10]}", ""]
    if s["gt"]:
        out.append(f"**{s['n_attacked']} drones under attack, {len(s['by_type'])} attack types; "
                   f"{s['n_isolated']} of {s['n_attacked']} isolated; {s['honest_isolated']} honest drones isolated; "
                   f"data quality {s['dq_score']}.**")
    else:
        out.append(f"**{s['n_isolated']} drones isolated as attackers; data quality {s['dq_score']}.**")
    out += ["", "| Attack type | Drones | Isolated |", "|---|---:|---:|"]
    out += [f"| {_tname(k)} | {v[0]} | {v[1]} |" for k, v in s["by_type"].items()]
    out += ["", "| Flight | Attack | Attack began | First alert | Isolated |", "|---|---|---:|---:|---:|"]
    def sec(v, plus=""):
        return "" if v is None else f"{plus}{v:.0f} s"
    out += [f"| {f['session']} | {_tname(f['type']) if f['type'] else 'none'} | {sec(f['onset'])} | "
            f"{sec(f['first'], '+')} | {sec(f['iso'], '+')} |" for f in s["flights"]]
    out += ["", "| Data quality issue | Records |", "|---|---:|"]
    out += [f"| {k} (quarantined) | {n:,} |" for k, n in s["q_issues"]]
    out += [f"| {k} (flagged, kept) | {v['n']:,} |" for k, v in s["w_issues"]]
    out += ["", "## Analysis", ""] + [f"{i}. {a}" for i, a in enumerate(s["analysis"], 1)]
    if appendix:
        out += ["", f"Appendix: [{appendix}/index.md]({appendix}/index.md)"]
    return "\n".join(out) + "\n"

"""
dashboard/summary.py
====================
Step 7: a one-page summary of the whole session once the sender has stopped
(every flight closed and scored). Plain words first, then one table per topic:
records and data quality, what the lane shown did per flight, and what the
other lanes, each isolating on its own topic, did on the same stream.

Reporting only: it reads what the dashboard already collected (KafkaFeed
flight_dq, lane_actions, lane_first) and the flight labels, which are read only
for flights that have ended. It changes no decision.
"""

from __future__ import annotations

import html
import statistics

DECIDED = ("ISOLATE_PENDING", "ISOLATED")


def _pct(a: float, b: float) -> str:
    return f"{a / b * 100:.1f}%" if b else "n/a"


def build(feed, labels: dict, model_names: dict) -> dict | None:
    """Everything the one-pager shows, as plain data (tested without Streamlit)."""
    dq = dict(getattr(feed, "flight_dq", {}) or {})
    if not dq:
        return None
    flights = sorted(dq)
    lanes = getattr(feed, "lane_actions", {}) or {}
    first = getattr(feed, "lane_first", {}) or {}
    decider = feed.lane if feed.lane in lanes else None
    tot = {"messages": 0, "checked": 0, "flagged": 0, "quarantined": 0}
    dims: dict[str, int] = {}
    for f in flights:
        for k in tot:
            tot[k] += dq[f].get(k, 0) or 0
        for d in dq[f].get("dimensions", []):
            dims[d["dimension"]] = dims.get(d["dimension"], 0) + d["records_failing"]

    def lane_result(m: str) -> dict:
        rows, caught, bad_n, false, delays = [], 0, 0, 0, []
        for f in flights:
            acts = lanes.get(m, {}).get(f, {})
            dec = {d for d, a in acts.items() if a in DECIDED}
            lab = labels.get(str(f)) or {}
            bad = set(lab.get("attackers") or ([lab["attack_target"]] if lab.get("attack_target") else []))
            hit, fp = dec & bad, dec - bad
            onset = lab.get("onset_s")
            dl = [first.get(m, {}).get(f, {}).get(d) for d in sorted(hit)]
            dl = [t - onset for t in dl if t is not None and onset is not None]
            caught, bad_n, false = caught + len(hit), bad_n + len(bad), false + len(fp)
            delays += dl
            rows.append({"flight": f, "attack": lab.get("attack_type") or "none labelled",
                         "attackers": sorted(bad), "decided": len(dec), "caught": len(hit),
                         "missed": sorted(bad - dec), "false": sorted(fp),
                         "delay_s": statistics.median(dl) if dl else None})
        return {"model": model_names.get(m, m), "rows": rows, "caught": caught,
                "attackers": bad_n, "false": false,
                "delay_s": statistics.median(delays) if delays else None}

    dec = lane_result(decider) if decider else None
    shadow = [lane_result(m) for m in lanes if m != decider]
    return {"flights": flights, "totals": tot, "dims": dims, "decider": dec,
            "shadow": shadow}


def headline(s: dict) -> list[str]:
    t, d = s["totals"], s["decider"]
    out = [f"{len(s['flights'])} flight{'s' if len(s['flights']) != 1 else ''} streamed, "
           f"{t['messages']:,} messages in total."]
    worst = max(s["dims"].items(), key=lambda kv: kv[1], default=(None, 0))
    out.append(f"Data quality: {t['checked']:,} records checked, {_pct(t['checked'] - t['flagged'], t['checked'])} "
               f"clean. {t['flagged']:,} records broke at least one check"
               + (f", most often {worst[0]} ({worst[1]:,})" if worst[0] and worst[1] else "")
               + f"; {t['quarantined']:,} were quarantined and never reached the models.")
    if d:
        out.append(f"{d['model']} (the lane shown) isolated {d['caught']} of {d['attackers']} attackers "
                   f"and {d['false']} trustworthy drone{'s' if d['false'] != 1 else ''}"
                   + (f"; median decision {d['delay_s']:.0f} s after the attack began."
                      if d["delay_s"] is not None else "."))
        missed = [m for r in d["rows"] for m in r["missed"]]
        if missed:
            out.append("Missed by this lane: " + ", ".join(missed) + ".")
    if s["shadow"]:
        out.append("The other lanes on the same stream, each isolating on its own topic: " + "; ".join(
            f"{x['model']} {x['caught']}/{x['attackers']} attackers, {x['false']} false"
            for x in s["shadow"]) + ".")
    return out


def _secs(x) -> str:
    return "" if x is None else f"{x:.0f}"


def to_html(s: dict) -> str:
    """The same page as a standalone HTML file, for the download button."""
    e = html.escape
    d = s["decider"]
    rows = "".join(
        f"<tr><td>Flight {r['flight']}</td><td>{e(r['attack'])}</td><td>{r['decided']}</td>"
        f"<td>{r['caught']} / {len(r['attackers'])}</td><td>{e(', '.join(r['false']) or '0')}</td>"
        f"<td>{_secs(r['delay_s'])}</td></tr>"
        for r in (d["rows"] if d else []))
    dims = "".join(f"<tr><td>{e(k)}</td><td>{v:,}</td></tr>" for k, v in s["dims"].items())
    shadow = "".join(f"<tr><td>{e(x['model'])}</td><td>{x['caught']} / {x['attackers']}</td>"
                     f"<td>{x['false']}</td></tr>" for x in s["shadow"])
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Session summary</title>"
            "<style>body{font-family:sans-serif;max-width:820px;margin:24px auto;color:#1d2433}"
            "table{border-collapse:collapse;width:100%;margin:8px 0 18px}td,th{border:1px solid #ccd;"
            "padding:4px 8px;text-align:left}th{background:#eef}</style></head><body>"
            "<h1>Session summary</h1>" + "".join(f"<p>{e(x)}</p>" for x in headline(s))
            + (f"<h2>{e(d['model'])}, the lane shown, per flight</h2><table><tr><th>Flight</th>"
               "<th>Attack</th><th>Decided Malicious</th><th>Attackers caught</th>"
               "<th>False isolations</th><th>Decision after onset (s)</th></tr>" + rows + "</table>"
               if d else "")
            + "<h2>Records failing each data quality check</h2><table><tr><th>Check</th>"
              "<th>Records</th></tr>" + dims + "</table>"
            + ("<h2>Other lanes</h2><table><tr><th>Model</th><th>Attackers caught</th>"
               "<th>False isolations</th></tr>" + shadow + "</table>" if shadow else "")
            + "<p><small>Dashboard summary of a live replay. Decided Malicious counts isolated and "
              "pending drones. Times are window times of the decision; the thesis numbers come "
              "from the S3 archive.</small></p></body></html>")


def summary_view(feed) -> None:
    import pandas as pd
    import streamlit as st
    import method_compare as MC
    from feed import MODEL_NAMES
    from dashboard.common import section
    over = bool(getattr(feed, "session_over", False))
    s = build(feed, MC.load_labels(), MODEL_NAMES) if feed is not None else None
    with st.container(border=True):
        section("Session summary", "One page for the whole session, shown once the sender "
                "has stopped and the last flight has been closed. Attackers and false "
                "isolations are counted from the flight labels, read only after each flight.")
        if s is None:
            st.caption("No flight has finished yet.")
            return
        if not over:
            st.caption("The session is still running: this covers the flights finished so far.")
        st.markdown("\n".join(f"- {x}" for x in headline(s)))
        d = s["decider"]
        if d:
            st.dataframe(pd.DataFrame([{
                "Flight": f"Flight {r['flight']}", "Attack": r["attack"],
                "Decided Malicious": r["decided"],
                "Attackers caught": f"{r['caught']} / {len(r['attackers'])}",
                "False isolations": ", ".join(r["false"]) or "0",
                "Decision after onset (s)": r["delay_s"]} for r in d["rows"]]),
                hide_index=True, use_container_width=True)
        st.download_button("Download the one-pager (HTML)", to_html(s),
                           file_name="session_summary.html", mime="text/html")

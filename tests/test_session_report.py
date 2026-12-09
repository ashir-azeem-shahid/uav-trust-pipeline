"""The session report (tools/session_report.py) and the event archive it
reads (sink.py --events, session_events.py).

The first tests need no reference data: they feed analyse() small tables
and check each issue rule fires, and only when it should. The rest replay
a recorded session and check that --events leaves the archived records
exactly as they were."""

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import config as C  # noqa: E402
import session_report as SR  # noqa: E402

HAVE_DATA = Path(C.ATTACK_SESSIONS["DataManipulation"]).exists()


def rows(n=800, victim="D1", quarantine_at=(), onset=100):
    """Four drones, one exchange each per second; quarantine_at are row numbers."""
    out = []
    for i in range(n):
        t = i // 4
        d = ["D1", "D2", "D3", "D4"][i % 4]
        r = {"t_session": t, "contacted": d, "dq_score": 1.0, "verdict": None,
             "verdict_track": None, "verdict_reason": None, "verdict_attack_type": None,
             "verdict_stage": None, "detection_delay_s": None,
             "gt_attack_type": "MITM" if t >= onset else None,
             "gt_attack_target": victim if t >= onset else None,
             "gt_malicious": d == victim and t >= onset}
        if i in quarantine_at:
            r.update(verdict="QUARANTINE", verdict_track="CONTRACT",
                     verdict_reason="Trust_RI.in_range: Trust_RI=1.7 breaks: x")
        out.append(r)
    return pd.DataFrame(out)


def events(items):
    return pd.DataFrame([dict(zip(["t_session", "drone", "kind", "layer", "verdict",
                                   "attack_type", "state", "severity", "reason"], x))
                         for x in items])


def report(r, ev=None, man=None):
    return SR.analyse({"session": "s", "archive": "a", "rows": r, "events": ev,
                       "manifest": man})


def rules_of(rep):
    return [i["rule"] for i in rep["issues"]]


def test_missed_attack_without_events():
    rep = report(rows())
    assert not rep["recorded"]
    assert rules_of(rep) == ["missed_attack"]
    assert "D1" in rep["issues"][0]["title"]


def test_false_isolation_monitor_and_ml_on_honest():
    ev = events([
        (120, "D1", "state", "STATES", "ISOLATE_PENDING", "MITM", "MALICIOUS", None, "rule"),
        (135, "D1", "state", "STATES", "ISOLATED", "MITM", "MALICIOUS", None, None),
        (130, "D2", "ml", "B-IF", "ANOMALY", None, None, None, "anomaly"),
        (140, "D3", "state", "STATES", "ISOLATE_PENDING", None, "MALICIOUS", None, "ml"),
        (155, "D3", "state", "STATES", "ISOLATED", None, "MALICIOUS", None, None),
        (160, "D4", "state", "STATES", "MONITOR", None, "MONITOR", None, "3 of 4"),
    ])
    rep = report(rows(), ev)
    got = rules_of(rep)
    assert "false_isolation" in got and "monitor_at_end" in got and "ml_on_honest" in got
    assert "missed_attack" not in got
    m = rep["truth"]["matrix"]
    assert m["attacked"]["MALICIOUS"] == 1
    assert m["honest"] == {"TRUSTWORTHY": 1, "MONITOR": 1, "MALICIOUS": 1}
    assert rep["truth"]["isolation_delay"] == 35
    assert rep["title"].startswith("D1 and 1 more isolated 35 s after")


def test_contract_warning_before_alert_is_confirmed_else_review():
    r = rows()
    r.loc[440, ["verdict", "verdict_stage", "verdict_attack_type", "verdict_reason"]] = \
        ["MITM", "rule", "MITM", "x"]
    r.loc[440, "contacted"] = "D1"
    ev = events([
        (105, "D1", "contract_warning", "CONTRACT", "X.in_range", None, None, "warning", "X=9 breaks: y"),
        (50, "D3", "contract_warning", "CONTRACT", "Y.in_range", None, None, "warning", "Y=-1 breaks: y"),
    ])
    rep = report(r, ev)
    by = {i["rule"]: i for i in rep["issues"]}
    assert by["warning_flagged"]["level"] == "confirmed"
    assert "5 s before" in by["warning_flagged"]["text"]
    assert by["warning_unflagged"]["level"] == "review"
    assert "Y=-1" in by["warning_unflagged"]["text"]


def test_quarantine_burst_versus_spread():
    burst = report(rows(quarantine_at=set(range(240, 280))))
    q = [i for i in burst["issues"] if i["rule"] == "quarantine"][0]
    assert q["level"] == "review" and "concentrated at 60–75 s" in q["title"]
    spread = report(rows(quarantine_at=set(range(0, 800, 40))),
                    man={"settings": {"fault": {"name": "trust_corrupt", "rate": 0.05, "seed": 7}}})
    q = [i for i in spread["issues"] if i["rule"] == "quarantine"][0]
    assert q["level"] == "info" and "trust_corrupt" in q["text"]
    assert spread["clauses"][0][:2] == ["Trust_RI.in_range", 20]


def test_sybil_attacked_are_ghosts():
    r = rows()
    r["gt_attack_type"] = r["gt_attack_type"].where(r["gt_attack_type"].isna(), "Sybil")
    r.loc[600, "contacted"] = "Ghost1"
    rep = report(r)
    assert rep["attacked"] == ["Ghost1"]


def test_html_and_markdown_escape_and_render():
    r = rows()
    r.loc[480, ["verdict", "verdict_stage", "verdict_reason", "contacted"]] = \
        ["MITM", "rule", "<script>x</script>", "D1"]
    rep = report(r)
    h = SR.render_html(rep)
    assert "<script>x" not in h and "&lt;script&gt;" in h
    assert h.startswith("<!DOCTYPE html>") and "Issues to review" in h
    md = SR.render_md(rep)
    assert md.startswith("# Session report: s") and "## Alert log" in md


# ---------------------------------------------------------------------
# with the recorded sessions
# ---------------------------------------------------------------------
needs_data = pytest.mark.skipif(not HAVE_DATA,
                                reason="reference sessions not cloned into bsc-reference/")


@needs_data
def test_events_flag_leaves_archived_rows_unchanged(tmp_path, monkeypatch):
    import sink
    monkeypatch.setattr(sink, "CONTRACT", True)
    monkeypatch.setattr(sink, "FAULT", ("trust_corrupt", 0.05, 7))
    plain = sink.from_replay("DataManipulation", str(tmp_path / "a"), False, quiet=True)
    monkeypatch.setattr(sink, "EVENTS", True)
    monkeypatch.setattr(sink, "MODELS", str(tmp_path / "no-models.joblib"))  # rules + DQ only
    rich = sink.from_replay("DataManipulation", str(tmp_path / "b"), False, quiet=True)
    a = pd.read_parquet(tmp_path / "a")
    b = pd.read_parquet(tmp_path / "b")            # root read skips _events/ and _runs/
    assert a.equals(b) and plain["rows"] == rich["rows"]
    assert len(rich["events_files"]) == 2
    ev = pd.read_parquet(tmp_path / "b" / "_events" / "session=DataManipulation")
    assert set(ev["kind"]) >= {"contract_warning"}

    rep = SR.analyse(SR.load(str(tmp_path / "b"), "DataManipulation"))
    assert rep["run"]["settings"]["fault"]["name"] == "trust_corrupt"
    assert rep["quarantined"] > 0 and rep["dq"]["source"] == "scorecard"
    assert any(a["drone"] == "Drone35" and a["layer"] == "Rule" for a in rep["alerts"])
    got = {(i["rule"], i["level"]) for i in rep["issues"]}
    # Drone27's heading -179.39 used to be a warning nobody flagged; it is the
    # simulator's -180..180 convention, so the contract no longer warns on it
    assert ("warning_unflagged", "review") not in got
    assert ("warning_flagged", "confirmed") in got         # Drone35 rotor speed
    assert ("quarantine", "info") in got
    assert "missed_attack" not in {r for r, _ in got}


def test_live_run_does_not_claim_no_fault():
    rep = report(rows(quarantine_at=set(range(0, 800, 40))),
                 man={"mode": "kafka", "settings": {"fault": None, "input": "Kafka topic"}})
    q = [i for i in rep["issues"] if i["rule"] == "quarantine"][0]
    assert q["level"] == "review" and "producer" in q["text"]
    assert ("Fault injected", "set by the producer, not visible to the sink") in SR._run_pairs(rep)


def test_index_lists_flights_in_order():
    reps = []
    for n in (10, 2, 1):
        r = report(rows())
        r["session"] = f"live-flight-{n}"
        reps.append(r)
    md = SR.render_index(reps, "md")
    assert md.index("live-flight-1]") < md.index("live-flight-2]") < md.index("live-flight-10]")
    assert "<!DOCTYPE html>" in SR.render_index(reps, "html")


# ---------------------------------------------------------------------
# the one-page run report (tools/report_page.py)
# ---------------------------------------------------------------------
import report_page as RP  # noqa: E402


def test_issue_names_are_plain():
    assert RP.issue_of("Trust_RI.in_range: Trust_RI=1.7 breaks: x")[0] == "Trust value outside 0 to 1"
    assert RP.issue_of("DT_Heading_deg.in_range DT_Heading_deg=-179.39 breaks: values outside "
                       "[0.0, 360.0] are invalid")[0] == "Heading outside 0 to 360"
    assert RP.issue_of("validity: Trust_SM=-0.4 outside [0,1]")[0] == "Trust value outside 0 to 1"
    assert RP.issue_of("DT_Pos_X.required: DT_Pos_X is missing")[0] == "Missing fields"


def test_run_page_counts_types_and_writes_four_lines():
    ev = events([(120, "D1", "state", "STATES", "ISOLATE_PENDING", "MITM", "MALICIOUS", None, "r"),
                 (135, "D1", "state", "STATES", "ISOLATED", "MITM", "MALICIOUS", None, None),
                 (160, "D4", "state", "STATES", "MONITOR", None, "MONITOR", None, "3 of 4"),
                 (50, "D3", "contract_warning", "CONTRACT", "DT_Heading_deg.in_range", None, None,
                  "warning", "DT_Heading_deg=-179.39 breaks: values outside [0.0, 360.0]")])
    r = rows(quarantine_at={5, 9})
    r.loc[480, ["verdict", "verdict_stage", "verdict_attack_type", "verdict_reason", "contacted"]] = \
        ["MITM", "rule", "MITM", "x", "D1"]
    a = report(r, ev)
    a["session"] = "live-flight-1"
    s = RP.summarise([a])
    assert s["by_type"] == {"mitm": [1, 1]} and s["n_attacked"] == 1 and s["honest_isolated"] == 0
    assert s["q_issues"] == [("Trust value outside 0 to 1", 2)]
    assert s["w_issues"][0][0] == "Heading outside 0 to 360" and s["w_issues"][0][1]["drones"] == ["D3"]
    assert s["analysis"][0].startswith("Every attack was caught")
    assert any("D3 reports a heading of -179.39" in x for x in s["analysis"])
    assert 1 <= len(s["analysis"]) <= 4
    h = RP.render_html(s, "appendix")
    assert "Pipeline run report" in h and "Flight 1" in h and "appendix/index.html" in h
    assert "| MITM | 1 | 1 |" in RP.render_md(s)


def test_run_page_without_labels_does_not_claim_attacks():
    r = rows().drop(columns=["gt_attack_type", "gt_attack_target", "gt_malicious"])
    s = RP.summarise([report(r)])
    assert not s["gt"]
    assert s["analysis"][0].startswith("No labels for this run")
    assert "no labels to check against" in RP.render_html(s)

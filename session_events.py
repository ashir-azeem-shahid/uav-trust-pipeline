"""
session_events.py
=================
What a session report needs that the record archive does not hold.

sink.py archives one row per exchange with the rule verdict and the DQ
score. That is enough to audit records, but not to explain a session:
the ML alerts, the trust-state changes (Monitor, isolation), the contract
warnings that do not quarantine a record, and the facts of the run itself
(which code, contract, models and settings produced it) live only in
memory while the pipeline runs.

SessionRecorder collects them beside the pipeline, without changing it:

  events    one row per ML alert, rule alert, feed finding, trust-state
            action and contract warning, with time, drone, layer, reason
  manifest  the run card: run id, times, mode, source, contract and model
            versions, code commit, settings, pipeline stats, and the data
            quality scorecard (dimension pass counts, as tools/dq_report.py
            computes them)

sink.py --events writes them under _events/session=<name>/ and
_runs/session=<name>/run.json. The leading underscore keeps them out of
a plain pd.read_parquet() of the archive root (pyarrow skips paths that
start with "_" or "."), so reading the archive gives the same table as
before. tools/session_report.py turns the three parts into the report.

The recorder never reads ground truth (msg["_gt"]); the report compares
with ground truth only from the archived gt_* columns, as the evaluation
does.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import config as C
import dq as DQ

ROOT = Path(__file__).resolve().parent
CONTRACT_DIM = {"error": "conformity", "warning": "accuracy"}   # as dq_report.py
EVENT_COLUMNS = ["t_session", "drone", "kind", "layer", "verdict",
                 "attack_type", "state", "severity", "reason"]


def git_commit() -> dict:
    """Best effort: the commit the run came from, and whether files differed."""
    try:
        sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                             capture_output=True, text=True, timeout=5).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                               cwd=ROOT, capture_output=True, text=True,
                               timeout=5).stdout.strip() != ""
        return {"commit": sha or None, "modified_files": dirty if sha else None}
    except (OSError, subprocess.SubprocessError):
        return {"commit": None, "modified_files": None}


def model_card(path: Path | str | None) -> dict | None:
    """Which model bundle scored the run: file hash and what it was trained on."""
    if path is None or not Path(path).exists():
        return None
    import joblib
    p = Path(path)
    b = joblib.load(p)
    info = b.get("info", {})
    return {"path": str(p),
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()[:12],
            "trained_on": info.get("trained_on"),
            "excluded": info.get("excluded"),
            "sklearn": info.get("sklearn"),
            "has_trust_states": "sprt" in b}


def make_states(path: Path | str | None):
    """TrustStates from the bundle's SPRT, as feed.py and respond.py build it."""
    if path is None or not Path(path).exists():
        return None
    import joblib
    import trust_state as TS
    b = joblib.load(path)
    return TS.TrustStates(TS.SPRT.from_dict(b["sprt"])) if "sprt" in b else None


class SessionRecorder:
    def __init__(self, session: str, mode: str, model_path=None,
                 settings: dict | None = None) -> None:
        import contract as K
        self.session, self.mode = session, mode
        self.run_id = uuid.uuid4().hex[:12]
        self.started = datetime.now(timezone.utc)
        self.t0 = time.time()
        self.settings = settings or {}
        self.model_path = model_path
        self.states = make_states(model_path)
        self._logged = 0                    # states.log entries already taken
        self.events: list[dict] = []
        self.onset = None
        self.t_max = 0
        # DQ scorecard, same counting as tools/dq_report.py
        self._dq = DQ.DQValidator()
        self._k = K.Contract()
        self.by_dim = defaultdict(lambda: [0, 0])
        self.by_drone = defaultdict(lambda: [0, 0])

    # -- inputs -----------------------------------------------------------
    def observe(self, msg: dict) -> None:
        """Call with every message, before or after the pipeline handles it."""
        t = msg.get("t_session") or 0
        self.t_max = max(self.t_max, t)
        if self.onset is None and msg.get("onset") is not None:
            self.onset = msg["onset"]
        if msg.get("role") != "target":
            return
        d = msg["contacted"]
        res = self._dq.evaluate(msg)
        for dim in DQ.DIMENSIONS:
            ok = getattr(res, dim) >= 1.0
            self.by_dim[dim][0] += ok
            self.by_dim[dim][1] += 1
            self.by_drone[d][0] += ok
            self.by_drone[d][1] += 1
        viol = self._k.check(msg)
        bad = {CONTRACT_DIM[s] for _c, s, _d in viol}
        for dim in ("conformity", "accuracy"):
            ok = dim not in bad
            self.by_dim[f"contract_{dim}"][0] += ok
            self.by_dim[f"contract_{dim}"][1] += 1
            self.by_drone[d][0] += ok
            self.by_drone[d][1] += 1
        for clause, sev, detail in viol:
            if sev == "warning":            # errors quarantine: already archived
                self._add(t, d, "contract_warning", "CONTRACT", clause,
                          None, None, "warning", detail)

    def verdict(self, v: dict | None, now: float | None = None) -> None:
        """Call with every verdict the pipeline returns or drains."""
        if not v or v.get("verdict") == "QUARANTINE":   # in the record archive
            return
        t = v.get("t_session") if now is None else now
        if v.get("track") == "OBS":
            self._add(t, v.get("drone"), "feed", "OBS", v["verdict"], None, None,
                      v.get("severity"), v.get("reason"))
        elif v.get("verdict") != "SCORE":
            kind = "rule" if v.get("track") == "A" else "ml"
            self._add(t, v.get("drone"), kind, v.get("track"), v["verdict"],
                      v.get("attack_type"), None, None, v.get("reason"))
        if self.states is not None:
            self.states.on_verdict(v, t)
            self._take_states()

    def tick(self, now: float) -> None:
        if self.states is not None:
            self.states.tick(now)
            self._take_states()

    def _take_states(self) -> None:
        for a in self.states.log[self._logged:]:
            self._add(a["at"], a["drone"], "state", "STATES", a["action"],
                      a.get("attack_type"), a["state"], None, a.get("reason"))
        self._logged = len(self.states.log)

    def _add(self, t, drone, kind, layer, verdict, attack_type, state,
             severity, reason) -> None:
        self.events.append(dict(zip(EVENT_COLUMNS, (
            float(t) if t is not None else None, drone, kind, layer, verdict,
            attack_type, state, severity, reason))))

    # -- outputs ----------------------------------------------------------
    def scorecard(self) -> dict:
        def score(p, n):
            pct = round(100.0 * p / n, 2) if n else None
            return {"passing": p, "active": n, "score": pct, "band": DQ.band(pct)}
        total = (sum(x[0] for x in self.by_dim.values()),
                 sum(x[1] for x in self.by_dim.values()))
        bands = defaultdict(int)
        for p, n in self.by_drone.values():
            bands[score(p, n)["band"]] += 1
        return {**score(*total),
                "monitors": {m: score(*x) for m, x in self.by_dim.items()},
                "drones_by_band": dict(bands)}

    def manifest(self, pipe_stats: dict | None = None) -> dict:
        import contract as K
        stats = {k: (round(v, 6) if isinstance(v, float) else v)
                 for k, v in (pipe_stats or {}).items()}
        return {
            "run_id": self.run_id,
            "session": self.session,
            "mode": self.mode,
            "started_utc": self.started.isoformat(timespec="seconds"),
            "finished_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "wall_seconds": round(time.time() - self.t0, 3),
            "flight_seconds": self.t_max,
            "onset_second": self.onset,
            "source": str(C.SESSIONS_DIR),
            "partitions": C.N_PARTITIONS,
            "contract": {"file": Path(K.CONTRACT).name, "version": self._k.version},
            "models": model_card(self.model_path),
            "code": git_commit(),
            "settings": self.settings,
            "pipeline": stats,
            "dq_scorecard": self.scorecard(),
            "events": len(self.events),
        }


def write(dest: str, session: str, use_s3: bool, events: list[dict],
          manifest: dict) -> list[str]:
    """Write _events/ (Parquet) and _runs/ (JSON) beside the archive."""
    import pandas as pd
    root = dest.rstrip("/")
    ev = pd.DataFrame(events, columns=EVENT_COLUMNS)
    epath = f"{root}/_events/session={session}/part-00000.parquet"
    mpath = f"{root}/_runs/session={session}/run.json"
    if not use_s3:
        Path(epath).parent.mkdir(parents=True, exist_ok=True)
        Path(mpath).parent.mkdir(parents=True, exist_ok=True)
    ev.to_parquet(epath, index=False, compression="snappy")
    if use_s3:
        import fsspec
        with fsspec.open(mpath, "w") as f:
            json.dump(manifest, f, indent=2, default=str)
    else:
        Path(mpath).write_text(json.dumps(manifest, indent=2, default=str))
    return [epath, mpath]

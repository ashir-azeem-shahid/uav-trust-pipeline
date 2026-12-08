"""
contract.py
===========
Stage 0: the data contract, checked at ingest.

contracts/uav_telemetry.odcs.yaml states what one raw telemetry record must
look like, in the Open Data Contract Standard (ODCS v3.2.0, Bitol / Linux
Foundation). The idea of an explicit, versioned contract between a data
producer and its consumers comes from industry data quality tools (Soda
data contracts); ODCS is the open, vendor-neutral format for it.

What it adds to dq.py
---------------------
dq.py SCORES a record on five dimensions and carries on. The contract
DECIDES whether a record is in the agreed format at all: wrong type, a
required field missing, a value outside its declared range, an unknown
exchange type. A format break then fails loudly, with the clause it broke,
instead of looking like low data quality. And the contract is one readable,
versioned specification of the data.

  check_columns(cols)   schema drift: missing, unexpected columns (CSV level)
  check(msg)            one record: [(clause, severity, detail), ...]
                        severity "error" -> the record is quarantined
                        severity "warning" -> reported, the record goes on

The detector runs it with `python detect.py --contract` (off by default, so
the approved numbers do not move; on the seven recorded sessions it rejects
nothing, see tests/test_contract.py).
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

CONTRACT = Path(__file__).resolve().parent / "contracts" / "uav_telemetry.odcs.yaml"

# message field -> contract column (replay.py builds messages from the CSV)
TOP = {"Timestamp": "ts_original", "Requester": "requester",
       "TargetSwarm": "swarm", "ContactedDrone": "contacted",
       "Exchange_Type": "exchange_type", "Distance_m": "distance_m"}


@lru_cache(maxsize=4)
def load(path: str | Path = CONTRACT) -> dict:
    import yaml
    doc = yaml.safe_load(Path(path).read_text())
    tbl = doc["schema"][0]
    props = {p["name"]: p for p in tbl["properties"]}
    custom = {c["property"]: c["value"] for c in doc.get("customProperties", [])}
    return {"doc": doc, "props": props, "custom": custom,
            "version": doc["version"], "api": doc["apiVersion"]}


def _value(msg: dict, col: str):
    if col in TOP:
        return msg.get(TOP[col]), True
    for block in ("dt", "trust"):
        b = msg.get(block) or {}
        if col in b:
            return b[col], True
    return None, False


def _is_type(v, lt: str) -> bool:
    if lt == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if lt == "string":
        return isinstance(v, str)
    return True


class Contract:
    def __init__(self, path: str | Path = CONTRACT) -> None:
        c = load(str(path))
        self.version = c["version"]
        self.props = c["props"]
        self.required_by_exchange = c["custom"].get("requiredByExchangeType", {})
        self.max_rows_per_window = c["custom"].get("maxRowsPerWindow")
        self.window_s = c["custom"].get("windowSeconds", 15)
        self.columns = [n for n in self.props]
        self.checked = 0
        self.failed = 0
        self._re = {n: re.compile(p["logicalTypeOptions"]["pattern"])
                    for n, p in self.props.items()
                    if p.get("logicalTypeOptions", {}).get("pattern")}
        # operational columns only: ground truth is never read on this path
        self._operational = [n for n, p in self.props.items()
                             if "evaluation-only" not in (p.get("tags") or [])]

    def check_columns(self, columns) -> dict:
        """Schema drift between a CSV header and the contract."""
        cols = list(columns)
        return {"missing": [c for c in self.columns if c not in cols],
                "unexpected": [c for c in cols if c not in self.props]}

    def check(self, msg: dict) -> list[tuple[str, str, str]]:
        out = []
        self.checked += 1
        for name in self._operational:
            p = self.props[name]
            v, present = _value(msg, name)
            if v is None:
                if p.get("required"):
                    out.append((f"{name}.required", "error", f"{name} is missing"))
                continue
            if not _is_type(v, p["logicalType"]):
                out.append((f"{name}.type", "error",
                            f"{name}={v!r} is not a {p['logicalType']}"))
                continue
            rx = self._re.get(name)
            if rx is not None and not rx.match(v):
                out.append((f"{name}.pattern", "error",
                            f"{name}={v!r} does not match {rx.pattern}"))
            for q in p.get("quality", []):
                if q.get("metric") != "invalidValues":
                    continue
                a = q.get("arguments", {})
                bad = (("validValues" in a and v not in a["validValues"])
                       or ("minimum" in a and v < a["minimum"])
                       or ("maximum" in a and v > a["maximum"]))
                if bad:
                    out.append((f"{name}.{q.get('name', 'invalid')}",
                                q.get("severity", "error"),
                                f"{name}={v} breaks: {q.get('description', '')}"))
        ex = msg.get("exchange_type")
        need = self.required_by_exchange.get(ex, [])
        miss = [f for f in need if (msg.get("dt") or {}).get(f) is None]
        if miss:
            out.append((f"required_on_{ex}", "warning",
                        f"{ex} exchange without {', '.join(miss)}"))
        if any(s == "error" for _c, s, _d in out):
            self.failed += 1
        return out


def errors(violations) -> list[tuple[str, str, str]]:
    return [v for v in violations if v[1] == "error"]

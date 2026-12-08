"""
observability.py
================
Feed-level checks: things no single-record check can see.

dq.py and contract.py look at one record at a time. If records stop
arriving, there is nothing to check, so a dead or half-dead feed looks
"clean". Data observability tools (Soda, Collibra Data Quality &
Observability monitors) therefore also watch the FEED: is data still
arriving (freshness), is the amount plausible (volume), does it still have
the agreed shape (schema). These are those three monitors, with their
limits taken from the data contract (contracts/uav_telemetry.odcs.yaml):

  freshness  no message for >= 30 s: warning; >= 120 s: failure
             (the contract's latency SLA; the same limits as dq.py's
             per-drone timeliness, measured on the clean flight)
  volume     more rows in a 15 s window than twice the clean flight's
             maximum (contract maxRowsPerWindow): a flood or a duplicated
             feed. A LOW volume is not checked per window: the clean
             held-out flight itself has quiet windows with no traffic at
             all, so a low-volume limit would raise false alarms; a
             stopped feed is caught by freshness instead.
  schema     a field in a message that the contract does not know (a
             renamed or added column upstream), reported once per field

Each finding is a verdict with track "OBS" and drone "*feed*". It is shown,
never acted on: it says the input is unreliable, not that a drone is.
"""

from __future__ import annotations

FEED = "*feed*"


class FeedMonitor:
    def __init__(self, contract) -> None:
        sla = {}
        for s in contract_sla(contract):
            sla.setdefault(s["property"], []).append(s["value"])
        lat = sorted(sla.get("latency", [30, 120]))
        self.warn_s, self.fail_s = lat[0], lat[-1]
        self.max_rows = contract.max_rows_per_window
        self.window = contract.window_s
        self.known = set(contract.columns)
        self.last_t: int | None = None
        self.bucket: int | None = None
        self.count = 0
        self.seen_unknown: set[str] = set()
        self.findings = 0

    def _v(self, verdict, severity, t, reason, **extra) -> dict:
        self.findings += 1
        return {"drone": FEED, "verdict": verdict, "track": "OBS",
                "severity": severity, "t_session": t, "reason": reason,
                "attack_type": None, "stage": "observability", **extra}

    def observe(self, msg: dict) -> list[dict]:
        """Call with every 'target' message (one per exchange)."""
        out = []
        t = msg["t_session"]
        if self.last_t is not None and t - self.last_t >= self.warn_s:
            gap = t - self.last_t
            sev = "failure" if gap >= self.fail_s else "warning"
            out.append(self._v("FEED_STALE", sev, t,
                               f"freshness: no telemetry for {gap} s "
                               f"(warning at {self.warn_s} s, failure at {self.fail_s} s)",
                               gap_s=gap))
        self.last_t = t if self.last_t is None else max(self.last_t, t)
        b = t // self.window
        if self.bucket is None:
            self.bucket = b
        if b != self.bucket:
            out += self._close(t)
            self.bucket, self.count = b, 0
        self.count += 1
        for block in ("dt", "trust"):
            for k in (msg.get(block) or {}):
                if k not in self.known and k not in self.seen_unknown:
                    self.seen_unknown.add(k)
                    out.append(self._v("FEED_SCHEMA", "warning", t,
                                       f"schema drift: field {k!r} is not in "
                                       f"the data contract", field=k))
        return out

    def _close(self, t) -> list[dict]:
        if self.max_rows and self.count > self.max_rows:
            return [self._v("FEED_VOLUME", "warning", t,
                            f"volume: {self.count} rows in the "
                            f"{self.window} s window starting "
                            f"{self.bucket * self.window} s (limit {self.max_rows})",
                            rows=self.count)]
        return []


def contract_sla(contract) -> list[dict]:
    import contract as K
    return K.load(str(K.CONTRACT))["doc"].get("slaProperties", [])

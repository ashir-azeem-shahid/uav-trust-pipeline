"""
rules_extra.py
==============
Four extra rules for WEAK attacks (option --extra-rules; off by default, so
the approved pipeline is unchanged). See docs/design_rationale.md, section 22.

Why: on new flights (section 21) the four approved rules catch blatant
attacks but miss weak ones. The diagnosis (synthetic development seed 7,
never the test seed) showed the evidence is there, but each approved rule
waits for an extreme it rarely sees:

  Critical Node, light/medium  the victim leaves 57-94% of requests
                               unanswered (honest: <= 25%), but the streak
                               rule needs an UNBROKEN run, which partial
                               silence keeps resetting
  MITM, all strengths          requests fail both ways 37-74% (honest
                               13-33%), but the rule needs 75% over 100
                               exchanges, which a short flight rarely gives
  Data manipulation, light     rotors ~250 (rule limit 200), speed off by
                               3 m/s (tolerance 5): under every fixed limit
  Replayed twin                nothing checks WHERE a drone says it is

So every rule here ACCUMULATES evidence instead of waiting for one extreme
value: Page's CUSUM [Page 1954] for residuals, and shares over the last 40
requests for the link rules.

  PositionConsistency  POSITION  the drone's declared position against the
                                 distance the asking drone measured to it
                                 ("plausibility" checks of misbehaviour
                                 detection: van der Heijden et al. 2019)
  PartialSilence       SILENCE   requests TO it fail much more often than
                                 its OWN requests: alive, link fine, but
                                 withholding (a "grey hole": Hutchins et
                                 al. 2025)
  TwoWayLink           LINK      requests fail in BOTH directions and the
                                 answers that arrive are slow
  KinematicDrift       DRIFT     small, persistent physics breaks: declared
                                 speed vs distance covered, rotors below the
                                 lowest honest value (CUSUM on residuals as
                                 in MARS, Meng et al. 2025)

Every constant below is FITTED ON TRAINING DATA ONLY by
tools/fit_extra_rules.py (baseline.csv and the honest drones of the
recorded attack sessions; results_extra_rules_fit.json). Neither the
held-out flight nor any synthetic flight is read to set them.

STREAMING NOTE. Kafka partitions by the drone a message is about. The
position check needs the asker's own position, which travels in the asker's
messages, so it runs on the ASKER's copy (role=initiator) and accumulates
evidence about the drone that answered. With one consumer it sees every
asker; with N consumers each sees about 1/N of them, so evidence builds
more slowly. The other three use only the drone's own partition.

Reads only operational fields; never msg['_gt'] (tests/test_leakage.py).
"""

from __future__ import annotations

import math

import config as C
from collections import deque

from rules import _registered, recovered_rtt

# ---------------------------------------------------------------------
# Fitted constants (tools/fit_extra_rules.py -> results_extra_rules_fit.json)
# ---------------------------------------------------------------------
# Position: residual |distance(declared pos, asker's own pos) - measured|.
POS_MAX_AGE_S = 1          # asker's own position at most this old
POS_K = 2.59               # m, CUSUM reference: honest p99 on training data
POS_H = 10.0               # m, CUSUM limit per observer: above every honest training pair
POS_M = 2                  # observers that must agree (and observers that find this
                           # many drones wrong are not trusted as witnesses)
POS_TICKS = 2              # clock ticks with a bad residual: the recordings' clock
                           # ticks once a second and a logging stall can bunch many
                           # rows (and many metres of motion) into ONE tick, as in the
                           # held-out flight; evidence from one tick cannot be ordered
# Silence: the drone answers far less often than its own requests are
# answered. An honest drone on a bad link loses both ways about equally
# (it talks to the same neighbours); a drone withholding answers does not.
SIL_N = 100                # last requests each way (= MITM_HISTORY of the approved MITM rule)
SIL_MIN = 20               # requests each way before the share is trusted
SIL_D = 0.50               # to-share minus from-share: above every honest training drone
ALIVE_S = C.WINDOW_SECONDS # proof of life: an own request answered this recently
# Link: both directions failing AND answers slow.
LINK_F = 1.0               # min(to-share, from-share): honest training drones reach 1.0 (!)
LINK_RTT_S = 5.1           # honest rolling median reaches 5.0 s: so LINK can never fire (section 22)
# Drift: per-report residuals, CUSUM.
DRIFT_SPEED_K = 5.4        # m/s, honest p99 of |declared - implied| (training)
DRIFT_SPEED_H = 45.0       # CUSUM limit, m/s
DRIFT_ROTOR_MIN = 318.0    # lowest honest rotor speed on training data
DRIFT_ROTOR_H = 5.0        # CUSUM limit, in units of 20 rotor speed
MIN_EVIDENCE = 5           # observations before any of the four may fire

EXTRA_ATTACK_TYPE = {
    "POSITION": "DataManipulation",
    "SILENCE": "CriticalNode",
    "LINK": "MITM",
    "DRIFT": "DataManipulation",
}
EXTRA_STRIDE = {
    "POSITION": ("Tampering", "integrity",
                 "the drone reports a position the measured distance contradicts"),
    "SILENCE": ("Denial of service", "availability",
                "a share of its replies is withheld while it is alive"),
    "LINK": ("Tampering / Information disclosure", "integrity, confidentiality",
             "its link fails in both directions (interception)"),
    "DRIFT": ("Tampering", "integrity",
              "small but persistent physics breaks in its own reports"),
}
ALL = ("POSITION", "SILENCE", "LINK", "DRIFT")
# what --extra-rules switches on: the rules kept after testing (section 22).
# LINK stays out: on the real recordings honest drones reach both of its
# limits (min share 1.0, median RTT 5.0 s), so no setting separates MITM.
ON = ("POSITION", "SILENCE", "DRIFT")


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not (
        isinstance(v, float) and math.isnan(v)) else None


class _Cusum:
    __slots__ = ("s", "n", "peak")

    def __init__(self) -> None:
        self.s, self.n, self.peak = 0.0, 0, 0.0

    def add(self, x: float) -> float:
        self.s = max(0.0, self.s + x)
        self.n += 1
        self.peak = max(self.peak, self.s)
        return self.s


class ExtraRules:
    def __init__(self, registry: frozenset[str], enable=ALL) -> None:
        self.registry = registry
        self.enable = set(enable)
        self.own: dict[str, tuple] = {}       # drone -> (t, pos, vel) it declared
        self.kin: dict[str, tuple] = {}       # drone -> (t, pos) for drift
        self.pos: dict[tuple, _Cusum] = {}    # (observer, subject) -> CUSUM
        self.accusers: dict[str, set] = {}    # subject -> observers over POS_H
        self.accused: dict[str, set] = {}     # observer -> subjects over POS_H
        self.bad_ticks: dict[str, set] = {}   # subject -> clock ticks with e > POS_K
        self.to: dict[str, deque] = {}        # drone -> last SIL_N: unanswered?
        self.frm: dict[str, deque] = {}
        self.rtt: dict[str, deque] = {}
        self.peak: dict[str, float] = {}      # (rule, drone) -> highest statistic
        self.spd: dict[str, _Cusum] = {}
        self.rot: dict[str, _Cusum] = {}
        self.alive: dict[str, int] = {}       # drone -> last own request answered

    def _peak(self, rule: str, drone: str, x: float) -> None:
        k = (rule, drone)
        if x > self.peak.get(k, float("-inf")):
            self.peak[k] = x

    @staticmethod
    def _c(d: dict, k: str) -> _Cusum:
        c = d.get(k)
        if c is None:
            c = d[k] = _Cusum()
        return c

    def handle(self, msg: dict) -> tuple[str | None, str, str | None]:
        """(rule name, reason, drone it is about) or (None, '', None)."""
        about, role, t = msg["about"], msg["role"], msg["t_session"]
        other = msg["contacted"] if role == "initiator" else msg["requester"]
        timeout = msg["exchange_type"] == C.TIMEOUT
        dt = msg.get("dt") or {}
        if not _registered(about, self.registry):
            return None, "", None
        out = (None, "", None)

        if role == "target":
            pos = tuple(_num(dt.get(k)) for k in ("DT_Pos_X", "DT_Pos_Y", "DT_Pos_Z"))
            vel = tuple(_num(dt.get(k)) or 0.0 for k in ("DT_Vel_VX", "DT_Vel_VY", "DT_Vel_VZ"))
            if not timeout and None not in pos:
                self.own[about] = (t, pos, vel)
            q = self.to.setdefault(about, deque(maxlen=SIL_N))
            q.append(timeout)
            if not timeout:
                r = recovered_rtt(msg.get("trust") or {}, True)
                if r is not None:
                    self.rtt.setdefault(about, deque(maxlen=8)).append(r)
            # ---- drift: its own report vs physics ------------------------
            if "DRIFT" in self.enable and not timeout and None not in pos:
                speed = _num(dt.get("DT_Speed_mps"))
                rotor = _num(dt.get("DT_RotorAvgSpeed"))
                prev = self.kin.get(about)
                if speed is not None and prev is not None and t > prev[0]:
                    implied = math.dist(pos, prev[1]) / (t - prev[0])
                    self._c(self.spd, about).add(abs(implied - speed) - DRIFT_SPEED_K)
                if rotor is not None:
                    self._c(self.rot, about).add((DRIFT_ROTOR_MIN - rotor) / 20.0)
                if prev is None or t > prev[0]:
                    self.kin[about] = (t, pos)
                for name, d, h in (("speed", self.spd, DRIFT_SPEED_H),
                                   ("rotor", self.rot, DRIFT_ROTOR_H)):
                    c = d.get(about)
                    if c is not None and c.s >= h and c.n >= MIN_EVIDENCE and out[0] is None:
                        out = ("DRIFT", (f"kinematic drift: its {name} reports stay off "
                                         f"physics, a little but persistently (CUSUM "
                                         f"{c.s:.1f} >= {h:g})"), about)
        else:   # initiator: this drone asked `other`
            if not timeout:
                self.alive[about] = t
            if _registered(other, self.registry):
                self.frm.setdefault(about, deque(maxlen=SIL_N)).append(timeout)
            # ---- position: what `other` declared vs what this drone measured
            if ("POSITION" in self.enable and not timeout
                    and _registered(other, self.registry) and about in self.own):
                t0, p0, v0 = self.own[about]
                px = tuple(_num(dt.get(k)) for k in ("DT_Pos_X", "DT_Pos_Y", "DT_Pos_Z"))
                meas = _num(msg.get("distance_m"))
                if t - t0 <= POS_MAX_AGE_S and None not in px and meas is not None:
                    me = tuple(p + v * (t - t0) for p, v in zip(p0, v0))
                    e = abs(math.dist(px, me) - meas)
                    c = self._c(self.pos, (about, other))
                    if e > POS_K:
                        self.bad_ticks.setdefault(other, set()).add(t)
                    # two observers are the guard here, not a count per pair:
                    # one drone rarely asks the same drone often
                    if c.add(e - POS_K) >= POS_H:
                        self.accusers.setdefault(other, set()).add(about)
                        self.accused.setdefault(about, set()).add(other)
                    # Corroboration: a drone that lies about its OWN position
                    # makes every drone it asks look wrong to it. So one
                    # observer is not enough, and an observer that finds many
                    # drones wrong is itself the suspect, not them.
                    good = [r for r in self.accusers.get(other, ())
                            if len(self.accused.get(r, ())) < POS_M]
                    if (len(good) >= POS_M
                            and len(self.bad_ticks.get(other, ())) >= POS_TICKS):
                        out = ("POSITION", (
                            f"position inconsistent: {len(good)} drones measured a distance "
                            f"to it that contradicts the position it declares (last {e:.1f} m "
                            f"off; each observer's CUSUM >= {POS_H:g} m)"), other)

        # ---- silence and link: shares over the last SIL_N requests each way --
        a, b = self.to.get(about), self.frm.get(about)
        if a is not None and b is not None and len(a) >= SIL_MIN and len(b) >= SIL_MIN:
            fa, fb = sum(a) / len(a), sum(b) / len(b)
            self._peak("SILENCE", about, fa - fb)
            self._peak("LINK", about, min(fa, fb))
            if ("SILENCE" in self.enable and out[0] is None and fa - fb >= SIL_D
                    and fa < 1.0 and t - self.alive.get(about, -10**9) <= ALIVE_S):
                out = ("SILENCE", (
                    f"partial silence: {fa:.0%} of the last {len(a)} requests to it went "
                    f"unanswered, but only {fb:.0%} of its own (difference >= {SIL_D:.0%}): "
                    f"alive, link fine, withholding answers"), about)
            rt = self.rtt.get(about)
            if ("LINK" in self.enable and out[0] is None and min(fa, fb) >= LINK_F
                    and rt and len(rt) >= 3):
                med = sorted(rt)[len(rt) // 2]
                self._peak("LINK_RTT", about, med)
                if med >= LINK_RTT_S:
                    out = ("LINK", (
                        f"two-way link failure: {fa:.0%} of requests to it and {fb:.0%} of its "
                        f"own unanswered, answers take {med:.1f} s"), about)
        return out

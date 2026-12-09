"""
synth.py
========
Synthetic swarm flights, generated from scratch, for testing the FROZEN
pipeline on data it has never seen (docs/design_rationale.md, section 21).

Why: every result before this one comes from the seven AirSim recordings of
the bachelor thesis, and the models were trained on those recordings. A
pipeline that only works on its own training flights proves nothing about
generalisation. AirSim cannot be run here, so this module re-implements the
parts of Fecak's simulator that produce the CSV -- the flight plan, the
radio, the data exchange protocol and the trust formulas -- in plain Python
(numpy only), and writes flights in exactly the recorded CSV schema. The
pipeline reads them through the same code path as the recordings.

WHAT IS RE-IMPLEMENTED (simulator file -> here)
------------------------------------------------
Brno.py, flight
  * swarms spawn as a cluster, leader + FORMATION_SLOT_OFFSETS, at 40 m
  * hover at the start, fly to a delivery point at 6 m/s (2 m/s within 5 m),
    descend to 15 m, hold, climb, fly home, hover          -> _kinematics
  * NEW routes: random bearing and distance, not the nine recorded ones
Brno.py, protocol
  * BEACON every 0.8 s to everyone in radio range       -> neighbour tables
  * REQUEST_DT to other-swarm neighbours with a beacon younger than 2.5 s,
    at most 18 m away, retried every 1.2 s
  * followers ask their leader every 7 s (staggered by slot and swarm)
  * PROVIDE_DT reply; the requester records the round trip and the last-8
    outcome window, computes RI, BFM, SM, CDM, BA, CR, TS
  * an inter-swarm success is logged once per peer and phase, intra every
    time; a TIMEOUT row is logged only when the previous request went
    unanswered AND (the peer is a ghost OR last-8 loss > 50%)
wireless_medium.py
  * delivery probability P(d) = max(0.05, min(0.98, 0.98 - 0.10 (d/22)^2.2)),
    nothing at or beyond 22 m
FlightControlCentre.py
  * the communication graph for CDM: other-swarm pairs within 20 m, refreshed
    every 0.5 s
attack_injector.py + Brno.py, attacks (at a chosen strength)
  * Critical Node: the victim's replies suppressed with probability q
  * MITM: every frame the victim sends dropped with probability p and the
    rest delayed (1.5 s, p = 0.40 in the simulator)
  * Data manipulation: the victim's reports moved a share s of the way to
    speed 12 m/s along x, position +8/-6/+5 m, rotors 0.02, neighbours +4
  * Sybil: n ghost identities (swarm "Z") beacon within 8 m of the victim and
    never answer
NEW, not in the simulator and not covered by any rule (novel)
  * Replayed twin: the victim answers with the state it reported `lag`
    seconds earlier. Each report is physically plausible and consistent with
    the one before; it is only wrong about where the drone is now.
  * On-off: the victim lies like data manipulation for `on` seconds, then is
    honest for `off` seconds, repeating -- the classic attack on trust
    averaging.
  * Radio interference zone (benign anomaly, no attacker): every frame sent
    or received inside a circle loses an extra share of packets for 40 s.

WHAT IS NOT MODELLED (stated so it can be reported)
  AirSim physics and its controller noise are replaced by a kinematic model
  with Gaussian jitter; drones do not avoid each other or re-plan; the radio
  has no contention. The noise levels were set by comparing CLEAN synthetic
  flights with the clean TRAINING baseline (baseline.csv) only -- never with
  an attack recording, never by looking at a detector's output.

GROUND TRUTH
  Attack_Type / Attack_Target are written on rows from the onset on, as
  replay.py expects; a JSON manifest per flight holds the scenario, the
  strength, the target(s) and the onset. The pipeline never reads either
  (they travel in the '_gt' block).

Usage
-----
  python synth.py --out synth_out --per-scenario 40          # the full set
  python synth.py --out synth_out --per-scenario 2 --seed 1  # a quick look
"""

from __future__ import annotations

import argparse
import csv
import heapq
import json
import math
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

# ---------------------------------------------------------------------
# Simulator constants (Brno.py / wireless_medium.py / FlightControlCentre.py)
# ---------------------------------------------------------------------
TICK = 0.1                 # seconds per simulation step
ALT = -40.0                # cruise altitude, NED
INSPECT_ALT = -15.0        # delivery action: descend to 15 m
CRUISE = 6.0
APPROACH = 2.0
APPROACH_R = 5.0
BEACON_S = 0.8
STALE_S = 2.5
REQ_DIST = 18.0            # max(18, 6*4)
RETRY_S = 1.2
INTRA_S = 7.0              # Brno.intra_dt_interval (see INTRA_EFFECTIVE_S)
LINK_RANGE = 22.0
PATH_LOSS = 2.2
FCC_RANGE = 20.0
FCC_PERIOD = 0.5
BEACON_FRESH_SM = 1.5      # SM uses the beacon speed only if <= 1.5 s old
L_MAX = 5.0                # RI latency normaliser

FORMATION = {0: (0.0, 0.0), 1: (-2.0, 2.0), 2: (-2.0, 5.0), 3: (0.0, 7.0),
             4: (2.0, 2.0), 5: (2.0, 5.0), 6: (-4.0, 0.0), 7: (-4.0, 4.0),
             8: (0.0, -3.0), 9: (4.0, 0.0), 10: (4.0, 4.0), 11: (0.0, 9.0)}
DELIVERY = {0: (0.0, 0.0), 1: (-5.0, 4.0), 2: (-5.0, -4.0), 3: (0.0, 8.0),
            4: (5.0, 4.0), 5: (5.0, -4.0), 6: (-10.0, 0.0), 7: (-10.0, 5.0),
            8: (0.0, -5.0), 9: (10.0, 0.0), 10: (10.0, 5.0), 11: (0.0, 11.0)}
SWARM_IDS = ["A", "B", "C", "D", "E", "F", "G", "H", "J"]
# The registered fleet (the identities of the clean baseline, rules.load_registry)
FLEET = [f"Drone{i}" for i in range(1, 55)]

COLUMNS = ["Timestamp", "Requester", "TargetSwarm", "ContactedDrone", "Exchange_Type",
           "Distance_m", "DT_Pos_X", "DT_Pos_Y", "DT_Pos_Z", "DT_NextWP1", "DT_NextWP2",
           "DT_Speed_mps", "DT_Vel_VX", "DT_Vel_VY", "DT_Vel_VZ", "DT_Heading_deg",
           "DT_YawRate_rps", "DT_NearestNeighbor_m", "DT_RelSpeedNearest_mps",
           "DT_RotorAvgSpeed", "Trust_RI", "Trust_BFM", "Trust_SM", "Trust_CDM",
           "Trust_BA", "Trust_CR", "Trust_Score", "Attack_Type", "Attack_Target",
           "Trust_Label"]

# ---------------------------------------------------------------------
# Noise model. Set by comparing CLEAN synthetic flights with baseline.csv
# (tools/synth_fidelity.py), never with attack data or detector output.
# ---------------------------------------------------------------------
HOVER_SIGMA = 0.006        # m/s, per axis, AirSim hover jitter
CRUISE_SIGMA = 0.25        # m/s, per axis, while flying
POS_SIGMA = 1.0            # m, follower formation error
Z_SIGMA = 0.25             # m, altitude jitter
RTT_MEDIAN = 0.35          # s, request -> answer, loop periods of both drones
RTT_SPREAD = 0.6           # lognormal sigma
ROTOR_MEAN, ROTOR_SD = 515.0, 55.0
# The simulator asks every 7 s, but baseline.csv holds 2.3 intra rows per drone
# per minute, i.e. one answered request every ~20 s (54 AirSim drones slow the
# loop down, and requests are lost). The generator uses the observed rate.
INTRA_EFFECTIVE_S = 18.0
FORMATION_SCALE = 1.6      # intra-swarm spacing repulsion (3.5-6 m) widens the slots
POS_SIGMA_SLOW = 0.01      # OU mean reversion per tick for the formation error
SPAWN_SPACING = 17.0       # m between swarm centres at the start
# The recorded SM takes two parts (speed, altitude): 0.75 = stale beacon (0.5)
# + altitude (1.0) is its most common value in baseline.csv. The XY part in
# today's Brno.py came after the recordings, so it is off, as recorded.
SM_WITH_XY = False
# Beacons: 0.8 s in Brno.py, but 23% of the recorded inter rows carry the
# stale-beacon value, so the slow AirSim loop sends them less often.
BEACON_JITTER_S = 1.4
HOVER_TAIL = 1.3           # lognormal spread of the hover jitter scale

# ---------------------------------------------------------------------
# Scenarios. Strengths are the three levels each attack is run at.
# ---------------------------------------------------------------------
SCENARIOS = {
    "Clean":            {"kind": "clean",  "type": None,                "levels": [None]},
    "CriticalNode":     {"kind": "known",  "type": "Critical Node",     "levels": [0.5, 0.75, 1.0]},
    "MITM":             {"kind": "known",  "type": "MITM",              "levels": [0.5, 0.75, 1.0]},
    "DataManipulation": {"kind": "known",  "type": "Data Manipulation", "levels": [0.5, 0.75, 1.0]},
    "Sybil":            {"kind": "known",  "type": "Sybil",             "levels": [3, 5, 8]},
    "ReplayTwin":       {"kind": "novel",  "type": "Replay Twin",       "levels": [10.0, 20.0, 30.0]},
    "OnOff":            {"kind": "novel",  "type": "On-Off",            "levels": [5.0, 10.0, 15.0]},
    "Interference":     {"kind": "benign", "type": None,                "levels": [0.4, 0.6, 0.8]},
}
LEVEL_NAMES = ["light", "medium", "full"]


def link_prob(d: float) -> float:
    if d >= LINK_RANGE:
        return 0.0
    if d <= 1.0:
        return 0.98
    return max(0.05, min(0.98, 0.98 - 0.10 * (d / LINK_RANGE) ** PATH_LOSS))


# =====================================================================
# Flight plan
# =====================================================================
@dataclass
class Fleet:
    names: list[str]
    swarm: dict[str, str]
    slot: dict[str, int]
    leader: dict[str, str]                       # swarm -> leader name
    pos: np.ndarray                              # (T, N, 3)
    vel: np.ndarray                              # (T, N, 3)
    wps: dict[str, list[tuple[float, float]]]    # name -> route (x, y)
    phase: np.ndarray                            # (T, N) current waypoint index
    rotor: np.ndarray                            # (N,) per-drone rotor mean
    index: dict[str, int] = field(default_factory=dict)
    t_end: float = 0.0


def _fleet_layout(rng: np.random.Generator):
    """Pick swarms (4-9), sizes (3-8) and names from the registered fleet."""
    n_sw = int(rng.integers(4, 10))
    sizes = [int(rng.integers(3, 9)) for _ in range(n_sw)]
    while sum(sizes) > len(FLEET):
        sizes[int(np.argmax(sizes))] -= 1
    names = list(rng.permutation(FLEET)[: sum(sizes)])
    swarms = SWARM_IDS[:n_sw]
    out, i = [], 0
    for s, k in zip(swarms, sizes):
        out.append((s, names[i:i + k]))
        i += k
    return out


def _kinematics(rng: np.random.Generator, duration: float) -> Fleet:
    layout = _fleet_layout(rng)
    T = int(duration / TICK) + 1
    names = [n for _, members in layout for n in members]
    N = len(names)
    pos = np.zeros((T, N, 3))
    vel = np.zeros((T, N, 3))
    phase = np.zeros((T, N), dtype=np.int8)
    swarm, slot, leader, wps = {}, {}, {}, {}

    # spawn: swarm centres on a jittered grid ~13 m apart (as in the recordings)
    cols = int(math.ceil(math.sqrt(len(layout))))
    centres = []
    for k in range(len(layout)):
        r, c = divmod(k, cols)
        centres.append((c * SPAWN_SPACING + rng.normal(0, 1.5) - 20, r * SPAWN_SPACING + rng.normal(0, 1.5) - 25))

    col = 0
    t_home = 0.0
    for (sid, members), (cx, cy) in zip(layout, centres):
        leader[sid] = members[0]
        # route: random bearing, 150-400 m out; delivery slots as in Brno.py
        ang = rng.uniform(0, 2 * math.pi)
        dist = rng.uniform(280, 480)
        dx, dy = cx + dist * math.cos(ang), cy + dist * math.sin(ang)
        depart = rng.uniform(10, 40)          # hover at the start (start barrier)
        hold = rng.uniform(2.0, 6.0)
        lead_path = _leader_path(rng, (cx, cy), (dx, dy), depart, hold, T)
        t_home = max(t_home, lead_path["t_home"])
        for j, name in enumerate(members):
            swarm[name] = sid
            slot[name] = j
            ox, oy = FORMATION.get(j, (8 * math.cos(j), 8 * math.sin(j)))
            ox, oy = ox * FORMATION_SCALE, oy * FORMATION_SCALE
            dox, doy = DELIVERY.get(j, (ox, oy))
            wps[name] = [(round(cx + ox, 2), round(cy + oy, 2)),
                         (round(dx + dox, 2), round(dy + doy, 2)),
                         (round(cx + ox, 2), round(cy + oy, 2))]
            lag = int(rng.uniform(0.2, 0.8) / TICK)
            p = np.roll(lead_path["pos"], lag, axis=0)
            p[:lag] = lead_path["pos"][0]
            p = p.copy()
            p[:, 0] += ox
            p[:, 1] += oy
            # formation error: slowly varying (OU) noise
            v = np.gradient(p, TICK, axis=0)           # the commanded motion
            # formation error: slowly varying (OU) noise on position only
            p += _ou(rng, T, 3, POS_SIGMA, POS_SIGMA_SLOW) * np.array([1, 1, Z_SIGMA / POS_SIGMA])
            pos[:, col] = p
            moving = np.linalg.norm(v[:, :2], axis=1) > 0.5
            # hover jitter is heavy-tailed in the recordings (speed q25/50/75
            # 0.01/0.03/0.5 m/s at rest), so its scale varies tick to tick
            hov = HOVER_SIGMA * np.exp(rng.normal(0, HOVER_TAIL, T))
            sig = np.where(moving, CRUISE_SIGMA, hov)[:, None]
            # velocity measurement: smooth trend + jitter (hover jitter dominates at rest)
            v = _smooth(v, 5) + rng.normal(0, 1, (T, 3)) * sig
            vel[:, col] = v
            phase[:, col] = lead_path["phase"]
            col += 1

    rotor = rng.normal(ROTOR_MEAN, ROTOR_SD * 0.6, N)
    f = Fleet(names, swarm, slot, leader, pos, vel, wps, phase, rotor)
    f.index = {n: i for i, n in enumerate(names)}
    # the session ends a little after the last swarm is home, as recorded
    f.t_end = min(duration, t_home + float(rng.uniform(5, 20)))
    return f


def _leader_path(rng, start, dest, depart, hold, T):
    pos = np.zeros((T, 3))
    phase = np.zeros(T, dtype=np.int8)
    x, y, z = start[0], start[1], ALT
    stage, t_stage = "hover0", 0.0
    t_home = T * TICK
    for k in range(T):
        t = k * TICK
        if stage == "hover0" and t >= depart:
            stage = "out"
        elif stage == "out":
            x, y, arrived = _step(x, y, dest)
            if arrived:
                stage, t_stage = "down", t
        elif stage == "down":
            phase[k:] = 1
            z = min(INSPECT_ALT, z + 1.5 * TICK) if z < INSPECT_ALT else INSPECT_ALT
            if z >= INSPECT_ALT - 1e-6:
                stage, t_stage = "hold", t
        elif stage == "hold" and t - t_stage >= hold:
            stage = "up"
        elif stage == "up":
            z = max(ALT, z - 1.5 * TICK)
            if z <= ALT + 1e-6:
                stage = "back"
        elif stage == "back":
            phase[k:] = 2
            x, y, arrived = _step(x, y, start)
            if arrived:
                stage, t_home = "hover1", t
        pos[k] = (x, y, z)
    return {"pos": pos, "phase": phase, "t_home": t_home}


def _step(x, y, dest):
    dx, dy = dest[0] - x, dest[1] - y
    d = math.hypot(dx, dy)
    if d < 0.3:
        return dest[0], dest[1], True
    sp = APPROACH if d < APPROACH_R else CRUISE
    s = min(d, sp * TICK)
    return x + dx / d * s, y + dy / d * s, False


def _ou(rng, T, dim, sigma, theta):
    out = np.zeros((T, dim))
    a = math.exp(-theta)
    b = sigma * math.sqrt(1 - a * a)
    for k in range(1, T):
        out[k] = a * out[k - 1] + b * rng.normal(0, 1, dim)
    return out


def _smooth(v, w):
    ker = np.ones(w) / w
    return np.stack([np.convolve(v[:, i], ker, mode="same") for i in range(v.shape[1])], axis=1)


# =====================================================================
# The attack, as configured for one flight
# =====================================================================
@dataclass
class Attack:
    scenario: str
    level: float | None
    onset: float
    target: str | None = None
    ghosts: list[str] = field(default_factory=list)
    zone: tuple[float, float, float] | None = None   # (x, y, radius) for Interference
    zone_until: float = 0.0

    def active(self, t: float) -> bool:
        return self.scenario != "Clean" and t >= self.onset

    def victim_lies(self, t: float) -> float:
        """Share of the way to the attack values the victim's report moves."""
        if not self.active(t):
            return 0.0
        if self.scenario == "DataManipulation":
            return float(self.level)
        if self.scenario == "OnOff":
            on = float(self.level)
            return 1.0 if (t - self.onset) % 30.0 < on else 0.0
        return 0.0

    def zone_loss(self, t: float, p1, p2) -> float:
        if self.scenario != "Interference" or not (self.onset <= t < self.zone_until):
            return 0.0
        zx, zy, zr = self.zone
        inside = any(math.hypot(p[0] - zx, p[1] - zy) <= zr for p in (p1, p2))
        return float(self.level) if inside else 0.0


# =====================================================================
# The radio, the protocol and the trust formulas
# =====================================================================
class Sim:
    def __init__(self, fleet: Fleet, attack: Attack, rng: np.random.Generator,
                 start_clock: int) -> None:
        self.f, self.a, self.rng = fleet, attack, rng
        self.clock0 = start_clock
        self.rows: list[dict] = []
        self.nb: dict[str, dict[str, dict]] = {n: {} for n in fleet.names}
        self.last_req: dict[tuple[str, str], float] = {}
        self.last_ok: dict[tuple[str, str], float] = {}
        self.wins: dict[tuple[str, str], list[bool]] = {}
        self.lat: dict[tuple[str, str], list[float]] = {}
        self.logged: set[tuple[str, str, int]] = set()
        self.next_beacon = {n: rng.uniform(0, BEACON_S) for n in fleet.names}
        self.next_intra = {}
        for n in fleet.names:
            if fleet.slot[n] != 0:
                self.next_intra[n] = (fleet.slot[n] * 1.2 + (ord(fleet.swarm[n]) - 65) * 0.7)
        self.events: list = []
        self.seq = 0
        self.degree: dict[str, int] = {}
        self.dt_history: dict[str, list[tuple[float, dict]]] = {n: [] for n in fleet.names}
        self.ghost_pos: dict[str, tuple] = {}

    # ---- positions ---------------------------------------------------
    def P(self, name: str, t: float):
        if name in self.ghost_pos:
            return self.ghost_pos[name]
        k = min(int(round(t / TICK)), self.f.pos.shape[0] - 1)
        return self.f.pos[k, self.f.index[name]]

    def V(self, name: str, t: float):
        k = min(int(round(t / TICK)), self.f.pos.shape[0] - 1)
        return self.f.vel[k, self.f.index[name]]

    def dist(self, a, b, t):
        pa, pb = self.P(a, t), self.P(b, t)
        return math.dist(pa, pb)

    # ---- channel -----------------------------------------------------
    def deliver(self, src: str, dst: str, t: float) -> tuple[bool, float]:
        """(delivered?, extra delay) for one frame from src to dst at time t."""
        d = self.dist(src, dst, t)
        p = link_prob(d)
        p *= 1.0 - self.a.zone_loss(t, self.P(src, t), self.P(dst, t))
        extra = 0.0
        if self.a.scenario == "MITM" and self.a.active(t) and src == self.a.target:
            s = float(self.a.level)
            p *= 1.0 - 0.40 * s
            extra = 1.5 * s
        return self.rng.random() <= p, extra

    def push(self, t, kind, **kw):
        self.seq += 1
        heapq.heappush(self.events, (t, self.seq, kind, kw))

    # ---- FCC communication graph (CDM) -------------------------------
    def refresh_graph(self, t):
        k = min(int(round(t / TICK)), self.f.pos.shape[0] - 1)
        P = self.f.pos[k]
        names = self.f.names
        sw = np.array([self.f.swarm[n] for n in names])
        D = np.linalg.norm(P[:, None, :] - P[None, :, :], axis=2)
        E = (D < FCC_RANGE) & (sw[:, None] != sw[None, :])
        deg = E.sum(axis=1)
        self.degree = {n: int(deg[i]) for i, n in enumerate(names)}

    # ---- DT plan (Brno.build_dt_plan) --------------------------------
    def dt_plan(self, name: str, t: float) -> dict:
        p, v = self.P(name, t), self.V(name, t)
        k = min(int(round(t / TICK)), self.f.pos.shape[0] - 1)
        ph = int(self.f.phase[k, self.f.index[name]])
        wp = self.f.wps[name][ph:ph + 2]
        own_sw = self.f.swarm[name]
        nearest, closing = None, 0.0
        cross = 0
        for peer, info in self.nb[name].items():
            if t - info["t"] > STALE_S or info["swarm"] == own_sw:
                continue
            cross += 1
            if nearest is None or info["d"] < nearest:
                nearest = info["d"]
                to = np.array(info["pos"]) - p
                closing = float(np.dot(v, to) / info["d"]) if info["d"] > 0.01 else 0.0
        speed = float(np.linalg.norm(v))
        rotor = self.f.rotor[self.f.index[name]] + self.rng.normal(0, ROTOR_SD * 0.8)
        plan = {
            "pos": [round(float(p[0]), 2), round(float(p[1]), 2), round(float(p[2]), 2)],
            "wp": wp, "speed": round(speed, 3),
            "vel": [round(float(v[0]), 3), round(float(v[1]), 3), round(float(v[2]), 3)],
            "heading": round(math.degrees(math.atan2(v[1], v[0])) if speed > 0.3
                             else 90.0 + self.rng.normal(0, 0.5), 2),
            "yaw_rate": round(float(self.rng.normal(0, 0.01)), 4),
            "nearest": round(nearest, 2) if nearest is not None else None,
            "closing": round(closing, 3),
            "rotor": round(float(np.clip(rotor, 300, 700)), 4),
            "ncount": cross,
        }
        hist = self.dt_history[name]
        hist.append((t, plan))
        if len(hist) > 400:
            del hist[:100]
        return self._attack_plan(name, t, plan)

    def _attack_plan(self, name, t, plan):
        a = self.a
        if not a.active(t) or name != a.target:
            return plan
        s = a.victim_lies(t)
        if s > 0:
            q = dict(plan)
            sp = round(plan["speed"] + s * (2 * CRUISE - plan["speed"]), 3)
            q["speed"] = sp
            q["vel"] = [round(plan["vel"][0] + s * (sp - plan["vel"][0]), 3),
                        round(plan["vel"][1] * (1 - s), 3), round(plan["vel"][2] * (1 - s), 3)]
            q["pos"] = [round(plan["pos"][0] + 8 * s, 2), round(plan["pos"][1] - 6 * s, 2),
                        round(plan["pos"][2] + 5 * s, 2)]
            q["rotor"] = round(plan["rotor"] + s * (0.02 - plan["rotor"]), 4)
            q["ncount"] = plan["ncount"] + int(round(4 * s))
            return q
        if a.scenario == "ReplayTwin":
            lag = float(a.level)
            old = [p for (tt, p) in self.dt_history[name] if tt <= t - lag]
            if old:
                return dict(old[-1])
        return plan

    # ---- trust formulas (Brno.py) ------------------------------------
    def _ri(self, key):
        s = self.lat.get(key, [])
        w = self.wins.get(key, [])
        lat = (sum(s) / len(s)) if s else 0.0
        loss = 1.0 - (sum(w) / len(w)) if w else 0.0
        return round(max(0.0, 1.0 - (min(1.0, lat / L_MAX) + loss) / 2.0), 4), loss

    def _sm(self, plan, beacon_speed, declared_z, actual_z, declared_xy, actual_xy):
        eps = 1e-6
        dt_speed = plan["speed"]
        if beacon_speed is not None:
            sp = max(0.0, 1.0 - abs(beacon_speed - dt_speed) / (max(abs(beacon_speed), abs(dt_speed)) + eps))
        else:
            sp = 0.5
        alt = 1.0 - abs(actual_z - declared_z) / (max(abs(actual_z), abs(declared_z)) + eps)
        comps = [sp, max(0.0, alt)]
        if SM_WITH_XY:
            pe = math.hypot(declared_xy[0] - actual_xy[0], declared_xy[1] - actual_xy[1])
            comps.append(max(0.0, 1.0 - pe / 3.0))
        return round(max(0.0, min(1.0, sum(comps) / len(comps))), 4)

    def _cdm(self, sender, declared, is_inter):
        actual = self.degree.get(sender, 0)
        if is_inter:
            actual = max(actual, 1)
        pen = max(0, abs(actual - declared) - 1)
        den = max(actual, declared, 1) + 1e-6
        return round(max(0.0, min(1.0, 1.0 - pen / den)), 4)

    # ---- the protocol --------------------------------------------------
    def beacon(self, src, t):
        ps = self.P(src, t)
        sw = "Z" if src in self.a.ghosts else self.f.swarm[src]
        spd = (round(float(self.rng.uniform(4, 8)), 2) if src in self.a.ghosts
               else round(float(np.linalg.norm(self.V(src, t))), 2))
        for dst in self.f.names:
            if dst == src:
                continue
            ok, extra = self.deliver(src, dst, t)
            if ok:
                self.push(t + 0.005 + extra, "beacon_rx", src=src, dst=dst, pos=tuple(ps),
                          swarm=sw, speed=spd)

    def request(self, req, peer, t, intra=False):
        key = (req, peer)
        last = self.last_req.get(key, 0.0)
        if not intra and last > 0 and self.last_ok.get(key, 0.0) < last:
            w = self.wins.get(key, [])
            loss = 1.0 - (sum(w) / len(w)) if w else 1.0
            if peer in self.a.ghosts or loss > 0.5:
                self.timeout_row(req, peer, t)
        self.last_req[key] = t
        w = self.wins.setdefault(key, [])
        w.append(False)
        if len(w) > 8:
            w.pop(0)
        if peer in self.a.ghosts:
            return
        ok, extra = self.deliver(req, peer, t)
        if not ok:
            return
        t_at = t + extra + self.rng.uniform(0, 0.12)       # answered at the peer's next loop
        cn = (self.a.scenario == "CriticalNode" and self.a.active(t_at) and peer == self.a.target)
        if cn and self.rng.random() < float(self.a.level):
            return
        plan = self.dt_plan(peer, t_at)
        ok2, extra2 = self.deliver(peer, req, t_at)
        if not ok2:
            return
        rtt = float(self.rng.lognormal(math.log(RTT_MEDIAN), RTT_SPREAD))
        t_back = t_at + extra2 + max(0.0, rtt - (t_at - t))
        self.push(t_back, "reply_rx", req=req, peer=peer, plan=plan,
                  env=tuple(self.P(peer, t_at)), intra=intra)

    def on_reply(self, req, peer, plan, env, intra, t):
        key = (req, peer)
        w = self.wins.get(key, [])
        for i in range(len(w) - 1, -1, -1):
            if w[i] is False:
                w[i] = True
                break
        rq = self.last_req.get(key, 0.0)
        if rq > 0:
            s = self.lat.setdefault(key, [])
            s.append(t - rq)
            if len(s) > 8:
                s.pop(0)
        info = self.nb[req].get(peer, {})
        beacon_speed = info.get("speed") if info and t - info["t"] <= BEACON_FRESH_SM else None
        ri, loss = self._ri(key)
        bfm = 1.0 if plan["rotor"] > 0.05 else round(max(0.0, plan["rotor"] / 0.05), 4)
        sm = self._sm(plan, beacon_speed, plan["pos"][2], env[2], plan["pos"][:2], env[:2])
        cdm = self._cdm(peer, plan["ncount"], is_inter=not intra)
        ba = round((sm + cdm + bfm) / 3.0, 4)
        cr = round((sm + bfm + cdm + (1.0 - loss)) / 4.0, 4)
        ts = round(ba * ri * cr, 4)
        self.last_ok[key] = t
        k = min(int(round(t / TICK)), self.f.pos.shape[0] - 1)
        ph = int(self.f.phase[k, self.f.index[req]])
        if not intra:
            lk = (req, peer, ph)
            if lk in self.logged:
                return
            self.logged.add(lk)
        wp = plan["wp"]
        self.rows.append(self.row(t, req, peer, "intra" if intra else "inter",
                                  self.dist(req, peer, t), {
            "DT_Pos_X": plan["pos"][0], "DT_Pos_Y": plan["pos"][1], "DT_Pos_Z": plan["pos"][2],
            "DT_NextWP1": f"({wp[0][0]}, {wp[0][1]})" if len(wp) > 0 else "",
            "DT_NextWP2": f"({wp[1][0]}, {wp[1][1]})" if len(wp) > 1 else "",
            "DT_Speed_mps": plan["speed"], "DT_Vel_VX": plan["vel"][0],
            "DT_Vel_VY": plan["vel"][1], "DT_Vel_VZ": plan["vel"][2],
            "DT_Heading_deg": plan["heading"], "DT_YawRate_rps": plan["yaw_rate"],
            "DT_NearestNeighbor_m": plan["nearest"], "DT_RelSpeedNearest_mps": plan["closing"],
            "DT_RotorAvgSpeed": plan["rotor"], "Trust_RI": ri, "Trust_BFM": bfm,
            "Trust_SM": sm, "Trust_CDM": cdm, "Trust_BA": ba, "Trust_CR": cr,
            "Trust_Score": ts}))

    def timeout_row(self, req, peer, t):
        key = (req, peer)
        ri, _ = self._ri(key)
        w = self.wins.get(key, [])
        loss = 1.0 - (sum(w) / len(w)) if w else 1.0
        self.rows.append(self.row(t, req, peer, "timeout", self.nb[req].get(peer, {}).get("d", 0.0), {
            "Trust_RI": ri, "Trust_BFM": 0.0, "Trust_SM": 0.0, "Trust_CDM": 0.0,
            "Trust_BA": 0.0, "Trust_CR": round((1.0 - loss) / 4.0, 4), "Trust_Score": 0.0}))

    def row(self, t, req, peer, ex, d, vals):
        clock = self.clock0 + int(t)
        hh, mm, ss = (clock // 3600) % 24, (clock // 60) % 60, clock % 60
        r = {c: "" for c in COLUMNS}
        r.update({"Timestamp": f"{hh:02d}:{mm:02d}:{ss:02d}", "Requester": req,
                  "TargetSwarm": "Z" if peer in self.a.ghosts else self.f.swarm.get(peer, "Z"),
                  "ContactedDrone": peer, "Exchange_Type": ex, "Distance_m": round(d, 2)})
        r.update(vals)
        r["Trust_Label"] = "TRUSTED" if (r["Trust_Score"] or 0) >= 0.5 else "MALICIOUS"
        if self.a.active(t) and self.a.target and SCENARIOS[self.a.scenario]["type"]:
            r["Attack_Type"] = SCENARIOS[self.a.scenario]["type"]
            r["Attack_Target"] = self.a.target
        else:
            r["Attack_Type"] = "None"
        r["_t"] = t
        return r

    # ---- main loop ---------------------------------------------------
    def run(self, duration: float) -> list[dict]:
        f, a = self.f, self.a
        ghosts_next = a.onset
        t_graph = 0.0
        for k in range(int(duration / TICK)):
            t = k * TICK
            # deliver everything due by now
            while self.events and self.events[0][0] <= t:
                te, _, kind, kw = heapq.heappop(self.events)
                if kind == "beacon_rx":
                    pd_ = self.P(kw["dst"], te)
                    self.nb[kw["dst"]][kw["src"]] = {
                        "t": te, "pos": kw["pos"], "swarm": kw["swarm"], "speed": kw["speed"],
                        "d": math.dist(pd_, kw["pos"])}
                else:
                    self.on_reply(kw["req"], kw["peer"], kw["plan"], kw["env"], kw["intra"], te)
            if t >= t_graph:
                self.refresh_graph(t)
                t_graph = t + FCC_PERIOD
            # Sybil ghosts beacon around the victim (attack_injector.POLL_INTERVAL ~ 0.5 s)
            if a.scenario == "Sybil" and a.active(t) and t >= ghosts_next:
                vp = self.P(a.target, t)
                for g in a.ghosts:
                    self.ghost_pos[g] = (vp[0] + self.rng.uniform(-8, 8),
                                         vp[1] + self.rng.uniform(-8, 8), ALT)
                for g in a.ghosts:
                    self.beacon(g, t)
                ghosts_next = t + 0.5
            for n in f.names:
                if t >= self.next_beacon[n]:
                    self.beacon(n, t)
                    self.next_beacon[n] = t + BEACON_S + self.rng.uniform(0, BEACON_JITTER_S)
                own = f.swarm[n]
                for peer, info in list(self.nb[n].items()):
                    if info["swarm"] == own or t - info["t"] > STALE_S or info["d"] > REQ_DIST:
                        continue
                    if t - self.last_req.get((n, peer), -99) < RETRY_S:
                        continue
                    self.request(n, peer, t)
                if n in self.next_intra and t >= self.next_intra[n]:
                    self.request(n, f.leader[own], t, intra=True)
                    self.next_intra[n] = t + INTRA_EFFECTIVE_S + self.rng.uniform(-2, 2)
        self.rows.sort(key=lambda r: r["_t"])
        return self.rows


# =====================================================================
# One flight
# =====================================================================
def make_flight(scenario: str, level_idx: int, seed: int, duration: float = 400.0):
    rng = np.random.default_rng(seed)
    fleet = _kinematics(rng, duration)
    spec = SCENARIOS[scenario]
    level = spec["levels"][level_idx if len(spec["levels"]) > 1 else 0]
    onset = float(rng.uniform(15, 60))
    attack = Attack(scenario, level, onset)

    # Who is attacked: a drone that other swarms are actually near after the
    # onset (attack_injector._auto_select: highest degree for Critical Node,
    # otherwise any drone in the communication graph).
    k0, k1 = int(onset / TICK), fleet.pos.shape[0] - 1
    sw = np.array([fleet.swarm[n] for n in fleet.names])
    deg = np.zeros(len(fleet.names))
    for k in range(k0, k1, 10):
        P = fleet.pos[k]
        D = np.linalg.norm(P[:, None, :] - P[None, :, :], axis=2)
        deg += ((D < FCC_RANGE) & (sw[:, None] != sw[None, :])).sum(axis=1)
    if spec["kind"] in ("known", "novel"):
        cands = [fleet.names[i] for i in np.argsort(-deg) if deg[i] > 0]
        if not cands:
            cands = fleet.names
        attack.target = cands[0] if scenario == "CriticalNode" else str(rng.choice(cands[: max(3, len(cands) // 2)]))
    if scenario == "Sybil":
        attack.ghosts = [f"Ghost{i}" for i in range(1, int(level) + 1)]
        fleet_names = fleet.names
        # ghosts take part in the radio, never in the flight plan
        for g in attack.ghosts:
            fleet.swarm[g] = "Z"
        fleet.names = fleet_names       # ghosts are senders only
    if scenario == "Interference":
        i = int(np.argmax(deg)) if deg.max() > 0 else 0
        p = fleet.pos[k0, i]
        attack.zone = (float(p[0]), float(p[1]), 30.0)
        attack.zone_until = onset + 40.0

    clock = int(rng.integers(8 * 3600, 20 * 3600))
    sim = Sim(fleet, attack, rng, clock)
    duration = fleet.t_end
    rows = sim.run(duration)
    man = {
        "scenario": scenario, "kind": spec["kind"], "attack_type": spec["type"],
        "level": level, "level_name": LEVEL_NAMES[level_idx] if len(spec["levels"]) > 1 else None,
        "seed": seed, "onset_s": round(onset, 1), "target": attack.target,
        "ghosts": attack.ghosts, "zone": attack.zone,
        "zone_until_s": attack.zone_until if attack.zone else None,
        "swarms": len(set(fleet.swarm[n] for n in fleet.names)),
        "drones": len(fleet.names), "rows": len(rows), "duration_s": duration,
    }
    return rows, man


def write_flight(rows, man, path: Path) -> None:
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({c: ("" if r.get(c) is None else r.get(c)) for c in COLUMNS})
    path.with_suffix(".json").write_text(json.dumps(man, indent=2))


def plan_set(per_scenario: int, base_seed: int):
    """(scenario, level index, seed) for every flight; levels rotate evenly."""
    out = []
    for si, sc in enumerate(SCENARIOS):
        for i in range(per_scenario):
            lvl = i % 3 if len(SCENARIOS[sc]["levels"]) > 1 else 0
            out.append((sc, lvl, base_seed * 100_000 + si * 1000 + i))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="synth_out")
    ap.add_argument("--per-scenario", type=int, default=40)
    ap.add_argument("--seed", type=int, default=2026,
                    help="base seed; the test set is --seed 2026 (fixed before the run)")
    ap.add_argument("--only", nargs="*", default=None, help="scenarios to generate")
    ap.add_argument("--jobs", type=int, default=1, help="flights generated in parallel")
    ap.add_argument("--duration", type=float, default=400.0,
                    help="upper bound; a flight ends 5-20 s after the last swarm is home")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    plan = [p for p in plan_set(args.per_scenario, args.seed)
            if not args.only or p[0] in args.only]
    jobs = [(n, sc, lvl, seed, args.duration, str(out)) for n, (sc, lvl, seed) in enumerate(plan, 1)]
    if args.jobs > 1:
        from multiprocessing import Pool
        with Pool(args.jobs) as pool:
            for line in pool.imap_unordered(_one, jobs):
                print(line, flush=True)
    else:
        for j in jobs:
            print(_one(j), flush=True)


def _one(job) -> str:
    n, sc, lvl, seed, duration, out = job
    rows, man = make_flight(sc, lvl, seed, duration)
    man["flight"] = n
    write_flight(rows, man, Path(out) / f"synth_{n:03d}.csv")
    return (f"{n:3d} {sc:<16} {str(man['level_name'] or ''):<6} "
            f"{man['drones']:2d} drones {man['rows']:5d} rows  target={man['target']}")


if __name__ == "__main__":
    main()

"""
feed.py
=======
The dashboard's data layer, kept separate from the UI so it can be tested
without running Streamlit.

Holds live state built from the two Kafka topics:
  uav.telemetry  -> per-drone trust trajectory, DQ scores, streak
  uav.verdict    -> the alert feed an operator acts on, plus the ML models'
                    per-window readings (verdict "SCORE")

Signals about the same drone -- the rule, the classifier, the anomaly
detector -- are grouped into one INCIDENT per drone, so the operator sees
"Drone18: three independent signals" and decides once.

Operator decisions go back out to uav.operator, which makes the
accept/reject loop measurable rather than cosmetic: every verdict gets a
recorded human decision, and the share of verdicts an operator could act
on is the concrete form of "explainability" in RQ3.
"""

from __future__ import annotations

import json
import math
import os
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

import config as C

# ML-first (UAV_LANE=<model>): every model has its own verdict, action and
# operator topics; the dashboard follows one lane and tallies the others.
TOPIC_OPERATOR = C.lane_topic("uav.operator")
TOPIC_ACTION = C.lane_topic("uav.action")
MODEL_NAMES = {"rf": "Random Forest", "xgb": "XGBoost", "svm": "SVM",
               "knn": "k-Nearest Neighbours", "lr": "Logistic Regression"}
SHORT_NAMES = {"rf": "RF", "xgb": "XGBoost", "svm": "SVM", "knn": "kNN", "lr": "LR"}
ALL_LANES = "all"           # the combined view: every model lane, no main model
# combined view: a drone shows the strongest decision that at least QUORUM
# models hold on it (Isolated > pending > Monitor); below the quorum a drone
# that any model holds a decision on is shown as Monitor. QUORUM 1 = any model.
LANE_RANK = {"ISOLATED": 3, "ISOLATE_PENDING": 2, "MONITOR": 1}
RANK_ACTION = {3: "ISOLATED", 2: "ISOLATE_PENDING", 1: "MONITOR"}
QUORUM = int(os.environ.get("UAV_QUORUM", "1"))   # default: any model (unchanged); 4 = 4 of 5


def short_models(models) -> str:
    order = list(MODEL_NAMES)          # always RF, XGBoost, SVM, kNN, LR
    ms = sorted(models, key=lambda m: order.index(m) if m in order else len(order))
    return ", ".join(SHORT_NAMES.get(m, m) for m in ms)
TRAJECTORY_POINTS = 400
DQ_DIMENSIONS = ["completeness", "validity", "timeliness", "uniqueness", "consistency"]
RATE_WINDOW_S = 5.0


def _rule_dimension(rule: str) -> str:
    """'validity: DT_Speed_mps=47 outside [0,12]' -> 'validity'."""
    return rule.split(":", 1)[0].strip()


@dataclass
class DroneView:
    """What the dashboard knows about one drone right now."""
    drone: str = ""
    trust: deque = field(default_factory=lambda: deque(maxlen=TRAJECTORY_POINTS))
    dq: deque = field(default_factory=lambda: deque(maxlen=TRAJECTORY_POINTS))
    times: deque = field(default_factory=lambda: deque(maxlen=TRAJECTORY_POINTS))
    streak: int = 0
    max_streak: int = 0
    n_target: int = 0
    n_timeout: int = 0
    last_seen: int = 0
    flagged: bool = False
    dq_flagged: int = 0          # records with at least one failed DQ rule
    dq_quarantined: int = 0
    dq_issues: Counter = field(default_factory=Counter)   # dimension -> count
    watch: bool = False          # anomaly-only incident: investigate
    isolated: bool = False       # the responder (or an operator) isolated it
    ml_p: float | None = None    # latest classifier P(compromised)
    ml_anomalous: bool | None = None   # latest window above anomaly threshold
    ml_anomaly_ratio: float | None = None  # score / threshold (>1 = unusual)
    ml_hist: deque = field(default_factory=lambda: deque(maxlen=TRAJECTORY_POINTS))
    dq_band: str | None = None   # latest window's DQ score band (dq.band)
    dq_pct: float | None = None
    # unsupervised and graph readings of the latest window (ml.MLScorer._extra)
    ocsvm_score: float | None = None
    ocsvm_flag: bool | None = None
    pagerank: float | None = None
    eigenvector: float | None = None
    graph_flag: bool | None = None
    window_t: int | None = None

    @property
    def timeout_rate(self) -> float:
        return self.n_timeout / self.n_target if self.n_target else 0.0

    @property
    def last_trust(self) -> float | None:
        return self.trust[-1] if self.trust else None

    @property
    def band(self) -> str:
        """Trust band from the last ANSWERED exchange (timeouts carry no score)."""
        if self.isolated:
            return "ISOLATED"
        if self.flagged:
            return "FLAGGED"
        if self.watch:
            return "WATCH"
        t = self.last_trust
        if t is None:
            return "UNKNOWN"
        if t >= 0.6:
            return "TRUSTED"
        if t >= 0.3:
            return "DEGRADED"
        return "LOW"


@dataclass
class Verdict:
    drone: str
    t_session: int
    verdict: str
    track: str
    reason: str
    detection_delay_s: int | None = None
    dq_score: float | None = None
    partition: int | None = None
    anomaly_score: float | None = None
    p_compromised: float | None = None
    window_start: int | None = None
    attack_type: str | None = None     # what the rule or classifier named
    stage: str | None = None           # "rule" or "ml" (cascade stage)
    decision: str | None = None        # operator: ACCEPT / REJECT / None
    decided_at: float | None = None

    @property
    def vid(self) -> str:
        return f"{self.drone}@{self.t_session}:{self.track}"

    @property
    def kind(self) -> str:
        return SIGNAL_NAME.get(self.track, self.track)

    @property
    def actionable(self) -> bool:
        """
        Can a human act on this without further investigation?

        True when the verdict carries a reason string naming the evidence.
        Track A always does; a bare model score does not. This is the
        measurable form of RQ3's explainability question.
        """
        return bool(self.reason and self.reason.strip())


SIGNAL_NAME = {"A": "Rule", "B-RF": "Classifier", "B-IF": "Anomaly", "B-SW": "Swarm comparison",
               "DQ": "Data quality", "S": "Trust state (SPRT)"}
# The layer of the cascade a signal comes from, as the operator sees it
LAYER_NAME = {"A": "Rule", "B-RF": "ML", "B-IF": "ML", "B-SW": "ML", "S": "ML"}
ATTACK_LABEL = {"CriticalNode": "Critical Node", "DataManipulation": "Data manipulation",
                "MITM": "Man-in-the-middle", "Sybil": "Sybil"}
# Signals that raise an ALERT. The anomaly detector alone raises a WATCH:
# it notices that something is unusual, not that a drone is compromised.
ALERT_TRACKS = {"A", "B-RF"}
# trust_state.py: a MALICIOUS decision by the SPRT is an alert, MONITOR a watch
STATE_ALERT = "MALICIOUS"


@dataclass
class Incident:
    """Everything the pipeline has said about one drone, as one case."""
    drone: str
    first_t: int
    signals: list = field(default_factory=list)       # Verdicts, in order
    partition: int | None = None
    decision: str | None = None         # ACCEPT / REJECT, by the operator
    decided_at: float | None = None
    decided_by: str | None = None       # "operator" or "auto"
    # from respond.py via uav.action (live mode only)
    action: str | None = None           # ISOLATE_PENDING / ISOLATED / ...
    action_by: str | None = None
    action_at: float | None = None
    due_at: float | None = None
    seconds_to_action: float | None = None   # alert -> isolation, measured
    # trust-state policy: the state machine's verdict decides alert vs watch
    policy_states: bool = False
    state: str | None = None

    @property
    def iid(self) -> str:
        return f"{self.drone}@{self.first_t}"

    @property
    def severity(self) -> str:
        if self.policy_states:
            return "alert" if self.state == STATE_ALERT else "watch"
        return ("alert" if any(v.track in ALERT_TRACKS
                               or (v.track == "S" and v.verdict == STATE_ALERT)
                               for v in self.signals)
                else "watch")

    @property
    def tracks(self) -> list[str]:
        return [v.track for v in self.signals]

    @property
    def first_delay_s(self) -> int | None:
        ds = [v.detection_delay_s for v in self.signals
              if v.detection_delay_s is not None]
        return min(ds) if ds else None

    @property
    def actionable(self) -> bool:
        return all(v.actionable for v in self.signals)

    @property
    def alert_signals(self) -> list:
        return [v for v in self.signals if v.track in ALERT_TRACKS
                or (v.track == "S" and v.verdict == STATE_ALERT)]

    @property
    def attack_type(self) -> str | None:
        """The attack named for this drone: the rule's if one fired (rules
        name the type by construction), else the classifier's."""
        for track in ("A", "B-RF", "S"):
            for v in self.signals:
                if v.track == track and v.attack_type:
                    return v.attack_type
        return None

    @property
    def caught_by(self) -> str:
        """Which cascade layer raised the alert, in the order they fired:
        'Rule', 'ML', 'ML, then Rule' ... For a watch: 'ML (anomaly)'."""
        sigs = self.alert_signals
        if not sigs:
            return "ML (anomaly)"
        layers = list(dict.fromkeys(
            "Rule" if v.track == "S" and v.stage == "state-rule" else LAYER_NAME[v.track]
            for v in sigs))
        return ", then ".join(layers)

    @property
    def alert_t(self) -> int:
        sigs = self.alert_signals or self.signals
        return min(v.t_session for v in sigs)

    @property
    def alert_delay_s(self) -> int | None:
        ds = [v.detection_delay_s for v in (self.alert_signals or self.signals)
              if v.detection_delay_s is not None]
        return min(ds) if ds else None


class LiveState:
    """
    Accumulates dashboard state. Fed either from Kafka or, for development
    and for the evaluation runs, straight from the replay.
    """

    def __init__(self) -> None:
        self.drones: dict[str, DroneView] = defaultdict(DroneView)
        self.verdicts: list[Verdict] = []
        self.incidents: dict[str, Incident] = {}      # drone -> incident
        self.ml_windows: int = 0                      # ML readings received
        # every ML reading with its four detector votes, newest last (the
        # simplified dashboard's "ML votes" table; trust_state.flags_of)
        self.ml_log: deque = deque(maxlen=600)
        self.actions: list[dict] = []                 # from uav.action
        # trust_state.py (respond.py --policy states): drone -> latest
        # {state, evidence, attack_type, type_source, deadline, ...}
        self.trust_states: dict[str, dict] = {}
        # ML-first: rules only name the attack type (RULE_LABEL, track A-LABEL);
        # drone -> {attack_type, rule, reason, t_session}. A label never opens
        # an incident: only the ML decision (uav.action) does.
        self.rule_labels: dict[str, dict] = {}
        self.ml_latest: dict[str, dict] = {}         # ML-first: drone -> latest reading
        self.ml_peak: dict[str, float] = {}          # ML-first: drone -> highest P(attack) this flight
        # ML-first decider view: the running SPRT evidence per drone, rebuilt
        # from the SCORE readings with the responder's own rule
        # (mlfirst.MLFirstStates._step), so the Monitor bar moves every window
        self.live_ev: dict[str, dict] = {}
        self.clock_samples: deque = deque()          # (wall time, flight clock)
        # combined view (all model lanes): drone -> model -> latest reading,
        # drone -> model -> last decision, and drone -> {action, models}: the
        # strongest decision at least `quorum` models hold and which hold it
        self.ml_by_model: dict[str, dict[str, dict]] = {}
        self.lane_state: dict[str, dict[str, str]] = {}
        self.decided_by: dict[str, dict] = {}
        self.quorum: int = 1          # combined view: models needed (KafkaFeed sets it)
        self.feed_findings: list[dict] = []          # observability.py (OBS)
        self.onset: int | None = None
        self.clock: int = 0
        self.messages: int = 0
        self.quarantined: int = 0
        self.attack_type: str | None = None
        # recorded mode only: ground truth, to mark alerts right or wrong.
        # Never read by a detector.
        self.gt_victim: str | None = None
        self.ml_gated: int | None = None              # windows the rules gated
        # pipeline view
        self.partitions: Counter = Counter()          # live only
        self.rate_samples: deque = deque()            # (wall time, messages)
        self.peak_rate: float = 0.0                   # highest msg/s seen
        # data quality view (from the DQ result of every 'target' record)
        self.dq_checked: int = 0
        self.dq_flagged: int = 0
        self.dq_quarantined: int = 0
        self.dim_sum: dict[str, float] = {d: 0.0 for d in DQ_DIMENSIONS}
        self.dim_fail: Counter = Counter()
        self.recent_dq_issues: deque = deque(maxlen=60)  # newest last
        # what just happened, for the live event feed: (t, kind, text), newest last
        self.events: deque = deque(maxlen=80)
        # what each detection method said about each drone (method_compare.py),
        # for the live method comparison; scored against labels only when the
        # flight has ended
        from method_compare import MethodTally
        self.methods = MethodTally()

    def event(self, t, kind: str, text: str) -> None:
        self.events.append((int(t or 0), kind, text))

    # -- ingestion -----------------------------------------------------
    def apply_telemetry(self, msg: dict, dq_score=None,
                        streak: int | None = None,
                        partition: int | None = None) -> None:
        """
        dq_score may be a plain float (older callers) or the full DQResult
        from dq.py, in which case the five dimensions are tracked too.
        """
        dq_res = None
        if dq_score is not None and not isinstance(dq_score, (int, float)):
            dq_res = dq_score
            dq_score = dq_res.score
        self.messages += 1
        if partition is not None:
            self.partitions[partition] += 1
        self.clock = max(self.clock, msg.get("t_session", 0))
        if msg.get("onset") is not None:
            self.onset = msg["onset"]

        drone = msg.get("about") or msg.get("contacted")
        d = self.drones[drone]
        d.drone = drone
        d.last_seen = msg.get("t_session", 0)

        if msg.get("role") == "target" and dq_res is not None:
            self._apply_dq(msg, d, dq_res)

        if msg.get("role") == "target":
            d.n_target += 1
            if msg.get("exchange_type") == C.TIMEOUT:
                d.n_timeout += 1
            # The simulator writes Trust_Score = 0 on every timeout: there is no
            # payload to assess, so that 0 is not a judgement of the drone.
            # Timeouts are counted by the streak and timeout rate instead; the
            # trust trajectory and status use answered exchanges only.
            ts = (msg.get("trust") or {}).get("Trust_Score")
            quarantined = dq_res is not None and dq_res.quarantine
            if (ts is not None and msg.get("exchange_type") != C.TIMEOUT
                    and not quarantined):           # quarantined = out of trust path
                d.trust.append(ts)
                d.times.append(msg.get("t_session", 0))
                self.methods.on_trust(drone, msg.get("t_session", 0), ts)
                if dq_score is not None:
                    d.dq.append(dq_score)

        if streak is not None:
            d.streak = streak
            d.max_streak = max(d.max_streak, streak)

    def _apply_dq(self, msg: dict, d: "DroneView", res) -> None:
        self.dq_checked += 1
        for dim in DQ_DIMENSIONS:
            val = getattr(res, dim)
            self.dim_sum[dim] += val
            if val < 1.0:
                self.dim_fail[dim] += 1
                d.dq_issues[dim] += 1
        if res.failed_rules:
            self.dq_flagged += 1
            d.dq_flagged += 1
            self.recent_dq_issues.append({
                "t": msg.get("t_session", 0),
                "drone": msg.get("contacted"),
                "dimension": _rule_dimension(res.failed_rules[0]),
                "rule": res.failed_rules[0],
                "quarantined": res.quarantine,
            })
        if res.quarantine:
            self.dq_quarantined += 1
            d.dq_quarantined += 1
            if self.dq_quarantined in (1, 10) or self.dq_quarantined % 50 == 0:
                self.event(msg.get("t_session"), "dq",
                           f"Data quality has quarantined {self.dq_quarantined} "
                           f"record{'s' if self.dq_quarantined != 1 else ''} "
                           f"(latest: {res.failed_rules[0] if res.failed_rules else 'unusable'})")

    # -- pipeline / data quality summaries ------------------------------
    def mark_rate(self, now: float | None = None) -> None:
        """Record (time, messages) after a poll, for the live msg/s figure."""
        now = time.time() if now is None else now
        self.rate_samples.append((now, self.messages))
        while self.rate_samples and now - self.rate_samples[0][0] > RATE_WINDOW_S:
            self.rate_samples.popleft()
        if not hasattr(self, "clock_samples"):
            self.clock_samples = deque()
        self.clock_samples.append((now, self.clock))
        while self.clock_samples and now - self.clock_samples[0][0] > 30.0:
            self.clock_samples.popleft()
        r = self.rate()
        if r and r > self.peak_rate:
            self.peak_rate = r

    def playback_speed(self) -> float | None:
        """Flight seconds per wall second over the last 30 s: the sender's
        playback speed (produce.py --speed) as the dashboard measures it."""
        cs = getattr(self, "clock_samples", None) or []
        if len(cs) < 2:
            return None
        (t0, c0), (t1, c1) = cs[0], cs[-1]
        return (c1 - c0) / (t1 - t0) if t1 - t0 >= 5 and c1 > c0 else None

    def rate(self) -> float | None:
        if len(self.rate_samples) < 2:
            return None
        (t0, m0), (t1, m1) = self.rate_samples[0], self.rate_samples[-1]
        return (m1 - m0) / (t1 - t0) if t1 > t0 else None

    def dq_summary(self) -> dict:
        n = self.dq_checked
        return {
            "checked": n,
            "flagged": self.dq_flagged,
            "flagged_pct": (self.dq_flagged / n * 100) if n else 0.0,
            "quarantined": self.dq_quarantined,
            "dimensions": [{
                "dimension": dim,
                "mean_score": (self.dim_sum[dim] / n) if n else None,
                "records_failing": self.dim_fail[dim],
                "failing_pct": (self.dim_fail[dim] / n * 100) if n else 0.0,
            } for dim in DQ_DIMENSIONS],
        }

    def dq_table(self) -> list[dict]:
        rows = []
        for name, d in self.drones.items():
            if not d.dq:
                continue
            rows.append({
                "drone": name,
                "mean_dq": round(sum(d.dq) / len(d.dq), 4),
                "min_dq": round(min(d.dq), 4),
                "flagged": d.dq_flagged,
                "quarantined": d.dq_quarantined,
                "main_issue": (d.dq_issues.most_common(1)[0][0]
                               if d.dq_issues else ""),
                "records": len(d.dq),
            })
        rows.sort(key=lambda r: (r["mean_dq"], -r["flagged"]))
        return rows

    def apply_verdict(self, v: dict) -> Verdict | None:
        self.methods.on_verdict(v)
        if v.get("track") == "OBS":
            # feed-level finding (observability.py): about the input, not a drone
            self.feed_findings.append(v)
            self.event(v.get("t_session"), "feed", v.get("reason", v.get("verdict", "")))
            return None
        if v.get("verdict") == "RULE_LABEL":
            d = v["drone"]
            if d not in self.rule_labels:
                self.rule_labels[d] = {"attack_type": v.get("attack_type"), "rule": v.get("rule"),
                                       "reason": v.get("reason", ""),
                                       "t_session": v.get("t_session")}
                self.event(v.get("t_session"), "rule",
                           f"{d}: {v.get('attack_type') or 'rule'} rule labelled the type (no action)")
            return None
        if v.get("verdict") == "SCORE":
            # an ML reading for one drone's window, not an alert
            d = self.drones[v["drone"]]
            d.drone = v["drone"]
            d.ml_p = v.get("p_compromised", v.get("p_attack"))
            if "p_attack" in v:
                # ML-first reading: P(attack), the classifier's type, and the
                # window's evidence step L for the trust test
                r = {"t": v.get("t_session"), "p_attack": v["p_attack"],
                     "type": v.get("attack_type"), "L": v.get("L")}
                if v.get("model"):
                    # combined view: keep each model's reading; the drone shows
                    # the highest P(attack) and which models lean to attack
                    per = self.ml_by_model.setdefault(v["drone"], {})
                    per[v["model"]] = r
                    top_m = max(per, key=lambda m: per[m]["p_attack"] or 0)
                    r = {**per[top_m], "model": top_m,
                         "models_hot": sorted(m for m, x in per.items()
                                              if (x["p_attack"] or 0) >= 0.5)}
                    d.ml_p = r["p_attack"]
                self.ml_latest[v["drone"]] = r
                if r.get("p_attack") is not None:
                    self.ml_peak[v["drone"]] = max(self.ml_peak.get(v["drone"], 0.0),
                                                   r["p_attack"])
                if "L" in v and not v.get("model"):
                    self._live_step(v["drone"], float(v["L"]))
            d.ml_anomalous = v.get("anomalous")
            thr = v.get("anomaly_threshold") or 0
            d.ml_anomaly_ratio = (v["anomaly_score"] / thr) if thr else None
            d.ml_hist.append((v.get("t_session", 0), d.ml_p))
            if v.get("dq_band"):
                d.dq_band, d.dq_pct = v["dq_band"], v.get("dq_pct")
            if "ocsvm_score" in v:
                d.ocsvm_score, d.ocsvm_flag = v["ocsvm_score"], v.get("ocsvm_anomalous")
            if "pagerank" in v:
                d.pagerank, d.eigenvector = v["pagerank"], v.get("eigenvector")
                d.graph_flag = v.get("graph_flag")
            d.window_t = v.get("t_session")
            self.ml_windows += 1
            from trust_state import flags_of
            fl = flags_of(v)
            self.ml_log.append({"t": v.get("t_session"), "drone": v["drone"],
                                "flight": v.get("flight"), **fl, "k": sum(fl.values()),
                                "ml_guess": v.get("attack_type")})
            return None
        ver = Verdict(
            drone=v["drone"],
            t_session=v.get("t_session", 0),
            verdict=v.get("verdict", ""),
            track=v.get("track", ""),
            reason=v.get("reason", ""),
            detection_delay_s=v.get("detection_delay_s"),
            dq_score=v.get("dq_score"),
            partition=v.get("partition"),
            anomaly_score=v.get("anomaly_score"),
            p_compromised=v.get("p_compromised"),
            window_start=v.get("window_start"),
            attack_type=v.get("attack_type"),
            stage=v.get("stage"),
        )
        self.verdicts.append(ver)
        if ver.verdict == "QUARANTINE":
            self.quarantined += 1
            return ver
        inc = self.incidents.get(ver.drone)
        if inc is None:
            inc = self.incidents[ver.drone] = Incident(
                ver.drone, ver.t_session, policy_states=bool(self.trust_states))
            if self.trust_states.get(ver.drone):
                inc.state = self.trust_states[ver.drone]["state"]
        if ver.track == "A" and not any(x.track == "A" for x in inc.signals):
            self.event(ver.t_session, "rule",
                       f"{ver.drone}: {(ver.attack_type or 'rule')} rule fired")
        inc.signals.append(ver)
        if inc.partition is None:
            inc.partition = ver.partition
        d = self.drones[ver.drone]
        d.drone = ver.drone
        if inc.decision != "REJECT":
            d.flagged = inc.severity == "alert"
            d.watch = inc.severity == "watch"
        return ver

    def evidence(self, drone: str) -> dict:
        """The drone's SPRT evidence now: the running replica when it has seen
        at least as many windows as the responder's last message (it may not,
        after connecting mid-flight), else that message's snapshot."""
        ev0 = (self.trust_states.get(drone) or {}).get("evidence") or {}
        live = self.live_ev.get(drone)
        if live and live["windows"] >= (ev0.get("windows") or 0) and \
                (self.trust_states.get(drone) or {}).get("state") != "MALICIOUS":
            return {**ev0, "llr": round(live["llr"], 3), "windows": live["windows"]}
        return ev0

    def _live_step(self, drone: str, L: float) -> None:
        """One window of the decider's SPRT, as mlfirst.MLFirstStates._step
        does it (CUSUM off: h = inf in the deployed bundles). Display only."""
        import trust_state as TS
        ts = self.trust_states.get(drone) or {}
        if ts.get("state") == "MALICIOUS":
            return
        ev0 = ts.get("evidence") or {}
        up = ev0.get("upper") or math.log((1 - TS.BETA) / TS.ALPHA)
        lo = ev0.get("lower") or math.log(TS.BETA / (1 - TS.ALPHA))
        nmax = ev0.get("max_windows") or TS.MAX_WINDOWS
        ev = self.live_ev.setdefault(drone, {"llr": 0.0, "windows": 0})
        if ev["windows"] > 0 or L > 0:
            ev["llr"] += L
            ev["windows"] += 1
        if ev["windows"] and (ev["llr"] >= up or (ev["windows"] >= nmax and ev["llr"] > 0)):
            return                                    # the decision follows on uav.action
        if ev["windows"] and (ev["llr"] <= lo or ev["windows"] >= nmax):
            ev["llr"], ev["windows"] = 0.0, 0         # test reset

    # -- operator loop -------------------------------------------------
    def decide(self, iid: str, decision: str,
               by: str = "operator") -> Incident | None:
        """Record an accept/reject on one incident (all its signals)."""
        for inc in self.incidents.values():
            if inc.iid == iid:
                inc.decision = decision
                inc.decided_at = time.time()
                inc.decided_by = by
                for v in inc.signals:
                    v.decision, v.decided_at = decision, inc.decided_at
                d = self.drones[inc.drone]
                if decision == "REJECT":
                    d.flagged = d.watch = False
                    inc.action, inc.due_at = "CANCELLED", None
                elif decision == "ACCEPT":
                    d.isolated = True
                    inc.action, inc.due_at = "ISOLATED", None
                elif decision == "RELEASE":
                    d.isolated = d.flagged = d.watch = False
                    inc.action = "RELEASED"
                inc.action_by, inc.action_at = by, inc.decided_at
                return inc
        return None

    def apply_lane_action(self, model: str, a: dict) -> None:
        """Combined view: one model lane's decision. Each lane keeps its own
        decision per drone; the view shows the strongest one that at least
        `quorum` models hold (Isolated > pending > Monitor; UAV_QUORUM, default
        1 = any model), names the models that hold it, shows Monitor while
        fewer models hold a decision, and clears a drone only when no model
        holds a decision on it. The lanes themselves still decide alone."""
        drone, act = a.get("drone"), a.get("action")
        if not drone or not act:
            return
        if act in ("RULE_LABEL", "TYPE_CONFLICT"):
            self.apply_action({**a, "models": [model]})
            return
        per = self.lane_state.setdefault(drone, {})
        per[model] = act
        ranks = {m: LANE_RANK.get(x, 0) for m, x in per.items()}
        q = max(1, self.quorum)
        best = next((lv for lv in (3, 2, 1) if sum(r >= lv for r in ranks.values()) >= q), 0)
        if best == 0 and any(ranks.values()):
            best = 1        # some model holds a decision, too few for the quorum: Monitor
        models = sorted(m for m, r in ranks.items() if best and r >= best)
        prev = self.decided_by.get(drone) or {}
        if best == 0:
            # no model holds a decision: cleared once the last one lets go
            self.decided_by[drone] = {"action": act, "models": []}
            if LANE_RANK.get(prev.get("action"), 0):
                self.apply_action({**a, "models": []})
            return
        best_act = RANK_ACTION[best]
        self.decided_by[drone] = {"action": best_act, "models": models}
        if prev.get("action") != best_act:
            if act == best_act:
                self.apply_action({**a, "models": models})
            else:
                # a model stepped down while others keep a weaker decision:
                # show the weaker one (no new evidence text, the lane's own)
                self.apply_action({**a, "action": best_act, "models": models,
                                   "state": {"ISOLATED": "MALICIOUS", "ISOLATE_PENDING": "MALICIOUS",
                                             "MONITOR": "MONITOR"}.get(best_act, a.get("state"))})
        else:
            if act == best_act and drone in self.trust_states:
                # same decision, newer evidence from one of the models holding it
                self.trust_states[drone] = {**a, "models": models}
        if (best_act == "ISOLATED" and prev.get("action") == best_act
                and set(models) - set(prev.get("models") or [])):
            new = sorted(set(models) - set(prev.get("models") or []))
            self.event(a.get("t_session") or self.clock, "isolated",
                       f"{drone} also isolated by {short_models(new)}")

    def apply_action(self, a: dict) -> None:
        self.methods.on_action({**a, "t_session": a.get("t_session") or self.clock})
        """An action published by respond.py (or after an operator decision)."""
        drone = a.get("drone")
        if a.get("action") in ("RULE_LABEL", "TYPE_CONFLICT"):
            # ML-first responder notes (mlfirst.MLFirstStates): the rule's type
            # label reached the decision, or the rule and the ML disagree on
            # the type. Information only: they change no state or incident.
            if a["action"] == "TYPE_CONFLICT":
                self.event(a.get("t_session") or self.clock, "rule",
                           f"{drone}: rule says {a.get('rule_type')}, ML says "
                           f"{a.get('ml_type') or a.get('attack_type')} (rule label used)")
            return
        if "state" in a:                      # the trust-state policy
            words = {"MONITOR": "→ Monitor", "ISOLATE_PENDING": "→ Malicious, isolating in 15 s",
                     "ISOLATED": "isolated", "CLEARED": "cleared → Trustworthy",
                     "OVERRULED": "overruled by the operator → Trustworthy",
                     "RELEASED": "released by the operator → Trustworthy"}
            if a["action"] in words:
                by = " (automatic)" if a["action"] == "ISOLATED" and a.get("by") == "auto" else ""
                if a.get("models") and a["action"] in ("MONITOR", "ISOLATE_PENDING", "ISOLATED"):
                    by += f" by {short_models(a['models'])}"
                typ = a.get("attack_type")
                typ = f" [{typ}]" if typ and a["action"] == "ISOLATE_PENDING" else ""
                self.event(a.get("t_session") or self.clock, a["action"].lower(),
                           f"{drone} {words[a['action']]}{typ}{by}")
            if not self.trust_states:
                for i in self.incidents.values():
                    i.policy_states = True
            self.trust_states[drone] = a
            if a["action"] in ("MONITOR", "ISOLATE_PENDING") and drone not in self.incidents:
                # the SPRT can decide without any rule or classifier alert:
                # its decision opens the incident, with its evidence as reason
                t = int(a.get("t_session") or self.clock or 0)
                self.incidents[drone] = Incident(drone, t, policy_states=True)
            inc = self.incidents.get(drone)
            if inc is not None:
                inc.state = a["state"]
            if inc is not None and a["action"] in ("MONITOR", "ISOLATE_PENDING"):
                ev = a.get("evidence") or {}
                inc.signals.append(Verdict(
                    drone=drone, t_session=int(a.get("t_session") or self.clock or 0),
                    verdict=a["state"], track="S",
                    reason=(f"{a.get('reason', '')} (evidence {ev.get('llr')} of "
                            f"{ev.get('upper')} needed, {ev.get('windows')} windows)"),
                    attack_type=(a.get("attack_type")
                                 if a.get("attack_type") != "unknown anomaly" else None),
                    # who decided: a rule alert, or the trust test on the ML
                    # readings (audit 2026-12-09: a rule decision read "ML")
                    stage=("state-rule" if str(a.get("reason", "")).startswith("rule:")
                           else "state")))
                d = self.drones[drone]
                d.drone = drone
                d.flagged = inc.severity == "alert"
                d.watch = inc.severity == "watch"
            if a["action"] in ("CLEARED", "OVERRULED", "RELEASED"):
                getattr(self, "live_ev", {}).pop(drone, None)
            if inc is not None and a["action"] in ("CLEARED", "OVERRULED", "RELEASED"):
                d = self.drones[drone]
                d.flagged, d.watch = False, False
        inc = self.incidents.get(drone)
        if inc is None:
            return
        inc.action, inc.action_by, inc.action_at = a["action"], a.get("by"), a.get("at")
        if a["action"] == "ISOLATE_PENDING":
            inc.due_at = a.get("due_at") or a.get("deadline")
        elif a["action"] not in ("AWAITING_OPERATOR", "MONITOR", "CLEARED"):
            inc.due_at = None
        if a["action"] == "ISOLATED":
            inc.seconds_to_action = a.get("seconds_since_alert")
            if inc.decision is None:
                inc.decision, inc.decided_by = "ACCEPT", a.get("by")
                inc.decided_at = a.get("at")
        if a["action"] in ("CANCELLED", "OVERRULED") and inc.decision is None:
            inc.decision, inc.decided_by, inc.decided_at = "REJECT", a.get("by"), a.get("at")
        d = self.drones[drone]
        if a["action"] not in ("MONITOR", "CLEARED"):
            d.isolated = a["action"] == "ISOLATED"
        if a["action"] in ("CANCELLED", "RELEASED", "OVERRULED"):
            d.flagged = d.watch = False
        self.actions.append(a)

    def incident_list(self) -> list[Incident]:
        """Alerts first, then watches; newest first within each."""
        return sorted(self.incidents.values(),
                      key=lambda i: (i.severity != "alert", -i.first_t))

    # -- summaries the UI renders --------------------------------------
    def alert_summary(self) -> dict:
        incs = list(self.incidents.values())
        alerts = [i for i in incs if i.severity == "alert"]
        actionable = [i for i in incs if i.actionable]
        decided = [i for i in incs if i.decision]
        return {
            "alerts": len(alerts),
            "watch": len(incs) - len(alerts),
            "signals": sum(len(i.signals) for i in incs),
            "actionable": len(actionable),
            "actionable_pct": (len(actionable) / len(incs) * 100) if incs else 0.0,
            "decided": len(decided),
            "accepted": sum(1 for i in decided if i.decision == "ACCEPT"),
            "rejected": sum(1 for i in decided if i.decision == "REJECT"),
            "pending": len(incs) - len(decided),
            "quarantined": self.quarantined,
        }

    # -- ground truth (recorded mode only) -----------------------------
    @property
    def has_ground_truth(self) -> bool:
        return self.gt_victim is not None or self.attack_type is not None

    def is_attacker(self, drone: str) -> bool | None:
        """Ground truth for one drone, or None when unknown (live mode).
        Sybil's malicious identities are the fabricated Ghost drones."""
        if not self.has_ground_truth:
            return None
        if (self.attack_type or "").lower() == "sybil":
            return "ghost" in drone.lower()
        return drone == self.gt_victim

    def run_scorecard(self) -> dict | None:
        """This run against ground truth: attacked drones caught (and named
        right), and honest drones raised as alerts or watches."""
        if not self.has_ground_truth:
            return None
        attacked = sorted(n for n, d in self.drones.items()
                          if d.n_target and self.is_attacker(n))
        incs = self.incidents
        caught = [n for n in attacked
                  if n in incs and incs[n].severity == "alert"]
        # the recording writes "Data Manipulation", the detectors "DataManipulation"
        want = (self.attack_type or "").replace(" ", "").lower()
        named = [n for n in caught
                 if (incs[n].attack_type or "").lower() == want]
        fa = sorted(n for n, i in incs.items()
                    if i.severity == "alert" and not self.is_attacker(n))
        fw = sorted(n for n, i in incs.items()
                    if i.severity == "watch" and not self.is_attacker(n))
        return {"attacked": attacked, "caught": caught, "named": named,
                "false_alerts": fa, "false_watches": fw}

    def swarm_table(self) -> list[dict]:
        order = {"ISOLATED": 0, "FLAGGED": 1, "WATCH": 2, "LOW": 3,
                 "DEGRADED": 4, "UNKNOWN": 5, "TRUSTED": 6}
        rows = []
        for name, d in self.drones.items():
            if not d.n_target:
                continue
            inc = self.incidents.get(name)
            alerted = inc is not None and d.band in ("ISOLATED", "FLAGGED", "WATCH")
            rows.append({
                "drone": name,
                "band": d.band,
                "attack_type": ATTACK_LABEL.get(inc.attack_type, inc.attack_type)
                               if alerted and inc.attack_type else None,
                "caught_by": inc.caught_by if alerted else None,
                "mean_dq": (sum(d.dq) / len(d.dq)) if d.dq else None,
                "trust": round(d.last_trust, 4) if d.last_trust is not None else None,
                "timeout_rate": round(d.timeout_rate, 3),
                "streak": d.streak,
                "max_streak": d.max_streak,
                "exchanges": d.n_target,
                "p_compromised": d.ml_p,
                "anomaly": (None if d.ml_anomalous is None
                            else ("unusual" if d.ml_anomalous else "normal")),
            })
        rows.sort(key=lambda r: (order.get(r["band"], 9),
                                 r["trust"] if r["trust"] is not None else 2.0,
                                 r["drone"]))
        return rows


# ---------------------------------------------------------------------
# Kafka source
# ---------------------------------------------------------------------
class KafkaFeed:
    """Non-blocking poll over both topics. Safe to call from a UI refresh."""

    def __init__(self, bootstrap: str = C.BOOTSTRAP,
                 group: str = None, start: str = "earliest",
                 lane: str | None = None, compare=None) -> None:
        """
        start: "earliest" replays everything already on the topics;
               "latest" shows only what arrives after connecting -- use it
               for a live demo, so results of earlier runs don't reappear.

        The dashboard is its own consumer group, independent of detect.py:
        Kafka fans the same stream out to both. It keeps its own read model
        (DQ scores, streaks) by running the same deterministic per-drone code
        on the same per-partition order, so it matches the detector.
        """
        from confluent_kafka import Consumer, Producer
        if start not in ("earliest", "latest"):
            raise ValueError("start must be 'earliest' or 'latest'")
        group = group or f"uav-dashboard-{int(time.time())}"
        self.bootstrap = bootstrap
        self.consumer = Consumer({
            "bootstrap.servers": bootstrap,
            "group.id": group,
            "auto.offset.reset": start,
            "enable.auto.commit": True,
        })
        # lane: the model this view follows (ML-first; "" = the single-lane
        # pipeline). compare: every model lane whose isolations are tallied
        # for the comparison panel (UAV_COMPARE_LANES, comma-separated).
        # lane "all" (ALL_LANES): the combined view, every model in compare
        # is read on its own topics and no model is the main one.
        self.lane = C.LANE if lane is None else lane
        if compare is None:
            import os
            compare = [x for x in os.environ.get("UAV_COMPARE_LANES", "").split(",") if x]
        compare = list(compare)
        if self.lane == ALL_LANES:
            if not compare:
                raise ValueError("the combined view needs the model lanes (UAV_COMPARE_LANES)")
            self.lanes = compare
        else:
            self.lanes = [self.lane]
        # combined view: models that must hold a decision before the view
        # shows it (UAV_QUORUM, default 1 = any model; 4 = 4 of 5)
        self.quorum = max(1, min(QUORUM, len(self.lanes)))
        self.verdict_topics = {C.lane_topic("uav.verdict", m): m for m in self.lanes}
        self.action_topics = {C.lane_topic("uav.action", m): m for m in self.lanes}
        self.operator_topics = [C.lane_topic("uav.operator", m) for m in self.lanes]
        self.topic_verdict = next(iter(self.verdict_topics))
        self.topic_action = next(iter(self.action_topics))
        self.topic_operator = self.operator_topics[0]
        self.compare = {C.lane_topic("uav.action", m): m for m in compare}
        # model -> flight -> drone -> last action of that lane
        self.lane_actions: dict[str, dict[int, dict[str, str]]] = {m: {} for m in compare}
        # model -> flight -> drone -> flight time of the window behind the lane's first ISOLATE_PENDING
        self.lane_first: dict[str, dict[int, dict[str, float]]] = {m: {} for m in compare}
        topics = [C.TOPIC_TELEMETRY, *self.verdict_topics, *self.action_topics]
        topics += [t for t in self.compare if t not in topics]
        self.consumer.subscribe(topics)
        self.producer = Producer({"bootstrap.servers": bootstrap})

    def drain(self, state: LiveState, max_messages: int = 4000,
              budget_s: float = 0.8) -> int:
        """Pull what's waiting, bounded so the UI stays responsive."""
        from dq import DQValidator
        from rules import SuppressionDetector

        if not hasattr(self, "topic_verdict"):     # built without __init__ (tests)
            self.lane = C.LANE
            self.topic_verdict = C.TOPIC_VERDICT
            self.topic_action = TOPIC_ACTION
            self.topic_operator = TOPIC_OPERATOR
            self.compare, self.lane_actions = {}, {}
        if not hasattr(self, "verdict_topics"):
            self.lanes = [self.lane]
            self.verdict_topics = {self.topic_verdict: self.lane}
            self.action_topics = {self.topic_action: self.lane}
            self.operator_topics = [self.topic_operator]
        combined = self.lane == ALL_LANES
        if not hasattr(self, "_dq"):
            self._dq = DQValidator()
            self._sup = SuppressionDetector()
            self.flight = None          # the mission number on screen
            self.flight_log: list[dict] = []
            self.flight_scores: list[dict] = []   # method_compare.score_flight
            self.flight_dq: dict[int, dict] = {}   # flight -> data quality at its end
            self._scored = set()
            self.last_msg_at = time.time()

        deadline = time.time() + budget_s
        n = 0
        while n < max_messages and time.time() < deadline:
            rec = self.consumer.poll(0.01)
            if rec is None:
                break
            if rec.error():
                continue
            payload = json.loads(rec.value())
            if rec.topic() in self.compare:
                # another model's decisions (or this lane's): tallied per flight
                # for the comparison panel, before the flight filter below
                m = self.compare[rec.topic()]
                fl = int(payload.get("flight") or 0)
                if payload.get("drone") and payload.get("action") not in (None, "RULE_LABEL",
                                                                          "TYPE_CONFLICT"):
                    self.lane_actions[m].setdefault(fl, {})[payload["drone"]] = payload["action"]
                    if payload["action"] == "ISOLATE_PENDING":
                        first = getattr(self, "lane_first", {}).setdefault(m, {}).setdefault(fl, {})
                        rec_ = ((payload.get("evidence") or {}).get("recent") or [{}])[-1]
                        # decision time = the flight clock when the decision
                        # arrives, as the AWS evaluation measures it (t_flight:
                        # sink.py _decision, tools/mlfirst_live_eval.py); the
                        # window time only when the flight on screen is another
                        t_arr = state.clock if (fl == getattr(self, "flight", None)
                                                and state.clock) else None
                        first.setdefault(payload["drone"],
                                         t_arr if t_arr is not None
                                         else payload.get("t_session", rec_.get("t")))
                if rec.topic() not in self.action_topics:
                    n += 1
                    continue
            # All recorded flights (produce.py with no argument): each message
            # carries a neutral flight number. A newer flight is a new mission:
            # log the one on screen and start a clean view, as detect.py and
            # respond.py start a fresh pipeline. Late messages of an older
            # flight are left out of the view (the detector still handles them).
            f = payload.get("flight")
            if f is not None:
                if self.flight is None or f > self.flight:
                    if self.flight is not None and self.flight not in self._scored:
                        self._log_flight(state)
                        state.__init__()
                        self._dq, self._sup = DQValidator(), SuppressionDetector()
                    self.flight = f
                elif f < self.flight:
                    n += 1
                    continue
            if rec.topic() in self.verdict_topics:
                if not combined:
                    state.apply_verdict(payload)
                elif payload.get("verdict") == "SCORE":
                    state.apply_verdict({**payload, "model": self.verdict_topics[rec.topic()]})
                elif rec.topic() == self.topic_verdict:
                    # rule labels, quarantines and feed findings are the same
                    # on every lane (one shared detector code path): read once
                    state.apply_verdict(payload)
            elif rec.topic() in self.action_topics:
                if combined:
                    state.quorum = getattr(self, "quorum", 1)
                    state.apply_lane_action(self.action_topics[rec.topic()], payload)
                else:
                    state.apply_action(payload)
            else:
                dq_res = None
                if payload.get("role") == "target":
                    dq_res = self._dq.evaluate(payload)
                self._sup.handle(payload)
                st = self._sup.drones.get(payload.get("about"))
                state.apply_telemetry(payload, dq_res,
                                      st.streak if st else None,
                                      partition=rec.partition())
            n += 1
        if n:
            self.last_msg_at = time.time()
        state.mark_rate()
        return n

    @property
    def session_over(self) -> bool:
        """The stream is quiet and its last flight has been closed and scored."""
        return getattr(self, "flight", None) is not None and self.flight in self._scored

    def finish_if_idle(self, state: LiveState, idle_s: float = 20.0) -> bool:
        """The last flight has no next flight to close it: once the stream has
        been quiet for idle_s, treat the flight on screen as ended and score it."""
        if (getattr(self, "flight", None) is not None and self.flight not in self._scored
                and time.time() - self.last_msg_at >= idle_s):
            self._log_flight(state)
            return True
        return False

    def _log_flight(self, state: LiveState) -> None:
        """One row per finished flight for the "Flights played" table. Live
        mode has no ground truth, so it counts decisions, not hits."""
        incs = list(state.incidents.values())
        self.flight_log.append({
            "Flight": f"Flight {self.flight}",
            "Messages": state.messages,
            "Malicious": sum(1 for i in incs if i.severity == "alert"),
            "Isolated": sum(1 for i in incs if i.action == "ISOLATED"),
            # in MONITOR when the flight ended, as the thesis counts it (it
            # counted every drone that had ever been watched: audit 2026-12-09)
            "Monitor at end": sum(1 for i in incs if i.state == "MONITOR"),
            "Quarantined records": state.dq_quarantined})
        if not hasattr(self, "flight_dq"):
            self.flight_dq = {}
        self.flight_dq[self.flight] = {**state.dq_summary(), "messages": state.messages}
        self._scored.add(self.flight)
        # the flight has ended: only now are its labels read, to score each method
        import method_compare as MC
        label = MC.load_labels().get(str(self.flight))
        if label:
            seen = [n for n, d in state.drones.items() if d.n_target]
            self.flight_scores.append(MC.score_flight(state.methods, seen, label, self.flight))

    def publish_decision(self, inc: Incident) -> str | None:
        """
        Publish an operator decision to uav.operator and wait for the broker
        to confirm it. Returns None on success, or the error text -- so the
        UI can say so instead of failing silently.
        """
        errors: list[str] = []

        def on_delivery(err, _msg):
            if err is not None:
                errors.append(str(err))

        value = json.dumps({
            "drone": inc.drone,
            "incident_id": inc.iid,
            "tracks": inc.tracks,
            "decision": inc.decision,
            "decided_by": inc.decided_by,
            "reasons_shown": [v.reason for v in inc.signals],
            "actionable": inc.actionable,
            "decided_at": inc.decided_at,
            **({"flight": self.flight} if getattr(self, "flight", None) else {}),
        }).encode()
        # combined view: the operator's decision goes to every model lane shown
        for topic in getattr(self, "operator_topics", None) or [self.topic_operator]:
            self.producer.produce(topic, key=inc.drone.encode(), value=value,
                                  on_delivery=on_delivery)
        left = self.producer.flush(5)
        if errors:
            return errors[0]
        if left:
            return "broker did not confirm the decision within 5 s"
        return None


# ---------------------------------------------------------------------
# Offline source -- same state, no broker. Used for development and for
# reproducible evaluation runs.
# ---------------------------------------------------------------------
class Player:
    """
    Plays a recorded session through the real pipeline at a chosen speed, so
    the dashboard shows the classification happening at run time.

    The same code path as build_offline (replay -> detect.Pipeline -> trust
    states -> LiveState), but the stream is consumed in steps: advance(dt)
    moves the session clock forward by dt x speed seconds and processes
    every message up to it. The 15 s override window runs on the wall clock,
    as respond.py does live, so an operator has real seconds to Confirm or
    Overrule whatever the replay speed.
    """

    def __init__(self, attack: str, fault: str | None = None, fault_rate: float = 0.05,
                 fault_seed: int = 7, ml: bool = False, speed: float = 10.0,
                 wall_clock: bool = True) -> None:
        import faults as F
        import replay as R
        from detect import Pipeline

        self.attack, self.fault, self.speed = attack, fault, speed
        self.wall_clock = wall_clock
        self.state = LiveState()
        self.pipe = Pipeline(ml=ml)
        self.ml = ml
        self.states = None
        if ml and getattr(self.pipe.scorer, "_sprt", None) is None:
            import joblib
            import ml as M
            import trust_state as TS
            b = joblib.load(M.MODEL_PATH) if M.MODEL_PATH.exists() else {}
            if "sprt" in b:
                self.states = TS.TrustStates(TS.SPRT.from_dict(b["sprt"]))
        self._stream = F.inject(R.replay_with_onset(attack), fault, fault_rate, fault_seed)
        self._next = None              # a message read but not yet due
        self.clock = 0.0               # session seconds played
        self.done = False
        self.started_at = time.time()

    def _now(self, t_session: float) -> float:
        return time.time() if self.wall_clock else t_session

    def _to_states(self, v: dict) -> None:
        if self.states is None:
            return
        for a in self.states.on_verdict(v, self._now(v.get("t_session", 0))):
            a["t_session"] = v.get("t_session", 0)
            self.state.apply_action(a)

    def _handle(self, msg: dict) -> None:
        state, pipe = self.state, self.pipe
        v = pipe.handle(msg)
        dq_res = pipe.last_dq if msg["role"] == "target" else None
        st = pipe.suppression.drones.get(msg["about"])
        state.apply_telemetry(msg, dq_res, st.streak if st else None)
        if msg["_gt"].get("attack_type"):
            state.attack_type = msg["_gt"]["attack_type"]
        if msg["_gt"].get("attack_target"):
            state.gt_victim = msg["_gt"]["attack_target"]
        if v:
            state.apply_verdict(v)
            self._to_states(v)
        for mv in pipe.drain_ml():
            state.apply_verdict(mv)
            self._to_states(mv)

    def tick(self) -> None:
        """Apply isolations whose override window has passed."""
        if self.states is None:
            return
        for a in self.states.tick(self._now(self.clock)):
            a["t_session"] = int(self.clock)
            self.state.apply_action(a)

    def advance(self, seconds: float | None) -> None:
        """Play `seconds` of session time (None: to the end)."""
        if self.done:
            self.tick()
            return
        until = None if seconds is None else self.clock + seconds
        while True:
            msg = self._next if self._next is not None else next(
                (m for _k, m, _o, _f in self._stream), None)
            if msg is None:
                self._finish()
                break
            if until is not None and msg["t_session"] > until:
                self._next = msg
                self.clock = until
                break
            self._next = None
            self._handle(msg)
            self.clock = msg["t_session"]
            if not self.wall_clock:
                self.tick()                    # session time: deadlines as they pass
        self.state.mark_rate()
        self.tick()

    def _finish(self) -> None:
        self.done = True
        self.pipe.finish()
        for mv in self.pipe.drain_ml():
            self.state.apply_verdict(mv)
            self._to_states(mv)
        if self.ml:
            self.state.ml_gated = self.pipe.ml_gated

    def operator(self, drone: str, decision: str) -> None:
        """An operator's Confirm / Overrule / Release, as respond.py takes it."""
        if self.states is None:
            return
        for a in self.states.on_operator({"drone": drone, "decision": decision},
                                         self._now(self.clock)):
            a["t_session"] = int(self.clock)
            self.state.apply_action(a)


def build_offline(attack: str, until: int | None = None,
                  fault: str | None = None, fault_rate: float = 0.05,
                  fault_seed: int = 7, ml: bool = False) -> LiveState:
    """
    Same state the live feed builds, straight from the recorded session, all
    at once (Player played to the end on session time). fault optionally
    injects one benign fault type (see faults.py) into a share of records,
    exactly as produce.py --fault does on the live stream.
    """
    p = Player(attack, fault=fault, fault_rate=fault_rate, fault_seed=fault_seed,
               ml=ml, wall_clock=False)
    if until is None:
        p.advance(None)
        if p.states is not None:
            for a in p.states.tick(10 ** 9):
                p.state.apply_action(a)
    else:
        p.advance(until)
        if ml:
            p.state.ml_gated = p.pipe.ml_gated
    return p.state

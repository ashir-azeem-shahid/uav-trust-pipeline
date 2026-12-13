"""All recorded flights in one live stream: neutral flight numbers, one pipeline per flight."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C
from detect import PerFlight


def test_flight_is_never_a_feature():
    assert "flight" in C.FORBIDDEN_FEATURES


def test_per_flight_gives_each_flight_a_fresh_pipeline():
    made = []

    class P:
        messages_seen = 0
        def finish(self):
            self.finished = True

    def make():
        made.append(P())
        return made[-1]

    f = PerFlight(make, keep=2)
    a, _ = f.get(1)
    assert f.get(1)[0] is a                     # same flight, same pipeline
    b, closed = f.get(2)
    assert b is not a and not closed            # two flights stay open (late messages)
    c, closed = f.get(3)
    assert closed == [a] and a.finished         # the oldest is finished and dropped
    assert f.get(None)[0] is f.get(None)[0]     # no flight number: one shared pipeline
    assert len(f.all()) == 4


def test_replay_all_numbers_flights_without_naming_them():
    import replay as R
    if not all(p.exists() for p in C.ATTACK_SESSIONS.values()):
        import pytest
        pytest.skip("recordings not present")
    first = {}
    for _k, m, _o in R.replay_all():
        first.setdefault(m["flight"], m)
    assert sorted(first) == list(range(1, len(C.ATTACK_SESSIONS) + 1))
    for m in first.values():
        assert isinstance(m["flight"], int)     # a number, not a name
        assert m["t_session"] == 0              # each mission starts at 0


def test_dashboard_starts_a_clean_view_for_each_new_flight():
    import json
    from feed import KafkaFeed, LiveState

    def msg(flight, drone, t):
        return {"flight": flight, "about": drone, "role": "target", "requester": "D0",
                "contacted": drone, "t_session": t, "exchange_type": "intra",
                "dt": {}, "trust": {}, "seq": t, "_gt": {}}

    class Rec:
        def __init__(self, m):
            self.m = m
        def error(self):
            return None
        def value(self):
            return json.dumps(self.m).encode()
        def topic(self):
            return C.TOPIC_TELEMETRY
        def partition(self):
            return 0

    class Consumer:
        def __init__(self, ms):
            self.q = [Rec(m) for m in ms]
        def poll(self, _t):
            return self.q.pop(0) if self.q else None

    feed = object.__new__(KafkaFeed)          # no broker needed
    feed.consumer = Consumer([msg(1, "A", 0), msg(1, "B", 1), msg(2, "C", 0),
                              msg(1, "A", 2),     # late message of flight 1: left out
                              msg(2, "D", 1)])
    state = LiveState()
    feed.drain(state)
    assert feed.flight == 2
    assert set(state.drones) == {"C", "D"}
    assert [r["Flight"] for r in feed.flight_log] == ["Flight 1"]
    assert feed.flight_log[0]["Messages"] == 2


def test_late_message_of_a_closed_flight_is_skipped_not_a_crash():
    class P:
        messages_seen = 0
        def finish(self):
            pass

    f = PerFlight(P, keep=2)
    f.get(3); f.get(4)
    assert f.get(2) == (None, []) and f.late == 1   # used to raise KeyError: 2
    assert f.get(5)[0] is not None

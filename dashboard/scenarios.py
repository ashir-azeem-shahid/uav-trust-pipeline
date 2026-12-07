"""
dashboard/scenarios.py
======================
Names for the recordings in the "Play one flight only" test option, for
example "Session 2: MITM scenario".

Where the name comes from: each recording is one run of the bachelor
digital twin in which one attack was launched on purpose. The simulator
wrote that attack into the recording's Attack_Type column (and into the
file name). That column is the experiment's ground truth.

Why showing it is safe: only this label in the test menu reads it. The
pipeline itself never does: replay.py moves Attack_Type, Attack_Target and
Trust_Label into the message's '_gt' block, data quality, rules and ML read
only the operational fields, and tests/test_leakage.py feeds poisoned
ground truth and checks the verdicts do not change. A normal run (Start,
all flights) keeps the neutral names "Flight 1 of 5".
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import config as C

# short, readable names of the simulated attacks
SCENARIO_LABEL = {"CriticalNode": "Critical Node", "DataManipulation": "Data manipulation",
                  "MITM": "MITM", "Sybil": "Sybil"}


def scenario_of(key: str, path: Path | None) -> str:
    """
    The simulated attack of one recording: the most common Attack_Type in
    the file, read from that one column only. If the file is not on disk
    (S3 raw zone not downloaded yet) or has no such column, the recording's
    name is used instead (CriticalNode, MITM, ...; a trailing number such
    as DataManipulation2 marks a second recording of the same attack).
    """
    raw = None
    if path is not None and Path(path).exists():
        try:
            import pandas as pd
            col = pd.read_csv(path, usecols=[C.C_ATK_TYPE])[C.C_ATK_TYPE].dropna()
            col = col[col.astype(str).str.strip() != ""]
            if len(col):
                raw = Counter(col.astype(str)).most_common(1)[0][0]
        except (ValueError, OSError):
            raw = None
    if raw is None:
        raw = key.rstrip("0123456789")
    norm = raw.replace(" ", "").replace("_", "").lower()
    for k, label in SCENARIO_LABEL.items():
        if k.lower() == norm:
            return label
    return raw


def session_label(n: int, scenario: str) -> str:
    return f"Session {n}: {scenario} scenario"

"""Intake: turn raw rows into canonical secret-scan observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``fid`` (str), ``seen`` (int
    seconds), ``path`` (str), ``rule`` (str), ``tier`` (str),
    ``kind`` (str), ``score`` (int 0..100), ``label`` (int 0/1).
    ``CODES2``, ``CODES3`` and ``CODES4`` are the accepted code sets for the
    three coded fields.

``normalize_record(raw, meter=None, counter="ingest_ops") -> dict``
    Validates one raw row, strips surrounding space and folds the case of
    the coded fields into one canonical spelling.  Raises :class:`Rejected`
    with a stable reason (``missing:<field>`` / ``bad:<field>``).

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that parse.
"""

from __future__ import annotations

SCHEMA = ("fid", "seen", "path", "rule", "tier", "kind", "score", "label")
ID_FIELD = "fid"
F1, F2, F3, F4 = "path", "rule", "tier", "kind"
CODES2 = frozenset({"AWS-KEY", "SSH-KEY", "SLACK-TOKEN", "JWT", "DB-URL", "GENERIC-HI"})
CODES3 = frozenset({"P0", "P1", "P2", "P3"})
CODES4 = frozenset({"token", "key", "cert", "connstr"})
WATCH_CODES2 = frozenset({"AWS-KEY", "SLACK-TOKEN"})
SEVERE_CODES3 = frozenset({"P0", "P1"})
RISKY_CODES4 = frozenset({"token", "connstr"})
MAX_SCORE = 100
MAX_SEEN = 4_102_444_800
MAX_TEXT = 64


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _clean_text(value, name):
    if not isinstance(value, str):
        raise Rejected("bad:" + name)
    value = value.strip()
    if not value or len(value) > MAX_TEXT:
        raise Rejected("bad:" + name)
    return value


def _clean_int(value, name, low, high=None):
    if not _is_int(value) or value < low or (high is not None and value > high):
        raise Rejected("bad:" + name)
    return value


def normalize_record(raw, meter=None, counter="ingest_ops"):
    """Check the shape of one raw row and return its canonical form."""
    if counter is None:
        meter = None
        counter = "_noop"
    if not isinstance(raw, dict):
        bump(meter, counter, len(SCHEMA))
        raise Rejected("not-a-mapping")
    if ID_FIELD not in raw:
        raise Rejected("missing:" + ID_FIELD)
    bump(meter, counter)
    fid = _clean_text(raw[ID_FIELD], ID_FIELD)

    if "seen" not in raw:
        raise Rejected("missing:seen")
    bump(meter, counter)
    seen = _clean_int(raw["seen"], "seen", 1, MAX_SEEN)

    if F1 not in raw:
        raise Rejected("missing:" + F1)
    bump(meter, counter)
    path = _clean_text(raw[F1], F1).lower()

    if F2 not in raw:
        raise Rejected("missing:" + F2)
    bump(meter, counter)
    rule = _clean_text(raw[F2], F2).upper()
    if rule not in CODES2:
        raise Rejected("bad:" + F2)

    if F3 not in raw:
        raise Rejected("missing:" + F3)
    bump(meter, counter)
    tier = _clean_text(raw[F3], F3).upper()
    if tier not in CODES3:
        raise Rejected("bad:" + F3)

    if F4 not in raw:
        raise Rejected("missing:" + F4)
    bump(meter, counter)
    kind = _clean_text(raw[F4], F4).lower()
    if kind not in CODES4:
        raise Rejected("bad:" + F4)

    if "score" not in raw:
        raise Rejected("missing:score")
    bump(meter, counter)
    score = _clean_int(raw["score"], "score", 0, MAX_SCORE)

    if "label" not in raw:
        raise Rejected("missing:label")
    bump(meter, counter)
    label = _clean_int(raw["label"], "label", 0, 1)

    return {
        "fid": fid,
        "seen": seen,
        F1: path,
        F2: rule,
        F3: tier,
        F4: kind,
        "score": score,
        "label": label,
    }


def ingest_batch(rows, meter=None, counter="ingest_ops"):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter, counter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}

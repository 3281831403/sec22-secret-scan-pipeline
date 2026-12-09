"""Intake: turn raw rows into canonical secret-scan observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``fid`` (str), ``seen`` (int
    seconds), ``path`` (str), ``rule`` (str), ``tier`` (str),
    ``kind`` (str), ``score`` (int 0..100), ``label`` (int 0/1).
    ``CODES2``, ``CODES3`` and ``CODES4`` are the accepted code sets for the
    three coded fields.

``normalize_record(raw, meter=None) -> dict``
    Copies the fields of one raw row through, stripping surrounding space.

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
MAX_SCORE = 100
MAX_SEEN = 4_102_444_800


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and copy its fields through."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA) * 3)
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        bump(meter, "ingest_ops")
        value = raw[name]
        if isinstance(value, str):
            value = value.strip()
        elif not isinstance(value, int):
            raise Rejected("bad:" + name)
        bump(meter, "ingest_ops")
        if isinstance(value, str) and len(value) > 64:
            raise Rejected("bad:" + name)
        out[name] = value
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}

"""Intake: turn raw rows into canonical secret-scan observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: ``fid`` (str), ``seen`` (int
    seconds), ``path`` (str), ``rule`` (str), ``tier`` (str), ``kind``
    (str), ``score`` (int 0..100), ``label`` (int 0/1).
    ``CODES2``, ``CODES3`` and ``CODES4`` are the accepted code sets for the
    three coded fields.

``normalize_record(raw, meter=None) -> dict``
    Validates one raw row, strips surrounding space and folds the coded text
    fields into one canonical spelling.  Raises :class:`Rejected` with a
    stable ``"missing:<field>"`` / ``"bad:<field>"`` reason otherwise.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once and keeps the ones that parse.
"""

from __future__ import annotations

SCHEMA = ("fid", "seen", "path", "rule", "tier", "kind", "score", "label")
ID_FIELD = "fid"
F1, F2, F3, F4 = "path", "rule", "tier", "kind"
TEXT_FIELDS = (ID_FIELD, F1, F2, F3, F4)
INT_FIELDS = ("seen", "score", "label")
CODES2 = frozenset({"AWS-KEY", "SSH-KEY", "SLACK-TOKEN", "JWT", "DB-URL", "GENERIC-HI"})
CODES3 = frozenset({"P0", "P1", "P2", "P3"})
CODES4 = frozenset({"token", "key", "cert", "connstr"})
MAX_SCORE = 100
MAX_SEEN = 4_102_444_800
MAX_TEXT = 64


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _check_int(raw, name, meter):
    value = raw.get(name)
    # bool is a subclass of int but never a valid measurement here.
    if not isinstance(value, int) or isinstance(value, bool):
        bump(meter, "ingest_ops")
        raise Rejected("bad:" + name)
    return value


def _check_text(raw, name, meter):
    value = raw.get(name)
    if not isinstance(value, str):
        bump(meter, "ingest_ops")
        raise Rejected("bad:" + name)
    value = value.strip()
    if not value or len(value) > MAX_TEXT:
        bump(meter, "ingest_ops")
        raise Rejected("bad:" + name)
    return value


def normalize_record(raw, meter=None):
    """Check the shape of one raw row and canonicalise its text fields."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops")
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        if name not in raw:
            bump(meter, "ingest_ops")
            raise Rejected("missing:" + name)
        if name in TEXT_FIELDS:
            out[name] = _check_text(raw, name, meter)
        else:
            out[name] = _check_int(raw, name, meter)
    bump(meter, "ingest_ops")

    seen = out["seen"]
    if seen <= 0 or seen > MAX_SEEN:
        raise Rejected("bad:seen")
    score = out["score"]
    if score < 0 or score > MAX_SCORE:
        raise Rejected("bad:score")
    if out["label"] not in (0, 1):
        raise Rejected("bad:label")

    # One canonical spelling per coded value, independent of the raw casing
    # and of surrounding whitespace.
    path = out[F1].lower()
    rule = out[F2].upper()
    tier = out[F3].upper()
    kind = out[F4].lower()
    if rule not in CODES2:
        raise Rejected("bad:rule")
    if tier not in CODES3:
        raise Rejected("bad:tier")
    if kind not in CODES4:
        raise Rejected("bad:kind")
    out[F1], out[F2], out[F3], out[F4] = path, rule, tier, kind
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

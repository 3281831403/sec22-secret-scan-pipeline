"""Verdict scoring: decide which observations are worth a confirmed hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the keys it used, in
    :data:`secpipe.index.FAMILIES` order.

``decide(index, cache, records, meter=None) -> [{"fid", "flag", "score",
"keys"}, ...]``
    One entry per input record.
"""

from __future__ import annotations

from .ingest import bump

FLAG_BUDGET = 0.27
HIT_THRESHOLD = 6


def _cohort(index):
    return getattr(index, "records", [])


def score_record(index, cache, record, meter=None):
    """Count the confirmed hits sharing an attribute with this record."""
    rows = _cohort(index)
    bump(meter, "query_ops", len(rows))
    value = record.get("path")
    source = record.get("rule")
    matches = 0
    malicious = 0
    for other in rows:
        if other.get("path") == value or other.get("rule") == source:
            matches += 1
            if other.get("label") in (1, True):
                malicious += 1
    return float(malicious), []


def decide(index, cache, records, meter=None):
    """Flag every record whose cohort looks bad enough."""
    hits = []
    for record in records:
        score, _keys = score_record(index, cache, record, meter)
        hits.append({"fid": record.get("fid"), "flag": score >= HIT_THRESHOLD,
                     "score": score})
    return hits

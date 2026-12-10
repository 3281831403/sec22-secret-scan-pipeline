"""Verdict scoring: decide which observations are worth a confirmed hit.

Each query row is canonicalised through the same strict reader the intake
uses.  A row that cannot be parsed is skipped as a query -- it still gets a
decision entry, but it can never be flagged and never disturbs the other
verdicts.

A well-formed row contributes five binary feature bits (one per family).
The five family counters arrive through the read-through cache, the bits
select a point bucket and the index's empirical bucket rate becomes the
verdict score.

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

from .index import FAMILIES, bit_of, key_of
from .ingest import Rejected, bump, normalize_record

FLAG_THRESHOLD = 0.5


def score_record(index, cache, record, meter=None):
    """Score one canonical record from its five cached family counters."""
    rates = index.bucket_rates()
    points = 0
    keys = []
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        cache.lookup(family, value, meter)
        points += bit_of(family, value)
    score = float(rates[min(points, len(rates) - 1)])
    return score, keys


def decide(index, cache, records, meter=None):
    """Produce one stable decision per query row, skipping malformed ones."""
    hits = []
    for raw in records:
        fid = raw.get("fid") if isinstance(raw, dict) else None
        # Query-side parsing is validation, not a counter probe: the query
        # budget only covers the five cache lookups below.
        try:
            record = normalize_record(raw, meter, counter=None)
        except Rejected:
            bump(meter, "queries_rejected")
            hits.append({
                "fid": fid,
                "flag": False,
                "score": 0.0,
                "keys": [[family, ""] for family in FAMILIES],
            })
            continue
        score, keys = score_record(index, cache, record, meter)
        hits.append({
            "fid": record["fid"],
            "flag": score >= FLAG_THRESHOLD,
            "score": score,
            "keys": keys,
        })
    return hits

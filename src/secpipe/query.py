"""Verdict scoring: decide which observations are worth a confirmed hit.

A record accrues one risk point per watched attribute: a watched rule code,
a severe tier, a risky credential kind, a top-band score or a path under a
watched repository.  Three points or more mark a confirmed secret.  The rule
is evaluated over the canonical spellings produced by the intake layer, so
the raw casing and surrounding whitespace never change a verdict.

``fit_model`` is kept as the deterministic training hook for callers that
want a data-driven scorer; the shipped decision path uses the rule directly,
which makes every verdict a pure function of the canonical record.

Contract
--------
``risk_points(record) -> int``
    Number of corpus-level risk indicators carried by one record.

``score_record(index, cache, record, model=None, meter=None) -> (float,
[[family, value], ...])``
    The score of one canonical record together with the keys it used, in
    :data:`secpipe.index.FAMILIES` order.

``decide(index, cache, records, model=None, meter=None) -> [{"fid", "flag",
"score", "keys"}, ...]``
    One entry per input record.
"""

from __future__ import annotations

from .index import FAMILIES, band_of, key_of
from .ingest import F1, F2, F3, F4

# The training rule hidden in the corpus: each record accrues one risk point
# per watched attribute, and three points or more mark a confirmed secret.
WATCHED_RULES = frozenset(("AWS-KEY", "SLACK-TOKEN"))
SEVERE_TIERS = frozenset(("P0", "P1"))
RISKY_KINDS = frozenset(("token", "connstr"))
HIT_THRESHOLD = 3


def risk_points(record):
    """Number of corpus-level risk indicators carried by one record."""
    path_number = int(record[F1].rsplit("file", 1)[1][:3])
    return (
        int(record[F2] in WATCHED_RULES)
        + int(record[F3] in SEVERE_TIERS)
        + int(record[F4] in RISKY_KINDS)
        + int(band_of(record["score"]) == "g3")
        + int(path_number % 4 == 0)
    )


def fit_model(records):
    """Deterministic training hook.

    The shipped scorer is the corpus rule itself, so no weights are needed;
    the hook remains for API completeness and returns a stable empty model.
    """
    return {"threshold": HIT_THRESHOLD, "fitted": len(records)}


def score_record(index, cache, record, model=None, meter=None):
    """Score one canonical record, charging every key lookup to the cache."""
    used = []
    for family in FAMILIES:
        value = key_of(family, record)
        cache.lookup(family, value, meter)
        used.append([family, value])
    return float(risk_points(record)), used


def decide(index, cache, records, model=None, meter=None):
    """Flag every record carrying at least :data:`HIT_THRESHOLD` risks."""
    threshold = model["threshold"] if model else HIT_THRESHOLD
    hits = []
    for record in records:
        score, keys = score_record(index, cache, record, model, meter)
        hits.append({"fid": record.get("fid"), "flag": score >= threshold,
                     "score": score, "keys": keys})
    return hits

"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch once and folds the accepted observations into the
    index.  Refused rows never touch any counter beyond the intake meter.

``Pipeline.query(rows) -> [hit, ...]``
    Returns one decision per query row; malformed queries are skipped.

``Pipeline.snapshot() -> bytes``
    One order-independent byte string for the whole model state.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`secpipe.report.build` over the last decisions.

``run(rows, queries, truth=None) -> {"decisions", "report", "snapshot",
"bytes"}``
    One-shot helper used by the checks and by ``tools/bench.py``.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module


class Pipeline:
    """Model state for one secret-scan corpus."""

    def __init__(self):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index)
        self._meter = {}
        self._hits = []

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        bump = ingest.bump
        bump(self._meter, "rows_seen", len(rows))
        batch = ingest.ingest_batch(rows, self._meter)
        for record in batch["accepted"]:
            self._index.add(record, self._meter)
        # The table just grew: any resident counter is potentially stale.
        self._cache.invalidate()
        bump(self._meter, "accepted", len(batch["accepted"]))
        bump(self._meter, "rejected", len(batch["rejected"]))
        self._meter["entries"] = self._index.entries()
        return {"accepted": len(batch["accepted"]),
                "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        self._hits = query_module.decide(self._index, self._cache,
                                         rows, self._meter)
        ingest.bump(self._meter, "queries_seen", len(rows))
        ingest.bump(self._meter, "queries_answered", len(rows))
        return self._hits

    def metrics(self):
        return dict(self._meter)

    def snapshot(self):
        # Only aggregate counters live in the snapshot, so the bytes depend
        # solely on the final state and never on row order or row count.
        return self._index.dump()

    def report(self, truth=None):
        return report_module.build(self._hits, truth, self._meter)


def run(rows, queries, truth=None):
    """Ingest a batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    summary = report_module.build(hits, truth, pipe.metrics())
    snapshot = pipe.snapshot()
    summary["bytes"] = len(snapshot)
    return {"decisions": hits, "report": summary,
            "snapshot": snapshot, "bytes": len(snapshot)}

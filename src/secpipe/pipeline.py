"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch and folds the observations into the index.

``Pipeline.query(rows) -> [hit, ...]``
    Returns one decision per accepted query row; malformed queries are
    skipped and counted under ``queries_rejected``.

``Pipeline.snapshot() -> bytes``
    One byte string for the whole model state, identical for identical
    counters regardless of the order rows arrived in.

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

    def __init__(self, cache_capacity=cache_module.DEFAULT_CAPACITY):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index, cache_capacity)
        self._meter = {}
        self._hits = []
        self._model = None

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        ingest.bump(self._meter, "rows_seen", len(rows))
        batch = ingest.ingest_batch(rows, self._meter)
        for record in batch["accepted"]:
            self._index.add(record, self._meter)
        ingest.bump(self._meter, "accepted", len(batch["accepted"]))
        ingest.bump(self._meter, "rejected", len(batch["rejected"]))
        self._meter["entries"] = self._index.entries()
        # Refit the scorer over every accepted observation so far.  The fit is
        # order-independent: records are sorted inside ``fit_model``.
        if self._index.records:
            self._model = query_module.fit_model(self._index.records)
        return {"accepted": len(batch["accepted"]),
                "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        ingest.bump(self._meter, "queries_seen", len(rows))
        canonical = []
        rejected = 0
        for raw in rows:
            try:
                canonical.append(ingest.normalize_record(raw, self._meter))
            except ingest.Rejected:
                rejected += 1
        ingest.bump(self._meter, "queries_rejected", rejected)
        self._hits = query_module.decide(self._index, self._cache, canonical,
                                         self._model, self._meter)
        ingest.bump(self._meter, "queries_answered", len(self._hits))
        self._meter["entries"] = self._index.entries()
        return self._hits

    def metrics(self):
        return dict(self._meter)

    def snapshot(self):
        return self._index.dump(self._meter)

    def report(self, truth=None):
        self._meter["bytes"] = len(self.snapshot())
        return report_module.build(self._hits, truth, self._meter)


def run(rows, queries, truth=None):
    """Ingest a batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    snapshot = pipe.snapshot()
    pipe._meter["bytes"] = len(snapshot)
    summary = report_module.build(hits, truth, pipe.metrics())
    return {"decisions": hits, "report": summary,
            "snapshot": snapshot, "bytes": len(snapshot)}

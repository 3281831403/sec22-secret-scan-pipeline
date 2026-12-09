"""Reporting: fold decisions and counters into one summary mapping.

Contract
--------
``FIELDS``
    Every name :func:`build` is expected to carry.

``build(hits, truth=None, metrics=None) -> dict``
    ``truth`` maps ``fid`` to ``0``/``1``; ``metrics`` is the pipeline
    counter mapping.  The confusion-matrix fields always reconcile with the
    delivered decisions, and the rate fields are derived from them.

``render(summary) -> str``
    One line per field, stable given the same mapping.
"""

from __future__ import annotations

import hashlib

FIELDS = (
    "rows_seen", "accepted", "rejected",
    "queries_seen", "queries_answered", "queries_rejected",
    "flagged", "true_positives", "false_positives", "false_negatives",
    "true_negatives", "recall", "precision", "f1",
    "ingest_ops", "index_ops", "query_ops",
    "cache_hits", "cache_misses", "index_probes",
    "entries", "digest",
)


def build(hits, truth=None, metrics=None):
    """Build the operational summary for ``hits``."""
    metrics = metrics or {}
    truth = truth or {}
    digest = hashlib.sha256(
        "|".join("%s:%d" % (hit["fid"], 1 if hit.get("flag") else 0)
                 for hit in hits).encode("utf-8")
    ).hexdigest()

    flagged = 0
    tp = fp = fn = tn = 0
    for hit in hits:
        flag = bool(hit.get("flag"))
        wanted = bool(truth.get(hit["fid"], 0))
        if flag:
            flagged += 1
        if flag and wanted:
            tp += 1
        elif flag:
            fp += 1
        elif wanted:
            fn += 1
        else:
            tn += 1

    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)

    values = {
        "rows_seen": int(metrics.get("rows_seen", 0)),
        "accepted": int(metrics.get("accepted", 0)),
        "rejected": int(metrics.get("rejected", 0)),
        "queries_seen": int(metrics.get("queries_seen", 0)),
        "queries_answered": int(metrics.get("queries_answered", 0)),
        "queries_rejected": int(metrics.get("queries_rejected", 0)),
        "flagged": flagged,
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "ingest_ops": int(metrics.get("ingest_ops", 0)),
        "index_ops": int(metrics.get("index_ops", 0)),
        "query_ops": int(metrics.get("query_ops", 0)),
        "cache_hits": int(metrics.get("cache_hits", 0)),
        "cache_misses": int(metrics.get("cache_misses", 0)),
        "index_probes": int(metrics.get("index_probes", 0)),
        "entries": int(metrics.get("entries", 0)),
        "digest": digest,
    }
    summary = {name: values[name] for name in FIELDS}
    # Operational convenience field, not part of the published 22-field schema.
    if "bytes" in metrics:
        summary["bytes"] = int(metrics["bytes"])
    return summary


def render(summary):
    """Render a summary as text."""
    return "\n".join("%s=%s" % (name, summary.get(name)) for name in sorted(summary))

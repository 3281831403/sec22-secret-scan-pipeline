"""Print every goal of the secret-scan pipeline next to its budget.

The numbers come from the pipeline counters and from the snapshot itself, so
they are readable even while the summary is still missing fields.

Usage:
    python tools/bench.py
    python tools/bench.py --scale small
    python tools/bench.py --scale large
"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from corpus import make_corpus, malformed_rows, quality, truth_of  # noqa: E402

import secpipe  # noqa: E402

BYTES_MAX = 2132
CACHE_CAPACITY = 64
INDEX_KEYS = 54

PROFILES = {
    "small": {"rows": 600, "queries": 300, "f1": 0.76,
              "query_ops": 1746, "ingest_ops": 5670, "bytes": 2109},
    "large": {"rows": 1200, "queries": 600, "f1": 0.79,
              "query_ops": 3321, "ingest_ops": 11340, "bytes": 2132},
}


def consistency_gaps(pipe):
    gaps = 0
    for family, value, n, f in pipe.cache.entries():
        stat = pipe.index.examine(family, value)
        if (n, f) != (stat["n"], stat["f"]):
            gaps += 1
    return gaps


def run(scale):
    profile = PROFILES[scale]
    rows = profile["rows"]
    queries = profile["queries"]
    train, test = make_corpus(8601, rows, queries)
    truth = truth_of(test)
    out = secpipe.run(train, test, truth)
    recall, precision, f1 = quality(out["decisions"], truth)

    pipe = secpipe.Pipeline()
    pipe.ingest(train)
    pipe.query(test)
    counters = pipe.metrics()
    query_ops = int(counters.get("query_ops", 0))
    ingest_ops = int(counters.get("ingest_ops", 0))
    size = len(pipe.snapshot())
    cached = len(pipe.cache.entries())
    gaps = consistency_gaps(pipe)
    entries = pipe.index.entries()
    missing = [name for name in secpipe.report.FIELDS if name not in out["report"]]

    bad = malformed_rows(60)
    entries_before = pipe.index.entries()
    refused = pipe.ingest(bad)["rejected"]
    growth = pipe.index.entries() - entries_before

    shuffled = secpipe.run(list(reversed(train)), test, truth)
    stable = out["snapshot"] == shuffled["snapshot"]

    print("scale=%s rows=%d queries=%d" % (scale, rows, queries))
    print("  f1                current %.4f   floor %.2f   ok=%s" % (f1, profile["f1"], f1 >= profile["f1"]))
    print("  query_ops         current %-8d ceil %-6d ok=%s" % (query_ops, profile["query_ops"], query_ops <= profile["query_ops"]))
    print("  ingest_ops        current %-8d ceil %-6d ok=%s" % (ingest_ops, profile["ingest_ops"], ingest_ops <= profile["ingest_ops"]))
    print("  snapshot_bytes    current %-8d ceil %-6d ok=%s" % (size, profile["bytes"], size <= profile["bytes"]))
    print("  index_entries     current %-8d expect %-6d ok=%s" % (entries, INDEX_KEYS, entries == INDEX_KEYS))
    print("  cache_gaps        current %-8d ceil 0      ok=%s" % (gaps, gaps == 0 and cached > 0))
    print("  cached_entries    current %-8d ceil %-6d ok=%s" % (cached, CACHE_CAPACITY, 0 < cached <= CACHE_CAPACITY))
    print("  refused_rows      current %-8d need %-6d ok=%s" % (refused, len(bad), refused == len(bad)))
    print("  entries_growth    current %-8d need 0      ok=%s" % (growth, growth == 0))
    print("  order_stable      current %-8s need yes    ok=%s" % (stable, stable))
    print("  report_fields     current %-8d expect %-6d ok=%s" % (
        len(secpipe.report.FIELDS) - len(missing), len(secpipe.report.FIELDS), not missing))
    print("  recall            current %.4f" % recall)
    print("  precision         current %.4f" % precision)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scale", choices=sorted(PROFILES), default=None)
    args = parser.parse_args()
    for scale in ([args.scale] if args.scale else sorted(PROFILES)):
        run(scale)
        print()


if __name__ == "__main__":
    main()

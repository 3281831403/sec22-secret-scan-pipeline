"""Public acceptance checks for sec22-secret-scan-pipeline.

Every check builds a deterministic stream from a seed, runs the pipeline over
it and compares the delivered answers with the labels and with the published
budgets.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from corpus import make_corpus, malformed_rows, quality, truth_of  # noqa: E402

import secpipe  # noqa: E402

F1_MIN = 0.83
BYTES_MAX = 2109
CACHE_CAPACITY = 64


def test_end_to_end_shape():
    train, test = make_corpus(9001, 240, 120)
    out = secpipe.run(train, test, truth_of(test))
    assert len(out["decisions"]) == len(test), "one decision per query row"
    for hit in out["decisions"]:
        assert {"fid", "flag", "score", "keys"} <= set(hit), "each decision carries its keys"
        assert isinstance(hit["keys"], list) and len(hit["keys"]) == 5
    summary = out["report"]
    for field in secpipe.report.FIELDS:
        assert field in summary, "summary is missing %s" % field
    assert summary["queries_answered"] == len(test)
    assert 0 < summary["flagged"] < len(test), "the flag column must not be empty or full"
    assert summary["bytes"] == len(out["snapshot"])


def test_quality_and_size_at_small_scale():
    train, test = make_corpus(9002, 600, 300)
    out = secpipe.run(train, test, truth_of(test))
    recall, precision, f1 = quality(out["decisions"], truth_of(test))
    assert f1 >= F1_MIN, "f1 %.4f below %.2f (recall %.3f, precision %.3f)" % (f1, F1_MIN, recall, precision)
    assert out["report"]["bytes"] <= BYTES_MAX, "model snapshot %d bytes above %d" % (
        out["report"]["bytes"], BYTES_MAX)


def test_cached_counters_agree_with_the_index():
    pipe = secpipe.Pipeline()
    train, test = make_corpus(9003, 600, 200, focus=4)
    pipe.ingest(train)
    pipe.query(test)
    assert pipe.cache.entries(), "the query pass cached nothing"
    assert len(pipe.cache.entries()) <= CACHE_CAPACITY
    more, _ = make_corpus(9004, 200, 0)
    pipe.ingest(more)
    pipe.query(test)
    cached = pipe.cache.entries()
    assert cached, "the query pass cached nothing"
    assert len(cached) <= CACHE_CAPACITY
    for family, value, n, f in cached:
        stat = pipe.index.examine(family, value)
        assert (n, f) == (stat["n"], stat["f"]), "cached counters for %s=%s disagree with the index" % (family, value)


def test_malformed_rows_leave_no_state():
    pipe = secpipe.Pipeline()
    bad = malformed_rows(120)
    result = pipe.ingest(bad)
    assert result["rejected"] == len(bad), "every malformed row must be refused"
    assert result["accepted"] == 0
    assert pipe.index.entries() == 0, "refused rows must not enter the model"
    train, _ = make_corpus(9005, 60, 0)
    result = pipe.ingest(train)
    assert result["accepted"] == len(train)
    assert pipe.index.entries() > 0
    assert pipe.metrics().get("rejected", 0) == len(bad)


def test_row_order_does_not_change_the_model():
    train, test = make_corpus(9006, 300, 100)
    truth = truth_of(test)
    first = secpipe.run(train, test, truth)
    second = secpipe.run(list(reversed(train)), test, truth)
    assert first["snapshot"] == second["snapshot"], "the stored model depends on row order"
    assert ({hit["fid"]: hit["flag"] for hit in first["decisions"]}
            == {hit["fid"]: hit["flag"] for hit in second["decisions"]})

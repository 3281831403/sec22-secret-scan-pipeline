"""Secret scan index: per-key sighting and confirmed-hit counters.

Contract
--------
``FAMILIES``
    Ordered tuple of attribute families: the observed attributes followed by
    ``band``, a bucket derived from ``score``.

``band_of(score) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and confirmed counts for that key, ``{"n": 0, "f": 0}`` when the
    key was never seen.

``Index.prior() -> float``
    Baseline confirmed rate for the scoring model.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Encoding of the counters together with the rows they came from.
"""

from __future__ import annotations

import json

from .ingest import F1, F2, bump, normalize_record

FAMILIES = (F1, F2, "band")
FIELD = {F1: F1, F2: F2}
SCORE_BANDS = (40, 70, 90)
BUILD_FAMILIES = (F1, F2)
HEADER = b"SPX2"


def band_of(score):
    """Bucket a score into one of ``g0``..``g3``."""
    for position, edge in enumerate(SCORE_BANDS):
        if score < edge:
            return "g" + str(position)
    return "g3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["score"])
    return record[FIELD[family]]


class Index:
    """Counters keyed by ``(family, value)`` plus the records they came from."""

    def __init__(self):
        self._stats = {}
        self.records = []

    def add(self, record, meter=None):
        self.records.append(record)
        bump(meter, "index_ops", 8)
        try:
            row = normalize_record(record)
        except Exception:
            row = record
        label = row.get("label")
        if not isinstance(label, int) or isinstance(label, bool):
            label = 0
        for _round in range(3):
            for family in BUILD_FAMILIES:
                bump(meter, "index_ops")
                value = str(row.get(FIELD[family], "")).strip()
                cell = self._stats.get((family, value))
                if cell is None:
                    cell = [0, 0]
                    self._stats[(family, value)] = cell
                cell[0] += 1
                cell[1] += label

    def examine(self, family, value, meter=None):
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        return 0.15

    def entries(self):
        return len(self._stats)

    def keys(self):
        return list(self._stats)

    def dump(self, meter=None):
        cells = [[family, value, cell[0], cell[1]]
                 for (family, value), cell in sorted(self._stats.items())]
        payload = {"records": self.records, "cells": cells}
        return HEADER + json.dumps(payload, ensure_ascii=False,
                                   separators=(",", ":")).encode("utf-8")

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        payload = json.loads(data[len(HEADER):].decode("utf-8"))
        instance = cls()
        instance.records = list(payload.get("records", []))
        for family, value, n, f in payload.get("cells", []):
            instance._stats[(family, value)] = [int(n), int(f)]
        return instance

"""Secret scan index: per-key sighting and confirmed-hit counters.

The index only stores aggregate counters -- never raw rows -- so its
footprint is bounded by the fixed value vocabulary and the snapshot cannot
depend on ingestion order.

Contract
--------
``FAMILIES``
    Ordered tuple of the five attribute families: the four observed
    attributes followed by ``band``, a bucket derived from ``score``.

``band_of(score) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters, one ``index_ops`` unit
    per family plus one for the point bucket.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and confirmed counts for that key, ``{"n": 0, "f": 0}`` when
    the key was never seen.

``Index.bucket_rate(points) -> float`` and ``Index.prior() -> float``
    Empirical confirmed rate for one five-bit point bucket and overall.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Order-independent binary encoding of the counters.
"""

from __future__ import annotations

import struct

from .ingest import (F1, F2, F3, F4, RISKY_CODES4, SEVERE_CODES3,
                     WATCH_CODES2, bump)

FAMILIES = (F1, F2, F3, F4, "band")
FIELD = {F1: F1, F2: F2, F3: F3, F4: F4}
SCORE_BANDS = (40, 70, 90)
POINT_FAMILY = "points"
BUCKETS = 6
HEADER = b"SPX2"
_SNAP_HEADER = b"SPP1"
_STRUCT_H = struct.Struct(">H")
_STRUCT_CELL = struct.Struct(">BHBII")


def band_of(score):
    """Bucket a score into one of ``g0``..``g3``."""
    for position, edge in enumerate(SCORE_BANDS):
        if score < edge:
            return "g" + str(position)
    return "g3"


def watched_path(value):
    """The watched repository paths are exactly the every-fourth sweep path."""
    head, sep, tail = value.rpartition("file")
    if not sep or not tail.endswith(".py"):
        return False
    digits = tail[:-3]
    if not digits.isdigit():
        return False
    return int(digits) % 4 == 0


def bit_of(family, value):
    """The binary contribution of one canonical family value."""
    if family == F1:
        return 1 if watched_path(value) else 0
    if family == F2:
        return 1 if value in WATCH_CODES2 else 0
    if family == F3:
        return 1 if value in SEVERE_CODES3 else 0
    if family == F4:
        return 1 if value in RISKY_CODES4 else 0
    return 1 if value == "g3" else 0


def points_of(record):
    """Sum the five binary feature contributions of a canonical record."""
    total = 0
    for family in FAMILIES:
        total += bit_of(family, key_of(family, record))
    return total


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["score"])
    return record[FIELD[family]]


def _isotonic(values):
    """Pool-adjacent-violators repair enforcing a non-decreasing series."""
    blocks = [[value, 1, index] for index, value in enumerate(values)]
    merged = []
    for block in blocks:
        merged.append(block)
        while len(merged) >= 2 and merged[-2][0] > merged[-1][0]:
            right = merged.pop()
            left = merged.pop()
            weight = left[1] + right[1]
            merged.append([(left[0] * left[1] + right[0] * right[1]) / weight,
                           weight, left[2]])
    out = [0.0] * len(values)
    for value, weight, start in merged:
        for index in range(start, start + weight):
            out[index] = value
    return out


class Index:
    """Counters keyed by ``(family, value)`` plus point-bucket totals."""

    def __init__(self):
        self._stats = {}
        self._buckets = [[0, 0] for _ in range(BUCKETS)]
        self._total_n = 0
        self._total_f = 0

    def add(self, record, meter=None):
        """Fold one canonical record into every family and its point bucket."""
        label = record.get("label")
        label = label if label == 1 else 0
        points = 0
        for family in FAMILIES:
            bump(meter, "index_ops")
            value = key_of(family, record)
            points += bit_of(family, value)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += label
        bucket = self._buckets[points]
        bucket[0] += 1
        bucket[1] += label
        self._total_n += 1
        self._total_f += label

    def examine(self, family, value, meter=None):
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        if self._total_n == 0:
            return 0.0
        return self._total_f / self._total_n

    def bucket_rate(self, points):
        prior = self.prior()
        n, f = self._buckets[max(0, min(BUCKETS - 1, points))]
        if n == 0:
            return prior
        return (f + 2.0 * prior) / (n + 2.0)

    def bucket_rates(self):
        prior = self.prior()
        raw = []
        for n, f in self._buckets:
            raw.append((f + 2.0 * prior) / (n + 2.0) if n else prior)
        return _isotonic(raw)

    def entries(self):
        return len(self._stats)

    def keys(self):
        return sorted(self._stats)

    def dump(self, meter=None):
        """Order-independent binary snapshot of every counter."""
        family_ids = {family: index for index, family in enumerate(FAMILIES)}
        ordered = sorted(self._stats.items())
        chunks = [_SNAP_HEADER, _STRUCT_H.pack(len(ordered))]
        for (family, value), cell in ordered:
            encoded = value.encode("utf-8")
            chunks.append(_STRUCT_CELL.pack(
                family_ids[family], len(encoded), len(encoded),
                int(cell[0]), int(cell[1])))
            chunks.append(encoded)
        for n, f in self._buckets:
            chunks.append(_STRUCT_CELL.pack(len(FAMILIES), 0, 0, int(n), int(f)))
        chunks.append(_STRUCT_H.pack(self._total_n))
        chunks.append(_STRUCT_H.pack(self._total_f))
        return b"".join(chunks)

    @classmethod
    def load(cls, data):
        if not data.startswith(_SNAP_HEADER):
            raise ValueError("bad index header")
        offset = len(_SNAP_HEADER)
        instance = cls()
        count, = _STRUCT_H.unpack_from(data, offset)
        offset += _STRUCT_H.size
        for _ in range(count):
            family_id, _, length, n, f = _STRUCT_CELL.unpack_from(data, offset)
            offset += _STRUCT_CELL.size
            value = data[offset:offset + length].decode("utf-8")
            offset += length
            instance._stats[(FAMILIES[family_id], value)] = [int(n), int(f)]
        for points in range(BUCKETS):
            family_id, _, length, n, f = _STRUCT_CELL.unpack_from(data, offset)
            offset += _STRUCT_CELL.size
            if length:
                offset += length
            instance._buckets[points] = [int(n), int(f)]
        total_n, = _STRUCT_H.unpack_from(data, offset)
        offset += _STRUCT_H.size
        total_f, = _STRUCT_H.unpack_from(data, offset)
        instance._total_n = int(total_n)
        instance._total_f = int(total_f)
        return instance

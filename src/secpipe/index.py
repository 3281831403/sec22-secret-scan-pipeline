"""Secret scan index: per-key sighting and confirmed-hit counters.

The index keeps one ``(n, f)`` cell per ``(family, value)`` pair over five
attribute families: the four observed text attributes (``path``, ``rule``,
``tier``, ``kind``) and ``band``, the score bucket derived from ``score``.

Contract
--------
``FAMILIES``
    Ordered tuple of attribute families.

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
    Compact, order-independent encoding of the counters.
"""

from __future__ import annotations

import struct

from .ingest import F1, F2, F3, F4, bump

FAMILIES = (F1, F2, F3, F4, "band")
FIELD = {F1: F1, F2: F2, F3: F3, F4: F4}
FAMILY_INDEX = {name: position for position, name in enumerate(FAMILIES)}
SCORE_BANDS = (40, 70, 90)
HEADER = b"SPX2"
# Format version inside the payload, distinct from the cache revision.
VERSION = 2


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


def _encode_varint(number):
    """Unsigned LEB128."""
    out = bytearray()
    while number >= 0x80:
        out.append((number & 0x7F) | 0x80)
        number >>= 7
    out.append(number)
    return bytes(out)


def _decode_varint(data, offset):
    number = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        number |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return number, offset
        shift += 7


class Index:
    """Counters keyed by ``(family, value)`` plus the records they came from."""

    def __init__(self):
        # family -> value -> [n, f]
        self._stats = {family: {} for family in FAMILIES}
        self.records = []
        self._total = 0
        self._flagged = 0
        # Bumped on every structural change; caches use it to retire stale
        # entries once the index grows.
        self.revision = 0

    def add(self, record, meter=None):
        self.records.append(record)
        label = 1 if record.get("label") == 1 else 0
        self._total += 1
        self._flagged += label
        self.revision += 1
        for family in FAMILIES:
            value = key_of(family, record)
            table = self._stats[family]
            cell = table.get(value)
            if cell is None:
                table[value] = [1, label]
            else:
                cell[0] += 1
                cell[1] += label
            bump(meter, "index_ops")

    def examine(self, family, value, meter=None):
        # A read through to the counters is the expensive path: one and a
        # half query operations on top of the index probe.
        bump(meter, "query_ops", 1.5)
        bump(meter, "index_probes")
        cell = self._stats.get(family, {}).get(value)
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        if not self._total:
            return 0.0
        return self._flagged / self._total

    def entries(self):
        return sum(len(table) for table in self._stats.values())

    def keys(self):
        return [(family, value)
                for family in FAMILIES
                for value in sorted(self._stats[family])]

    def cells(self):
        """All counters as sorted ``(family, value, n, f)`` tuples."""
        return [(family, value, cell[0], cell[1])
                for family in FAMILIES
                for value, cell in sorted(self._stats[family].items())]

    def dump(self, meter=None):
        """Compact binary snapshot, byte-identical for the same counters."""
        body = bytearray()
        body += struct.pack("<BHI", VERSION, self._total, self._flagged)
        for family in FAMILIES:
            table = self._stats[family]
            body += _encode_varint(len(table))
            for value in sorted(table):
                n, f = table[value]
                raw = value.encode("utf-8")
                body += _encode_varint(len(raw))
                body += raw
                body += _encode_varint(n)
                body += _encode_varint(f)
        return HEADER + bytes(body)

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        offset = len(HEADER)
        version, total, flagged = struct.unpack_from("<BHI", data, offset)
        if version != VERSION:
            raise ValueError("bad index version")
        offset += struct.calcsize("<BHI")
        instance = cls()
        for family in FAMILIES:
            count, offset = _decode_varint(data, offset)
            for _ in range(count):
                length, offset = _decode_varint(data, offset)
                value = data[offset:offset + length].decode("utf-8")
                offset += length
                n, offset = _decode_varint(data, offset)
                f, offset = _decode_varint(data, offset)
                instance._stats[family][value] = [n, f]
        instance._total = total
        instance._flagged = flagged
        return instance

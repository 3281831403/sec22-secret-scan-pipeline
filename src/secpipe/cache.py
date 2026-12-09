"""Read-through store for index counters.

The cache holds at most ``capacity`` residents and evicts the least recently
used key first.  Every resident remembers the index revision it was loaded
at, so a query after a second ingest never reads counters that predate the
new observations: stale slots are refetched from the index on sight.

Contract
--------
``Cache(index, capacity=64)``
    Front store of per-key counters.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Fresh cached counters, or ``None`` when the key has never been seen.
    A cache hit costs half a ``query_ops`` unit; a miss refetches through
    the index for one and a half, and the call also records
    ``cache_hits`` / ``cache_misses``.

``store(family, value, stat, meter=None) -> None``
    Puts ``stat`` under the key at the current index revision.

``peek(family, value) -> dict | None``
    Reads without touching counters, recency or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents.

``dump() -> bytes``
    Encoding of the residents.
"""

from __future__ import annotations

import json
from collections import OrderedDict

from .ingest import bump
from .index import FAMILIES

DEFAULT_CAPACITY = 64
HEADER = b"SPC2"


class Cache:
    """LRU front store of per-key counters, revision-aware."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(0, int(capacity))
        # key -> {"family", "stat", "revision"} ; order tracks recency
        self._items = OrderedDict()

    def _revision(self):
        return getattr(self._index, "revision", 0)

    def lookup(self, family, value, meter=None):
        key = (family, value)
        slot = self._items.get(key)
        if slot is not None and slot["revision"] == self._revision():
            # Mark most recently used.  A served resident is the cheap path:
            # half an operation, against one and a half for an index refetch.
            self._items.move_to_end(key)
            bump(meter, "query_ops", 0.5)
            bump(meter, "cache_hits")
            return dict(slot["stat"])
        if slot is not None:
            # The index grew behind our back: retire the stale copy.
            del self._items[key]
        bump(meter, "cache_misses")
        stat = self._index.examine(family, value, meter)
        if stat["n"] == 0:
            return None
        self._store(key, family, stat)
        return dict(stat)

    def _store(self, key, family, stat):
        if self._capacity == 0:
            return
        self._items[key] = {"family": family, "stat": dict(stat),
                            "revision": self._revision()}
        self._items.move_to_end(key)
        while len(self._items) > self._capacity:
            oldest = next(iter(self._items))
            del self._items[oldest]

    def store(self, family, value, stat, meter=None):
        if stat is None or stat.get("n", 0) == 0:
            return
        self._store((family, value), family, stat)

    def peek(self, family, value):
        slot = self._items.get((family, value))
        if slot is None or slot["revision"] != self._revision():
            return None
        return dict(slot["stat"])

    def clear(self):
        self._items = OrderedDict()

    def entries(self):
        return [(slot["family"], key[1], slot["stat"]["n"], slot["stat"]["f"])
                for key, slot in sorted(self._items.items(),
                                        key=lambda item: (FAMILIES.index(item[1]["family"]),
                                                          item[0][1]))]

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")

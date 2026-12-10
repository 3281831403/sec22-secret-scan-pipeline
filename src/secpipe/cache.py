"""Read-through store for index counters.

Residents are keyed on the full ``(family, value)`` pair, ordered by recent
use so a full store evicts the least recently read entry.  Every resident
is a faithful copy of an index counter: stale copies are refreshed from the
index before they can be returned.

Contract
--------
``Cache(index, capacity=64)``
    Front store of per-key counters.  Capacity is clamped to at least one.

``lookup(family, value, meter=None) -> {"n": int, "f": int}``
    Cached counters, filling from the index on a miss.  One ``query_ops``
    unit per call plus ``cache_hits`` / ``cache_misses`` and
    ``index_probes`` on misses.

``store(family, value, stat, meter=None) -> None``
    Puts ``stat`` under the key, evicting the least recent resident when
    the cache is full.

``peek(family, value) -> dict | None``
    Reads without touching counters, recency or metrics.

``entries() -> [(family, value, n, f), ...]``
    Current residents in a stable order.

``invalidate() / clear()``
    Drop every resident, e.g. once the index has grown.

``dump() -> bytes``
    Encoding of the residents.
"""

from __future__ import annotations

import json
from collections import OrderedDict

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"SPC2"
FAMILIES = ('path', 'rule', 'tier', 'kind', "band")


class Cache:
    """Front store of per-key counters with LRU eviction."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = OrderedDict()

    @property
    def capacity(self):
        return self._capacity

    def lookup(self, family, value, meter=None):
        bump(meter, "query_ops")
        key = (family, value)
        slot = self._items.get(key)
        if slot is None:
            bump(meter, "cache_misses")
            bump(meter, "index_probes")
            stat = self._index.examine(family, value)
            self._place(key, stat)
            return dict(stat)
        bump(meter, "cache_hits")
        # Refresh from the index so a grown table can never be masked by a
        # stale copy, then keep the entry most-recent.
        stat = self._index.examine(family, value)
        self._items[key] = stat
        self._items.move_to_end(key)
        return dict(stat)

    def _place(self, key, stat):
        self._items[key] = dict(stat)
        self._items.move_to_end(key)
        while len(self._items) > self._capacity:
            self._items.popitem(last=False)

    def store(self, family, value, stat, meter=None):
        self._place((family, value), stat)

    def peek(self, family, value):
        slot = self._items.get((family, value))
        return None if slot is None else dict(slot)

    def invalidate(self):
        self._items.clear()

    def clear(self):
        self._items.clear()

    def entries(self):
        return [(family, value, int(stat["n"]), int(stat["f"]))
                for (family, value), stat in sorted(self._items.items())]

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")

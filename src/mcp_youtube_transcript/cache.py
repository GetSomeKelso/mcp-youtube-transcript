#  cache.py
#
#  Copyright (c) 2026 GetSomeKelso
#
#  This software is released under the MIT License.
#
#  http://opensource.org/licenses/mit-license.php
"""Bounded TTL + byte-budget + entry-count LRU cache (spec: tasks/todo.md P3)."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Hashable
from typing import Final, Generic, NamedTuple, TypeVar

K = TypeVar("K", bound=Hashable)
V = TypeVar("V")

DEFAULT_TTL: Final = 600.0  # seconds
DEFAULT_MAX_BYTES: Final = 8 * 1024 * 1024
DEFAULT_MAX_ENTRIES: Final = 64
MAX_TTL: Final = 86_400.0
MAX_CACHE_BYTES: Final = 256 * 1024 * 1024


class CacheStats(NamedTuple):
    entries: int
    bytes: int


class TTLBytesCache(Generic[K, V]):
    """Thread-safe LRU cache bounded by age, total estimated bytes and entry count.

    `sizeof` returns an *estimate* of a value's memory cost. A value larger than `max_bytes`, or any value while
    `ttl <= 0`, is not stored (the caller still keeps its own reference). Expired entries are dropped lazily on
    `get` and while `put` makes room. `None` is the miss sentinel, so values must not be `None`.
    """

    def __init__(
        self,
        *,
        sizeof: Callable[[V], int],
        ttl: float = DEFAULT_TTL,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sizeof = sizeof
        self._ttl = ttl
        self._max_bytes = max_bytes
        self._max_entries = max_entries
        self._clock = clock
        self._data: OrderedDict[K, tuple[V, int, float]] = OrderedDict()  # key -> (value, size, expires_at)
        self._bytes = 0
        self._lock = threading.Lock()

    def _drop(self, key: K) -> None:
        _, size, _ = self._data.pop(key)
        self._bytes -= size

    def get(self, key: K) -> V | None:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            if self._clock() >= entry[2]:
                self._drop(key)
                return None
            self._data.move_to_end(key)
            return entry[0]

    def put(self, key: K, value: V) -> None:
        size = self._sizeof(value)
        with self._lock:
            if key in self._data:
                self._drop(key)
            if self._ttl <= 0 or size > self._max_bytes:
                return
            now = self._clock()
            for stale in [k for k, (_, _, exp) in self._data.items() if now >= exp]:
                self._drop(stale)
            self._data[key] = (value, size, now + self._ttl)
            self._bytes += size
            while self._bytes > self._max_bytes or len(self._data) > self._max_entries:
                self._drop(next(iter(self._data)))

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._bytes = 0

    @property
    def stats(self) -> CacheStats:
        with self._lock:
            return CacheStats(len(self._data), self._bytes)

"""Thread-safe bounded LRU cache for enrichment provider responses."""

from __future__ import annotations

from collections import OrderedDict
import threading
from typing import Any, Generic, TypeVar, overload

K = TypeVar("K")
V = TypeVar("V")
T = TypeVar("T")


class BoundedLRUCache(OrderedDict[K, V], Generic[K, V]):
    """Drop-in ``dict`` replacement that caps memory via LRU eviction."""

    def __init__(self, maxsize: int = 512) -> None:
        super().__init__()
        self._maxsize = max(1, maxsize)
        self._lock = threading.Lock()

    @overload
    def get(self, key: K, default: None = None) -> V | None: ...

    @overload
    def get(self, key: K, default: T) -> V | T: ...

    def get(self, key: K, default: Any = None) -> Any:
        with self._lock:
            if key not in self:
                return default
            self.move_to_end(key)
            return super().__getitem__(key)

    def __setitem__(self, key: K, value: V) -> None:
        with self._lock:
            super().__setitem__(key, value)
            self.move_to_end(key)
            while len(self) > self._maxsize:
                self.popitem(last=False)

    def pop(self, key: K, default: Any = None) -> Any:
        with self._lock:
            return super().pop(key, default)

    def clear(self) -> None:
        with self._lock:
            super().clear()

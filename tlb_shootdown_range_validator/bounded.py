from __future__ import annotations

from collections import deque
from typing import Any, Generic, Iterator, TypeVar

from .errors import CapacityExceeded


K = TypeVar("K")
V = TypeVar("V")
T = TypeVar("T")


def estimate_object_bytes(value: Any, *, default: int = 64) -> int:
    """Return a conservative accounting estimate for a model record.

    ``sys.getsizeof`` undercounts nested sets and strings in some cases, so
    callers pass an explicit record cost when they own the shape.  This helper
    remains useful for payloads and defensive accounting.
    """
    if value is None:
        return 0
    if isinstance(value, str):
        return len(value.encode("utf-8")) + 49
    if isinstance(value, (bytes, bytearray)):
        return len(value) + 33
    if isinstance(value, int):
        return 28
    if isinstance(value, float):
        return 24
    if isinstance(value, (list, tuple, set, frozenset)):
        return sum(estimate_object_bytes(item, default=default) for item in value) + 56
    if isinstance(value, dict):
        return (
            sum(estimate_object_bytes(key, default=default) for key in value)
            + sum(estimate_object_bytes(item, default=default) for item in value.values())
            + 64
        )
    return default


class MemoryAccountant:
    """Track both logical entries and conservative owned bytes."""

    def __init__(self, max_bytes: int) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.max_bytes = max_bytes
        self.used_bytes = 0

    def charge(self, size_bytes: int) -> None:
        if size_bytes < 0:
            raise ValueError("size_bytes cannot be negative")
        if self.used_bytes + size_bytes > self.max_bytes:
            raise CapacityExceeded(
                f"memory budget exceeded: used={self.used_bytes} add={size_bytes} "
                f"max={self.max_bytes}"
            )
        self.used_bytes += size_bytes

    def refund(self, size_bytes: int) -> None:
        if size_bytes < 0:
            raise ValueError("size_bytes cannot be negative")
        self.used_bytes = max(0, self.used_bytes - size_bytes)


class BoundedMap(Generic[K, V]):
    """Hard-capacity map that never silently evicts live protocol state."""

    def __init__(self, capacity: int, accountant: MemoryAccountant | None = None,
                 record_bytes: int = 96) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self.record_bytes = record_bytes
        self.accountant = accountant
        self._data: dict[Any, Any] = {}

    def __len__(self) -> int:
        return len(self._data)

    def __contains__(self, key: Any) -> bool:
        return key in self._data

    def __iter__(self) -> Iterator[Any]:
        return iter(self._data)

    def __getitem__(self, key: Any) -> Any:
        return self._data[key]

    def __setitem__(self, key: Any, value: Any) -> None:
        if key in self._data:
            self._data[key] = value
            return
        if len(self._data) >= self.capacity:
            raise CapacityExceeded(f"bounded map is full: capacity={self.capacity}")
        if self.accountant is not None:
            self.accountant.charge(self.record_bytes)
        self._data[key] = value

    def __delitem__(self, key: Any) -> None:
        if key not in self._data:
            raise KeyError(key)
        del self._data[key]
        if self.accountant is not None:
            self.accountant.refund(self.record_bytes)

    def get(self, key: Any, default: Any = None) -> Any:
        return self._data.get(key, default)

    def keys(self) -> Any:
        return self._data.keys()

    def values(self) -> Any:
        return self._data.values()

    def items(self) -> Any:
        return self._data.items()

    def snapshot(self) -> dict[Any, Any]:
        return dict(self._data)

    def clear(self) -> None:
        count = len(self._data)
        self._data.clear()
        if self.accountant is not None:
            self.accountant.refund(count * self.record_bytes)


class BoundedRing(Generic[T]):
    """Lossy diagnostic ring with a strict entry and byte budget."""

    def __init__(self, capacity: int, accountant: MemoryAccountant | None = None,
                 record_bytes: int = 128) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self.record_bytes = record_bytes
        self.accountant = accountant
        self._items: deque[Any] = deque(maxlen=capacity)
        self.total_added = 0
        self.evicted = 0

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._items)

    def append(self, item: Any) -> None:
        if self.accountant is not None and len(self._items) >= self.capacity:
            self.accountant.refund(self.record_bytes)
        self._items.append(item)
        self.total_added += 1
        if len(self._items) == self.capacity and self.total_added > self.capacity:
            self.evicted += 1
        if self.accountant is not None:
            self.accountant.charge(self.record_bytes)

    def snapshot(self) -> list[Any]:
        return list(self._items)


class BoundedQueue(Generic[T]):
    """FIFO queue with a hard entry cap."""

    def __init__(self, capacity: int, accountant: MemoryAccountant | None = None,
                 record_bytes: int = 96) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self.capacity = capacity
        self.record_bytes = record_bytes
        self.accountant = accountant
        self._items: deque[Any] = deque()

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._items)

    def append(self, item: Any) -> None:
        if len(self._items) >= self.capacity:
            raise CapacityExceeded(f"bounded queue is full: capacity={self.capacity}")
        if self.accountant is not None:
            self.accountant.charge(self.record_bytes)
        self._items.append(item)

    def popleft(self) -> Any:
        item = self._items.popleft()
        if self.accountant is not None:
            self.accountant.refund(self.record_bytes)
        return item

    def snapshot(self) -> list[Any]:
        return list(self._items)

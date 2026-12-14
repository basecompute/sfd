"""The detector's state for one call: a snapshot of its declared key prefixes, plus writes."""

from __future__ import annotations

import json
from typing import Any, Iterable, Iterator, Sequence

from .types import canonical_json

MAX_KEY_BYTES = 1024


class ScopeError(ValueError):
    """A key outside the prefixes declared in `describe()`."""


class State:
    def __init__(self, entries: Iterable[tuple[str, bytes]], prefixes: Sequence[str], max_value_bytes: int = 64 * 1024):
        self._data: dict[str, bytes] = dict(entries)
        self._base: dict[str, bytes] = dict(self._data)
        self._prefixes = tuple(prefixes)
        self._max_value = max_value_bytes


    def get(self, key: str) -> bytes | None:
        self._check(key)
        return self._data.get(key)

    def __contains__(self, key: str) -> bool:
        return key in self._data

    def scan(self, prefix: str = "") -> Iterator[tuple[str, bytes]]:
        """Entries whose key starts with `prefix`, in ascending byte order of the key (a snapshot: writes during the iteration are not seen)."""
        items = sorted(
            ((k, v) for k, v in self._data.items() if k.startswith(prefix)), key=lambda kv: kv[0].encode("utf-8")
        )
        return iter(items)

    def keys(self, prefix: str = "") -> list[str]:
        return [k for k, _ in self.scan(prefix)]

    def get_json(self, key: str, default: Any = None) -> Any:
        raw = self.get(key)
        return default if raw is None else json.loads(raw)


    def put(self, key: str, value: bytes) -> None:
        self._check(key)
        if not isinstance(value, (bytes, bytearray)):
            raise TypeError("state values are bytes; use put_json for structured values")
        if len(value) > self._max_value:
            raise ValueError(f"state value of {len(value)} bytes exceeds {self._max_value}")
        self._data[key] = bytes(value)

    def put_json(self, key: str, value: Any) -> None:
        """Stores `value` as canonical JSON (same logical value, same bytes)."""
        self.put(key, canonical_json(value).encode("utf-8"))

    def delete(self, key: str) -> bool:
        self._check(key)
        return self._data.pop(key, None) is not None


    def _check(self, key: str) -> None:
        if not isinstance(key, str) or not key or len(key.encode("utf-8")) > MAX_KEY_BYTES:
            raise ScopeError(f"invalid state key {key!r}")
        if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in key):
            raise ScopeError(f"state key {key!r} contains control characters")
        if not any(key.startswith(p) for p in self._prefixes):
            raise ScopeError(f"state key {key!r} is outside the declared prefixes {list(self._prefixes)}")

    def changes(self) -> list[tuple[str, bytes | None]]:
        """Net changes since the snapshot, in key order: (key, value) or (key, None) = delete."""
        out: list[tuple[str, bytes | None]] = []
        for k in sorted(set(self._data) | set(self._base), key=lambda k: k.encode("utf-8")):
            new, old = self._data.get(k), self._base.get(k)
            if new != old:
                out.append((k, new))
        return out

    def snapshot(self) -> dict[str, bytes]:
        return dict(sorted(self._data.items(), key=lambda kv: kv[0].encode("utf-8")))

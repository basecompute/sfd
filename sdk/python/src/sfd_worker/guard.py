"""Determinism tripwires."""

from __future__ import annotations

import ast
import contextlib
import datetime as _dt
import functools
import os
import random
import sys
import threading
import time
import uuid
from typing import Any, Callable, Iterator

_state = threading.local()
_installed = False

_ALLOWED_CALLERS = ("logging", "sfd_worker", "grpc", "threading", "concurrent", "queue", "importlib", "_bootstrap")


class NondeterminismError(RuntimeError):
    """A detector touched the wall clock, global randomness or I/O inside detect()."""


def _in_detect() -> bool:
    return getattr(_state, "depth", 0) > 0


def _caller_allowed(depth: int = 2) -> bool:
    try:
        name = sys._getframe(depth).f_globals.get("__name__", "")
    except ValueError:
        return True
    return any(name == m or name.startswith(m + ".") for m in _ALLOWED_CALLERS)


def _wrap(name: str, fn: Callable[..., Any], allow_with_args: bool = False) -> Callable[..., Any]:
    @functools.wraps(fn)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        if _in_detect() and not (allow_with_args and args) and not _caller_allowed():
            raise NondeterminismError(
                f"{name}() called inside detect(): use ctx.now_ns / event times for time, and "
                "random.Random(seed) for randomness"
            )
        return fn(*args, **kwargs)

    guarded.__sfd_guarded__ = True  # type: ignore[attr-defined]
    return guarded


class _GuardedDatetime(_dt.datetime):
    @classmethod
    def now(cls, tz: Any = None) -> Any:  # type: ignore[override]
        if _in_detect() and not _caller_allowed():
            raise NondeterminismError("datetime.now() called inside detect(): use ctx.now_ns")
        return super().now(tz)

    @classmethod
    def utcnow(cls) -> Any:  # type: ignore[override]
        if _in_detect() and not _caller_allowed():
            raise NondeterminismError("datetime.utcnow() called inside detect(): use ctx.now_ns")
        return super().utcnow()

    @classmethod
    def today(cls) -> Any:  # type: ignore[override]
        if _in_detect() and not _caller_allowed():
            raise NondeterminismError("datetime.today() called inside detect(): use ctx.now_ns")
        return super().today()


class _GuardedDate(_dt.date):
    @classmethod
    def today(cls) -> Any:  # type: ignore[override]
        if _in_detect() and not _caller_allowed():
            raise NondeterminismError("date.today() called inside detect(): use ctx.now_ns")
        return super().today()


_BLOCKED_AUDIT = ("socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.kill", "os.killpg")


def _audit(event: str, args: tuple[Any, ...]) -> None:
    if not _in_detect():
        return
    if event.startswith(_BLOCKED_AUDIT):
        raise NondeterminismError(f"{event} inside detect(): detectors may not do network or process I/O")
    if event == "open" and len(args) >= 3:
        mode, flags = args[1], args[2]
        writes = isinstance(mode, str) and any(c in mode for c in "wax+")
        if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
            writes = True
        if writes:
            raise NondeterminismError(f"opening {args[0]!r} for writing inside detect()")


def install() -> None:
    """Installs the tripwires (idempotent). Call before importing detector code."""
    global _installed
    if _installed:
        return
    _installed = True
    for name in ("time", "time_ns", "monotonic", "monotonic_ns", "perf_counter", "perf_counter_ns", "process_time", "process_time_ns", "thread_time", "thread_time_ns"):
        setattr(time, name, _wrap(f"time.{name}", getattr(time, name)))
    for name in ("localtime", "gmtime", "ctime", "asctime"):
        setattr(time, name, _wrap(f"time.{name}", getattr(time, name), allow_with_args=True))
    for name in ("random", "uniform", "randint", "randrange", "choice", "choices", "shuffle", "sample", "getrandbits", "randbytes", "gauss", "normalvariate", "expovariate", "betavariate", "triangular", "lognormvariate", "vonmisesvariate", "gammavariate", "paretovariate", "weibullvariate", "binomialvariate", "seed"):
        if hasattr(random, name):
            setattr(random, name, _wrap(f"random.{name}", getattr(random, name)))
    os.urandom = _wrap("os.urandom", os.urandom)  # type: ignore[assignment]
    uuid.uuid1 = _wrap("uuid.uuid1", uuid.uuid1)  # type: ignore[assignment]
    uuid.uuid4 = _wrap("uuid.uuid4", uuid.uuid4)  # type: ignore[assignment]
    _dt.datetime = _GuardedDatetime  # type: ignore[misc]
    _dt.date = _GuardedDate  # type: ignore[misc]
    sys.addaudithook(_audit)


@contextlib.contextmanager
def active() -> Iterator[None]:
    """Marks the current thread as running detector code."""
    _state.depth = getattr(_state, "depth", 0) + 1
    try:
        yield
    finally:
        _state.depth -= 1


_FLAGGED_CALLS = {
    "time.time", "time.time_ns", "time.monotonic", "time.monotonic_ns", "time.perf_counter",
    "datetime.now", "datetime.utcnow", "datetime.today", "date.today", "datetime.datetime.now",
    "datetime.datetime.utcnow", "datetime.date.today", "uuid.uuid1", "uuid.uuid4", "os.urandom",
    "random.random", "random.randint", "random.choice", "random.shuffle", "random.uniform",
    "random.sample", "random.getrandbits", "random.randrange", "random.seed",
}
_FLAGGED_IMPORTS = {"secrets", "socket", "subprocess", "requests", "urllib.request", "http.client", "asyncio"}


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def lint_source(source: str, filename: str = "<detector>") -> list[str]:
    """Findings for clock, randomness, iteration-order and I/O hazards. Empty is clean."""
    out: list[str] = []
    tree = ast.parse(source, filename)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in _FLAGGED_IMPORTS:
                    out.append(f"{filename}:{node.lineno}: imports {a.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module in _FLAGGED_IMPORTS:
                out.append(f"{filename}:{node.lineno}: imports from {node.module}")
            if node.module in ("time", "random", "uuid", "os"):
                for a in node.names:
                    if f"{node.module}.{a.name}" in _FLAGGED_CALLS:
                        out.append(f"{filename}:{node.lineno}: imports {node.module}.{a.name}")
        elif isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name in _FLAGGED_CALLS:
                out.append(f"{filename}:{node.lineno}: calls {name}()")
            elif name in ("hash", "id"):
                out.append(f"{filename}:{node.lineno}: {name}() is not stable across processes")
    return out

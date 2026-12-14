"""Typed values a detector sees and produces. Times are int nanoseconds since the Unix epoch."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping, Sequence

ON_TIME = "on_time"
LATE = "late"

CLASSIFICATIONS = ("public", "internal", "confidential", "restricted", "unknown")
_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3, "unknown": 3}
SEVERITIES = ("info", "low", "medium", "high", "critical")


def join_classification(a: str, b: str) -> str:
    """The higher of two classifications, as the host computes it: `unknown` ranks as `restricted`; on that tie the explicit `restricted` wins."""
    ra, rb = _RANK.get(a, 3), _RANK.get(b, 3)
    if ra != rb:
        return a if ra > rb else b
    return b if a == "unknown" else a


def canonical_json(value: Any) -> str:
    """Deterministic JSON text: sorted keys, no whitespace, no NaN/Infinity."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


@dataclass(frozen=True, slots=True)
class EntityRef:
    type: str
    id: str


@dataclass(frozen=True, slots=True)
class PayloadRef:
    source: str
    id: str


@dataclass(frozen=True, slots=True)
class Event:
    event_id: str
    source_id: str
    kind: str
    event_time_ns: int
    ingest_time_ns: int
    entities: tuple[EntityRef, ...]
    attributes: Mapping[str, Any]
    classification: str
    timeliness: str
    watermark_ns: int | None = None
    payload: Any = None
    payload_ref: PayloadRef | None = None
    corrects: str | None = None

    @property
    def is_late(self) -> bool:
        return self.timeliness == LATE

    @property
    def is_correction(self) -> bool:
        return self.corrects is not None

    def entity(self, entity_type: str) -> str | None:
        """Id of the first entity of `entity_type`, if any."""
        for e in self.entities:
            if e.type == entity_type:
                return e.id
        return None


@dataclass(frozen=True, slots=True)
class DataGap:
    """A source was silent longer than its idle timeout: missing data, never "quiet"."""

    source_id: str
    last_ingest_time_ns: int
    last_event_time_ns: int
    idle_deadline_ns: int
    watermark_before_ns: int
    watermark_after_ns: int
    resumed_at_ns: int | None = None

    @property
    def is_open(self) -> bool:
        return self.resumed_at_ns is None


@dataclass(frozen=True, slots=True)
class Batch:
    """One batch of input."""

    events: tuple[Event, ...]
    gaps: tuple[DataGap, ...]

    def ordered(self) -> Iterator[Event | DataGap]:
        """Events and gap records in the canonical processing order, which is the same however the stream is cut into batches: gap records that do not belong to an event of this batch first, then each event preceded by the gap records it resumed (and their opening records)."""
        anchor: dict[int, int | None] = {}
        for i, g in enumerate(self.gaps):
            anchor[i] = _anchor(self.events, self.gaps, g)
        for i, g in enumerate(self.gaps):
            if anchor[i] is None:
                yield g
        for j, e in enumerate(self.events):
            for i, g in enumerate(self.gaps):
                if anchor[i] == j:
                    yield g
            yield e


def _resume_anchor(events: Sequence[Event], g: DataGap) -> int | None:
    if g.resumed_at_ns is None:
        return None
    for j, e in enumerate(events):
        if e.source_id == g.source_id and e.ingest_time_ns == g.resumed_at_ns:
            return j
    return None


def _anchor(events: Sequence[Event], gaps: Sequence[DataGap], g: DataGap) -> int | None:
    if g.resumed_at_ns is not None:
        return _resume_anchor(events, g)
    for c in gaps:
        if c.resumed_at_ns is not None and c.source_id == g.source_id and c.idle_deadline_ns == g.idle_deadline_ns:
            a = _resume_anchor(events, c)
            if a is not None:
                return a
    return None


@dataclass(frozen=True, slots=True)
class Context:
    """Per-call context."""

    tenant_id: str
    now_ns: int
    config: Mapping[str, Any]


@dataclass(slots=True)
class EvidenceDraft:
    source_id: str
    classification: str
    event_id: str | None = None
    time_range_ns: tuple[int, int] | None = None
    excerpt: Any = None


@dataclass(slots=True)
class ObservationDraft:
    window_start_ns: int
    window_end_ns: int
    entities: list[EntityRef]
    signal_type: str
    score: float
    dedupe_key: str
    classification: str
    score_calibrated: bool = False
    expected_value: Any = None
    observed_value: Any = None
    threshold: Any = None
    severity: str | None = None
    evidence: list[EvidenceDraft] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)

    def validate(self, signals: Sequence[str]) -> None:
        """The SDK's own checks (the host checks again, and more)."""
        if self.signal_type not in signals:
            raise ValueError(f"signal type {self.signal_type!r} is not declared in describe()")
        if not isinstance(self.window_start_ns, int) or not isinstance(self.window_end_ns, int):
            raise ValueError("window bounds must be int nanoseconds")
        if self.window_start_ns > self.window_end_ns:
            raise ValueError("window start is after its end")
        if not isinstance(self.score, (int, float)) or not math.isfinite(self.score):
            raise ValueError("score must be a finite number")
        if self.classification not in CLASSIFICATIONS:
            raise ValueError(f"invalid classification {self.classification!r}")
        if self.severity is not None and self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity {self.severity!r}")
        if not self.dedupe_key:
            raise ValueError("dedupe_key must not be empty")
        for ev in self.evidence:
            if ev.classification not in CLASSIFICATIONS:
                raise ValueError(f"invalid evidence classification {ev.classification!r}")
            if ev.time_range_ns is not None and ev.time_range_ns[0] > ev.time_range_ns[1]:
                raise ValueError("evidence time range start is after its end")

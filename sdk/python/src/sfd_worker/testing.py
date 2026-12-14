"""Unit-testing detectors without the host."""

from __future__ import annotations

import dataclasses
import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from . import guard
from ._proto import worker_pb2 as pb
from .detector import Detector
from .server import DetectorRuntime, event_to_proto, gap_to_proto
from .types import LATE, ON_TIME, DataGap, EntityRef, Event, canonical_json

TENANT = "tenant_test"
ORIGIN_NS = 1_767_571_200 * 1_000_000_000


def t(seconds: float) -> int:
    """ORIGIN + seconds, in ns."""
    return ORIGIN_NS + int(round(seconds * 1_000_000_000))


def event(
    record: str,
    source: str,
    kind: str,
    at_ns: int,
    *,
    entities: Iterable[tuple[str, str]] = (),
    attributes: Mapping[str, Any] | None = None,
    classification: str = "internal",
    ingest_ns: int | None = None,
    corrects: str | None = None,
) -> Event:
    eid = "evt_" + hashlib.sha256(f"{TENANT}\x1f{source}\x1f{record}".encode()).hexdigest()[:32]
    return Event(
        event_id=eid,
        source_id=source,
        kind=kind,
        event_time_ns=at_ns,
        ingest_time_ns=at_ns if ingest_ns is None else ingest_ns,
        entities=tuple(EntityRef(a, b) for a, b in entities),
        attributes=dict(attributes or {}),
        classification=classification,
        timeliness=ON_TIME,
        corrects=corrects,
    )


@dataclass
class FeedItem:
    gaps: list[DataGap] = field(default_factory=list)
    event: Event | None = None


class Classifier:
    """Per-source watermark = highest event time minus `allowed_lateness_ns`; an event is late if its time is before the watermark applied to it (None for a source's first event)."""

    def __init__(self, allowed_lateness_ns: int):
        self.lateness = allowed_lateness_ns
        self.max: dict[str, int] = {}
        self.wm: dict[str, int] = {}

    def push(self, e: Event) -> FeedItem:
        s = e.source_id
        if s not in self.max:
            self.max[s] = e.event_time_ns
            self.wm[s] = e.event_time_ns - self.lateness
            return FeedItem(event=_with(e, ON_TIME, None))
        applied = self.wm[s]
        timeliness = ON_TIME if e.event_time_ns >= applied else LATE
        self.max[s] = max(self.max[s], e.event_time_ns)
        self.wm[s] = max(self.wm[s], self.max[s] - self.lateness)
        return FeedItem(event=_with(e, timeliness, applied))

    def feed(self, events: Iterable[Event]) -> list[FeedItem]:
        return [self.push(e) for e in events]


def _with(e: Event, timeliness: str, wm: int | None) -> Event:
    return dataclasses.replace(e, timeliness=timeliness, watermark_ns=wm)


def batches(feed: Sequence[FeedItem], split: int | None) -> list[list[FeedItem]]:
    """`split` items per batch (None: one batch)."""
    out: list[list[FeedItem]] = []
    cur: list[FeedItem] = []
    for item in feed:
        if item.event is None:
            if cur:
                out.append(cur)
            out.append([item])
            cur = []
            continue
        cur.append(item)
        if split is not None and len(cur) >= split:
            out.append(cur)
            cur = []
    if cur:
        out.append(cur)
    return out


@dataclass
class RunOutput:
    drafts: list[bytes]
    state: dict[str, bytes]


class Harness:
    """Runs a detector in-process through the protocol."""

    def __init__(self, factory: Callable[[Mapping[str, Any]], Detector], config: Mapping[str, Any] | None = None, *, guarded: bool = True):
        if guarded:
            guard.install()
        self.factory = factory
        self.config = dict(config or {})
        self.restart()

    def restart(self) -> None:
        """A fresh worker process (nothing carried over but the host-held state)."""
        self.runtime = DetectorRuntime(self.factory)
        resp = self.runtime.handshake(
            pb.HandshakeRequest(protocol_major=1, protocol_minor=0, config_json=canonical_json(self.config) if self.config else "")
        )
        if resp.refusal:
            raise ValueError(resp.refusal)
        self.descriptor = resp.descriptor

    def call(self, items: Sequence[FeedItem], state: dict[str, bytes], now_ns: int = ORIGIN_NS) -> tuple[list[bytes], dict[str, bytes]]:
        req = pb.DetectRequest(tenant_id=TENANT, clock_now_unix_nanos=now_ns)
        for it in items:
            req.gaps.extend(gap_to_proto(g) for g in it.gaps)
            if it.event is not None:
                req.events.append(event_to_proto(it.event))
        for k in sorted(state, key=lambda k: k.encode("utf-8")):
            req.state.add(key=k, value=state[k])
        req = pb.DetectRequest.FromString(req.SerializeToString())
        resp = pb.DetectResponse.FromString(self.runtime.detect(req).SerializeToString())
        new = dict(state)
        prefixes = tuple(self.descriptor.state.prefixes)
        for w in resp.writes:
            if not any(w.key.startswith(p) for p in prefixes):
                raise AssertionError(f"write outside the declared scope: {w.key!r}")
            if w.delete:
                new.pop(w.key, None)
            else:
                new[w.key] = w.value
        return [d.SerializeToString(deterministic=True) for d in resp.drafts], new

    def run(self, feed: Sequence[FeedItem], split: int | None = None, state: dict[str, bytes] | None = None) -> RunOutput:
        st = dict(state or {})
        drafts: list[bytes] = []
        for b in batches(feed, split):
            d, st = self.call(b, st)
            drafts.extend(d)
        return RunOutput(drafts, dict(sorted(st.items())))


def drafts_of(out: RunOutput) -> list[pb.ObservationDraft]:
    return [pb.ObservationDraft.FromString(b) for b in out.drafts]


def assert_split_invariant(h: Harness, feed: Sequence[FeedItem], splits: Sequence[int | None] = (None, 1, 7)) -> RunOutput:
    first: RunOutput | None = None
    for s in splits:
        out = h.run(feed, s)
        if first is None:
            first = out
            continue
        assert out.drafts == first.drafts, f"drafts differ at split {s}"
        assert out.state == first.state, f"state bytes differ at split {s}"
    assert first is not None
    return first


def assert_crash_invariant(h: Harness, feed: Sequence[FeedItem], split: int = 7, redeliver: Sequence[int | None] = (None, 1, 7)) -> RunOutput:
    """For every crash point: run to it, evaluate the batch and lose it (state rolled back, process restarted), redeliver the rest; compare with an uninterrupted run."""
    clean = h.run(feed, None)
    bs = batches(feed, split)
    for crash_at in range(len(bs)):
        for r in redeliver:
            h.restart()
            st: dict[str, bytes] = {}
            drafts: list[bytes] = []
            offset = 0
            for i, b in enumerate(bs):
                if i == crash_at:
                    h.call(b, st)
                    h.restart()
                    rest = h.run(feed[offset:], r, st)
                    drafts.extend(rest.drafts)
                    st = rest.state
                    break
                d, st = h.call(b, st)
                drafts.extend(d)
                offset += len(b)
            assert drafts == clean.drafts, f"drafts differ after a crash at batch {crash_at}, redelivery {r}"
            assert dict(sorted(st.items())) == clean.state, f"state differs after a crash at batch {crash_at}, redelivery {r}"
    return clean

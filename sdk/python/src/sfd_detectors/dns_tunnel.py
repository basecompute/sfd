"""DNS tunnelling / exfiltration through high-entropy subdomains."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from sfd_worker import (
    Batch,
    Context,
    DataGap,
    Descriptor,
    Detector,
    EntityRef,
    Event,
    EvidenceDraft,
    ObservationDraft,
    State,
    StateNeeds,
    join_classification,
)

DETECTOR_ID = "dns-tunnel-entropy"
SIGNAL = "dns.tunnel.high_entropy_subdomains"
COVERAGE_SIGNAL = "dns.tunnel.coverage_degraded"
VERSION = "2"
KMV = 32
NS = 1_000_000_000
_FRAC = 32


def log2_fixed(x: int) -> int:
    """floor(log2(x) * 2**32) for an integer x >= 1, in pure integer arithmetic."""
    if x < 1:
        raise ValueError("log2 of a non-positive number")
    ip = x.bit_length() - 1
    y = (x << _FRAC) >> ip
    result = ip << _FRAC
    for i in range(_FRAC):
        y = (y * y) >> _FRAC
        if y >= (2 << _FRAC):
            y >>= 1
            result |= 1 << (_FRAC - 1 - i)
    return result


def entropy_millibits(text: str) -> int:
    """Shannon entropy of the characters of `text`, in thousandths of a bit per character."""
    n = len(text)
    if n == 0:
        return 0
    counts: dict[str, int] = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    total = n * log2_fixed(n) - sum(c * log2_fixed(c) for c in sorted(counts.values()))
    return (total * 1000 // n) >> _FRAC


def _hash16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class DnsTunnelDetector(Detector):
    DEFAULTS: dict[str, Any] = {
        "window_seconds": 300,
        "query_field": "query",
        "host_entity_type": "host",
        "suffix_labels": 2,
        "min_subdomain_length": 16,
        "min_entropy_bits": 3.5,
        "min_suspicious_queries": 20,
        "min_distinct_subdomains": 15,
        "max_open_windows": 400,
        "max_windows_per_host": 64,
        "max_samples": 5,
        "allowlist_domains": [],
    }

    def __init__(self, config: Mapping[str, Any]):
        unknown = sorted(set(config) - set(self.DEFAULTS))
        if unknown:
            raise ValueError(f"unknown config keys: {unknown}")
        cfg = {**self.DEFAULTS, **config}
        super().__init__(cfg)
        self.window_ns = int(cfg["window_seconds"]) * NS
        self.field = str(cfg["query_field"])
        self.host_type = str(cfg["host_entity_type"])
        self.suffix = int(cfg["suffix_labels"])
        self.min_len = int(cfg["min_subdomain_length"])
        self.min_entropy_mb = int(round(float(cfg["min_entropy_bits"]) * 1000))
        self.min_hi = int(cfg["min_suspicious_queries"])
        self.min_distinct = int(cfg["min_distinct_subdomains"])
        self.max_windows = int(cfg["max_open_windows"])
        self.max_per_host = int(cfg["max_windows_per_host"])
        self.max_samples = int(cfg["max_samples"])
        self.allow = frozenset(str(d).lower().rstrip(".") for d in cfg["allowlist_domains"])
        if self.window_ns <= 0 or self.suffix < 1 or self.min_hi < 1 or self.max_windows < 1 or self.max_per_host < 1:
            raise ValueError(
                "window_seconds, suffix_labels, min_suspicious_queries, max_open_windows, max_windows_per_host must be positive"
            )
        if not 1 <= self.min_distinct <= KMV:
            raise ValueError(f"min_distinct_subdomains must be in 1..{KMV}")
        if not 0 <= self.max_samples <= 16:
            raise ValueError("max_samples must be in 0..16")

    def describe(self) -> Descriptor:
        return Descriptor(
            id=DETECTOR_ID,
            version=VERSION,
            required_kinds=("dns.query",),
            signals=(SIGNAL, COVERAGE_SIGNAL),
            state=StateNeeds(prefixes=("m", "w/"), max_keys=self.max_windows + 1, max_bytes=2 * 1024 * 1024),
            plugin_id="sfd-detectors-python",
            plugin_version="0.1.0",
        )


    def detect(self, batch: Batch, state: State, ctx: Context) -> list[ObservationDraft]:
        meta = state.get_json("m", {"v": 1, "src": {}, "n": {}})
        out: list[ObservationDraft] = []
        for item in batch.ordered():
            if isinstance(item, DataGap):
                self._gap(item, meta, state, out)
            else:
                self._event(item, meta, state, out)
        state.put_json("m", meta)
        return out

    def _count(self, meta: dict, name: str) -> None:
        meta["n"][name] = meta["n"].get(name, 0) + 1

    def _gap(self, g: DataGap, meta: dict, state: State, out: list[ObservationDraft]) -> None:
        src = meta["src"].get(g.source_id)
        if src is None or g.resumed_at_ns is not None:
            return
        src[0] = max(src[0], g.watermark_after_ns)
        closed_upto = self._close(g.source_id, None, meta, state, out, gap_start=g.last_event_time_ns)
        src[1] = max(src[1], closed_upto)
        self._count(meta, "gaps")

    def _event(self, e: Event, meta: dict, state: State, out: list[ObservationDraft]) -> None:
        src = meta["src"].setdefault(e.source_id, [0, 0])
        if e.watermark_ns is not None and e.watermark_ns > src[0]:
            src[0] = e.watermark_ns
            self._close(e.source_id, src[0], meta, state, out, gap_start=None)
        if e.is_late or e.is_correction:
            self._count(meta, "late")
            return
        host = e.entity(self.host_type)
        qname = e.attributes.get(self.field)
        if host is None or not isinstance(qname, str):
            self._count(meta, "skipped")
            return
        labels = [label for label in qname.strip().lower().rstrip(".").split(".") if label]
        if len(labels) <= self.suffix:
            self._count(meta, "no_subdomain")
            return
        domain = ".".join(labels[-self.suffix :])
        if domain in self.allow:
            self._count(meta, "allowlisted")
            return
        sub = "".join(labels[: -self.suffix])
        t = e.event_time_ns
        start = t - t % self.window_ns
        end = start + self.window_ns
        if end <= src[0] or t < src[1]:
            self._count(meta, "late")
            return
        key = f"w/{end:020d}/{_hash16(e.source_id + chr(31) + host + chr(31) + domain)}"
        w = state.get_json(key)
        if w is None:
            self._make_room(e, host, end, meta, state, out)
            w = {"s": e.source_id, "h": host, "d": domain, "a": start, "e": end, "n": 0, "hi": 0, "ent": 0, "len": 0,
                 "kmv": [], "smp": [], "cls": e.classification, "t0": t, "t1": t}
        w["n"] += 1
        w["cls"] = join_classification(w["cls"], e.classification)
        w["t0"], w["t1"] = min(w["t0"], t), max(w["t1"], t)
        ent = entropy_millibits(sub)
        if len(sub) >= self.min_len and ent >= self.min_entropy_mb:
            w["hi"] += 1
            w["ent"] += ent
            w["len"] += len(sub)
            h = _hash16(sub)
            if h not in w["kmv"]:
                w["kmv"] = sorted(w["kmv"] + [h])[:KMV]
            w["smp"] = sorted(w["smp"] + [[e.event_id, t, qname, ent, e.classification]])[: self.max_samples]
        state.put_json(key, w)

    def _make_room(self, e: Event, host: str, end: int, meta: dict, state: State, out: list[ObservationDraft]) -> None:
        """Keeps the open windows within `max_windows_per_host` and `max_open_windows` by evicting the LEAST suspicious window (fewest suspicious queries, then fewest distinct subdomains, then fewest queries, then key), never by refusing the new one, so a flood of benign windows cannot keep a tunnel's window from being tracked."""
        windows = [(k, json.loads(v)) for k, v in state.scan("w/")]
        own = [(k, w) for k, w in windows if w["h"] == host]
        if len(own) >= self.max_per_host:
            candidates, scope = own, "host"
        elif len(windows) >= self.max_windows:
            candidates, scope = windows, "global"
        else:
            return
        key, victim = min(candidates, key=lambda kw: (kw[1]["hi"], len(kw[1]["kmv"]), kw[1]["n"], kw[0]))
        state.delete(key)
        self._count(meta, "windows_evicted")
        fired = self._fire(victim, True, evicted=True)
        if fired is not None:
            out.append(fired)
        reported = meta.setdefault("ev", {})
        if reported.get(e.source_id, 0) >= end:
            return
        reported[e.source_id] = end
        cls = join_classification(victim["cls"], e.classification)
        out.append(ObservationDraft(
            window_start_ns=end - self.window_ns,
            window_end_ns=end,
            entities=[EntityRef(self.host_type, host)],
            signal_type=COVERAGE_SIGNAL,
            score=float(meta["n"]["windows_evicted"]),
            dedupe_key=f"{DETECTOR_ID}:coverage:{e.source_id}",
            classification=cls,
            observed_value={"windows_evicted": meta["n"]["windows_evicted"], "open_windows": len(windows)},
            threshold={"max_open_windows": self.max_windows, "max_windows_per_host": self.max_per_host},
            evidence=[EvidenceDraft(
                source_id=e.source_id, classification=cls, event_id=e.event_id, time_range_ns=(e.event_time_ns, e.event_time_ns),
                excerpt={"scope": scope, "host": host, "evicted_host": victim["h"], "evicted_domain": victim["d"]},
            )],
            attributes={"scope": scope, "window_seconds": self.window_ns // NS},
        ))

    def _close(self, source: str, upto: int | None, meta: dict, state: State, out: list[ObservationDraft], gap_start: int | None) -> int:
        """Closes `source`'s windows ending at or before `upto` (all of them when None), in (end, key hash) order."""
        latest = 0
        for key, raw in state.scan("w/"):
            end = int(key[2:22])
            if upto is not None and end > upto:
                break
            w = state.get_json(key)
            if w["s"] != source:
                continue
            state.delete(key)
            latest = max(latest, end)
            incomplete = gap_start is not None and gap_start < end
            draft = self._fire(w, incomplete)
            if draft is not None:
                out.append(draft)
            self._count(meta, "windows_closed")
        return latest

    def _fire(self, w: dict, incomplete: bool, evicted: bool = False) -> ObservationDraft | None:
        distinct = len(w["kmv"])
        if w["hi"] < self.min_hi or distinct < self.min_distinct:
            return None
        mean_mb = w["ent"] // w["hi"]
        evidence = [
            EvidenceDraft(source_id=w["s"], classification=cls, event_id=eid, time_range_ns=(t, t),
                          excerpt={"query": q, "entropy_millibits": ent})
            for eid, t, q, ent, cls in w["smp"]
        ]
        evidence.append(EvidenceDraft(
            source_id=w["s"], classification=w["cls"], time_range_ns=(w["t0"], w["t1"]),
            excerpt={"domain": w["d"], "suspicious_queries": w["hi"], "total_queries": w["n"]},
        ))
        return ObservationDraft(
            window_start_ns=w["a"],
            window_end_ns=w["e"],
            entities=[EntityRef(self.host_type, w["h"]), EntityRef("domain", w["d"])],
            signal_type=SIGNAL,
            score=w["ent"] / w["hi"] / 1000,
            dedupe_key=f"{DETECTOR_ID}:{w['h']}:{w['d']}",
            classification=w["cls"],
            observed_value={"suspicious_queries": w["hi"], "total_queries": w["n"], "distinct_subdomains": distinct,
                            "encoded_bytes": w["len"], "mean_entropy_millibits": mean_mb},
            threshold={"min_suspicious_queries": self.min_hi, "min_distinct_subdomains": self.min_distinct,
                       "min_entropy_millibits": self.min_entropy_mb, "min_subdomain_length": self.min_len},
            evidence=evidence,
            attributes={"incomplete": incomplete, "window_seconds": self.window_ns // NS}
            | ({"evicted": True} if evicted else {}),
        )

"""The reference DNS tunnelling detector: what it fires on, and the determinism rules."""

from __future__ import annotations

import json
import math

import pytest

from sfd_detectors.dns_tunnel import DETECTOR_ID, SIGNAL, DnsTunnelDetector, entropy_millibits, log2_fixed
from sfd_worker.testing import (
    Classifier,
    FeedItem,
    Harness,
    assert_crash_invariant,
    assert_split_invariant,
    drafts_of,
    event,
    t,
)
from sfd_worker.types import DataGap

B32 = "abcdefghijklmnopqrstuvwxyz234567"


class Lcg:
    """Seeded generator for fixtures (deterministic, no global randomness)."""

    def __init__(self, seed: int):
        self.x = seed

    def next(self) -> int:
        self.x = (self.x * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        return self.x >> 33

    def label(self, n: int) -> str:
        return "".join(B32[self.next() % 32] for _ in range(n))


def q(rec: str, src: str, host: str, name: str, at: int, cls: str = "internal"):
    return event(rec, src, "dns.query", at, entities=[("host", host)], attributes={"query": name}, classification=cls)


def workload() -> list[FeedItem]:
    rng = Lcg(7)
    evs = []
    benign = ["www.example.com", "mail.corp.example.org", "api.service.example.io", "cdn.assets.example.com"]
    for s in range(0, 1800, 10):
        for i, h in enumerate(("h1", "h3")):
            evs.append(q(f"b-{s}-{i}", "dns-a", h, benign[(s // 10 + i) % 4], t(s + i)))
    for k in range(60):
        evs.append(q(f"tun-{k}", "dns-a", "h2", f"{rng.label(24)}.{rng.label(8)}.c2.evil-example.net", t(360 + 3 * k),
                     cls="confidential" if k == 17 else "internal"))
    for k in range(10):
        evs.append(q(f"cdn-{k}", "dns-a", "h1", "d41d8cd98f00b204e9800998ecf8427e.cdn.example.com", t(400 + k)))
    evs.sort(key=lambda e: (e.event_time_ns, e.event_id))
    late = q("late-1", "dns-a", "h2", f"{rng.label(24)}.c2.evil-example.net", t(370))
    fix = event("fix-1", "dns-a", "dns.query", t(1700), entities=[("host", "h2")],
                attributes={"query": "zz.c2.evil-example.net"}, corrects=evs[5].event_id)
    c = Classifier(allowed_lateness_ns=30 * 10**9)
    feed = c.feed(evs[:400]) + c.feed([late, fix]) + c.feed(evs[400:])
    return feed


def harness(**cfg):
    return Harness(DnsTunnelDetector, cfg)


def test_fixed_point_entropy_matches_float():
    for x in (1, 2, 3, 7, 1000, 2**40 + 3):
        assert abs(log2_fixed(x) / 2**32 - math.log2(x)) < 1e-8
    assert entropy_millibits("aaaa") == 0
    assert entropy_millibits("ab") == 1000
    s = "mzxw6ytboi2gk3tu4dfr0q9x7k2m"
    counts = {c: s.count(c) for c in set(s)}
    exact = -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())
    assert abs(entropy_millibits(s) / 1000 - exact) < 0.002


def test_fires_on_the_tunnel_only():
    out = harness().run(workload())
    drafts = drafts_of(out)
    assert len(drafts) == 1, [d.dedupe_key for d in drafts]
    d = drafts[0]
    assert d.signal_type == SIGNAL
    assert d.dedupe_key == f"{DETECTOR_ID}:h2:evil-example.net"
    assert [(e.type, e.id) for e in d.entities] == [("host", "h2"), ("domain", "evil-example.net")]
    observed = json.loads(d.observed_value_json)
    assert observed["suspicious_queries"] >= 20 and observed["distinct_subdomains"] == 32
    assert d.classification == "confidential"
    assert 4.0 < d.score < 5.0
    assert len(d.evidence) == 6
    assert json.loads(d.attributes_json) == {"incomplete": False, "window_seconds": 300}
    meta = json.loads(out.state["m"])
    assert meta["n"]["late"] >= 2


def test_split_and_crash_invariant():
    feed = workload()
    h = harness()
    clean = assert_split_invariant(h, feed, splits=(None, 1, 7, 64))
    assert len(clean.drafts) == 1
    assert_crash_invariant(h, feed[:300], split=37, redeliver=(None, 1, 7))


def test_gap_closes_windows_as_incomplete():
    rng = Lcg(3)
    c = Classifier(allowed_lateness_ns=30 * 10**9)
    feed = c.feed([q(f"x{k}", "dns-b", "h9", f"{rng.label(20)}.x.tunnel.example", t(10 + k)) for k in range(30)])
    gap = DataGap("dns-b", t(39), t(39), t(339), t(9), t(39), None)
    feed.append(FeedItem(gaps=[gap]))
    h = harness()
    out = assert_split_invariant(h, feed, splits=(None, 1, 7))
    (d,) = drafts_of(out)
    assert json.loads(d.attributes_json)["incomplete"] is True
    assert not [k for k in out.state if k.startswith("w/")]


def test_config_is_validated():
    with pytest.raises(ValueError):
        Harness(DnsTunnelDetector, {"no_such_key": 1})
    with pytest.raises(ValueError):
        Harness(DnsTunnelDetector, {"min_distinct_subdomains": 99})


def test_window_flood_cannot_hide_a_tunnel():
    """W8: 400 benign (host, domain) windows, then a tunnel from the same host."""
    rng = Lcg(11)
    evs = [q(f"flood-{i}", "dns-a", "h5", f"www.site{i}.example", t(1 + i * 0.5)) for i in range(400)]
    evs += [q(f"tun-{k}", "dns-a", "h5", f"{rng.label(24)}.exfil.example", t(205 + k)) for k in range(40)]
    evs += [q(f"tick-{i}", "dns-a", "h1", "www.example.com", t(700 + i)) for i in range(2)]
    feed = Classifier(allowed_lateness_ns=30 * 10**9).feed(evs)
    out = assert_split_invariant(harness(), feed, splits=(None, 1, 7))
    drafts = drafts_of(out)
    tunnels = [d for d in drafts if d.signal_type == SIGNAL]
    assert [d.dedupe_key for d in tunnels] == [f"{DETECTOR_ID}:h5:exfil.example"]
    meta = json.loads(out.state["m"])
    assert meta["n"]["windows_evicted"] > 0
    degraded = [d for d in drafts if d.signal_type == "dns.tunnel.coverage_degraded"]
    assert degraded, [d.signal_type for d in drafts]
    assert json.loads(degraded[0].observed_value_json)["windows_evicted"] > 0

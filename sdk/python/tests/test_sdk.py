"""SDK behaviour: state scope, output validation, determinism guards, protocol handling."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from sfd_worker import Descriptor, Detector, EntityRef, ObservationDraft, ScopeError, State, StateNeeds
from sfd_worker import guard
from sfd_worker._proto import worker_pb2 as pb
from sfd_worker.server import DetectorRuntime
from sfd_worker.testing import Classifier, Harness, event, t
from sfd_worker.types import Batch, DataGap, join_classification


class Echo(Detector):
    """Counts events per host in state; emits one draft per event with `mode` misbehaviours."""

    def describe(self):
        return Descriptor(id="echo", version="1", required_kinds=("k.x",), signals=("s.x",),
                          state=StateNeeds(prefixes=("c/",)))

    def detect(self, batch, state, ctx):
        mode = self.config.get("mode")
        out = []
        for e in batch.events:
            key = f"c/{e.entity('host')}"
            state.put_json(key, state.get_json(key, 0) + 1)
            if mode == "clock":
                time.time()
            if mode == "random":
                import random
                random.random()
            if mode == "scope":
                state.put("other", b"x")
            if mode == "subprocess":
                subprocess.run(["true"])
            out.append(ObservationDraft(e.event_time_ns, e.event_time_ns, [EntityRef("host", "h")],
                                        "s.y" if mode == "signal" else "s.x", 1.0, "echo:h", "internal"))
        return out


def feed(n=3):
    c = Classifier(0)
    return c.feed([event(str(i), "src", "k.x", t(i), entities=[("host", "h1")]) for i in range(n)])


def test_state_is_scoped_and_net():
    s = State([("c/a", b"1"), ("c/b", b"2")], ("c/",))
    s.put("c/c", b"3")
    s.delete("c/a")
    s.put("c/b", b"2")
    s.put("c/d", b"x")
    s.delete("c/d")
    assert s.changes() == [("c/a", None), ("c/c", b"3")]
    assert s.keys() == ["c/b", "c/c"]
    with pytest.raises(ScopeError):
        s.put("d/x", b"")
    with pytest.raises(ScopeError):
        s.get("c/\n")
    with pytest.raises(TypeError):
        s.put("c/x", "text")  # type: ignore[arg-type]


def test_round_trip_and_counts():
    h = Harness(Echo, {})
    out = h.run(feed(3))
    assert len(out.drafts) == 3
    assert out.state == {"c/h1": b"3"}


@pytest.mark.parametrize("mode,needle", [
    ("clock", "time.time() called inside detect()"),
    ("random", "random.random() called inside detect()"),
    ("scope", "outside the declared prefixes"),
    ("signal", "not declared"),
    ("subprocess", "inside detect()"),
])
def test_misbehaviour_is_refused(mode, needle):
    h = Harness(Echo, {"mode": mode})
    with pytest.raises(Exception) as err:
        h.run(feed(1))
    assert needle in str(err.value)


def test_guards_are_inactive_outside_detect():
    guard.install()
    assert time.time() > 0
    import datetime
    assert datetime.datetime.now() is not None


def test_lint_flags_hazards():
    src = "import time, socket\nfrom random import random\nx = time.time()\nimport datetime\ny = datetime.datetime.now()\nhash('a')\n"
    findings = guard.lint_source(src, "m.py")
    joined = "\n".join(findings)
    for needle in ("imports socket", "imports random.random", "calls time.time()", "calls datetime.datetime.now()", "hash()"):
        assert needle in joined, joined
    assert guard.lint_source("import json\nx = sorted({'a': 1})\n") == []


def test_handshake_checks():
    rt = DetectorRuntime(Echo)
    r = rt.handshake(pb.HandshakeRequest(protocol_major=2, protocol_minor=0))
    assert "SDK speaks 1.0" in r.refusal
    r = rt.handshake(pb.HandshakeRequest(protocol_major=1, expected_detector_id="other"))
    assert "serves 'echo'" in r.refusal
    r = rt.handshake(pb.HandshakeRequest(protocol_major=1, expected_detector_id="echo", config_json="[1]"))
    assert "object" in r.refusal
    r = rt.handshake(pb.HandshakeRequest(protocol_major=1, expected_detector_id="echo"))
    assert r.refusal == "" and r.descriptor.id == "echo" and list(r.descriptor.state.prefixes) == ["c/"]
    with pytest.raises(RuntimeError):
        DetectorRuntime(Echo).detect(pb.DetectRequest())


def test_batch_order_keeps_resume_records_with_their_event():
    c = Classifier(0)
    e1 = c.push(event("1", "a", "k.x", t(1))).event
    e2 = c.push(event("2", "b", "k.x", t(2), ingest_ns=t(50))).event
    clock_gap = DataGap("a", t(1), t(1), t(31), t(0), t(1), None)
    opening = DataGap("b", t(2), t(2), t(40), t(0), t(2), None)
    closing = DataGap("b", t(2), t(2), t(40), t(0), t(2), t(50))
    order = list(Batch(events=(e1, e2), gaps=(closing, clock_gap, opening)).ordered())
    assert order == [clock_gap, e1, closing, opening, e2]


def test_classification_join_matches_host():
    assert join_classification("internal", "confidential") == "confidential"
    assert join_classification("unknown", "restricted") == "restricted"
    assert join_classification("restricted", "unknown") == "restricted"
    assert join_classification("unknown", "internal") == "unknown"


def test_launcher_refuses_hash_randomisation(tmp_path):
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..", "src"), "PYTHONHASHSEED": "random"}
    p = subprocess.run([sys.executable, "-m", "sfd_worker", "serve", "sfd_detectors.dns_tunnel:DnsTunnelDetector",
                        "--socket", str(tmp_path / "s.sock")], env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 2 and "PYTHONHASHSEED=0" in p.stderr

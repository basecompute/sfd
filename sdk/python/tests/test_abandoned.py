"""A Detect call the host abandons (gRPC cancellation or deadline) cannot be interrupted in Python; the SDK must not let it block the next call: the worker process exits at once."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import time

import grpc
import pytest

from sfd_worker._proto import worker_pb2 as pb
from sfd_worker._proto import worker_pb2_grpc as pb_grpc

SDK = pathlib.Path(__file__).resolve().parent.parent


def start(sleep: float):
    d = tempfile.mkdtemp(prefix="sfdw-")
    sock = os.path.join(d, "w.sock")
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": f"{SDK / 'src'}:{SDK / 'tests' / 'fixtures'}",
    }
    proc = subprocess.Popen(
        [sys.executable, "-m", "sfd_worker", "serve", "slow_detector:SlowDetector", "--socket", sock],
        env=env, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True,
    )
    chan = grpc.insecure_channel(f"unix:{sock}")
    grpc.channel_ready_future(chan).result(timeout=30)
    stub = pb_grpc.DetectorWorkerStub(chan)
    r = stub.Handshake(pb.HandshakeRequest(protocol_major=1, expected_detector_id="slow", config_json=f'{{"sleep":{sleep}}}'))
    assert r.refusal == ""
    return proc, chan, stub


def stop(proc, chan):
    chan.close()
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)
    proc.stderr.close()


def test_abandoned_call_ends_the_worker():
    proc, chan, stub = start(sleep=5)
    try:
        began = time.monotonic()
        with pytest.raises(grpc.RpcError) as err:
            stub.Detect(pb.DetectRequest(tenant_id="t"), timeout=0.5)
        assert err.value.code() == grpc.StatusCode.DEADLINE_EXCEEDED
        rc = proc.wait(timeout=3)
        assert rc != 0 and time.monotonic() - began < 3
        assert b"abandoned a Detect call" in proc.stderr.read()
    finally:
        stop(proc, chan)


def test_completed_calls_do_not_end_the_worker():
    proc, chan, stub = start(sleep=0)
    try:
        for _ in range(3):
            stub.Detect(pb.DetectRequest(tenant_id="t"), timeout=10)
        time.sleep(0.5)
        assert proc.poll() is None
        assert stub.Health(pb.HealthRequest(), timeout=5).requests_served == 3
    finally:
        stop(proc, chan)

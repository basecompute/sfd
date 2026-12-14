"""A deliberately misbehaving worker for the host's fault-isolation tests (crates/worker/tests)."""

from __future__ import annotations

import json
import os
import sys

if "envdump" in sys.argv:
    import resource

    dump = sys.argv[sys.argv.index("--dump") + 1]
    fd_dir = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    fds = sorted(int(f) for f in os.listdir(fd_dir))
    info = {
        "env": dict(os.environ),
        "fds": fds,
        "cwd": os.getcwd(),
        "pgid_is_pid": os.getpgrp() == os.getpid(),
        "rlimits": {
            name: list(resource.getrlimit(getattr(resource, name)))
            for name in ("RLIMIT_NOFILE", "RLIMIT_CPU", "RLIMIT_CORE")
        },
    }
    with open(dump, "w") as f:
        json.dump(info, f)

import signal  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from concurrent import futures  # noqa: E402

import grpc  # noqa: E402

from sfd_worker._proto import worker_pb2 as pb  # noqa: E402

MODE = sys.argv[1]


def opt(name: str) -> str | None:
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None


MARKER = opt("--marker")


def first_time() -> bool:
    """True once per marker: the misbehaviour happens in the first process only."""
    if MARKER is None:
        return True
    try:
        fd = os.open(MARKER, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    os.close(fd)
    return True


DESCRIPTOR = pb.DetectorDescriptor(
    id="rogue",
    version="1",
    required_kinds=["dns.query"],
    signals=["rogue.signal"],
    state=pb.StateNeeds(prefixes=["r/"]),
)


def handshake(req: pb.HandshakeRequest, ctx) -> pb.HandshakeResponse:
    resp = pb.HandshakeResponse(protocol_major=1, protocol_minor=0, plugin_id="rogue", plugin_version="0", sdk="rogue/0")
    if MODE == "version":
        resp.protocol_major, resp.protocol_minor = 99, 4
    if MODE == "refuse":
        resp.refusal = "bad config for the rogue"
    if MODE == "big_handshake":
        resp.plugin_id = "p" * (4 * 1024 * 1024)
        resp.inherited_fds.extend(range(1_000_000))
    if MODE == "ctrl_handshake":
        resp.plugin_id = "rogue\x1b[31m"
    if MODE == "long_refusal":
        resp.refusal = "no\x1b[2J" + "r" * 5000
    resp.descriptor.CopyFrom(DESCRIPTOR)
    return resp


def draft(**kw) -> pb.ObservationDraft:
    d = pb.ObservationDraft(window_start_unix_nanos=0, window_end_unix_nanos=1, signal_type="rogue.signal", score=1.0,
                            dedupe_key="rogue:x", classification="internal")
    for k, v in kw.items():
        setattr(d, k, v)
    return d


def detect(req: pb.DetectRequest, ctx):
    count = 0
    for s in req.state:
        if s.key == "r/count":
            count = int(s.value)
    count += len(req.events)
    ok = pb.DetectResponse(writes=[pb.StateWrite(key="r/count", value=str(count).encode())])
    if MODE == "undeclared":
        ok.drafts.append(draft(signal_type="undeclared.signal"))
    elif MODE == "bad_json":
        ok.drafts.append(draft(attributes_json="{not json"))
    elif MODE == "mandatory":
        ok.drafts.append(draft(attributes_json='{"mandatory":true}'))
    elif MODE == "scope":
        ok.writes.append(pb.StateWrite(key="elsewhere/x", value=b"1"))
    elif MODE == "oversize":
        ok.diagnostics_json = json.dumps({"pad": "x" * (2 * 1024 * 1024)})
    elif MODE == "amplify":
        return b"\x0a\x00" * (4 * 1024 * 1024)
    elif MODE == "malformed":
        return b"\xff\xff\xff\xff\x0f garbage that is not a DetectResponse"
    elif MODE == "hang" and first_time():
        time.sleep(3600)
    elif MODE == "die" and first_time():
        os.kill(os.getpid(), signal.SIGKILL)
    elif MODE == "slow" and first_time():
        time.sleep(3)
        ok.writes[0].value = b"999"
    return ok


def health(req, ctx) -> pb.HealthResponse:
    return pb.HealthResponse(serving=True, detail=MODE)


def ser(m) -> bytes:
    return m if isinstance(m, bytes) else m.SerializeToString()


def flood() -> None:
    line = ("x" * 900 + "\n").encode()
    chunk = line * 64
    while True:
        os.write(2, chunk)
        os.write(1, chunk)


def main() -> None:
    if MODE in ("grandchild", "setsid_child"):
        child = subprocess.Popen(["/bin/sleep", "1000"], stdin=subprocess.DEVNULL,
                                 start_new_session=MODE == "setsid_child")
        with open(opt("--pid-file"), "w") as f:
            f.write(str(child.pid))
    if MODE == "flood":
        for _ in range(2):
            threading.Thread(target=flood, daemon=True).start()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4), options=[("grpc.max_send_message_length", -1)])
    handlers = {
        "Handshake": grpc.unary_unary_rpc_method_handler(handshake, request_deserializer=pb.HandshakeRequest.FromString, response_serializer=ser),
        "Detect": grpc.unary_unary_rpc_method_handler(detect, request_deserializer=pb.DetectRequest.FromString, response_serializer=ser),
        "Health": grpc.unary_unary_rpc_method_handler(health, request_deserializer=pb.HealthRequest.FromString, response_serializer=ser),
    }
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler("sfd.worker.v1.DetectorWorker", handlers),))
    server.add_insecure_port("unix:" + os.environ["SFD_WORKER_SOCKET"])
    server.start()
    server.wait_for_termination()


if __name__ == "__main__":
    main()

"""The worker server: gRPC on the Unix socket the host names, one detector per process."""

from __future__ import annotations

import json
import os
import signal
import stat
import sys
import threading
from concurrent import futures
from typing import Any, Callable, Mapping

import grpc

from . import guard
from ._proto import worker_pb2 as pb
from ._proto import worker_pb2_grpc as pb_grpc
from .detector import Descriptor, Detector
from .state import State
from .types import (
    Batch,
    Context,
    DataGap,
    EntityRef,
    Event,
    LATE,
    ON_TIME,
    ObservationDraft,
    PayloadRef,
    canonical_json,
)

PROTOCOL_MAJOR = 1
PROTOCOL_MINOR = 0
SDK_VERSION = "0.1.0"
SDK_NAME = f"sfd_worker-python/{SDK_VERSION}"
ENV_SOCKET = "SFD_WORKER_SOCKET"
MAX_MESSAGE_BYTES = 256 * 1024 * 1024
MAX_ERROR_CHARS = 2000

DetectorFactory = Callable[[Mapping[str, Any]], Detector]


def event_from_proto(e: pb.Event) -> Event:
    return Event(
        event_id=e.event_id,
        source_id=e.source_id,
        kind=e.kind,
        event_time_ns=e.event_time_unix_nanos,
        ingest_time_ns=e.ingest_time_unix_nanos,
        entities=tuple(EntityRef(r.type, r.id) for r in e.entities),
        attributes=json.loads(e.attributes_json) if e.attributes_json else {},
        classification=e.classification,
        timeliness=LATE if e.timeliness == pb.TIMELINESS_LATE else ON_TIME,
        watermark_ns=e.watermark_unix_nanos if e.HasField("watermark_unix_nanos") else None,
        payload=json.loads(e.payload_json) if e.HasField("payload_json") else None,
        payload_ref=PayloadRef(e.payload_ref.source, e.payload_ref.id) if e.HasField("payload_ref") else None,
        corrects=e.corrects if e.HasField("corrects") else None,
    )


def event_to_proto(e: Event) -> pb.Event:
    m = pb.Event(
        event_id=e.event_id,
        source_id=e.source_id,
        kind=e.kind,
        event_time_unix_nanos=e.event_time_ns,
        ingest_time_unix_nanos=e.ingest_time_ns,
        entities=[pb.EntityRef(type=r.type, id=r.id) for r in e.entities],
        attributes_json=canonical_json(dict(e.attributes)),
        classification=e.classification,
        timeliness=pb.TIMELINESS_LATE if e.timeliness == LATE else pb.TIMELINESS_ON_TIME,
    )
    if e.watermark_ns is not None:
        m.watermark_unix_nanos = e.watermark_ns
    if e.payload is not None:
        m.payload_json = canonical_json(e.payload)
    if e.payload_ref is not None:
        m.payload_ref.CopyFrom(pb.PayloadRef(source=e.payload_ref.source, id=e.payload_ref.id))
    if e.corrects is not None:
        m.corrects = e.corrects
    return m


def gap_from_proto(g: pb.DataGap) -> DataGap:
    return DataGap(
        source_id=g.source_id,
        last_ingest_time_ns=g.last_ingest_time_unix_nanos,
        last_event_time_ns=g.last_event_time_unix_nanos,
        idle_deadline_ns=g.idle_deadline_unix_nanos,
        watermark_before_ns=g.watermark_before_unix_nanos,
        watermark_after_ns=g.watermark_after_unix_nanos,
        resumed_at_ns=g.resumed_at_unix_nanos if g.HasField("resumed_at_unix_nanos") else None,
    )


def gap_to_proto(g: DataGap) -> pb.DataGap:
    m = pb.DataGap(
        source_id=g.source_id,
        last_ingest_time_unix_nanos=g.last_ingest_time_ns,
        last_event_time_unix_nanos=g.last_event_time_ns,
        idle_deadline_unix_nanos=g.idle_deadline_ns,
        watermark_before_unix_nanos=g.watermark_before_ns,
        watermark_after_unix_nanos=g.watermark_after_ns,
    )
    if g.resumed_at_ns is not None:
        m.resumed_at_unix_nanos = g.resumed_at_ns
    return m


def draft_to_proto(d: ObservationDraft) -> pb.ObservationDraft:
    m = pb.ObservationDraft(
        window_start_unix_nanos=d.window_start_ns,
        window_end_unix_nanos=d.window_end_ns,
        entities=[pb.EntityRef(type=r.type, id=r.id) for r in d.entities],
        signal_type=d.signal_type,
        score=float(d.score),
        score_calibrated=d.score_calibrated,
        dedupe_key=d.dedupe_key,
        severity=d.severity or "",
        classification=d.classification,
        attributes_json=canonical_json(d.attributes) if d.attributes else "",
    )
    if d.expected_value is not None:
        m.expected_value_json = canonical_json(d.expected_value)
    if d.observed_value is not None:
        m.observed_value_json = canonical_json(d.observed_value)
    if d.threshold is not None:
        m.threshold_json = canonical_json(d.threshold)
    for ev in d.evidence:
        e = m.evidence.add(source_id=ev.source_id, classification=ev.classification)
        if ev.event_id is not None:
            e.event_id = ev.event_id
        if ev.time_range_ns is not None:
            e.time_range_start_unix_nanos, e.time_range_end_unix_nanos = ev.time_range_ns
        if ev.excerpt is not None:
            e.excerpt_json = canonical_json(ev.excerpt)
    return m


def descriptor_to_proto(d: Descriptor) -> pb.DetectorDescriptor:
    return pb.DetectorDescriptor(
        id=d.id,
        version=d.version,
        required_kinds=list(d.required_kinds),
        optional_kinds=list(d.optional_kinds),
        signals=list(d.signals),
        state=pb.StateNeeds(prefixes=list(d.state.prefixes), max_keys=d.state.max_keys, max_bytes=d.state.max_bytes),
        needs_payload=d.needs_payload,
    )


class DetectorRuntime:
    """Protocol logic without the transport (also used in-process by `sfd_worker.testing`)."""

    def __init__(self, factory: DetectorFactory, inherited_fds: tuple[int, ...] = ()):
        self._factory = factory
        self._inherited_fds = inherited_fds
        self.detector: Detector | None = None
        self.descriptor: Descriptor | None = None
        self.config: dict[str, Any] = {}
        self.served = 0
        self._lock = threading.Lock()

    def handshake(self, req: pb.HandshakeRequest) -> pb.HandshakeResponse:
        resp = pb.HandshakeResponse(
            protocol_major=PROTOCOL_MAJOR, protocol_minor=PROTOCOL_MINOR, sdk=SDK_NAME, inherited_fds=list(self._inherited_fds)
        )
        if req.protocol_major != PROTOCOL_MAJOR:
            resp.refusal = f"host protocol {req.protocol_major}.{req.protocol_minor}, SDK speaks {PROTOCOL_MAJOR}.{PROTOCOL_MINOR}"
            return resp
        try:
            config = json.loads(req.config_json) if req.config_json else {}
            if not isinstance(config, dict):
                raise ValueError("config must be a JSON object")
            with self._lock:
                if self.detector is None or config != self.config:
                    detector = self._factory(config)
                    descriptor = detector.describe()
                    self.detector, self.descriptor, self.config = detector, descriptor, config
        except Exception as exc:  # noqa: BLE001 - reported to the host
            resp.refusal = f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS]
            return resp
        assert self.descriptor is not None
        if req.expected_detector_id and req.expected_detector_id != self.descriptor.id:
            resp.refusal = f"this worker serves {self.descriptor.id!r}, not {req.expected_detector_id!r}"
            return resp
        resp.plugin_id = self.descriptor.plugin_id
        resp.plugin_version = self.descriptor.plugin_version
        resp.descriptor.CopyFrom(descriptor_to_proto(self.descriptor))
        return resp

    def detect(self, req: pb.DetectRequest) -> pb.DetectResponse:
        if self.detector is None or self.descriptor is None:
            raise RuntimeError("Detect before Handshake")
        d = self.descriptor
        with self._lock:
            batch = Batch(events=tuple(event_from_proto(e) for e in req.events), gaps=tuple(gap_from_proto(g) for g in req.gaps))
            state = State(((s.key, s.value) for s in req.state), d.state.prefixes)
            ctx = Context(tenant_id=req.tenant_id, now_ns=req.clock_now_unix_nanos, config=self.config)
            with guard.active():
                drafts = list(self.detector.detect(batch, state, ctx) or ())
            resp = pb.DetectResponse()
            for draft in drafts:
                draft.validate(d.signals)
                resp.drafts.append(draft_to_proto(draft))
            for key, value in state.changes():
                if value is None:
                    resp.writes.add(key=key, delete=True)
                else:
                    resp.writes.add(key=key, value=value)
            diag = getattr(self.detector, "diagnostics", None)
            if callable(diag):
                value = diag()
                if value is not None:
                    resp.diagnostics_json = canonical_json(value)
            self.served += 1
            return resp

    def health(self) -> pb.HealthResponse:
        ready = self.detector is not None
        return pb.HealthResponse(serving=ready, detail="ready" if ready else "awaiting handshake", requests_served=self.served)


class _Servicer(pb_grpc.DetectorWorkerServicer):
    def __init__(self, runtime: DetectorRuntime):
        self.runtime = runtime

    def Handshake(self, request: pb.HandshakeRequest, context: grpc.ServicerContext) -> pb.HandshakeResponse:
        return self.runtime.handshake(request)

    def Detect(self, request: pb.DetectRequest, context: grpc.ServicerContext) -> pb.DetectResponse:
        if self.runtime.detector is None:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "Detect before Handshake")
        # but Python cannot interrupt the detector code running in this thread, and the
        # the abandoned batch's result is never sent, nothing persists (no worker-side state),
        finished = threading.Event()

        def on_rpc_end() -> None:
            if not finished.is_set():
                sys.stderr.write(
                    "sfd_worker: the host abandoned a Detect call in flight; exiting so that no "
                    "other batch is served by this process\n"
                )
                sys.stderr.flush()
                _kill_own_group()

        context.add_callback(on_rpc_end)
        try:
            return self.runtime.detect(request)
        except Exception as exc:  # noqa: BLE001 - reported to the host as this batch's failure
            context.abort(grpc.StatusCode.INTERNAL, f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS])
            raise  # unreachable: abort raises
        finally:
            finished.set()

    def Health(self, request: pb.HealthRequest, context: grpc.ServicerContext) -> pb.HealthResponse:
        return self.runtime.health()


def _descendants(root: int) -> list[int]:
    """Pids of every descendant of `root`, by parentage (so including those that left the process group with setsid)."""
    import subprocess

    try:
        out = subprocess.run(["/bin/ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True, timeout=5,
                             env={"LC_ALL": "C"}).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    children: dict[int, list[int]] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            children.setdefault(int(parts[1]), []).append(int(parts[0]))
    found, frontier = [], [root]
    while frontier:
        for child in children.get(frontier.pop(), []):
            if child not in found and child != root:
                found.append(child)
                frontier.append(child)
    return found


def _kill_own_group() -> None:
    """Kill every descendant (also those that left the group), then the process group if this process leads it (the host starts workers as group leaders; a worker run by hand inside someone else's group must not kill that group), then exit."""
    try:
        for pid in _descendants(os.getpid()):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        if os.getpgrp() == os.getpid():
            os.killpg(os.getpgrp(), signal.SIGKILL)
    finally:
        os._exit(1)


def start_lifeline() -> None:
    """Exits (killing the whole process group) when the host goes away: on EOF of the stdin pipe the host holds, or when this process is re-parented."""
    try:
        is_pipe = stat.S_ISFIFO(os.fstat(0).st_mode)
    except OSError:
        is_pipe = False
    if is_pipe:

        def watch_stdin() -> None:
            try:
                while os.read(0, 4096):
                    pass
            except OSError:
                pass
            _kill_own_group()

        threading.Thread(target=watch_stdin, name="sfd-lifeline", daemon=True).start()
    parent = os.getppid()

    def watch_parent() -> None:
        ev = threading.Event()
        while not ev.wait(1.0):
            if os.getppid() != parent:
                _kill_own_group()

    threading.Thread(target=watch_parent, name="sfd-parent-watch", daemon=True).start()


def serve(factory: DetectorFactory, socket_path: str | None = None, inherited_fds: tuple[int, ...] = ()) -> None:
    """Serves one detector on the Unix socket `socket_path` (default: $SFD_WORKER_SOCKET) until SIGTERM/SIGINT or loss of the host."""
    if sys.flags.hash_randomization:
        sys.stderr.write("sfd_worker: refusing to serve with string hash randomisation on; set PYTHONHASHSEED=0\n")
        raise SystemExit(2)
    path = socket_path or os.environ.get(ENV_SOCKET)
    if not path:
        sys.stderr.write(f"sfd_worker: no socket path ({ENV_SOCKET} unset)\n")
        raise SystemExit(2)
    if os.environ.get(ENV_SOCKET):
        start_lifeline()
    runtime = DetectorRuntime(factory, inherited_fds)
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="sfd-rpc"),
        options=[
            ("grpc.max_receive_message_length", MAX_MESSAGE_BYTES),
            ("grpc.max_send_message_length", MAX_MESSAGE_BYTES),
            ("grpc.so_reuseport", 0),
        ],
    )
    pb_grpc.add_DetectorWorkerServicer_to_server(_Servicer(runtime), server)
    old_mask = os.umask(0o177)
    try:
        if server.add_insecure_port(f"unix:{path}") == 0:
            raise SystemExit(f"sfd_worker: cannot listen on {path}")
    finally:
        os.umask(old_mask)
    server.start()
    stop = threading.Event()

    def on_signal(signum: int, _frame: Any) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    while not stop.wait(0.5):
        pass
    server.stop(grace=1.0).wait(2.0)

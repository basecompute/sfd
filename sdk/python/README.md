# sfd_worker: Python detector workers for Superfluid Defence

A detector written in Python runs in its own process, supervised by the SFD daemon, and
talks to it over gRPC on a Unix domain socket (contract: `crates/worker/proto/sfd/worker/v1/worker.proto`,
protocol 1.0). The daemon hosts it exactly like a built-in detector: same budgets, circuit
breaker, coverage ledger and validation of its output.

```
sdk/python/
  src/sfd_worker/          the SDK (Detector API, server, guards, test harness, generated stubs)
  src/sfd_detectors/       reference detector: dns_tunnel.py
  tests/                   SDK and detector tests; fixtures/rogue_worker.py (host fault tests)
  scripts/gen_proto.py     regenerates stubs and the wire golden files from the .proto
  pyproject.toml, uv.lock  exact pins; requirements.lock is the same with hashes for pip
```

## Writing a detector

```python
from sfd_worker import Detector, Descriptor, StateNeeds, ObservationDraft, EntityRef, DataGap

class FailedLoginBurst(Detector):
    def __init__(self, config):
        super().__init__(config)
        self.limit = int(config.get("limit", 10))

    def describe(self):
        return Descriptor(
            id="failed-login-burst", version="1",
            required_kinds=("auth.login",), signals=("auth.failed_burst",),
            state=StateNeeds(prefixes=("u/",), max_keys=10_000),
        )

    def detect(self, batch, state, ctx):
        out = []
        for item in batch.ordered():          # canonical order: split-invariant
            if isinstance(item, DataGap):
                continue
            ...                               # read/write state.get_json / state.put_json
        return out
```

* `describe()` declares the detector id (must equal the `detector_id` the deployment binds to
  the worker), the implementation `version` (bump it when logic or state encoding changes;
  the host appends `+cfg.<hash of the config>`), required/optional event kinds, every signal
  type it may emit, and the state key prefixes it uses.
* `detect(batch, state, ctx)` returns `ObservationDraft`s. `batch.events` carry `event_time_ns`,
  `timeliness` (`on_time`/`late`), the source `watermark_ns` applied to the event, entities,
  attributes and classification; `batch.gaps` are data gaps (missing telemetry, never "quiet").
  `ctx.now_ns` is the host's injected clock (virtual in replay).
* Run it: `PYTHONPATH=<sdk>/src python -m sfd_worker serve your_module:YourDetector`
  (the host starts this command; see "Deployment").

## Determinism: how it is preserved

The host commits a detector's state in the same SQLite transaction as the events, before it
acknowledges the stream, and may re-run a batch whose transaction did not commit, or re-run
history in replay. A worker detector therefore must be a pure function of its input:

1. **No state in the process.** Every call receives the complete current content of the
   declared prefixes and returns its changes; the host validates and commits them with the
   events. Nothing kept on `self` survives a restart, and the host restarts workers whenever it
   likes (timeouts, cancellations, crashes, liveness failures).
2. **Time only from `ctx.now_ns` and event times.** The launcher replaces `time.time`,
   `time.monotonic`, `time.perf_counter` (and their `_ns` forms), `datetime.now/utcnow/today`,
   `date.today`, the global `random` functions, `os.urandom` and `uuid.uuid1/4` with
   tripwires **before your module is imported** (so `from time import time` is caught too):
   called from detector code inside `detect()`, they raise `NondeterminismError` and the batch
   fails visibly. An audit hook likewise refuses sockets, subprocesses and opening files for
   writing inside `detect()`. Seeded `random.Random(seed)` is fine.
3. **`PYTHONHASHSEED=0`**, set by the host and checked by the SDK (it refuses to serve with hash
   randomisation on), so `set`/`dict` iteration over strings is the same in every process. Still
   iterate in sorted order.
4. **Batch-split invariance.** Process `batch.ordered()` item by item: gap records that end a gap
   are delivered with the event that ended it, others first, exactly as the host splits large
   batches. `sfd_worker.testing` checks byte-identical drafts and state at several splits.
5. **Static lint** at start-up (`--lint warn|strict|off`, default warn) flags clock, randomness,
   network and subprocess use in the detector module.
6. Output encoding is canonical (sorted-key JSON, net state changes in key order).

These are guardrails for honest code, not a sandbox: Python can always reach around them.

## What a worker may not do

* Emit a signal type it did not declare, or set the reserved `mandatory` attribute.
* Write state outside its declared prefixes, exceed its key/byte bounds or the value size.
* Read the wall clock, use global randomness, do network or process I/O, write files, or keep
  state across calls.
* Depend on batch boundaries, arrival order within the allowed lateness, or `request_id`.

## Limits (host side, per worker; defaults)

| limit | default |
|---|---|
| call deadline (all requests of one batch) | 1.5 s (allowed 50 ms to 60 s; keep it below the intel stage's per-call ceiling, default 2 s); on expiry the worker is killed and restarted |
| start-up (spawn to handshake) | 15 s |
| request / response size | 8 MiB / 8 MiB (large batches are split into several requests) |
| events per request | 2 000 |
| drafts per batch | 1 000 |
| state writes per batch | 10 000 |
| declared state | 10 000 keys, 2 MiB (or less if the descriptor says so) |
| state value | 64 KiB |
| entities / evidence per draft | 64 / 64 |
| JSON field | 64 KiB |
| liveness check | every 30 s, 3 s deadline, two failures restart |
| restart backoff | 200 ms doubling to 30 s, reset after 60 s of uptime |
| stdout/stderr | drained continuously; 2 KiB lines, 20 lines/s to the log, last 50 kept |
| rlimits (optional) | CPU seconds, open files, address space (Linux only); core dumps off by default |

## Abandoned calls

The host may give up on a call (its deadline, or the intel stage's per-call ceiling drops the
call). Python cannot interrupt detector code, and the SDK runs one `detect()` at a time, so a
call left running would delay the next batch and could finish later. Therefore:

* the SDK exits the worker process (killing its descendants) as soon as gRPC reports that a
  `Detect` it is still computing was cancelled or timed out; the result is never sent;
* the host takes that worker out of service the moment it abandons the call and kills it; the
  next batch goes to a fresh process over a new socket and connection, so a late answer can
  never be matched to it;
* no state write of the abandoned call is applied (the host writes state only after the last
  response of a batch), and the worker keeps no state of its own, so nothing is half-updated.

The cost of an abandoned call is a worker restart (typically well under a second).

## Trust model

* **Worker output is untrusted by the host.** Every response is validated (sizes, ids, signal
  types against the declaration, entity and evidence shapes, JSON, state scope and bounds)
  before anything reaches the transaction; then the intel stage validates the drafts again as
  for any detector. Counts (drafts, writes, entities, evidence) are checked on the raw reply
  before it is decoded, so a small reply cannot expand into a large allocation. A violation
  fails that batch only (missed coverage, breaker). The call runs inside the pipeline's write
  transaction: a slow worker holds the writer until the call's deadline, which the host sets.
* **Process isolation, not a sandbox.** The worker runs as the daemon's OS user with that
  user's file-system and network access. **Running it as a different user does not work**:
  the socket directory is 0700 and owned by the daemon's user, and the host refuses a socket
  peer with another uid. Confine it with a same-uid wrapper given as the configured command
  (`sandbox-exec` on macOS; seccomp, Landlock or user/mount/network namespaces mapping the
  same uid on Linux) that leaves the socket directory reachable. The host provides: an empty
  environment plus an allowlist, no inherited descriptors (all host descriptors are
  close-on-exec; the SDK reports and closes any it finds), a private 0700 socket directory as
  working directory, peer-uid check on the socket, optional rlimits, bounded output.
* **Killing is best effort, not containment.** Shutdown, timeouts, cancellations, failed
  liveness checks and supervisor drop kill the worker's process group, its descendants found
  by parentage (including children that left the group with `setsid`) and descendants recorded
  at earlier liveness checks. When the host dies, the SDK's stdin lifeline and parent watch do
  the same from inside the worker (cooperative: code that bypasses the SDK is not stopped by
  it). A descendant that fully detaches (double fork, its parent exits) between two
  observations is re-parented to init and survives as the daemon's user. Kernel containment
  (cgroup / pid namespace) is on the roadmap.
* The worker receives the events of its declared kinds, including their attributes (and
  payloads only if `needs_payload`), and its own state. It never sees credentials, other
  detectors' state or other tenants.

## Testing a detector without the host

```python
from sfd_worker.testing import Harness, Classifier, event, t, assert_split_invariant, assert_crash_invariant

feed = Classifier(allowed_lateness_ns=30 * 10**9).feed([event("1", "dns-a", "dns.query", t(0), ...), ...])
h = Harness(MyDetector, {"limit": 5})
out = assert_split_invariant(h, feed, splits=(None, 1, 7))     # byte-identical drafts and state
assert_crash_invariant(h, feed, split=7)                       # roll back, restart, redeliver
```

The harness goes through the real protocol code (protobuf round trip), with the tripwires on.

## Deployment

The daemon starts one process per worker detector from a `WorkerConfig` (crate `sfd-worker`):

```yaml
detector_id: dns-tunnel-entropy
command: /opt/sfd/sdk/python/.venv/bin/python
args: ["-m", "sfd_worker", "serve", "sfd_detectors.dns_tunnel:DnsTunnelDetector"]
env: {PYTHONPATH: /opt/sfd/sdk/python/src}
config: {window_seconds: 300, min_suspicious_queries: 20}
rlimits: {cpu_seconds: 86400, open_files: 256}
```

## Development

```sh
cd sdk/python
uv sync --frozen                                   # creates .venv from uv.lock
PYTHONHASHSEED=0 .venv/bin/python -m pytest -q
.venv/bin/python scripts/gen_proto.py              # after changing the .proto
```

Dependencies (exact pins, hashes in `uv.lock` / `requirements.lock`):

| package | version | licence | used for |
|---|---|---|---|
| grpcio | 1.86.0 | Apache-2.0 | runtime: gRPC server |
| protobuf | 7.37.0 | BSD-3-Clause | runtime: messages |
| typing-extensions | 4.16.0 | PSF-2.0 | runtime (dependency of grpcio) |
| grpcio-tools | 1.86.0 | Apache-2.0 | dev: stub generation (bundles protoc) |
| pytest | 9.2.0 | MIT | dev: tests |
| iniconfig | 2.3.1 | MIT | dev (pytest) |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | dev (pytest) |
| pluggy | 1.7.0 | MIT | dev (pytest) |
| pygments | 2.21.0 | BSD-2-Clause | dev (pytest) |
| colorama | 0.4.6 | BSD-3-Clause | dev (pytest, Windows only; not installed here) |

Tested with CPython 3.15.2 on macOS (arm64).

## Notes on the bundled DNS tunnel detector

`sfd_detectors.dns_tunnel` counts, per host and registered domain in tumbling event-time windows,
queries whose subdomain is long and high-entropy and how many distinct such subdomains there were.
Windows close on the source watermark or when the source goes idle; late events and corrections
never join a window. Entropy is integer fixed point, so results are bit-identical across platforms
and independent of how the stream is cut into batches. State is bounded by `max_open_windows` and
`max_windows_per_host`: at a bound the least suspicious open window is evicted and reported as a
`dns.tunnel.coverage_degraded` observation. Known limit: the registered domain is the last
`suffix_labels` labels (no public-suffix list), so `a.b.co.uk` style suffixes need
`suffix_labels: 3` or an allowlist.

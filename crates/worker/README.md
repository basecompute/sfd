# sfd-worker

Out-of-process detector workers. A deployment can run a third-party detector (for example
one written with the Python SDK) in its own process, reached over the gRPC contract
`sfd.worker.v1` (`proto/sfd/worker/v1/worker.proto`). `WorkerSupervisor` starts and
supervises the process; `WorkerDetector` implements `sfd_plugins::Detector` over the
contract, so the intelligence stage hosts a worker detector like an in-process one, with
the same budgets, circuit breaker and coverage ledger.

## Module map

| Module | Purpose |
|---|---|
| `config` | `WorkerConfig`: command, limits, rlimits, environment |
| `supervisor` | Process start, handshake, restart with backoff, shutdown |
| `detector` | `WorkerDetector`: request splitting, response validation, state write-back |
| `convert` | Conversions to and from the wire types; the pre-decode count check |
| `procs` | Finding and killing a worker's descendants |
| `output` | Draining the worker's stdout and stderr |
| `proto` | Hand-maintained Rust bindings of the `.proto` |

## Security rules

**This is process isolation, not a sandbox.** A worker crash, memory blow-up (with
`rlimits`), output flood or malformed reply costs one batch of that detector's coverage
and a restart, and cannot corrupt other detectors' state. The worker runs as the daemon's
OS user, with that user's file-system and network access.

**Running the worker as a different user is not supported.** Its Unix socket lives in a
private directory (mode 0700) owned by the daemon's user, and the host refuses a socket
peer with another uid. Confinement must keep the same uid: give a wrapper as the command
(`sandbox-exec` on macOS; seccomp, Landlock, or user, mount and network namespaces mapping
the same uid on Linux) that leaves the socket directory reachable.

**Process set-up (`supervisor`).**

- The worker gets its own process group.
- Its environment is empty apart from an explicit allowlist (`WorkerConfig::env`,
  `WorkerConfig::inherit_env`), fixed variables and defaults.
- stdin is a pipe the host never writes to: the lifeline. When the host dies, the kernel
  closes it and the SDK kills its descendants and process group on EOF. This is
  cooperative: a worker that does not use the SDK is not stopped by it.
- No other file descriptor is passed. The SDK reports any descriptor it inherited anyway
  (shown in health) and closes it before loading detector code.
- Optional rlimits are applied by a `/bin/sh` wrapper before `exec`.
- Each worker generation listens on a new socket (`w<generation>.sock`).

**Killing is best effort, not containment (`procs`).** Every kill signals the worker's
process group, its descendants by parentage (including those that left the group with
`setsid`), and descendants recorded at earlier liveness checks. A remembered process is
killed only if its pid and start time still match, so a reused pid is never hit. A
descendant that detached completely (double fork, parent exited) between two observations
survives as the daemon's user. Closing that needs kernel containment (a cgroup or pid
namespace), which this crate does not provide.

**Worker output is untrusted (`detector`, `convert`).** Every response is validated:
signals, ids, sizes, JSON and the declared state scope. An out-of-scope state write fails
the batch. The intelligence stage validates the drafts again.

**Responses are counted before they are decoded.** Protobuf decoding can amplify: an empty
draft is 2 bytes on the wire and about 300 bytes in memory, so an 8 MiB body of empty
drafts would decode to more than 1 GiB. The host counts the repeated fields of an encoded
`DetectResponse` without allocating and refuses it when a count exceeds its budget. With
the defaults (8 MiB body, 1,000 drafts, 64 entities and 64 evidence records per draft,
10,000 state writes) the decoded size is bounded at about 43 MiB.

**Output floods (`output`).** stdout and stderr are drained continuously into a bounded
ring and, rate-limited, into the host log. A flooding worker costs CPU for reading but
can never fill its pipe and block, and can never grow host memory beyond
`tail_lines * max_line_bytes` per stream.

## Operational notes

**A worker holds no durable state.** Each request carries the complete current state of
the key prefixes the detector declared, read from the host's transaction-bound state
handle. State writes in the response are validated and written back to that handle, so
they commit atomically with the events and observations, before the stream is
acknowledged. A batch whose transaction did not commit is redelivered with the committed
state and yields the same result. The worker process can be killed at any time. Time is
the host's injected clock reading and event times, passed in the request.

**A slow worker holds the pipeline's writer.** The call is made inside the pipeline's write
transaction, until the call's deadline. `limits.call_timeout_ms` (default 1,500) covers all
RPCs of one `evaluate`. On expiry the worker is killed and restarted, because a Python
thread cannot be interrupted. Keep it below the intelligence stage's per-call ceiling
(default 2,000 ms; `WorkerLimits::check_call_ceiling`) so the typed timeout normally fires
first. If the stage's ceiling fires first the call is abandoned, which also kills the
worker; only the reported cause differs.

**Failures.** Any failure (worker down, crash mid-call, deadline, invalid or oversize
response, out-of-scope write) returns a `PluginError` with a typed `FailureCause` for this
batch, and nothing has been written to the state handle. The supervisor restarts the
process with exponential backoff.

**Abandoned calls.** The host may drop the `evaluate` future at any point.

- No late response is ever used. The worker generation that had the call in flight is
  taken out of service synchronously and then killed; the next call waits for a fresh
  process on a new socket and connection.
- No state write of an abandoned call applies. Responses update only a private view; the
  host's handle is written after the last response of the batch. A future dropped during
  those final writes leaves partial writes in the host's buffered handle, which the host
  must discard (the intelligence stage does).
- A future dropped while no request is in flight sends nothing and kills nothing.

**Large batches.** A batch over `max_events_per_request` or `max_request_bytes` is split
into several requests; the state changes of one request are visible to the next. A gap
record that ends a gap travels with the first event of its source after the gap, which
keeps splitting exact.

## Design decisions

- **The Rust bindings in `proto` are checked in by hand.** `protoc` is not a build
  requirement of the workspace. The bindings have the shape the standard generators emit.
  Drift from the `.proto` is caught by `tests/wire_conformance.rs`, which decodes and
  re-encodes golden messages written by the Python SDK's generated stubs and checks that
  every field of the `.proto` appears in them, and by the SDK's own regeneration test.
  When the `.proto` changes: edit it, run `sdk/python/scripts/gen_proto.py`, update
  `proto.rs`, run both test suites.
- **rlimits use a shell wrapper and the process table is read with `ps`,** because the
  workspace forbids `unsafe` code.

# Contributing to Superfluid Defence

Thank you for helping. This page says how to build, test and submit a change.

## Requirements

- Rust (see `rust-toolchain.toml`), with `rustfmt` and `clippy`.
- `nats-server` 2.14 or later on the `PATH`. The JetStream tests start their own server.
  Without it they are skipped and counted as passed; set `SFD_REQUIRE_NATS=1` to make them
  fail instead, as CI does.
- Node 22 or later and pnpm, for the dashboard.
- Optional: `uv` and CPython, for the Python worker SDK.

## Build

```sh
(cd web && pnpm install && pnpm build)
cargo build --release -p sfd-daemon
```

Build the dashboard first: the daemon embeds `web/dist` at compile time.

## Checks to run before a pull request

These are the checks CI runs (`.github/workflows/ci.yml`), with warnings as errors
(`RUSTFLAGS="-D warnings"`):

```sh
./scripts/check-wall-clock.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

`check-wall-clock.sh` enforces that event logic takes time from the injected clock, never
from the wall clock. CI also runs `cargo deny check` (advisories, licences, banned crates
and sources; see `deny.toml`).

Dashboard (see [`web/README.md`](web/README.md)):

```sh
cd web
pnpm typecheck
pnpm test
pnpm build
pnpm e2e        # Playwright, against the built dist
```

Python SDK (see [`sdk/python/README.md`](sdk/python/README.md)):

```sh
cd sdk/python
uv sync --frozen
PYTHONHASHSEED=0 .venv/bin/python -m pytest -q
```

Packs: `sfd packs check -c FILE` loads every pack with its fixtures and evaluations.

## Code style

- Format with `cargo fmt`; keep `cargo clippy` clean.
- **Keep comments minimal.** Write code that explains itself. Add a comment only for a
  reason the code cannot show (a constraint, a security rule, a non-obvious trade-off).
- Operator-facing behaviour belongs in the README of the crate that owns it. Update it in
  the same change.
- Do not invent time: use the injected clock.
- A new configuration setting must be classified as widening or not; the daemon's tests
  fail otherwise.
- Do not edit existing files in `crates/state/migrations/`. Add a new migration instead.
- Tests must not need network access or a live vendor account.

## Security-sensitive changes

Changes to egress, secrets, classification, model guard rails or authentication need a test
that shows the rule holds. Never report a suspected vulnerability in a public issue or pull
request; see [`SECURITY.md`](SECURITY.md).

## Licence

The project is licensed under Apache-2.0 (see `LICENSE`). By submitting a contribution you
agree that it is licensed under the same terms.

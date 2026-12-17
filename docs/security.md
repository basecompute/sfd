# Security

This page summarises the threat model: what is trusted, what is not, and what the daemon
does about it. The detailed rules are in the crate READMEs linked below. The project is
pre-release.

## Trust boundaries

| Party | Trust |
|---|---|
| The administrator and the configuration file | Trusted. File-only settings (`secrets`, `workers`, `worker_detectors`, `packs.directory`) cannot be changed through the API. |
| Dashboard and API users | Authenticated; limited by role, token scope and clearance. |
| Telemetry and whoever can write it | Untrusted. |
| Model output | Untrusted. Checked by the host against evidence. |
| Knowledge datasets and live lookup answers | Untrusted. Parsed strictly, bounded, shown to a model as untrusted. |
| Detection packs | Declarative data, bounded in size. A pack carries no command and cannot add a destination. |
| Python worker detectors | Run as the daemon's user. Process isolation, **not a sandbox**; their output is validated as untrusted. |
| Output destinations | Receive only what redaction allows. A status they send back needs a signed proof before it is applied. |

## Untrusted telemetry and prompt injection

Assume an attacker can write log lines. The stance is that telemetry is data and is never
instructions:

- Nothing in a record is executed, evaluated or looked up at ingest. Records are bounded
  in size, nesting and length, and rejected one at a time.
- In a model prompt, system text holds only the built-in preamble and the investigator's
  static instructions. Telemetry, evidence and earlier model output go into structured
  parts marked `untrusted`, rendered so that data cannot close its envelope or pose as a
  new part.
- The model is offered no tools and answers only in a fixed schema.
- The host validates every answer. A model cannot dismiss or lower a mandatory finding,
  close a finding, silence an output, or cause a lookup of anything that is not in the
  incident's own data. A failed or blocked model step is never treated as "cleared".
- Text shown in outputs (for example Slack) is sanitised so that mentions and links cannot
  be forged.
- Where priority lowering is enabled (it is off by default), the host also refuses to lower
  a finding's priority when anything the model was sent contains text that reads as an
  instruction, an approval or advice on how to handle the finding. This check is a phrase
  list and a test for prose in fields that normally hold names. It is a second barrier, not
  a guarantee: text that avoids the list passes it, and so does traffic that merely imitates
  an ordinary class (for example malware that uses a peer-to-peer protocol).

The host does **not** check whether cited evidence says what a model claims. The limits on
what a model can change exist for that reason. See [Architecture](architecture.md) and
[`crates/investigation/README.md`](../crates/investigation/README.md). What planted text
achieved against one local model is measured in
[Evaluation](evaluation.md#prompt-injection).

## Classification and clearance

Events carry a classification, from the source's `default_classification`, a preset's
minimum, or a label on the record. Record labels only ever raise it. A missing
classification reads as `unknown`, which is treated strictly.

- **Outputs** have a ceiling (`redaction.max_classification`) and an action when it is
  exceeded (`omit`, `mark` or `block`).
- **API and dashboard** responses are gated by the caller's clearance. A record above it is
  left out of lists, and a request for it by id answers exactly like a missing id.
- **Models** receive each part with its classification, so policy can minimise or deny it.
- **Live knowledge lookups** never send an indicator from data above the source's ceiling.

## Secrets

- Secrets never appear in configuration, only `secret://` references. They are resolved at
  use time and never stored, logged or printed.
- Each secret is a file in the secrets directory and is served only to the consumers and
  destinations named in `secrets.grants`. Environment secrets are off unless listed.
- The first-run setup token is written to a 0600 file; the console and logs name only the
  file.
- Service tokens are shown once, expire by default (90 days, at most 730), and an ingest
  token is bound to the sources it may push to.

## Audit log

Configuration changes, widening, knowledge lookups, dispositions and investigation steps
are recorded in an audit log in the state database. With `state.audit.key_ref` the log is a
keyed chain, verified at start and periodically; `sfd audit verify` and `sfd db check`
verify it on demand. With `state.audit.anchors`, chain heads are exported outside the data
directory so that a rollback of the database is detected.

Without a key, the chain detects accidental corruption only, not a writer with database
access. Keep a copy of the audit key off the host: backups do not contain it.

## Egress control

Egress is deny by default and per transport. Every destination of every output, source,
knowledge source and model provider must be in `egress.allow`, and each resolved address is
checked again before a connection is made. Redirects are not followed.
`runtime.network_mode: local-only` refuses public addresses even when listed. Any change
that widens what can leave needs an explicit confirmation and is audited; see
[Configuration](configuration.md).

## Backups

A backup is the state database only. It never contains secrets, the configuration file,
captures or unprocessed events. With an audit key configured, every backup carries a
signature, and restore refuses an unsigned one unless told otherwise. An unauthenticated
backup could have had users, tokens or configuration altered: always pass `--config` to
`sfd backup verify` so the signature is checked. See [Operations](operations.md).

## Other protections

- The data directory must be owned by the daemon's user with mode 0700, or the daemon
  refuses to start.
- The dashboard requires authentication, requires TLS off loopback, and answers only to the
  host names in `web.allowed_hosts`.
- The managed `nats-server` is reachable on loopback only and uses mutual authentication
  with keys generated at every start.
- Findings that come back through a source (an alert loop) are recognised by an origin
  marker that is verified, never trusted.

## Limits and residual risks

- A push source with its own listener has no TLS option; keep it on loopback or behind a
  TLS terminator.
- Transport captures are raw telemetry and may contain credentials and personal data.
- A Python worker has the daemon user's file and network access.
- An indicator that an attacker placed in telemetry can be looked up in a live knowledge
  source, if you configure one and the data's classification allows it.
- Whoever can write change records to a source trusted for context can make activity look
  planned. No source is trusted for context by default.

## Hardening

The recommendations are in section 14 of [`deploy/README.md`](../deploy/README.md). Apply
them before production. `sfd config check` should show no `WARNING` and no
`SECRET GRANTS MISSING`.

## Reporting a vulnerability

Please do not open a public issue. Open a private security advisory on the repository.
Include the version or commit, your configuration with secrets removed, and steps to
reproduce. See [`SECURITY.md`](../SECURITY.md).

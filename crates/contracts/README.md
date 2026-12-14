# sfd-contracts

The versioned, serialisable records every other SFD crate exchanges and stores (spec
section 6): events, observations, investigations, findings, evidence, entities, escalation
requests and decisions, the triage decision a model returns, identifiers, the injected
clock, canonical JSON and the canonical rule for neutralising untrusted text. Nothing in
this crate reads the wall clock: anything time-dependent takes a timestamp or a `Clock`.

## Module map

- `conventions`: severity, confidence, `Classification`, schema version.
- `ids`: identifier types and the deterministic id derivations.
- `canonical`: canonical JSON and content hashing.
- `clock`: the injected `Clock`.
- `common`: free-form attributes, `TimeRange`.
- `event`, `evidence`, `entity`, `finding`, `investigation`, `escalation`: the records.
- `triage`, `schema`: strict model-output types and their JSON Schemas.
- `ops_change`: change records (deployments, maintenance windows, scheduled jobs).
- `text`: neutralising untrusted text for display.

## Compatibility policy

- Every persisted record carries `schema_version` (`"<major>.<minor>"`, currently `1.0`).
  Minor versions only add optional fields. `validate()` rejects an unsupported major.
- Host records and telemetry-facing types tolerate unknown fields on read. The unknown
  fields are ignored and not preserved, so a reader on an older minor version must not
  read-modify-write a newer record. No telemetry-facing type uses `deny_unknown_fields`.
  Domain-specific data belongs in the free-form `attributes` maps.
- Model output (`triage::TriageDecision`, `escalation::ModelEscalationRequest`) is strict:
  unknown fields and unknown enum values are errors, and `parse()` also applies the
  per-decision rules and size bounds. A JSON Schema match is necessary but not sufficient;
  always call `parse`. An invalid or timed-out model response is never a dismissal.
- Enum values are `snake_case` strings. Optional fields are omitted when empty.
- Stored events are never mutated. A correction is a new event whose `corrects` names the
  event it corrects.

### Enum values across versions (operational caveat)

Many enums are stored inside persisted documents (investigation status and reasons, step
kinds, escalation status, finding status, revision change kinds, evidence availability and
others). An older build that reads a value added by a newer build fails to deserialise the
whole document. Only `Classification` degrades (to `unknown`). Nothing is silently
misread, but the record is unreadable to that build.

- Single node: acceptable. The binary and its store upgrade together. Rolling back to an
  older binary after newer values were written is a restore-from-backup operation, not a
  supported live state.
- Multi-node: not supported. Mixed-version clusters would need a catch-all variant for
  enums where degrading is safe, or writing new values only once every node is upgraded.
  Neither is implemented.

For the same reason, new kinds of finding change are recorded as an ordinary
`RevisionChange::Updated` naming the changed fields where possible: other crates match
`RevisionChange` exhaustively and stored histories must stay readable.

## Security rules

- **Classification** (`conventions::Classification`): `public < internal < confidential <
  restricted`, plus `unknown` for a missing or unrecognised label. `unknown` is handled as
  `restricted` in every policy decision. The type deliberately does not implement
  `PartialOrd`/`Ord`; compare through `effective()`, `join()`, `permits()` or `raise_to()`.
  Deserialising never fails on an unrecognised label (it reads as `unknown`), and a missing
  field is the same as `unknown` on the wire. A finding's classification can only rise.
- **Untrusted text** (`text`): model-written and telemetry-derived text is data. This
  module is the single implementation every crate uses before such text is stored for
  display, rendered by a sink or shown by the API. It replaces with U+FFFD: control
  characters (category Cc) except `\n` and `\t` (`\r` is replaced), every format character
  (category Cf: bidi embeddings, overrides and isolates, zero-width characters, BOM, tag
  characters and the rest), U+2028 and U+2029, and the control pictures block
  U+2400-U+243F. The inline variant also replaces `\n` and `\t`. Replacement is one for one
  per scalar value and idempotent. The `_bounded` variants keep at most `max_chars`
  characters and append `…[truncated N chars]`, so a bounded result can exceed `max_chars`
  by the marker's length; apply a bound once, to the original text.
- The Cf table is generated from the Unicode Character Database (`UNICODE_VERSION`,
  currently 17.0.0) and must be regenerated after a Unicode release. The tests check that
  it is sorted, non-overlapping and contains the bidi and invisible code points.
- **Model-cited identifiers** are not parsed as record ids. Model output carries
  `CitedRef`s, which the host resolves.
- **Change records** (`ops_change`): whoever can write a change record can make activity
  look planned, so the host keeps one only from a source an administrator marked as trusted
  for context. A record must name what it affects (exact entities, or a type with an id
  prefix of at least `MIN_PREFIX_CHARS` characters; there is no "everything" selector), has
  at most `MAX_TARGETS` targets, a window no longer than the limit the host passes, and its
  free text is neutralised and bounded.
- An escalation is a request for more reasoning capability, not a provider permission or a
  severity change. SFD, not the model, decides whether and where it runs.

## Design decisions

- **Canonical JSON** (`canonical`, "SFD canonical form v1"): no insignificant whitespace;
  object keys sorted by UTF-8 bytes; arrays keep their order; strings escaped as
  `serde_json` does; a float with no fractional part and magnitude below 2^53 is printed as
  an integer (`1.0` becomes `1`), so a value does not hash differently depending on how a
  producer wrote it. It is close to RFC 8785 but not the same (JCS orders keys by UTF-16
  code units and uses ECMAScript number formatting). Changing any rule changes derived ids,
  so the form is versioned through the hash domain string. Payloads that need hash-stable
  non-integral numbers should carry them as strings.
- A consequence: `2.0` reads back from storage as `2`, so plain `serde_json::Value`
  equality fails after a round trip. Compare free-form values with
  `canonical::canonical_eq` / `canonical_eq_as_json`.
- **Deterministic ids** (`ids`): every derived id is `<prefix>` plus the first 32 hex
  characters of SHA-256 over length-prefixed fields that start with a versioned domain
  string (`sfd.event_id.v1` and so on). Use `derive` wherever a live run and a replay must
  agree and `generate` only for records that are never replayed.
  - `EventId`: tenant and source are part of every basis (native record id, partition and
    offset, or canonical content plus event time), so the same payload from two sources is
    two events, and redelivery or replay of a record dedupes by id.
  - `FindingId`: tenant, dedupe key and an incarnation (for example the id of the
    observation that opened the finding), which separates successive findings for one key.
  - `ObservationId`: one detector version, one dedupe key, one window. A correlator's
    composite also hashes the sorted, de-duplicated input references, so re-emissions with
    different inputs do not collide.
  - `EvidenceId`: what the record points at plus the content hash. Retrieval time,
    availability and the excerpt are excluded, so re-fetching the same content yields the
    same record. Pass the content hash whenever there is one.
- **Identifier alphabets**: tenant and name ids are 1-64 characters of `[a-z0-9_-]`, safe
  in stream subjects and storage keys. Prefixed record ids are `<prefix><body>` with a body
  of 1-96 such characters.
- **`TimeRange`** is half-open, `[start, end)`, so consecutive detector windows tile time
  without overlapping; `[0, 5)` and `[5, 10)` do not overlap. The one exception is
  `start == end`, which denotes that single instant. Deserialising rejects `end < start`.
- **Finding lifecycle** (`finding::FindingStatus`): closed states (`resolved`,
  `suppressed`, `false_positive`) only leave through `open`, and nothing moves back to
  `open` from an active state. On recurrence: an active finding is updated in place; a
  suppressed one records the recurrence only; a resolved one reopens if policy allows and
  the recurrence is within the reopen window, otherwise a new finding starts; a false
  positive reopens only if policy allows, otherwise the operator's verdict stands.
- **Observed times**: `first_observed_at` only moves earlier and `last_observed_at` only
  later; late or replayed data is not an error. The one way to move `last_observed_at`
  back is `Finding::clamp_observed_times`, which repairs a time beyond a caller-chosen
  bound (normally the engine clock's `now + max_future_skew`) and is a no-op otherwise, so
  it is safe to call on every load. The reopen window compares the recurrence's event time
  with `closed_at`, which is clock time.
- **Investigation lifecycle** (`investigation::InvestigationStatus`): a worker crash does
  not change the status; the investigation resumes from its last checkpoint while still
  `running`, so `failed` is reserved for failures a retry cannot fix. `waiting -> completed`
  is the wait-expiry path and marks the result incomplete. A finding of an investigation
  that ended without complete analysis is marked `incomplete` or `denied` and is never
  presented as cleared.
- **`Clock`**: detectors, correlators and processors take time from the injected clock,
  never from the operating system, so live and replay runs are comparable.

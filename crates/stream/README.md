# sfd-stream

Durable event transport. The `EventStream` and `StreamConsumer` traits describe a bounded,
durable, at-least-once transport of opaque messages (bytes plus headers) between ingestion
and the event pipeline. There are two implementations:

- `InProcessStream`: in memory, driven by an injected clock; for tests and replay.
- `JetStreamStream`: NATS JetStream; for production.

Callers must commit their state first, then ack, and must be idempotent by message id.
Delivery is at-least-once, never exactly-once.

## Module map

| Module | Purpose |
|---|---|
| `transport` | The traits, limits, retention modes, stats and errors |
| `memory` | `InProcessStream` |
| `jetstream` | `JetStreamStream` |
| `ledger` | Durable delivery-attempt bookkeeping for JetStream |
| `connect` | `ConnectionSettings` and `NatsPermissions` |
| `names` | Validated tenant, kind and partition names |

## Security rules

**Tenant isolation (`names`).** Every subject is `sfd.<tenant>.<kind>.<partition>`. The
alphabets of tenant ids (`[a-z0-9_-]{1,64}`), stream kinds (`[a-z0-9_-]{1,32}`) and
partition keys cannot contain `.`, `*`, `>` or whitespace, so a validated value can never
be a wildcard or span more than one subject token. Each (tenant, kind) pair is its own
stream with its own limits, dedupe window and consumer namespace. A consumer is bound to
one `StreamAddress`; no API accepts a free-form subject or filter.

**Connection (`connect`).**

- Only the configured servers are ever dialled, in the given order. Servers the broker
  advertises are ignored, so a broker cannot steer reconnects elsewhere. Host names are
  resolved on every connect and reconnect; give IP addresses to pin them.
- TLS is required for every server that is not on a loopback address, unless
  `allow_plaintext_remote` is set explicitly.
- Credentials are a `.creds` file, an nkey seed, a token, or user and password.

**Broker authorisation (`NatsPermissions::for_streams`).** It lists the subjects a client
needs for its streams: publishing and consuming, managing the stream and its durable
consumers, recovery, and the stream's delivery-attempt ledger bucket. The ledger is
granted with its stream, so it is never more exposed than the events themselves. Put these
in the server's `authorization` for the daemon's credential. A client holding permissions
for one tenant's streams cannot read, write or recover another tenant's streams or
ledgers. Without authentication, anyone who can reach the NATS port can forge events, ack
or purge them, and write attempt counts so that messages surface as exhausted.

## Guarantees and operational notes

**Durable publish.** `publish` returns only after the message is stored. A publish whose
message id was already stored within the dedupe window returns `PublishOutcome::Duplicate`
and stores nothing. Publish dedupe remembers ids for `dedupe_window` even after a message
was acked and removed.

**Redelivery.** A delivery not acked within `ack_wait`, including after a consumer crash,
is redelivered with an incremented delivery count.

**Settlement.** `Ok` from `ack`, `nak` or `term` means the broker confirmed it. An error
means the outcome is unknown and the message may be redelivered; no error loses a message.
Settling a delivery fetched before the transport reconnected fails at once with
`StreamError::StaleDelivery`, because an unclean broker restart can lose its record of
recent deliveries and never answers for them.

**Bounded retries are never silent.** After `max_deliver` attempts a message is returned in
`Batch::exhausted` and keeps being surfaced there, once per `ack_wait`, until the caller
settles it. On JetStream the server-side `max_deliver` is unlimited and this crate
enforces the bound.

**Delivery counts across broker restarts (`ledger`).** An unclean broker restart rolls its
delivery counts back, and a consumer reset clears them. The client keeps `max_deliver`
exact by combining an in-memory high-water mark, a durable record in a JetStream KV bucket
written before handing out any delivery with count 2 or more, and durable reset markers.
First deliveries cost nothing extra. Counts never decrease while one `JetStreamStream`
lives. If the client process restarts as well, counting resumes from the broker's
persisted count, which after an unclean broker stop can be lower than the true count.

**Bounded storage, no silent loss.** Every stream uses discard-new: a full stream refuses
publishes with `StreamError::Full` (or makes publish wait, see `OnFull`) and counts them in
`TransportMetrics::rejected_full`. Stored messages are never evicted to make room.

- `Retention::Limits` (default): messages are removed only by `max_age`, so the limits
  bound a time window. Any number of durable consumers.
- `Retention::WorkQueue`: a message is also removed once the single consumer acks or terms
  it, so the limits bound the unprocessed backlog and backpressure tracks consumer lag.
  Exactly one durable consumer; opening a second name fails with `InvalidConfig`.
- A stream's retention mode cannot be changed in place.

**`max_age` expiry is independent of acknowledgement.** A message not settled within
`max_age` is removed anyway. `ConsumerStats::expired_undelivered` reports messages removed
before they were ever delivered: a coverage gap that must be reported. It is a
point-in-time gauge; for an exact record, watch for jumps in `stream_sequence` between
consecutive first deliveries.

**Ordering.** First deliveries are in stream-sequence order, which is publish order for
publishes that do not overlap in time. Redeliveries are handed out before new messages but
after messages already delivered, so with `max_ack_pending > 1` a redelivered message can
be processed after later ones. With `max_ack_pending = 1` processing order is strictly
stream order, including across retries. Concurrent publishes have no defined relative
order.

**In-order recovery (`StreamConsumer::recover_in_order`).** It makes every outstanding
delivery of a durable consumer immediately redeliverable, in stream order, with delivery
counts kept. Strict order across crashes holds for a caller that calls it at startup
before the first fetch, settles each batch completely before the next fetch (naking
failures without delay), and calls it again after any unconfirmed settlement or a change
of `connection_epoch`. Without it, an abandoned delivery returns only after `ack_wait`,
after newer messages. No live session may hold unsettled deliveries of the consumer when
it is called.

**Batch publish.** `publish_batch` attempts every message once in order. Under
`OnFull::Wait`, refused messages are retried in order until the timeout. A retried message
is stored after everything stored before it, so batch order is preserved when the failed
messages are a suffix of the batch, and can be violated when an earlier message was
refused and a later one fitted. The returned sequences show the actual order.

**Stream identity.** `StreamStats::incarnation` changes when a stream is deleted and
created again (sequences restart) and never repeats, so positions persisted by a consumer
can be validated against it.

**In-process stream.** All time-dependent behaviour is evaluated against the injected
clock, never against timers, so a manual clock makes it deterministic. Durable consumer
positions survive re-opening a consumer handle but not dropping the `InProcessStream`.

## Design decisions

- **Settlement uses the double-ack protocol,** bounded by `JetStreamConfig::settle_timeout`,
  so `Ok` always means the server confirmed.
- **Publish sets a message id and the expected stream name** and awaits the publish ack.
- **`recover_in_order` has a default implementation that returns an error,** so a wrapping
  consumer that forgets to delegate is noticed instead of silently skipping recovery.
- **`Delivery::settle_all` settles concurrently,** so the total time is bounded by one
  settlement's timeout. An unconfirmed settlement may still have reached the broker;
  either way the message is safe, at worst redelivered.

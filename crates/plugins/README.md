# sfd-plugins

The plugin contracts: the stable interfaces that detectors, correlators, query providers
and sinks implement, and the host-side seams that connect the stages of the intelligence
pipeline. Other crates depend on this API; extend it, do not break it.

```text
events -> detectors -> observations (+ evidence snapshots)
       -> correlators -> composite observations
       -> observation consumers (finding engine: findings + outbox rows)
commit -> ack;   afterwards, outside the transaction:   outbox -> sinks
```

Everything above the commit runs inside the event pipeline's single write transaction, so
detector state, observations, evidence, findings and outbox rows commit atomically before
the stream messages are acknowledged.

## Rules every plugin must follow

- Time comes from the supplied clock and from event times only. No wall clock, no unseeded
  randomness, no dependence on arrival order within the allowed lateness, and no
  dependence on batch boundaries: the host may split or merge batches.
- Detectors and correlators have no side effects other than through the state handle they
  are given. They may be re-run for a batch whose transaction did not commit.
- Plugins never see another tenant's data, raw storage, credentials or the network.
- An observation consumer writes its effects through the same transaction and must not
  perform external side effects; delivery happens from the outbox after commit. It may be
  re-run for a transaction that did not commit, never for one that did.

## Security rules

- **State is private (`state`).** The host binds the state handle to the open write
  transaction and to a namespace derived from the component's id, so a plugin cannot name
  another component's or tenant's state. Writes become durable only if the transaction
  commits.
- **Queries are host-controlled (`query`).** A query provider retrieves bounded evidence
  from an existing system without copying its data into SFD. Every query is read-only,
  bounded in time range and result size, and typed. The host, not the model, decides which
  capabilities an investigation may use.

## Operational notes

- **Failure scope (`PluginError`).** For a detector or correlator, an error, invalid
  output, a panic or an exceeded resource bound fails only that plugin for that batch: its
  state writes are discarded and its inputs are recorded as missed coverage. A repeatedly
  failing plugin is disabled by a circuit breaker and shown in health. For an
  `ObservationConsumer`, an error fails and retries the whole transaction, because
  dropping a consumer's work would lose findings.
- **Observation order (`detect`).** Within one transaction, observations are given in a
  deterministic order: window start, then window end, then observation id. Across
  transactions they arrive in commit order, and which observations share a transaction
  depends on batch size. A correlator whose result must not depend on batch boundaries
  decides from the lookup, not from arrival order, and treats earlier decisions as
  revisable.
- **Watermark obligation of the host.** A correlator may hold its input until
  `CorrelatorInput::low_watermark` passes it. The host therefore calls every correlator
  whenever that value advances, including with no new observations, and at least once on
  idle flush. Without that call, held input is never released.
- **State encoding.** State values should be compact and have a deterministic byte
  encoding, because state digests are compared between live and replay runs. `scan` is in
  ascending byte order of the key.

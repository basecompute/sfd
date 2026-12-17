# Architecture

Superfluid Defence is one daemon, `sfd`. It serves the API and the embedded dashboard,
keeps its state in SQLite under a data directory, and uses a NATS JetStream server (managed
as a child process, or external) as its durable event stream.

## The pipeline

```
 telemetry                                                        your tools
 ---------                                                        ----------
 files, syslog,      +--------+   +--------+   +-------------+   +---------+
 Kafka, NATS,   ---> | ingest |-->| detect |-->| investigate |-->| deliver |--> webhook, chat,
 OTLP, HTTP          +--------+   +--------+   +-------------+   +---------+    paging, tickets,
                      normalise    packs:        local model,     redaction      SIEM, email
                      to events    rules,        checked by       by
                                   baselines,    the host         classification
                                   correlations        |
                                                       v
                                         knowledge sources and case memory
                                         (local copies; live lookups only if configured)
```

1. **Ingest.** Sources turn external records into normalised events. A record that cannot
   be normalised is rejected on its own, counted and kept in a bounded list of recent
   rejections; it is never dropped silently and never stops the source.
2. **Detect.** Detection packs (rules, baselines, correlations) turn events into
   observations and findings.
3. **Investigate.** Optional. A local model triages each finding. Escalated findings go to
   a stronger stage, worked by a team of specialists and a lead.
4. **Knowledge and case memory.** Investigators can look things up in sources you
   configure, and see how similar earlier cases ended.
5. **Deliver.** Findings go to outputs, with redaction based on each output's
   classification ceiling.

## What is deterministic

Ingestion, detection, incident linking and delivery are deterministic host code. Event
logic takes time from an injected clock, and the same input bytes always give the same
normalised event. Recorded input can be replayed through the configured pipeline with
`sfd replay run`; two runs of the same input with the same packs and configuration give the
same determinism digest (see [Detection packs](detection-packs.md)).

Without an `inference` section there are no model calls at all, and findings stay
`analysis_state: not_requested`. Deterministic findings are created and delivered before
any investigation runs; an investigation only ever adds revisions to the same finding.

Model output is not deterministic. That is why everything a model says is checked by the
host, and why replay never calls a model.

## What a model may and may not do

The rules below are enforced in host code, outside the model.

A model may:

- give a structured triage decision (`dismiss`, `emit_finding` or `abstain`) with
  citations of the evidence it was sent;
- ask for evidence by naming a read-only capability offered to it;
- ask for escalation to a stronger stage (advisory: the escalation gate decides);
- recommend that a finding is likely benign, citing facts the host computed.
- recommend a lower priority for a finding it keeps, naming a class of ordinary activity and
  citing the evidence (only if `investigations.priority_lowering` is enabled; off by default).

A model may not:

- **dismiss or lower a mandatory finding.** Findings from mandatory rules are never
  suppressed and their severity is never lowered.
- **close a finding.** A `dismiss` is recorded as an unconfirmed assessment; the finding
  stays open.
- **silence an output.** A likely-benign recommendation alone only lowers priority.
  Delivery stops only after an operator confirms it. A lowered priority can never be
  confirmed and never stops delivery.
- **lower priority freely.** Where it is enabled, the host refuses it for mandatory, critical
  and closed findings, above a configured severity, while another open finding exists on the
  same entity, when the same answer raises the severity, and when anything the model was
  sent contains instruction-like text. An operator can clear it; a later rise in severity
  clears it.
- **make an incident look safe by failing.** An invalid, timed-out or blocked model step is
  never a dismissal. An analysis that could not run is reported as pending, incomplete or
  denied, never as cleared.
- **invent evidence.** A citation of anything the model was not sent makes the whole answer
  invalid. A fact without usable evidence is kept only as a hypothesis.
- **look up anything that is not in the incident's own data.** A knowledge lookup may name
  only an indicator the host itself found in the finding, its observations and evidence.
- **use tools, choose destinations or change budgets.** No tools are offered to the model.
  The host binds query parameters, enforces limits and decides where data may go.
- **move severity freely.** Changes need a validated fact, are bounded per stage, and never
  go below the deterministic rule's severity.

One thing is not checked: whether cited evidence really says what the model claims. For
that reason model facts and a lowered priority are attributed to the model stage in the
finding's history, and the limits above apply regardless.

Telemetry is treated as untrusted text throughout. See [Security](security.md).

## Data that stays local

- State (findings, evidence, audit log, case memory, knowledge datasets) is in the SQLite
  database in the data directory.
- Egress is deny by default: every outbound destination must be listed in `egress.allow`,
  per transport. With `runtime.network_mode: local-only` public addresses are refused even
  when listed.
- Models are local by default. Hosted inference needs several explicit settings together
  (an enabled hosted provider, `runtime.network_mode: external`, an egress rule, a policy
  that allows it, and an escalation budget).
- Knowledge sources default to `local` mode, which sends nothing. A live lookup sends only
  the indicator being looked up; see [Knowledge](knowledge.md).
- Prompts, completions and model reasoning are never stored or shown. Only the validated
  structured decision and a short structured rationale are kept.

Anything that widens what leaves the machine needs an explicit confirmation; see
[Configuration](configuration.md).

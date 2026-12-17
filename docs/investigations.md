# Investigations

An investigation is a model's examination of a finding the deterministic layer has already
raised. It adds revisions to that finding; it never replaces it. Investigations are
optional: without an `inference` section there are no model calls and findings stay
`analysis_state: not_requested`.

References: [`crates/investigation/README.md`](../crates/investigation/README.md) for the
rules, [`crates/daemon/README.md`](../crates/daemon/README.md) for configuration.

## Triage

For each finding the policy investigates, the host builds a bounded *packet*: the finding,
the triggering observation, evidence, host-computed facts and, when configured, knowledge.
Telemetry-derived parts are marked `untrusted`. A model role answers with a structured
decision: `dismiss`, `emit_finding` or `abstain`. The host validates the answer against the
packet before anything is applied:

- a citation of anything that was not sent makes the answer invalid;
- a fact without usable evidence becomes a hypothesis;
- a severity change needs a validated fact, is bounded, and never goes below the
  deterministic rule's severity;
- a `dismiss` is an unconfirmed assessment. The finding stays open.

The model may ask for more evidence by naming a read-only capability offered in its packet.
The host checks permission, binds the parameters and bounds the result.

With `inference` but no `escalation`, triage is all that runs.

## Escalation

A finding can go to a stronger stage. The escalation gate decides, from configuration and
host state; a model's request is only advisory. The gate checks, among other things,
whether escalation is enabled, whether model requests are accepted, stage limits, whether a
route is eligible under the data policy, approval rules, rate limits and budgets. A hosted
route is used automatically only if you allow it; otherwise it needs approval or is
skipped.

## Swarm: specialists and a lead

With `investigations.swarm` (on by default), an approved escalation stage is worked by a
small team instead of one call.

- **The host picks the team** from the finding, not from anything a model wrote. Built-in
  roles: `network`, `identity_endpoint`, `cloud`, `ai_operations`, `threat_intel`,
  `historian`. A pack can declare up to four more.
- **Each specialist** sees its part of the packet and returns a report: facts with the
  evidence that shows them, hypotheses, what it could not determine, and a leaning
  (`harmful`, `benign`, `inconclusive`). It may ask once for evidence. Every guard rail of
  the single investigator applies to each specialist.
- **The lead** is one more call. It sees the validated reports and the host facts, but no
  telemetry or evidence. It answers in the ordinary decision shape and may cite only the
  reports.
- With fewer than `quorum` valid reports there is no lead call, and the finding is left
  exactly as the deterministic stages wrote it.
- With too few matching roles, the single investigator runs as before.

```yaml
investigations:
  swarm:
    enabled: true
    max_specialists: 4
    min_specialists: 2
    max_parallel: 2
    quorum: 2
    lead_reserve_percent: 25
```

Specialists do not talk to each other, and a swarm runs once per investigation.

## The likely-benign disposition

A model cannot close a finding or lower its severity. It may recommend that a finding is
*likely benign*, citing facts the host computed. The host honours the recommendation only
when its own rules hold, including:

- the finding is not from a mandatory rule, not critical, and open;
- none of its observations came from a rule that is never eligible (for example an IDS
  signature, an intelligence match or a correlated composite);
- a host fact supports it: either enough earlier occurrences of the same activity on enough
  distinct days at the same time of day, with the same destination and a similar magnitude,
  or a change record from a source you have marked as trusted;
- nothing contradicts it, such as another open finding on the same entity.

What then happens, in two steps:

1. **Unconfirmed: priority only.** The finding stays open at its severity, gains an audited
   `disposition`, and its `priority` becomes `low`. Delivery does not change. A model's
   recommendation alone never silences an output.
2. **Operator confirmation stops delivery.** Once an operator confirms the disposition
   (`confirm_disposition`), outputs stop receiving the finding unless they set
   `deliver_likely_benign: true`. The finding remains fully visible through the API.

A later observation that breaks a rule clears the disposition, and the finding is delivered
again as an update with the reason. An operator can also clear it.

```yaml
investigations:
  benign_disposition:
    enabled: true
    lookback: 30d
    min_occurrences: 5
    min_distinct_days: 5
    time_of_day_tolerance: 1h
    magnitude_factor: 2.0
    change_records: true
    max_change_window: 24h
```

Change records are events of kind `ops.change`, pushed through a source marked
`trusted_for_context: true` (default false). Enabling the disposition, loosening a
threshold or trusting a source needs a widening confirmation; see
[Configuration](configuration.md).

## Lowering priority

Off by default. With `investigations.priority_lowering.enabled: true` a triage stage may also
recommend a lower *priority* for a finding it keeps, when the evidence it cites identifies the
activity as a recognisable, noisy but ordinary class (peer-to-peer file sharing,
content-delivery or software-update traffic, a connectivity check). It must name the class
and cite the evidence. The trust is deliberately one-sided: a model stays free to raise a
finding and gains only this one way to make it less urgent.

The host records the recommendation as a `low_priority` disposition, and only when all of
these hold:

- the finding is open, not critical, not from a mandatory rule, and at or below
  `max_severity` (default `medium`);
- the class is one of `classes`, and every cited part is evidence the stage was sent and
  cited in its decision;
- the same answer does not propose a higher severity and does not state high or unknown
  uncertainty;
- no other open finding of medium severity or higher at normal priority exists on the same
  entity (`require_no_concurrent_finding`);
- nothing the stage was sent contains text that reads as an instruction, an approval or
  advice on how to handle the finding (`refuse_instruction_like_text`). The check is coarse
  and errs towards refusing.

What a `low_priority` disposition does and does not do:

- The finding's `priority` becomes `low`. Its status and severity do not change, it stays in
  its incident at its severity, and outputs keep receiving it.
- It is not a likely-benign mark. It cannot be confirmed, so it can never stop delivery.
- It is attributed to the model stage in the finding's history and in the audit log, with
  the class and the evidence cited.
- An operator can clear it (`clear_disposition`). The host clears it when the finding's
  severity rises, when a mandatory observation arrives, when the finding is reopened, or
  when another finding on the same entity joins its incident.

A rule's `benign_disposition: never` does not prevent it: that setting is about the benign
mark. The host checks the bounds above, not whether the model read the evidence correctly.
Measured results, including what injected text achieved, are in
[Evaluation](evaluation.md#priority-lowering).

```yaml
investigations:
  priority_lowering:
    enabled: false
    max_severity: medium
    classes: [peer_to_peer, content_delivery_or_update, connectivity_check]
    require_no_concurrent_finding: true
    refuse_instruction_like_text: true
```

`security_testing` and `other_recognised` are further classes that can be listed. On traffic
alone a security-testing machine cannot be told from an attacker's, so they are not in the
default list.

## Incidents

Open findings that share an entity or an indicator, and whose activity lies within
`incidents.window` of each other, are linked into an incident, whichever pack raised them.
Linking is deterministic host code. It never merges or changes a finding.

- A finding is in at most one incident; an incident has at most `max_members` findings.
- An incident's severity is the highest of its members that are not marked likely benign. A
  member whose priority a model stage lowered still counts.
- When a finding joins an incident that holds a likely-benign or lowered-priority finding on
  the same entity, that disposition is cleared.
- An investigation of a member sees a short listing of its siblings (type, pack, severity,
  status), never their text.

```yaml
incidents:
  enabled: true
  window: 24h
  max_members: 32
```

View them with `sfd incidents list -c FILE` and `sfd incidents show <incident-or-finding-id>
-c FILE`, or `GET /v1/incidents`. Outputs carry `incident_id` on each finding; there are no
incident-level deliveries.

## Budgets and admission

- Each investigation has bounded tokens, wall time and evidence queries. A swarm adds no
  budget: the host divides what is left between the lead (reserved first) and the
  specialists.
- Hosted cost has a per-investigation cap and a per-tenant daily limit
  (`max_hosted_cost_usd_per_investigation`, `max_hosted_cost_usd_per_tenant_day`).
- Admission limits how many findings of one group are investigated per window, as a defence
  against alert storms. Mandatory-rule findings are always admitted while the urgent queue
  has room. A refused admission is recorded, and the finding is marked `incomplete`.
- A specialist that fails or times out is skipped; it never fails the investigation.

## Running with a local model server

Any local OpenAI-compatible server works (for example Superfluid or llama.cpp).

```yaml
inference:
  providers:
    local:
      type: superfluid            # or openai-compatible
      endpoint: http://127.0.0.1:8453
      trust_zone: local
      enabled: true

egress:
  allow:
    - {host: 127.0.0.1, ports: [8453], class: loopback}
```

You then need to:

1. Map the role the packs ask for to a provider and model in `inference.roles`
   (`investigator: {primary: {provider: ..., model: ...}}`).
2. Grant roles and evidence scopes per pack where the defaults are not enough
   (`investigations.pack_roles`, `investigations.pack_scopes`). For example the
   compute-infrastructure pack needs the `metrics` scope.
3. Run `sfd config check -c FILE`. It prints, per enabled pack, whether each grant is given
   and names what is missing. Without `--offline` it also contacts the model server with
   read-only capability requests.

Small local models can be slow; the timeouts (`investigations.max_duration`,
`investigations.triage.call_timeout`) are described in the annotated example configuration.

## Limits

- The host does not check whether cited evidence says what the model claims.
- The pack evaluations use a scripted model. They test the wiring, not model quality.
- Replay (`sfd replay run`) never calls a model.

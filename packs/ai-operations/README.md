# ai-operations

MVP AI-operations pack: agent and inference telemetry, from **metadata only**.
All fixture data in `fixtures/` is **synthetic**, produced by the seeded generator in
`crates/packs/tests/support/generator.rs` (regenerate with
`SFD_REGENERATE_PACK_FIXTURES=1 cargo test -p sfd-packs --test fixtures_generated`).

## Data requirements

Spans shaped after the OpenTelemetry GenAI semantic conventions (status: Development;
`open-telemetry/semantic-conventions-genai`, `docs/gen-ai/{client-inference,execute-tool,
client-invoke-agent}.md` as of 2026-12-11), exported as JSON lines: span fields
(`start_time`, `end_time`, `duration_ms`, `status.code`) plus the span attributes as **flat
dotted keys**, exactly as the conventions name them (`"gen_ai.usage.output_tokens": 256`),
mapped by `fixtures/mappings/otel-genai-spans.yaml`. Detector and rule paths read the flat keys
quoted (`attributes["gen_ai.usage.output_tokens"]`). The event kind is
`genai.<gen_ai.operation.name>`.

The same spans exported by an OpenTelemetry Collector are mapped to the same events by the
pack's OTLP mapping (below).

| Event kind | Required | Attributes used |
|---|---|---|
| `genai.execute_tool` | yes | `gen_ai.agent.id` (entity `agent`), `gen_ai.tool.name` (entity `tool`), `gen_ai.tool.type`, `status.code` |
| `genai.chat` | yes | `gen_ai.agent.id`, `gen_ai.request.model` (entity `model`), `gen_ai.usage.output_tokens`, `status.code` |
| `genai.invoke_agent` | optional | `gen_ai.agent.id`, `duration_ms` |

**Content is never required.** No detector, rule, correlation or evidence excerpt reads
`gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.call.arguments` or
`gen_ai.tool.call.result`. Where an exporter captures them (opt-in in the conventions), the
record must carry `labels.classification: confidential` (or higher): the mapping reads that
label, which only ever raises the event's classification, so the data policy (evidence
snapshot ceiling, egress) has something to act on. The `unexpected-tool-access` fixture
contains such records.

Without `genai.invoke_agent` the stalled-workflow detector cannot run (the pack is reported
degraded). Without `genai.chat` the token monitor and the runaway correlation's token input
cannot run.

## Coverage

| Component | Kind | What it detects |
|---|---|---|
| `repeated-tool-calls` | rate | More than 40 calls of one tool by one agent in 5 min |
| `new-tool-use` | novelty | An agent calls a tool it never used after a 4 h learning period |
| `stalled-workflow` | threshold | An agent invocation lasting longer than 10 min |
| `agent-rules` | CEL rules | >= 10 failed tool calls (or >= 10 failed model calls) per agent in 10 min; any call of a privileged tool (`shell_exec`, `export_customer_db`, `delete_records`), **mandatory** |
| `token-consumption-anomaly` | monitor | Output tokens per agent per 15 min at least 3x (and z >= 6) the agent's baseline while its chat request volume stayed within 25 % (`chat-volume-stable`); demand surges are recorded, not alerted |
| `runaway-agent` | correlation | Two of {repeated tool calls, tool failure burst, abnormal tokens, stalled workflow} on one agent within 1 h |

**Not covered** (and not claimed): prompt-injection indicators and other content-level
attacks need the optional content fields and model-assisted analysis;
unauthorised data movement is covered only where it goes through a privileged tool.

## Fixtures and evaluations

Eight hours, four agents, one invocation per agent every 4 minutes (2 chats, 0-3 tool calls):

| Fixture | Label | Contents |
|---|---|---|
| `tool-call-loop` | anomaly | agent-2 calls `search_kb` every 6 s for 30 min, 60 % timing out |
| `token-spike` | anomaly | agent-3's output tokens per chat rise 6x for 05:00-06:00 at unchanged request volume |
| `unexpected-tool-access` | anomaly | agent-1 calls `shell_exec` twice at 05:10 (arguments captured, labelled confidential) |
| `stalled-workflow` | anomaly | an agent-4 invocation runs for 30 min and times out |
| `benign-high-variance` | benign | invocations of 5-400 s, token volume 0.4x-1.6x per window, tool bursts, 4 % tool errors, and a 4x demand surge on agent-3 05:00-06:00 |
| `benign-data-gap` | benign | the collector is silent 03:00-04:30 |

## Through an OpenTelemetry Collector

`fixtures/mappings/otel-genai.otlp.json` is the pack-owned OTLP mapping: the ingest crate's
`ai_operations` preset (kind `genai.<gen_ai.operation.name>`, flat layout, entities from the
span attributes, identity = span id) plus `classification_attribute: labels.classification`
(and that attribute excluded from the data), so a span whose exporter captured optional
content and labelled it confidential is classified confidential in the OTLP shape exactly as
in the JSON shape. A test checks that the copy and the preset produce identical events apart
from that. Because span identity is the span id in both shapes, the OTLP fixtures
`otlp-unexpected-tool-access` (anomaly) and `otlp-benign-data-gap` (benign) produce the very
same findings, ids included, as their JSON twins.

## Investigation

`investigators/ai-operations-investigator.yaml` is the pack's default investigator: model role
`investigator`, evidence only from SFD's own state (scope `sfd`: the agent's history, related
findings and profile), instructions in `prompts/agent-triage.txt`, excerpts bounded to 400
characters. It never requests prompts, model outputs or tool payloads, and the packet does not
carry them (no detector or rule copies them into evidence).

What it can establish: whether an agent's tool use, failures, token consumption or durations
depart from its own history, and whether several symptoms concern the same agent. What it
cannot: intent, compromise or prompt manipulation (that needs content and is not claimed). The
privileged-tool rule is mandatory: a model cannot dismiss it.

The `investigation:` blocks in `evaluations/tool-call-loop.yaml` and
`evaluations/unexpected-tool-access.yaml` are contract tests of this wiring with a scripted
model, not measurements of model quality.

Benign patterns (all three packs): they are not recognised automatically, and no pack hides a
finding because it might be benign. What happens today:

- **Model rollouts (compute-infrastructure):** a rollout is recorded deterministically
  (`model-rollout`, from the revision label of the node's own throughput samples). The compute
  investigator puts it in the triage packet as entity context, and its pack-context trigger
  (`recommend.escalate_when: related_signal_within`, 30 min) sends any finding on the node to
  the stronger stage after triage, as a host-policy escalation (`pack_context_trigger`) through
  the deployment's gate, with the rollout stated to that stage as a host fact. The finding is
  delivered either way; whether the drop is the rollout's warm-up is the stronger stage's
  judgement, recorded as a hypothesis.
- **Nightly or other recurring jobs (network-security, ai-operations):** delivered as one
  finding with each recurrence recorded on it. There is no recurrence trigger yet, so nothing
  sends such a finding to the stronger stage because it recurs at the same hour; the network
  pack's telemetry (Zeek conn and dns) carries no structured change or schedule signal to
  trigger on, and entity attributes are not used as triggers (no attribute provenance).

Since the likely-benign disposition (see the daemon README, "Operational context and the
likely-benign disposition"): the host puts a recurrence fact and the trusted change records in
every triage packet, and may mark a finding `likely_benign` on a model stage's recommendation
when its own rules hold. The finding stays open at its severity; outputs skip it unless they
opt in. This pack's rules: `privileged-tool` (mandatory, a known condition) and
`runaway-agent` (`benign_disposition: never`) are never marked; the threshold and novelty
rules and the token-consumption monitor are eligible. The investigator also lists
`changes_for_entity`.

The investigators limit an investigation to 10 minutes of work (`limits.max_duration: 10m`): the deterministic
finding is delivered at once, and enrichment is worth having for about the time an on-call
engineer takes to pick a page up; a started model call always runs to its own timeout, and the
deployment's `investigations.max_duration` (default 120 s) and `duration_floor` govern the rest.

Deployment grants: the manifest requests `inference: investigator` and its `evidence.query`
scopes; the deployment decides, per pack.

- **Role:** map `investigator` in `inference.roles` (`investigator: {primary: {provider: ...,
  model: ...}}`) and grant it in `investigations.pack_roles` (the default `{"*":
  [investigator]}` does; explicit: `ai-operations: [investigator]`). Roles starting with `sfd-` are
  the escalation stages' and are refused at load in any manifest, investigator or monitor.
- **Scopes:** Its only scope is `sfd`, which the default `investigations.pack_scopes` (`{"*": [sfd]}`) already grants; an explicit entry is `ai-operations: [sfd]`. The built-in `sfd` query provider must stay enabled
  (`investigations.query.builtin`); through it the investigator sees only this pack's own
  observations and findings on an entity (plus any cross-pack read the deployment grants).
- **Cross-pack reads:** none requested. A pack whose correlators read another pack's signals
  lists them in `external_signals`, and the deployment grants each in
  `packs.cross_pack_reads: {<reader pack>: [<signal>, ...]}`; without the grant the set
  does not compile, and the intelligence stage withholds the observations itself.

Learning phase and its residual risk: volume-type baselines (`baseline-deviation`, baseline
`rate`) learn each key's first 24 h without judging it; during that day only windows above
`learning.population_factor` (default 100) x the detector's population median (recent normal
windows of all keys) are reported. So a key's first day can be taught any level up to that
floor, and used afterwards unreported by that detector (other detectors still apply).
For the token-consumption monitor on this pack's fixtures the population median is about
1,900 output tokens per agent per 15 min, so the floor is about 190,000: a new agent can be
taught up to that much in its first day unreported by the token monitor. The fixtures' benign
agents reach 5.4x the median, so a lower factor would fit them, but real agents differ far
more than these synthetic ones (models, tasks), so the default is kept; a deployment that
knows its agents are alike can lower it. `token-spike` and `benign-high-variance` start with
a normal learning day (2026-11-30) before the incident day.

The investigator also lists the knowledge capabilities (`knowledge_lookup`, `technique_lookup`,
`vulnerability_lookup`, `asset_lookup`, `similar_cases`, `runbook_for`); they are offered only when the
deployment has a `knowledge` section with sources that can serve them.

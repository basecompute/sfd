# sfd-connectors: native outputs

Every output below is an `outputs` entry beside `webhook`, `slack` and `otlp`. All of them
use the same machinery:

- **Egress.** The destination must be on the egress allowlist. It is checked when the config
  is loaded, and again on every resolved address before a connection is made.
- **Secrets.** Credentials are `secret://` references only. Each one is bound to this output
  and its destination origin.
- **Content.** The output's classification ceiling and redaction apply (`omit`, `mark` or
  `block`). Telemetry and model text passes through the canonical neutraliser.
- **Limits.** Each output has bounded fields and a bounded body (`max_body_bytes`), per-request
  timeouts, a concurrency and rate limiter, and bounded `Retry-After`.
- **Errors.** 408, 425, 429 and 5xx are retried. Any other 4xx is permanent, with the
  vendor's reason, bounded and sanitised, and with the credential scrubbed if it is echoed.
  Redirects are never followed.

Shared optional fields on every type:

- `min_severity`, `redaction`
- `timeout`, `connect_timeout`, `max_concurrency`, `rate_limit`, `queue_timeout`
- `max_response_bytes`, `max_body_bytes`, `max_retry_after`, `ca_file`

**Test notifications.** "Send test notification" (`POST /v1/outputs/{id}/test`) delivers a
`synthetic_test` finding through the normal path. Each type marks it as a test. PagerDuty
and Opsgenie close it at once, so no page is left open.

**Validation.** Every integration here was built from the vendor's public API documentation.
It was validated against a local fake of that API in `tests/`, **not a live account**.

## PagerDuty (`type: pagerduty`)

Events API v2. Each finding is one alert, keyed by `dedup_key = sfd-<finding id>`:

- Open findings `trigger` it. A new revision updates it. After a resolve, a new trigger
  raises it again (reopen).
- `send_acknowledge: true` sends `acknowledge` for acknowledged or investigating findings.
- Closed findings `resolve` it.

Severity mapping: info→info, low and medium→warning, high→error, critical→critical.

```yaml
- id: oncall
  type: pagerduty
  routing_key: secret://pagerduty-routing-key
  # api_base: https://events.eu.pagerduty.com   # EU service region
```

Vendor side: in PagerDuty, open Service → Integrations → Add integration → "Events API V2".
Store the integration key as the secret. Allow `events.pagerduty.com:443` (or the EU host)
in `egress.allow`.

## Splunk HTTP Event Collector (`type: splunk`)

Each finding revision is one event: `POST /services/collector/event` with
`Authorization: Splunk <token>`.

- `event` is the versioned finding document, the same as the webhook's `data`.
- The indexed `fields` are `sfd_event_id`, `sfd_finding_id`, `sfd_revision`, `sfd_severity`,
  `sfd_status`, `sfd_event_type` and `sfd_test`.
- HEC has no idempotency key. A retry after a timeout can store an event twice, with the same
  `sfd_event_id`, so dedupe on it in searches.
- Optional indexer acknowledgement (`indexer_ack: true` with `ack_channel`, a GUID) waits up
  to `ack_timeout` for the ack, then retries.

```yaml
- id: siem
  type: splunk
  endpoint: https://splunk.internal:8088
  token: secret://splunk-hec-token
  index: security          # optional; also source, sourcetype (sfd:finding), host
```

Vendor side: Settings → Data inputs → HTTP Event Collector → New Token. Allow the target
index. Enable indexer acknowledgement only if you set `indexer_ack`.

## Microsoft Teams (`type: teams`)

An Adaptive Card (1.4) is posted to a Teams Workflows webhook ("When a Teams webhook request
is received") or a legacy incoming webhook.

**Secrets and egress.** The full webhook URL is the secret. `endpoint` is its non-secret
origin, which egress approves and the dashboard shows. A secret URL on any other origin is
refused.

**Text safety.** Finding text goes only into `TextRun`s, which Teams does not render as
markdown. Link schemes are defanged.

**Lifecycle.** Each event (created, updated, resolved, reopened) posts one card. A webhook
cannot edit a card. A post is retried only when Teams refused it, so a timeout after
acceptance can show a card twice; both copies carry the same event id.

```yaml
- id: soc-channel
  type: teams
  endpoint: https://prod-12.westus.logic.azure.com
  webhook_url: secret://teams-soc-webhook
```

Vendor side: in the channel, open ⋯ → Workflows → "Post to a channel when a webhook request
is received". Copy the URL into the secret store. Allow its host in `egress.allow`.

## Opsgenie (`type: opsgenie`)

Alert API v2 with `Authorization: GenieKey <key>`. Each finding is one alert, with
`alias = sfd-<finding id>`:

- **Create.** Opsgenie de-duplicates open aliases, so a retried create never duplicates the
  alert.
- **New revision.** The same create, then idempotent `PUT` of the message, description and
  priority by alias.
- **Reopen.** After a close, the create opens a new alert with the same alias.
- **Close.** `POST /v2/alerts/{alias}/close`.

Priority mapping: critical P1, high P2, medium P3, low P4, info P5.

```yaml
- id: genie
  type: opsgenie
  api_key: secret://opsgenie-api-key
  region: eu               # us (default) or eu
```

Vendor side: Settings → Integrations → add an "API" integration with create and update
access. Store its key as the secret. Allow `api.opsgenie.com:443` or `api.eu.opsgenie.com:443`.

## Elasticsearch / OpenSearch (`type: elasticsearch`)

Each finding revision is one document: `PUT /<index>/_create/<_id>`.

- `_id` is the delivery's idempotency key, the outbox dedupe key. A retry of a document that
  is already stored gets `409 version_conflict`, which counts as success, so nothing is ever
  stored twice.
- `_create` also works for data streams.
- The document is the versioned finding event plus `@timestamp` and a flat `sfd` object.
- Auth is either `{type: api_key, api_key: secret://...}` (the `encoded` value, or `id:key`)
  or `{type: basic, username, password: secret://...}`.

```yaml
- id: es
  type: elasticsearch
  endpoint: https://es.internal:9200
  index: sfd-findings      # or a data stream, e.g. logs-sfd-default
  auth: {type: api_key, api_key: secret://es-api-key}
```

Vendor side: create an API key or role with `create_doc` (and `auto_configure` for data
streams) on the index. For a data stream, add an index template that matches the stream.

## Jira (`type: jira`)

Jira Cloud uses REST v3 with descriptions in Atlassian Document Format. Data Center and
Server use REST v2 with wiki text (`deployment: data_center`). Each finding is one issue,
labelled `sfd` and `sfd-<finding id>`.

**Finding the issue.** The delivery's `external_id` (the issue key) is used if it exists.
Otherwise the sink searches JQL for the label, so a retried create finds the earlier issue
instead of making a second one.

**Lifecycle.**
- Created: the issue is created with priority from severity via `priority_map`.
- New revision: `PUT` of summary, description and priority, plus one comment.
- Resolved: one comment, then `resolve_transition` (by id or name, with an optional
  `resolution`), unless the issue is already done.
- Reopened: when the issue is done, `reopen_transition` runs (if set).

**Idempotent comments.** Each comment carries `sfd-event: <event id>`. A retry does not post
it again.

**Text safety.** In ADF, finding text is only plain `text` nodes. In wiki text, it is only
inside `{noformat}` blocks, and any `{noformat` in the text is broken up so it cannot close
the block. Link schemes are defanged.

```yaml
- id: tickets
  type: jira
  base_url: https://acme.atlassian.net
  project_key: SEC
  auth: {type: basic, username: sfd-bot@acme.example, token: secret://jira-api-token}
  # Data Center: deployment: data_center, auth: {type: bearer, token: secret://jira-pat}
```

Vendor side: create a bot account with "Create issues", "Edit issues", "Add comments",
"Transition issues" and "Browse projects" on the project. Use an API token (Cloud) or a
personal access token (Data Center). Check the names of your workflow's resolve and reopen
transitions.

## ServiceNow (`type: servicenow`)

Table API on `incident`. Each finding is one incident with
`correlation_id = sfd-<finding id>` and `correlation_display = SFD`.

**Finding the incident.** The delivery's `external_id` (the sys_id) is used if it exists.
Otherwise the sink queries by correlation id. The Table API reads the database, so a
retried create always finds the earlier incident.

**Lifecycle.**
- Created: `POST` with short description, description, impact and urgency (from
  `severity_map`), plus your static `fields` (assignment group, category and so on).
- New revision: `PATCH` with a work note.
- Resolved: `PATCH state=close_state` (6 by default), with `close_code` and `close_notes`.
- Reopened: a resolved incident gets `reopen_state` (2 by default). A Closed or Canceled
  incident (final) is not reopened; a new incident is created instead.

**Work notes.** Each note carries `sfd-event: <event id>`. Grant the integration user read
on `sys_journal_field` so a retry never repeats a note. Without that read access, a retry
after a lost response can repeat a note, but never the incident.

```yaml
- id: itsm
  type: servicenow
  instance_url: https://acme.service-now.com
  auth: {type: basic, username: sfd.integration, password: secret://snow-password}
  fields: {assignment_group: Security Operations, category: security}
```

Vendor side: create an integration user with the `itil` role (or `rest_api_explorer` plus
`incident` write ACLs), and read on `sys_journal_field`. For OAuth, use
`auth: {type: bearer, token: secret://...}` and rotate the access token in the secret store.

## Syslog (`type: syslog`)

Each finding revision is one RFC 5424 message, sent over TLS (RFC 5425, the default, port
6514), TCP (port 601) or UDP (port 514).

- **Framing.** TCP and TLS use octet-counted framing. UDP sends one datagram per message.
- **Message layout.**
  - PRI is facility × 8 + severity. Severity: critical crit, high err, medium warning,
    low notice, info info. A resolve is always info.
  - TIMESTAMP is the revision time. HOSTNAME is `hostname`, or the deployment id if unset.
  - MSGID is the event type.
  - The structured data `[sfd@32473 event_id finding_id revision severity status tenant test]`
    is escaped per RFC 5424.
- **Body.**
  - `format: json` (default): the versioned finding event on one line.
  - `format: cef`: `CEF:0|Superfluid Defence|SFD|<version>|<finding type>|<title>|<0-10>|...`.
    Header fields escape `\` and `|`. Extension values escape `\` and `=`, and line breaks
    are written as `\n`. The extension keys are `rt`, `externalId`, `cat`, `act`, `cn1`
    (revision), and `cs1`–`cs6` (status, confidence, analysisState, eventId, entities,
    deployment), plus `msg` (summary).
- **Egress.** The egress transport is `syslog`. Plain TCP and UDP also need
  `allow_plaintext` unless the collector is on loopback.
- **Delivery guarantees.** Syslog has no acknowledgement. A retry after a broken connection
  can deliver a message twice; both copies carry the same `event_id`.

```yaml
- id: siem-syslog
  type: syslog
  host: siem.internal
  format: cef              # or json
  # transport: tls (default) | tcp | udp;  ca_file: /etc/sfd/siem-ca.pem
# egress.allow: [{host: siem.internal, ports: [6514], class: private, transports: [syslog]}]
```

Vendor side:
- **QRadar:** add a log source of type "Universal CEF" (or a JSON DSM) with the TLS Syslog
  protocol on 6514.
- **ArcSight:** use a SmartConnector "Syslog NG Daemon" with CEF.
- **rsyslog / syslog-ng:** enable an `imtcp`/`imptcp` input with TLS and octet-counted
  framing.

## Email (`type: email`)

SMTP through a relay, with STARTTLS (the default, port 587) or implicit TLS (port 465).

**Client.** A minimal client is built in, on the crate's own pinned socket and rustls (ring)
config. No mail library is used, because:
- the client must dial only the addresses the egress policy approved for transport `smtp`,
  and mail libraries resolve the name themselves;
- the only crate it needs is `tokio-rustls`, which is already in the tree;
- the protocol subset is small: EHLO, STARTTLS, AUTH PLAIN/LOGIN, MAIL, RCPT, DATA.

**Security.**
- Certificates are always verified.
- STARTTLS is required when configured; there is no downgrade. Data the server sends after
  its STARTTLS reply aborts the session.
- Credentials are never sent without TLS.
- Sender and recipients come from configuration only, as strict addresses.
- No header is built from data without checks: the subject is an RFC 2047 encoded word, and
  every header line is checked for CR/LF before sending.

**Body.** A plain-text part and a minimal HTML part, with everything HTML-escaped and link
schemes defanged.

**Threading.** Each event is one email. The first message of a finding has
`Message-ID: <sfd.<finding id>@<from domain>>`, and later messages reply to it. A retry
carries the same Message-ID.

**Errors.** 4xx replies are retried. 5xx replies are permanent and carry the server's text,
sanitised and with credentials scrubbed.

```yaml
- id: soc-mail
  type: email
  host: smtp.internal
  from: sfd@acme.example
  to: [soc@acme.example]
  username: sfd@acme.example
  password: secret://smtp-password
# egress.allow: [{host: smtp.internal, ports: [587], class: private, transports: [smtp]}]
```

Vendor side: create a relay account allowed to send as `from`, with submission on 587
(STARTTLS) or 465 (TLS). For Microsoft 365 or Google Workspace, use their SMTP relay or
submission host and an app password, or a relay connector restricted to the SFD host.

## Webhook, Slack and OTLP

**Webhook (`type: webhook`).** One `POST` per delivery of the finding event document: a
CloudEvents 1.0 event in structured JSON mode. The attempt time and attempt number travel
in headers, not in the body, so the body is byte-identical on every retry. No finding text
is ever placed in a header. The body is SFD canonical JSON with `<`, `>`, `&`, U+2028 and
U+2029 written as `\uXXXX` escapes, so hostile text cannot break out of an HTML or
JavaScript context a receiver pastes the JSON into. `Debug` output of the config shows only
the endpoint's origin, because paths and queries can carry tokens.

**Webhook signatures (`signing`).** The Standard Webhooks scheme, version `v1`
(HMAC-SHA256 over `id.timestamp.body`), so receivers can use existing verification
libraries. Keys must be at least 16 bytes. During rotation the sink is configured with two
secrets and sends one signature per secret. Receivers should reject timestamps outside a
tolerance window (5 minutes by default) and dedupe on `webhook-id`. `signing::verify` is a
reference receiver implementation.

**Slack (`type: slack`).** Uses `chat.postMessage` with a bot token (scope `chat:write`),
not an incoming webhook: an incoming webhook returns no message id to thread updates under,
and its URL is itself the credential. Updates are posted as thread replies under the first
message; the original is never edited, because an edit erases the history an investigator
needs. A resolution is also broadcast to the channel. Slack has no idempotency key for
`chat.postMessage`, so a retry after a timeout can duplicate a message. All finding text
goes only into `plain_text` objects after sanitisation and escaping of `&`, `<`, `>`, with
`mrkdwn: false`, `parse: "none"`, `link_names: false` and unfurling disabled, so no
mention, channel ping or link can be forged. The only mrkdwn object is the dashboard link,
built from configuration and the finding id. `analysis_state` is always shown and a
pending, incomplete or denied analysis is never presented as cleared. Slack needs
`slack.com` allowlisted with class `public` and `runtime.network_mode: external`.

**OTLP (`type: otlp`).** Each delivery exports one finding revision as one log record over
OTLP/HTTP protobuf. gRPC is not implemented and `protocol: grpc` is rejected. Every string
is cut to `max_attribute_chars`, the entity list to `max_entities` and the request to
`max_body_bytes`. A 2xx response with `partial_success.rejected_log_records > 0` is a
permanent failure and is not retried. OTLP has no idempotency key: a retry after a timeout
can export the record twice, and the event id attribute lets consumers dedupe.

**Origin marker (`origin`).** Every sink carries `(deployment_id, finding_id, revision)` so
ingestion can recognise SFD's own findings when a platform feeds them back (alert-loop
prevention). The field names are part of each sink's wire format and do not change within a
major version.

## Shared machinery: rules and reasons

Module map: `egress` (guard, address classes, pinned resolver), `secret`, `tls`, `http`
(pinned client), `endpoint` (`PinnedEndpoint`, used by sinks, query providers and inference
adapters), `outbound` (runtime shared by HTTP sinks), `limits`, `payload` (event document
and redaction), `signing`, `text`, `origin`, `sinks` (vendor outputs and the pinned socket
for syslog and SMTP), `query` (federated evidence retrieval), `schema` and `description`
(secret-free descriptions and JSON Schemas for the dashboard).

A sink performs exactly one attempt per `Sink::deliver` call and reports whether a retry
can help. Retry scheduling, the durable outbox and dead-lettering belong to the delivery
worker.

### Egress guard (`egress`)

Deny by default. An administrator allowlist of rules, each naming a `host` or a `cidr`,
its `ports` (empty means the scheme's default port), the address class it was approved for
(`loopback`, `private`, `public` and so on), whether plain `http` is permitted, and the
`transports` it admits (omitted means HTTP and HTTPS only).

Decision procedure (`EgressGuard::check_url`, then `EgressGuard::resolve`):

1. The URL is parsed with the WHATWG parser, the same one the HTTP client uses, so decimal,
   octal, hex and short IPv4 literals are normalised before matching. Only `http` and
   `https`; no userinfo.
2. The first rule matching host and port decides. IP and CIDR rules compare the canonical
   address, so `[::ffff:192.0.2.1]` is `192.0.2.1`.
3. `local-only` network mode denies a rule approved for `public` addresses.
4. Plain `http` is denied unless the rule's class is `loopback` or it sets
   `allow_plaintext: true`.
5. The name is resolved and every returned address is classified. Every address must be of
   exactly the rule's class: a rule approving an internal name does not follow DNS to a
   public address, nor the reverse. One bad address denies the whole destination; there is
   no silent filtering.

**Pinning.** The HTTP client never resolves names itself. `PinnedResolver` runs step 5 on
every new connection and hands the client exactly the addresses it checked, so DNS cannot
change between the check and the connect. Proxies are not supported, because a proxy would
resolve the name itself. Non-HTTP outputs (syslog, SMTP) dial through `sinks::socket`,
which applies the same check and never resolves the name a second time.

**Redirects are never followed.** A 3xx is a permanent failure telling the operator to
configure the final URL. Following one would need an egress check per hop and would
re-send a signed payload to a host the operator never approved.

**Forbidden addresses** (`egress::classify`). No rule can approve cloud metadata,
unspecified, multicast or reserved addresses. The metadata set is blocked as whole ranges:
`169.254.169.0/24`, `169.254.170.0/24`, `100.100.100.200/32`, `168.63.129.16/32`,
`fd00:ec2::/32`, `fd20:ce::254/128`, `fd00:c1::a9fe:a9fe/128` and `fe80::a9fe:a9fe/128`.
An IPv6 address that carries an IPv4 address through a translator or tunnel never inherits
that address's local trust: NAT64 of a public IPv4 address is public, and every other
embedding (NAT64 of a private address, 6to4, Teredo, IPv4-compatible) is forbidden.
IPv4-mapped `::ffff:a.b.c.d` is classified as the IPv4 address itself, so
`[::ffff:169.254.169.254]` is the metadata service.

### HTTP client and endpoint (`http`, `endpoint`)

- No automatic retries, no cookies, and no decompression (no compression bombs). HTTP/1.1
  with pooled connections.
- Every request must target the endpoint's origin, waits at most `queue_timeout` for the
  limiter, and runs under one deadline covering connect, send and the bounded response.
- Streaming responses are read under the same deadline, an optional idle timeout, a total
  byte bound and a per-line byte bound. Cancellation or a bound being hit closes the
  connection at once.
- The rate limit (`limits`) is a GCRA token bucket. A caller that would wait longer than
  its `max_wait` gets the estimated wait back so the delivery worker can reschedule.

### TLS (`tls`)

- There is deliberately no option to skip certificate verification.
- Without `ca_file`, certificates are verified against the operating system's trust store.
  With `ca_file`, they are verified against only that bundle: a destination signed by an
  internal CA should not also be reachable with a certificate from a public CA.
- Nothing installs or reads the process-wide rustls provider, so linking this crate does
  not change how other TLS clients in the same binary behave. The provider is `ring`.
  `aws-lc-rs` is not used because async-nats enables `rustls/ring` and builds its config
  with `ClientConfig::builder()`, which panics when both providers are enabled; enabling
  `aws-lc-rs` anywhere in the workspace would break NATS TLS process-wide. The workspace
  must choose one provider for every TLS user together.

### Secrets (`secret`)

- Configuration holds only `secret://name` references. The value is fetched at the moment
  of use and held in `SecretBytes`, which has a redacting `Debug`, no `Display` or
  `Serialize`, and zeroes its buffer on drop. `SecretError` names the reference, never the
  value.
- Resolution happens on every use, so rotating a secret in the backing store takes effect
  on the next delivery without a restart.
- The single-node resolver looks for the file `<directory>/<name>` first, then the
  environment variable `<prefix><NAME>` (upper-cased, `-` and `.` replaced by `_`). One
  trailing newline is removed from file contents. Names are validated, so a reference
  cannot escape the directory with `/` or `..`.
- A grant names which consumers may receive a secret and the destinations it may be sent
  to.
- In published JSON Schemas (`schema`), secret references carry `"x-sfd-secret-ref": true`;
  a form should render them as a reference picker, never as a password box.

### Redaction (`payload`)

A sink's policy names the maximum classification it may receive. A finding carries one
finding-level classification (missing means `unknown`, which is restricted) and no
per-field labels, so when the finding exceeds the maximum all telemetry-derived content is
treated as exceeding it (fail closed). `omit` removes summary, facts, hypotheses,
recommended actions, entities, dedupe key and external references and replaces the title
by a generic one. `mark` replaces the same content in place with a marker. `block` sends
nothing and fails the delivery permanently. Identifiers, severity, confidence, status,
`analysis_state`, timestamps, evidence ids and the original classification label are
always kept; redaction does not lower the classification. `data.redaction` always states
whether redaction happened and why. Strings longer than `max_field_chars` are cut and
listed in `truncated_fields`.

## Prometheus query provider (`type: prometheus`, `mode: federated`)

A read-only source of evidence for investigations (`query::prometheus`). It connects
through the same pinned, egress-checked endpoint as sinks.

- **An investigation can never send PromQL.** It can only name declared capabilities:
  administrator-written templates with typed `{{param}}` placeholders, and the built-ins
  `metric_range` and `metric_latest` over allowlisted metrics and entity labels.
- **No parameter value can change a query's structure** (`query::promql`). Only
  `label_value` carries free text, and it is rendered as an escaped, double-quoted string
  literal. A `label_value` placeholder may appear only directly after an `=` or `!=`
  matcher, never after `=~` or `!~` (where it would be a regular expression). Metric and
  label names must match an identifier pattern and be on the allowlist. Identifiers are
  ASCII-only and may not be PromQL keywords. Durations and numbers are parsed and bounded.
  Templates are validated at load.
- **Read-only.** The only requests are form-encoded `POST`s to `/api/v1/query_range` and
  `/api/v1/query`.
- **Bounds.** A query may not start earlier than `now - max_lookback` or end in the
  future. The step is raised so a series has at most `max_points_per_series` points (capped
  at Prometheus' own 11,000). At most `max_series` series, 64 labels per series and
  `max_label_value_chars` per label value are returned; any cut sets `truncated`. A
  response larger than `max_response_bytes` is rejected. The query runs under `timeout`,
  which is also sent to Prometheus as its evaluation timeout.
- Labels and values come from the monitored systems and are untrusted data. Native
  histogram samples are not carried: they are counted in `histograms_omitted` and the
  result is marked `partial`, as it is when Prometheus returns warnings.
- A missing `classification` on the source reads as `unknown`, which every policy handles
  as restricted.

## Vendor output caveats

- **Jira.** The search index lags a create by a moment. The label search that prevents a
  duplicate issue relies on the delivery worker's retry coming later than that.
- **Opsgenie** processes requests asynchronously. A 404 on an update means the alert is
  still being created and is retried.
- **Email.** Credentials are never sent without TLS, with one exception: a relay on
  loopback. A connection lost after the message was sent but before the final reply is
  retried; the copy has the same Message-ID.
- **Syslog.** Each delivery opens a connection, writes one frame and closes it.
- **OTLP.** OTLP/HTTP is conventionally on port 4318; 4317 is gRPC, which this sink does
  not speak.

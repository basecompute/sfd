# sfd-ingest: input presets

Ready-made mappings for common security telemetry, so it can be ingested directly through the
JSONL file, syslog, Kafka, NATS and HTTP push sources, without an OpenTelemetry Collector.

A source selects a preset by name wherever it takes a mapping:

```yaml
mapping: {preset: zeek}                                # syslog, HTTP
format: {json: {preset: suricata}}                     # JSONL file, Kafka topic, NATS route
format: {json: {preset: cef, classification: {default: confidential}}}   # with an override
```

Keys next to `preset` replace the preset's key of the same name. A preset is an ordinary
mapping (the JSON files in `presets/native/`), so it can also be copied into a configuration
and edited. Every preset goes through the normal pipeline:

- record limits (size, nesting, keys, string lengths);
- the event-time bound: an event more than `max_future_skew_secs` (default 300) ahead of its
  ingest time gets the ingest time, with the original in `sfd.event_time_adjusted`;
- `max_event_bytes`;
- rejection of one record at a time, with a reason (never the batch);
- deterministic ids: the same input bytes always give the same normalised event.

Each preset sets a minimum classification (`classification.default`). It is combined with the
source's default classification, so the source can raise it. To lower it, override
`classification` next to `preset`.

Nothing in a record is executed or interpreted. Fields a preset does not list are dropped from
the attributes but kept in the embedded payload, which the record limits and `max_event_bytes`
bound.

## zeek

Zeek JSON logs (`LogAscii::use_json=T`).

- **Log type:** taken from `_path` (JSON streaming logs). For per-file logs, set the JSONL
  source's `log_type_field: _path`, which takes the first part of the file name (`conn.log` →
  `conn`). Zeek-kafka's `{"conn": {...}}` wrapping is unwrapped automatically.
- **Time:** `ts`, epoch seconds or ISO 8601.

| Log | Kind | Entities | Attributes | Identity |
|---|---|---|---|---|
| conn | `network.flow` | host = `id.orig_h`, destination = `id.resp_h` (both required) | proto, service, duration, orig_bytes, resp_bytes, conn_state, id.resp_p | `conn:<uid>` |
| dns | `dns.query` | host (required) | proto, query, qtype_name, rcode_name | content |
| http | `http.request` | host, destination, domain = `host` | method, host, uri, referrer, user_agent, status_code, body lengths, trans_depth, id.resp_p | content |
| ssl | `tls.handshake` | host, destination, domain = `server_name` | version, cipher, server_name, established, resumed, ja3, ja3s, subject, issuer, validation_status, id.resp_p | `ssl:<uid>` |
| x509 | `tls.certificate` | domain = `san.dns` | fingerprint, certificate.*, san.dns, basic_constraints.ca | content |
| files | `file.transfer` | host, destination, tx_hosts, rx_hosts | fuid, source, analyzers, mime_type, filename, sizes, hashes | `files:<fuid>` |
| notice | `ids.notice` | host = src, destination = dst | note, msg, sub, src, dst, p, actions, suppress_for, uid | content |
| weird | `network.weird` | host, destination | name, addl, notice, peer, source, uid, id.resp_p | content |
| ssh | `ssh.session` | host, destination | version, auth_success, auth_attempts, direction, client, server, algorithms, id.resp_p | `ssh:<uid>` |
| smtp | `email.smtp` | host, destination | helo, mailfrom, rcptto, from, to, cc, subject, msg_id, tls, last_reply, id.resp_p | content |
| any other | `zeek.<log>` | host, destination | the whole record | content |

**Equivalence with the Collector route.** The conn and dns kinds, entities and attributes
match the Collector-based OTLP preset and the network-security pack's fixture mappings. This is
proven by `tests/presets.rs::zeek_native_and_collector_routes_agree_on_the_pack_fixtures`.

Event ids differ between the two routes:
- The OTLP route's ids are `log:<producer>:<uid>`.
- The native route's ids are scoped by log type, and use content where Zeek reuses one uid for
  several entries (dns, http, smtp).

```yaml
# file
- {id: zeek-conn, type: jsonl, path: /opt/zeek/logs/current/conn.log, mode: follow,
   log_type_field: _path, format: {json: {preset: zeek}}}
# Kafka (zeek-kafka plugin)
- {id: zeek, type: kafka, bootstrap: [kafka-1:9093], tls: {ca_file: /etc/sfd/kafka-ca.pem},
   topics: [{name: zeek, format: {json: {preset: zeek}}}]}
```

## suricata

Suricata EVE JSON. The time is `timestamp`.

| event_type | Kind |
|---|---|
| flow | `network.flow` |
| dns query/request | `dns.query` |
| dns answer | `dns.answer` |
| alert | `ids.alert` |
| http | `http.request` |
| tls | `tls.handshake` |
| fileinfo | `file.transfer` |
| anomaly | `network.anomaly` |
| ssh | `ssh.session` |
| smtp | `email.smtp` |
| stats | dropped |
| any other | `suricata.<event_type>` |

Flows and DNS carry Zeek's attribute names and entities, so the network-security pack works on
either source:

- `proto` (lower-cased), `service` (= `app_proto`), `duration` (= `flow.age`), `orig_bytes`,
  `resp_bytes`, `conn_state` (= `flow.state`), `id.resp_p`;
- `query`, `qtype_name`, `rcode_name`;
- host = `src_ip`, destination = `dest_ip` (for a DNS answer, host = `dest_ip`);
- for an alert, host and destination are the flow's client and server (`flow.src_ip`,
  `flow.dest_ip`) when Suricata reports them, so an alert on a server's response is keyed on
  the same host as the flow; otherwise the packet's `src_ip` and `dest_ip`.

Differences from Zeek:
- `conn_state` uses Suricata's words (`closed`, `established`).
- A DNS query record has no rcode.

Alerts carry `signature_id`, `signature`, `category`, `severity` and `action`.

Identity is `flow:<flow_id>` for flows and content for everything else.

```yaml
- {id: eve, type: jsonl, path: /var/log/suricata/eve.json, mode: follow, format: {json: {preset: suricata}}}
- {id: eve, type: kafka, bootstrap: [kafka-1:9093], tls: {ca_file: /etc/sfd/kafka-ca.pem},
   topics: [{name: suricata-eve, format: {json: {preset: suricata}}}]}
```

## cef and leef

CEF (ArcSight) and LEEF 1.0/2.0 (QRadar) messages, in a syslog message or as text lines of a
file (`lines: text`). The parsers are in `src/formats/`.

**Parsing.** The header fields are kept, and the extension or attribute keys go under `cef.ext`
or `leef.attrs` as sent, after unescaping (`\|`, `\=`, `\\`, `\n`, `\r`, `\t`, and an escaped
LEEF delimiter). The LEEF 2.0 delimiter may be a character or a hex code. Limits: 256 keys,
64-byte keys, 16 KiB values, 64 KiB per message (lower if the record limits are lower).

**Kind.** `cef.<vendor>.<product>` or `leef.<vendor>.<product>`. Each part is lower-cased, and
characters outside `[a-z0-9_-]` become `_`. The device event class id (CEF) or event id (LEEF)
is the `signature_id` / `event_id` attribute, not part of the kind, so the number of kinds stays
bounded.

**Well-known keys:**

| Field | CEF key | LEEF key |
|---|---|---|
| `src_ip` → host | `src` | `src` |
| `dst_ip` → destination | `dst` | `dst` |
| `src_port` | `spt` | `srcPort` |
| `dst_port` | `dpt` | `dstPort` |
| `src_user` → user | `suser` | `usrName` |
| `dst_user` → user | `duser` | — |
| `src_host` → host | `shost` | `identHostName` |
| `dst_host` → destination | `dhost` | — |
| `action` | `act` | `action` |
| `proto` (lower-cased) | `proto` | `proto` |
| reporting device → device | `dvchost`, `dvc`, else the syslog host | the syslog host |

**Time.**
- CEF: `rt` / `end` / `start`, as epoch milliseconds or `MMM dd yyyy HH:mm:ss[.SSS] [zone]`.
- LEEF: `devTime`, read with `devTimeFormat` (the common SimpleDateFormat patterns).
- A missing zone means UTC. Without a device time, the syslog timestamp is used, then the
  ingest time.

A message that is not CEF or LEEF is rejected on its own.

```yaml
- {id: firewall, type: syslog, tcp: 0.0.0.0:6514, allow_peers: [192.0.2.0/24], mapping: {preset: cef}}
- {id: qradar-forward, type: jsonl, path: /var/log/leef.log, mode: follow, lines: text,
   format: {json: {preset: leef}}}
- {id: arcsight, type: kafka, bootstrap: [kafka-1:9093], tls: {ca_file: /etc/sfd/kafka-ca.pem},
   topics: [{name: cef, format: {text: {preset: cef}}}]}
```

## cloudtrail

AWS CloudTrail records, single or in the `{"Records": [...]}` envelope; each record is mapped
on its own.

| | |
|---|---|
| Kind | `cloud.audit` |
| Time | `eventTime` |
| Entities | cloud.identity = `userIdentity.arn` (else principalId, invokedBy); cloud.account = `recipientAccountId`; ip = `sourceIPAddress` (it may be a service name such as `ec2.amazonaws.com`); cloud.resource = each `resources[].ARN` |
| Attributes | eventName, eventSource, eventType, eventCategory, errorCode, errorMessage, readOnly, managementEvent, awsRegion, userAgent, userIdentity.*, requestParameters, resources |
| Identity | `eventID` |
| Minimum classification | confidential |

```yaml
- {id: cloudtrail, type: jsonl, path: /var/lib/cloudtrail/events.jsonl, mode: follow, format: {json: {preset: cloudtrail}}}
- {id: cloudtrail, type: kafka, bootstrap: [kafka-1:9093], tls: {ca_file: /etc/sfd/kafka-ca.pem},
   topics: [{name: cloudtrail, format: {json: {preset: cloudtrail}}}]}
```

## kubernetes_audit

Kubernetes `audit.k8s.io/v1` Events, single or in an `EventList`.

| | |
|---|---|
| Kind | `k8s.audit` |
| Time | `requestReceivedTimestamp` (else `stageTimestamp`) |
| Entities | user = `user.username` (a service account, `system:serviceaccount:...`, becomes `k8s.service_account`); user = `impersonatedUser.username`; k8s.namespace; k8s.resource = `<resource>/<namespace>/<name>`; ip = each of `sourceIPs` |
| Attributes | verb, stage, level, auditID, requestURI, user, objectRef.*, responseStatus.code/reason, userAgent, sourceIPs, annotations |
| Identity | `<stage>:<auditID>` (one request is logged at several stages) |
| Minimum classification | confidential |

```yaml
- {id: k8s-audit, type: jsonl, path: /var/log/kubernetes/audit/audit.log, mode: follow,
   format: {json: {preset: kubernetes_audit}}}
```

## windows_event

Windows Event Log and Sysmon, as Winlogbeat / Elastic ECS (`winlog.*`) or as NXLog / raw JSON
(`EventID`, `Channel`, `EventData`, or EventData fields at the top level).

**Kinds**, by channel and event id:

| Channel | Event ids | Kind |
|---|---|---|
| Sysmon | 1, 5, 7, 8, 10, 25 | `endpoint.process` |
| Sysmon | 3, 22 | `endpoint.network` |
| Sysmon | 2, 11, 15, 23, 26–29 | `endpoint.file` |
| Sysmon | 12–14 | `endpoint.registry` |
| Security | 4624, 4625, 4634, 4647, 4648, 4672, 4768, 4769, 4771, 4776, 4778, 4779 | `auth.logon` |
| Security | 4688, 4689 | `endpoint.process` |
| Security | 4656, 4658, 4660, 4663 | `endpoint.file` |
| Security | 4657 | `endpoint.registry` |
| Security | 5156–5158 | `endpoint.network` |
| anything else | | `windows.event` |

**Attributes, under Sigma's Windows field names.** Whichever shipper sent the event, the
attribute name is the Sigma name. These are read from `winlog.event_data.<N>`, `EventData.<N>`
or `<N>`:

- `EventID` (an integer), `Channel`, `Provider`, `Computer`, `RecordNumber`, `Message`;
- Image, CommandLine, ParentImage, ParentCommandLine, ProcessId, ParentProcessId, ProcessGuid,
  ParentProcessGuid, User, IntegrityLevel, Hashes, CurrentDirectory, OriginalFileName, Company,
  Description, Product, LogonId, TargetFilename, CreationUtcTime, TargetObject, Details,
  EventType, DestinationIp, DestinationPort, DestinationHostname, SourceIp, SourcePort,
  SourceHostname, Protocol, Initiated, QueryName, QueryResults, QueryStatus, ImageLoaded,
  Signed, Signature, SignatureStatus, SourceImage, TargetImage, GrantedAccess, CallTrace,
  PipeName, StartAddress, StartFunction, ScriptBlockText, Path;
- Security: SubjectUserName, SubjectDomainName, SubjectUserSid, SubjectLogonId,
  TargetUserName, TargetDomainName, TargetUserSid, TargetLogonId, LogonType, LogonProcessName,
  AuthenticationPackageName, WorkstationName, IpAddress, IpPort, NewProcessName,
  ParentProcessName, ProcessName, ServiceName, ServiceFileName, ObjectName, ObjectType,
  AccessMask, Status, SubStatus, FailureReason, ShareName, TicketEncryptionType.

Ports, process ids and LogonType are integers.

**Mapping a Sigma rule.** A Sigma Windows or Sysmon rule's field `N` reads `attributes.N`.
Sigma's `product: windows` logsources map onto these kinds:

| Sigma category / service | Kind |
|---|---|
| process_creation | `endpoint.process` with EventID 1 (Sysmon) or 4688 (Security; Sigma's `Image` is `NewProcessName` there) |
| network_connection | `endpoint.network`, EventID 3 |
| dns_query | `endpoint.network`, EventID 22 |
| file_event | `endpoint.file`, EventID 11 |
| registry_event | `endpoint.registry` |
| image_load | `endpoint.process`, EventID 7 |
| security | `auth.logon` and `windows.event` |

**Entities.** host = Computer; user = User, TargetUserName, SubjectUserName; process = Image or
NewProcessName; ip = IpAddress, SourceIp; destination = DestinationIp; domain = QueryName.
Windows writes `-` for an empty name, and that becomes an entity id as written.

**Time.** `@timestamp` (ECS), else `EventTime` / `TimeCreated` (ISO 8601; without a zone, UTC:
configure NXLog to write UTC).

**Identity.** `<Computer>:<Channel>:<RecordNumber>`, else content.

**Minimum classification.** confidential.

```yaml
- {id: winlogbeat, type: kafka, bootstrap: [kafka-1:9093], tls: {ca_file: /etc/sfd/kafka-ca.pem},
   topics: [{name: winlogbeat, format: {json: {preset: windows_event}}}]}
- {id: nxlog, type: jsonl, path: /var/log/nxlog/windows.json, mode: follow, format: {json: {preset: windows_event}}}
```

## osquery

osquery result logs: differential (`columns` + `action`) and snapshot (`snapshot` rows: one
event per row, under `columns`, with the query name and host inherited).

| | |
|---|---|
| Kind | `endpoint.osquery.<query name>`, the name normalised into the kind alphabet |
| Time | `unixTime` |
| Entities | host = `hostIdentifier` (required) |
| Attributes | name, action, columns, decorations, counter, epoch, numerics |
| Identity | content |
| Minimum classification | confidential |

The `batch` event format (`diffResults`) is not supported: configure `--logger_event_type=true`.

```yaml
- {id: osquery, type: jsonl, path: /var/log/osquery/osqueryd.results.log, mode: follow, format: {json: {preset: osquery}}}
```

## falco

Falco JSON alerts (`json_output: true`).

| | |
|---|---|
| Kind | `runtime.alert` |
| Time | `time` |
| Entities | host = `hostname`; container = `container.id`; k8s.pod = `<k8s.ns.name>/<k8s.pod.name>`; k8s.namespace; user = `user.name`; process = `proc.exepath` |
| Attributes | rule, priority, output, source, tags, output_fields |
| Identity | `uuid` when present, else content |
| Minimum classification | internal |

```yaml
- {id: falco, type: http, mapping: {preset: falco}}          # falcosidekick / http_output
- {id: falco, type: syslog, tcp: 127.0.0.1:5514, mapping: {preset: falco, decode: [{field: message, format: json}]}}
```

# sfd-ingest: sources, security rules and operation

The crate holds every telemetry source: JSONL files, `POST /v1/events`, OTLP/HTTP and
OTLP/gRPC, syslog, Kafka and NATS. Each source turns external records into normalised
`sfd_contracts::Event`s and hands them to an `EventSink`. Sources never persist positions;
they attach them to batches and the sink's checkpoint decides where a restart resumes.

Rules every source follows:

- Time comes from the injected clock only.
- A record that cannot be normalised is counted, logged at `warn` and kept in a bounded
  ring of recent rejections (`metrics::IngestMetrics::reject`). It is never dropped quietly.
- Limits (`limits`) are enforced by rejecting the record with the limit it broke, never by
  truncating it.
- Sink backpressure stops pull sources (the same batch is retried with bounded exponential
  backoff) and is passed to push clients as "retry later".
- A batch the sink rejects is split in halves until the events it refuses on their own are
  found; those are dropped with their reason and the rest is delivered, so one bad record
  never stops a source (`delivery`).

## Module map

| Module | Purpose |
|---|---|
| `pipeline` | `RecordPipeline`, the single definition of what ingestion does with a record |
| `normalise` | Mapping from a JSON record to an event (`MappingConfig`), shaping keys, field paths |
| `presets`, `otlp::presets` | Bundled mappings (configuration, not code) |
| `jsonl` | File source, bounded or following |
| `http`, `push_server`, `auth` | `POST /v1/events`, resource bounds for push endpoints, the authentication hook |
| `otlp` | OTLP mapping, kind rules, the OTLP/HTTP and OTLP/gRPC receiver, the decode budget |
| `syslog` | UDP, TCP and TLS listeners, RFC 6587 framing, RFC 5424 and RFC 3164 parsing |
| `kafka` | Kafka source; `kafka::client` is the only module that names the client library; `kafka::gate` is the egress gate |
| `nats` | Core NATS and JetStream source |
| `netpolicy` | `ConnectionApprover` (egress) and `PeerAuthorizer` (syslog admission) |
| `loop_guard` | Recognition of this deployment's own findings coming back through a source |
| `capture` | Recording and replaying raw transport messages |
| `formats` | CEF and LEEF parsers |
| `files` | Bounded reads of the small files a configuration names |
| `schema` | JSON Schemas of the source configurations for guided forms |
| `test_support` | Test harnesses behind the `test-support` feature |

## Security rules

**Push endpoints (`auth`, `push_server`).** Work on a push request happens in this order:

1. Headers only. The connection cap, the header read timeout and the HTTP/2 header and
   stream limits apply first, and the request is authenticated from its headers before a
   single body byte is read. An unauthenticated peer costs one header block.
2. The body is read up to `max_body_bytes` within `request_timeout_ms`.
3. Decompression is bounded absolutely (`max_decompressed_bytes`) and by ratio
   (`max_decompression_ratio`).
4. Before decoding, a conservative estimate of the heap the decode will allocate is computed
   from the wire bytes without allocating per element (`otlp::budget` for protobuf,
   `json_decode_estimate` for JSON). A request over `max_decoded_bytes` is refused (413 or
   gRPC `RESOURCE_EXHAUSTED`). The estimate is then reserved from a process-wide in-flight
   budget (`set_global_decode_budget`, default 1 GiB) for the life of the request; a request
   that cannot reserve within `request_timeout_ms` is answered as overloaded.

The estimate exists because a protobuf request of empty repeated messages decodes to many
times its wire size. The tenant and source id of a push source come from its constructed
`PushContext`, never from the request. A 401 never echoes the reason. With an authorizer
that does not authenticate (`auth::LoopbackOnly`), the `serve` and `run` helpers refuse to
listen on a non-loopback address. A router mounted by the daemon itself is the daemon's
responsibility.

**Syslog exposure (`netpolicy::default_bind_rule`).** Syslog has no authentication. A
non-loopback listener is allowed only when at least one of these holds: TLS with required
client certificates verified against a configured CA; a non-empty peer CIDR allowlist (the
only control available to UDP and plain TCP); or `insecure_accept_any_peer: true`, which is
logged at `warn` on every start. Every TCP or TLS connection and every UDP datagram is
checked with `PeerAuthorizer::admit`. Connections beyond `max_connections` are refused and
counted. The per-peer rate limiter remembers a bounded number of peers and never resets an
existing peer's bucket when the table is full, so spoofing many UDP source addresses cannot
lift the limit of a busy peer; a new peer waits instead.

**Egress of dialling sources (`netpolicy::ConnectionApprover`).** Kafka and NATS
connections are internal connections that `local-only` network mode permits only when
allowlisted. The sources ask before every dial with the exact `host:port`.

- Kafka (`kafka::gate`): every broker connection, including every advertised listener the
  cluster metadata names, goes through a loopback SOCKS5 endpoint that asks the approver and
  dials only the addresses it returned. The gate's credentials are random per source, so
  other local processes cannot use it. If the cluster advertises a broker the approver
  refuses, the source consumes nothing and reports `degraded` naming the broker; it never
  reads some partitions while skipping others. A wrong password or an untrusted CA fails;
  there is no fallback to plaintext.
- NATS: the client is given only the addresses the approver returned, as IP literals, and
  does no DNS resolution of its own. TLS certificates are verified against the server's
  host name (`tls.server_name`, or the one host name the servers share; required when they
  have several), not the IP. Servers the cluster advertises are ignored. Only `nats://` and
  `tls://` servers are accepted.

**Sources are read-only.** The Kafka source never produces, creates or deletes anything and
needs only `DESCRIBE` and `READ` on its topics (plus `READ` on `commit_hint_group` if set).
The NATS source never creates, updates or deletes streams and never updates or deletes
consumers; with `create_consumer: true` it creates the named durable consumer only if it
does not exist. JetStream credentials need publish on
`$JS.API.CONSUMER.INFO.<stream>.<consumer>`,
`$JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>` and `$JS.ACK.<stream>.<consumer>.>`,
subscribe on `_INBOX.>`, and for `create_consumer` the matching `CONSUMER.CREATE` subject.
Core NATS needs subscribe on the route subjects.

**Untrusted input.** Nothing in a record is executed, evaluated or looked up. The CEF and
LEEF parsers never panic and bound the number of keys, key and value lengths and total
input. Secrets in source configuration are `secret://` references. Certificate and CA files
are read with a size bound and a regular-file check (`files`), so a path naming a device, a
FIFO or a huge file fails instead of hanging or exhausting memory.

**Classification is raise-only (`normalise`).** A record's label is applied to the source
default: a recognised label at or above the default is used, one below it is ignored (a
record cannot lower its source), and an unrecognised label gives `unknown` joined with the
default unless the mapping says `unrecognised: default`.

**Event-time bound.** Every event that leaves the pipeline has an event time at most
`max_future_skew_secs` ahead of its ingest time and is at most `max_event_bytes` as
published.

**Captures are raw telemetry (`capture`).** A capture file holds message bytes exactly as
received, before mapping, redaction or classification. Treat it as at least as sensitive as
the source's data (its header records the classification to handle it under), keep it on
encrypted storage, restrict access to those who may read the source's raw data, and delete
it when the replay is done. Files are created with mode 0600 on Unix. Unknown fields,
versions or transports in a capture are refused.

**Test support.** The `test-support` cargo feature must be enabled only from
`[dev-dependencies]`. It is never part of a production build.

## Alert-loop guard (`loop_guard`)

The guard is opt-in per source (`with_loop_guard`). It recognises this deployment's own
findings coming back through a source and routes them to reconciliation instead of
detection.

- A marker is honoured only when the whole record is structurally a finding delivery: the
  top-level CloudEvent fields of the webhook sink, or for OTLP a log record with the origin
  attributes, the `sfd.findings` scope and the resource's `sfd.deployment.id`. Spans and
  metric points are never recognised. The deployment id must equal the guard's and the
  tenant must equal the source's.
- An own, valid marker suppresses the record (counted in `loop_suppressed`) unless its
  mapped kind is in `LoopGuard::protect_kinds`; then it is also emitted for detection,
  flagged `own_protected_kind`. Suppression never depends on the mapping succeeding.
- A valid marker of another deployment is ordinary telemetry flagged `foreign`. A marker
  that fails the structural test is ordinary telemetry flagged `unverified`. The flag is the
  event attribute `sfd.origin`, added after the event id is derived, so ids do not change.
- A record carrying the mapping's external-reference field and no own marker is looked up
  through `ExternalRefLookup`. Retryable lookup errors apply backpressure; permanent ones
  are logged and the record is treated as ordinary telemetry (fail open to detection).

Residual risk: the deployment id is not a secret, so anyone who can write to a source can
forge a structurally valid marker. That only affects the record that carries it. A marker
placed inside a field of another producer's record is ignored, so real events cannot be
made to disappear. A forger can keep only their own records, of kinds no detector consumes,
out of the event stream. The protection is only as good as `protect_kinds`: the daemon must
pass every kind a loaded detector, rule or monitor consumes. Reconciliation must treat a
returned finding as an untrusted claim, verify it against its own delivery receipts and be
idempotent on (finding id, revision, source). Signed origin markers would close this.

## Operational notes

**JSONL files (`jsonl`).** Positions are `file:<path>` with the file identity (device and
inode on Unix), a byte offset at a line boundary and a fingerprint of the first bytes.

- On start: same file and long enough, resume at the offset. Same identity but shorter, or
  a different fingerprint, means truncation or rewrite in place: restart at 0 and count a
  truncation. A different file at the path: the directory is searched for the rotated file,
  which is read to its end first; if it is not found, a data gap is counted and logged.
  An undecodable position is a data gap and the file is read from 0.
- While following: content written and then truncated between two polls is not seen
  (inherent to copy-truncate rotation). After a rename rotation the old file is drained
  once more; writes to it after that drain are not read.
- In follow mode a last line without a newline is not consumed until its newline arrives.
- On non-Unix platforms identity is the fingerprint only, so rotation between files with
  identical first bytes is not detected.
- Re-reading never loses data; duplicates are removed by event id.

**HTTP `POST /v1/events` (`http`).** A batch is all or nothing: if any record fails,
nothing is accepted and the response lists the failures by index. Retrying a request is
always safe because event ids are deterministic; records already accepted come back as
`duplicates`.

**OTLP receiver (`otlp`).** Items that cannot be mapped are returned as OTLP partial
success and must not be retried by the client. Overload is signalled on gRPC as
`UNAVAILABLE`, because OTLP clients retry `RESOURCE_EXHAUSTED` only with `RetryInfo`, which
this receiver does not attach. A request split into several sink batches that fails part
way is retried whole by the client; the events already accepted come back as duplicates.

**Syslog (`syslog`).** There is no resume position.

- UDP cannot push back. Datagrams go into a bounded buffer (`buffer_messages`); when it is
  full or a rate limit is exceeded the datagram is dropped and counted
  (`dropped_buffer_full`, `dropped_rate_limited`). Drops in the kernel socket buffer are
  invisible to SFD.
- TCP and TLS push back by not reading. Nothing is dropped except oversized messages and
  connections closed for protocol violations or timeouts, all counted.
- On shutdown, messages already read are delivered for up to `drain_timeout_ms`; the rest
  is counted in `dropped_on_shutdown`.
- An RFC 3164 timestamp has no year and no zone. The zone is `rfc3164.timezone` (default
  UTC). The year is the receive time's year, minus one if that would place the message more
  than `rfc3164.future_tolerance_hours` (default 24) in the future.

**Kafka (`kafka`).** Partitions are assigned manually; there is no consumer group and no
rebalance. The sink's checkpoint is the source of truth and Kafka's committed offsets are
never read. `commit_hint_group` commits offsets to an inactive group only so that lag
tooling can see progress; failures are ignored.

- A checkpoint before the log start (retention deleted records while SFD was behind): the
  exact range is logged and counted in `records_lost_to_retention` and `data_gaps`, the
  partition continues from the log start and a position-only batch makes the skip durable.
- A checkpoint beyond the log end (topic recreated, unclean leader election): counted in
  `truncations`; the partition continues from the log end.
- New partitions are found every `metadata_refresh_ms` and start from their earliest offset.
- While the sink applies backpressure the source does not poll, so in-flight data is bounded
  by `max_poll_records` plus the client's fetch buffer.
- The bundled wire tests run against an in-process protocol fake, not Apache Kafka. To
  verify against a real broker, set `SFD_KAFKA_BOOTSTRAP=host:9092` and run
  `cargo test -p sfd-ingest --test kafka real_broker` (it creates and deletes a topic).

**NATS (`nats`).** A message goes to the first route whose subject pattern matches; a
message no route matches is rejected and counted.

- Core subjects are at-most-once. When the sink applies backpressure the client drops the
  overflow and each drop is counted in `dropped_buffer_full`, which is a lower bound.
  Undelivered messages at shutdown are counted in `dropped_on_shutdown`.
- JetStream messages are acked only after the sink accepted the batch. While the sink
  retries, in-progress acks stop early redelivery. After a crash the stream redelivers
  everything unacked and duplicates are removed by event id. Unmappable messages are acked
  too, because redelivering them cannot help. The consumer, not the sink checkpoint, is the
  position.

**Captures (`capture`).** The recorder never slows or fails ingestion: lines go to a bounded
queue, and when the queue is full or the file cannot be written the line is dropped and
counted (`capture_dropped`). Files rotate at `max_file_bytes` up to `keep_files`. A capture
records the hash of the transport's parsing configuration; replay refuses a capture
recorded under another parsing configuration, but another mapping is allowed. Syslog
`occurrence` numbering carries across files only when every file of the run is replayed in
order.

## Design decisions

- **One pipeline for every transport.** `RecordPipeline` is the only place that normalises,
  applies the loop guard, resolves external references and counts. Live and replay
  equivalence depends on replay using the same type with the same inputs. Do not
  re-implement any part of it in a transport.
- **Normalisation is pure.** The same tenant, source id, mapping and record give the same
  event id and event whichever way the record arrives, apart from `ingest_time`. The only
  transport-dependent input is the record offset, used only by the opt-in `offset` identity
  basis. `tests/pins.rs` pins existing mappings byte for byte; a change there is a breaking
  change to event identity.
- **Content identity collapses identical records.** Two byte-identical records with the
  same event time get the same id. That is right for redelivery and replay, but a source
  that legitimately emits identical records at the same instant loses the multiplicity. Use
  a native id, or the `offset` basis for files.
- **Syslog `identity: occurrence` (default).** Syslog has no record id and RFC 3164 has
  one-second resolution, so pure content identity would lose genuine repeats. Each record
  gets an `occurrence` number within its event-time second, in receive order. The cost: a
  sender that re-sends a message after a reconnect produces a second event, and identical
  records arriving in a different order are numbered differently. `identity: content`
  restores pure content identity.
- **Kafka ids default to the record's position** (`kafka:<topic>:<partition>` plus offset),
  stable across redelivery and replay of the same topic. JetStream ids default to the
  stream sequence. Core NATS has neither and uses the mapping's identity.
- **Dotted field paths take the longest literal key first** and do not backtrack, so
  `id.orig_h` finds Zeek's literal key and also the nested form. Use a JSON Pointer
  (a path starting with `/`) for keys the dotted form cannot express.
- **CEF and LEEF kinds exclude the event id**, so the number of kinds stays bounded.
- **The Kafka client library is named only in `kafka::client`.** The source logic is written
  against the `KafkaClient` trait, so replacing the library means reimplementing that file.
- **OTLP maps one item to one event.** Nothing fans out further; a histogram point is one
  event carrying its buckets. Content identity covers the resource and scope, so the same
  log line from two services is two events. Merging gauge points into one sample
  (`merge_by`) only merges points of the same export request.
- **Source schemas are plain object schemas at the root** (`schema`), so the daemon composes
  an entry schema by adding its own properties. `allOf` is not used because it does not
  work with `additionalProperties: false`.

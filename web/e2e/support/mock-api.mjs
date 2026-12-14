#!/usr/bin/env node
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { ContractValidator } from './openapi-validator.mjs';
import * as F from './fixtures.mjs';
import * as C from './context-fixtures.mjs';

const port = Number(process.env.MOCK_API_PORT ?? 4311);
const HEARTBEAT_SECONDS = Number(process.env.MOCK_HEARTBEAT_SECONDS ?? 3);
const validator = new ContractValidator();
const violations = [];
const KNOWN_UNDOCUMENTED = new Set();

let db;
const sessions = new Map(); // token -> { userId, csrf, expiresAt }
const streams = new Set();

function now() {
  return new Date().toISOString();
}
function rid() {
  return 'req_' + randomBytes(16).toString('hex');
}
function token(n = 24) {
  return randomBytes(n).toString('hex');
}

function makeUser(username, role, extra = {}) {
  const t = now();
  return {
    user_id: 'usr_' + token(6),
    username,
    role,
    disabled: false,
    version: 1,
    created_at: t,
    updated_at: t,
    password_changed_at: t,
    last_login_at: null,
    failed_logins: 0,
    locked_until: null,
    password: F.PASSWORD,
    ...extra,
  };
}

function features(over = {}) {
  return {
    findings: true,
    evidence: true,
    entities: true,
    observations: true,
    overview: true,
    sources: true,
    outputs: true,
    packs: true,
    monitors: true,
    monitor_natural_language: false,
    deliveries: true,
    configuration: true,
    audit: true,
    users: true,
    tokens: true,
    live_stream: true,
    investigations: false,
    escalations: false,
    inference: false,
    replays: false,
    sso: false,
    event_tail: true,
    incidents: true,
    knowledge: true,
    cases: true,
    ...over,
  };
}

function seedEgress() {
  db.egress.allow = db.outputs
    .filter((o) => o.description.address_class !== 'loopback')
    .map((o) => {
      let host = 'unknown';
      try {
        host = new URL(o.description.destination).hostname;
      } catch {
        /* unknown */
      }
      return { host, class: o.description.address_class === 'public' ? 'public' : 'private', ports: [443] };
    });
}

function reset(scenario = 'seeded', opts = {}) {
  for (const s of streams) s.res.end();
  streams.clear();
  sessions.clear();
  const seeded = scenario !== 'fresh';
  const sources = scenario === 'fresh' ? [] : F.seedSources();
  db = {
    scenario,
    features: features(opts.features),
    setupTokenRequired: true,
    setupToken: 'setup-token-123',
    users: seeded
      ? [makeUser('admin', 'administrator'), makeUser('operator', 'operator'), makeUser('viewer', 'viewer')]
      : [],
    findings: [],
    revisions: new Map(),
    feedback: new Map(),
    evidence: seeded ? F.seedEvidence() : {},
    entities: seeded ? F.seedEntities() : [],
    observations: seeded ? F.seedObservations() : [],
    sources,
    packs: F.seedPacks(),
    monitors: F.seedMonitors(),
    outputs: seeded ? F.seedOutputs() : [],
    egress: { network_mode: 'local-only', allow: [] },
    blockedOutputs: [],
    deliveries: [],
    coverage: null,
    assertions: {
      fnd_exfil_1013: [
        { at: new Date(Date.now() - 12 * 60_000).toISOString(), channel: 'returned_event', output: 'soc-webhook', asserted_status: 'resolved', revision: 1, applied: false, reason: 'needs_operator_confirmation' },
      ],
      fnd_beacon_1012: [
        { at: new Date(Date.now() - 30 * 60_000).toISOString(), channel: 'callback', output: 'soc-webhook', asserted_status: 'resolved', revision: 1, applied: false, reason: 'status_signature_replayed' },
      ],
    },
    tokens: [
      { token_id: 'tok_legacy', name: 'old-collector', scopes: ['ingest'], created_by: 'user:usr_admin', created_at: '2026-01-10T09:00:00Z', expires_at: null, revoked_at: null, revoked_reason: null, last_used_at: '2026-12-12T08:00:00Z', active: true, ingest_sources: null, ingest_unbound: true },
      { token_id: 'tok_demoted', name: 'automation', scopes: ['operate'], created_by: 'user:usr_former', created_at: '2026-03-01T09:00:00Z', expires_at: '2027-03-01T09:00:00Z', revoked_at: '2026-11-02T10:00:00Z', revoked_reason: 'creator demoted', last_used_at: null, active: false, ingest_sources: null, ingest_unbound: false },
    ],
    changes: [],
    oldestRetained: 1,
    audit: [],
    configRevisions: [],
    configDoc: null,
    health: null,
  };
  if (scenario === 'seeded' || scenario === 'hostile') {
    db.findings = [...F.seedNetwork(), ...F.seedCompute()];
  }
  if (scenario === 'hostile') db.findings.unshift(hostileFinding());
  if (scenario === 'investigations') {
    db.features = features({ investigations: true, escalations: true, ...(opts.features ?? {}) });
    db.findings = [...F.seedNetwork(), ...F.seedCompute()];
    db.investigations = [...F.seedInvestigations(), notEligibleInvestigation()];
  }
  db.incidents = [];
  db.knowledgeSources = null;
  db.facts = [];
  db.cases = [];
  if (scenario === 'context') {
    db.features = features({ investigations: true, escalations: true, ...(opts.features ?? {}) });
    db.findings = [...F.seedNetwork(), ...F.seedCompute()];
    C.applyDispositions(db.findings);
    db.incidents = C.seedIncidents(db.findings);
    db.investigations = C.seedSwarmInvestigations();
    db.knowledgeSources = C.seedKnowledgeSources();
    db.facts = C.seedFacts();
    db.cases = C.seedCases(db.findings);
    db.healthDetails = structuredClone(C.KNOWLEDGE_PROBLEMS);
  }
  if (scenario === 'empty') {
    db.sources[0].last_event_at = new Date(Date.now() - 3 * 3600_000).toISOString();
    db.sources[0].events_per_second = 0;
    db.packs[0].coverage = 'blind';
  }
  for (const f of db.findings) {
    const revs = [F.revisionCreated(f)];
    for (let r = 2; r <= f.revision; r++) {
      revs.push({
        finding_id: f.finding_id,
        revision: r,
        revised_at: f.updated_at ?? f.created_at,
        change: r === f.revision && f.status !== 'open' ? { kind: 'status_changed', from: 'open', to: f.status } : { kind: 'updated', fields: ['evidence_refs'] },
        actor: r === f.revision && f.status !== 'open' ? { kind: 'operator', id: `user:${db.users[1]?.user_id ?? 'usr_x'}` } : { kind: 'engine', component: 'finding-pipeline' },
      });
    }
    db.revisions.set(f.finding_id, revs);
    db.feedback.set(f.finding_id, []);
  }
  if (seeded) {
    const exfil = db.findings.find((f) => f.finding_id === 'fnd_exfil_1013');
    if (exfil) {
      db.deliveries.push(delivery(exfil, 'soc-webhook', 'delivered', { external_id: 'INC-4821', external_url: 'https://tickets.example.internal/INC-4821' }));
      db.deliveries.push(delivery(exfil, 'vendor-slack', 'dead', { dead_reason: 'HTTP 410 Gone: channel archived', attempts: 8 }));
    }
    const thermal = db.findings.find((f) => f.finding_id === 'fnd_thermal_n1');
    if (thermal) db.deliveries.push(delivery(thermal, 'soc-webhook', 'dead', { dead_reason: 'connection refused', attempts: 8 }));
  }
  db.coverage = seeded ? F.seedCoverage(db.sources) : null;
  db.configDoc = {
    sources: db.sources.map((s) => s.config),
    outputs: db.outputs.map((o) => o.config),
    monitors: [],
    packs: Object.fromEntries(db.packs.map((p) => [p.id, { enabled: p.enabled, config: p.config ?? {} }])),
  };
  if (seeded) commitConfig('system', 'initial configuration', null);
  db.health = {
    status: scenario === 'empty' ? 'degraded' : 'healthy',
    problems: scenario === 'empty' ? ['source zeek-office has produced no events for 3 hours'] : [],
    config_revision: db.configRevisions.at(-1)?.revision ?? null,
    started_at: new Date(Date.now() - 26 * 3600_000).toISOString(),
    taken_at: now(),
    components: [
      { name: 'pipeline', kind: 'pipeline', state: 'running', restarts: 0 },
      { name: 'stream', kind: 'stream', state: 'running', restarts: 0 },
      { name: 'state', kind: 'store', state: 'running', message: 'SQLite WAL, 412 MB', restarts: 0 },
      { name: 'delivery', kind: 'delivery', state: 'degraded', message: '2 dead-lettered deliveries', restarts: 0 },
      { name: 'nats-server', kind: 'companion', state: 'running', restarts: 1, message: 'nats-server 2.11 listening on 127.0.0.1:4222' },
    ],
    pipeline: { events_processed: 19346554, late_events: 211, dead_lettered: 3, consumer_lag: 42, open_data_gaps: scenario === 'empty' ? 1 : 0, processing_failures: 0 },
    waiting_for_sources: [],
  };
  seedEgress();
}

function hostileFinding() {
  return F.makeFinding({
    finding_id: 'fnd_hostile_1',
    title: '<script>window.__pwned=1</script><img src=x onerror="window.__pwned=1"> admin\u202Egnp.exe',
    summary: '<b>bold</b> [click](javascript:window.__pwned=1) ' + 'A'.repeat(1_100_000),
    severity: 'critical',
    entities: [{ type: 'host', id: 'host_042\u200B' }],
    facts: [{ claim: '<iframe src="javascript:window.__pwned=1"></iframe>', evidence_refs: ['ev_hostile'] }],
    recommended_actions: ['javascript:window.__pwned=1'],
    evidence_refs: ['ev_hostile'],
    external_refs: [{ sink_id: 'soc-webhook', external_id: 'X', url: 'javascript:window.__pwned=1', delivered_revision: 1 }],
    created_at: new Date(Date.now() - 60_000).toISOString(),
  });
}

function delivery(f, output, state, over = {}) {
  const t = now();
  return {
    event_id: 'dlv_' + token(6),
    seq: db.deliveries.length + 1,
    output_id: output,
    finding_id: f.finding_id,
    revision: f.revision,
    event_type: 'finding.created',
    state,
    attempts: state === 'delivered' ? 1 : 0,
    next_attempt_at: t,
    created_at: f.created_at,
    updated_at: t,
    delivered_at: state === 'delivered' ? t : null,
    ...over,
  };
}

function appendAudit(actor, action, target, detail = {}) {
  const prev = db.audit.at(-1)?.hash ?? 'sha256:' + '0'.repeat(64);
  const rec = { seq: db.audit.length + 1, recorded_at: now(), actor, action, target, detail, prev_hash: prev };
  rec.hash = 'sha256:' + createHash('sha256').update(prev + JSON.stringify(rec)).digest('hex');
  db.audit.push(rec);
}

function commitConfig(author, comment, restoredFrom) {
  const prev = db.configRevisions.at(-1);
  const rev = {
    revision: (prev?.revision ?? 0) + 1,
    based_on: prev?.revision ?? null,
    restored_from: restoredFrom,
    content_hash: F.sha(JSON.stringify(db.configDoc)),
    author,
    comment,
    created_at: now(),
    document: structuredClone(db.configDoc),
  };
  db.configRevisions.push(rev);
  if (db.health) db.health.config_revision = rev.revision;
  return rev;
}

const positions = new Map();
function position(seq, user) {
  const t = 'pos_' + token(16);
  positions.set(t, { seq, user });
  return t;
}
/** The change as one subscriber receives it: its own opaque cursor, no internal sequence. */
function changeFor(c, user) {
  const { seq, ...rest } = c;
  const cursor = position(seq, user);
  return { cursor, wire: { ...rest, cursor } };
}

function emitChange(kind, subjectType, subjectId, extra = {}) {
  const seq = (db.changes.at(-1)?.seq ?? 0) + 1;
  const f = subjectType === 'finding' ? db.findings.find((x) => x.finding_id === subjectId) : null;
  const change = { seq, recorded_at: now(), kind, subject_type: subjectType, subject_id: subjectId, classification: f?.classification ?? 'internal', ...extra };
  db.changes.push(change);
  for (const s of streams) {
    if (!visibleTo(change.classification ?? 'unknown', s.clearance)) continue;
    const { cursor, wire } = changeFor(change, s.user);
    sendEvent(s.res, 'change', wire, cursor);
  }
}

function send(req, res, status, body, headers = {}) {
  const url = new URL(req.url, 'http://x');
  const principal = sessionOf(req);
  if (principal && body !== undefined && status < 300 && url.pathname.startsWith('/v1/')) {
    const child = /^\/v1\/findings\/([^/]+)\/(?!evidence)[a-z_-]+/.exec(url.pathname);
    const floor = child ? (db.findings.find((f) => f.finding_id === decodeURIComponent(child[1]))?.classification ?? null) : null;
    body = gateResponse(structuredClone(body), CLEARANCE[principal.user.role] ?? 'unknown', floor);
  }
  const route = validator.match(req.method, url.pathname);
  if (route && KNOWN_UNDOCUMENTED.has(`${req.method} ${route.template} ${status}`)) {
    const v = validator.compile('schema ErrorBody', { $ref: '#/components/schemas/ErrorBody' });
    if (!v(body)) violations.push({ at: now(), kind: 'response', problem: `error body: ${validator.ajv.errorsText(v.errors)}` });
  } else if (body !== undefined && status !== 599) {
    const problem = validator.validateResponse(req.method, url.pathname, status, body);
    if (problem) {
      violations.push({ at: now(), kind: 'response', problem });
      console.error('CONTRACT VIOLATION', problem);
      status = 599;
      body = { code: 'contract_violation', message: problem, request_id: rid() };
    }
  }
  res.writeHead(status, { 'content-type': 'application/json', 'x-request-id': rid(), 'cache-control': 'no-store', ...headers });
  res.end(body === undefined ? undefined : JSON.stringify(body));
}

function error(req, res, status, code, message, extra = {}) {
  send(req, res, status, { code, message, request_id: rid(), ...extra });
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => {
      if (!data) return resolve(undefined);
      try {
        resolve(JSON.parse(data));
      } catch {
        resolve(Symbol.for('invalid'));
      }
    });
  });
}

function cookie(req, name) {
  const h = req.headers.cookie ?? '';
  for (const part of h.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

function sessionOf(req) {
  const t = cookie(req, 'sfd_session');
  if (!t) return null;
  const s = sessions.get(t);
  if (!s || s.expiresAt < Date.now()) return null;
  const user = db.users.find((u) => u.user_id === s.userId && !u.disabled);
  if (!user) return null;
  return { token: t, ...s, user };
}

function sessionInfo(s) {
  return {
    user: { user_id: s.user.user_id, username: s.user.username, role: s.user.role },
    tenant_id: F.TENANT,
    csrf_token: s.csrf,
    csrf_header: 'X-CSRF-Token',
    expires_at: new Date(s.expiresAt).toISOString(),
    idle_expires_at: new Date(Math.min(s.expiresAt, Date.now() + 30 * 60_000)).toISOString(),
    capabilities: capabilitiesFor(s.user.role),
  };
}

/** Configurable access (like the server's `approval_role` and `web.tail.role`); `/__test/access` changes it. */
let accessConfig = { approval: 'administrator', tail: 'operator' };

/** Per-caller permissions, computed from the same table the mock enforces. */
function permissionsFor(role) {
  const r = RANK[role] ?? -1;
  const f = db.features;
  return {
    open_event_tail: f.event_tail === true && r >= RANK[accessConfig.tail],
    approve_escalations: f.escalations === true && r >= RANK[accessConfig.approval],
    triage_findings: f.findings === true && r >= RANK.operator,
    administer_configuration: f.configuration === true && r >= RANK.administrator,
    start_investigations: f.investigations === true && r >= RANK.operator,
    read_sources: f.sources === true && r >= RANK.administrator,
    read_outputs: f.outputs === true && r >= RANK.administrator,
    read_packs: f.packs === true && r >= RANK.administrator,
    read_inference_configuration: f.inference === true && r >= RANK.administrator,
    manage_users: f.users === true && r >= RANK.administrator,
    manage_tokens: f.tokens === true && r >= RANK.administrator,
    read_audit: f.audit === true && r >= RANK.administrator,
    list_approval_queue: f.escalations === true && r >= RANK.operator,
    retry_deliveries: f.deliveries === true && r >= RANK.operator,
    request_deeper_analysis: f.investigations === true && r >= RANK.operator,
    run_synthetic_check: r >= RANK.administrator,
    administer_inference: f.inference === true && r >= RANK.administrator,
    manage_monitors: f.monitors === true && r >= RANK.administrator,
    write_knowledge: f.knowledge === true && r >= RANK.operator,
  };
}

function capabilitiesFor(role) {
  return { api_version: 1, server_version: '0.1.0-mock', features: db.features, permissions: permissionsFor(role) };
}

function newSession(user) {
  const t = token();
  const s = { userId: user.user_id, csrf: token(16), expiresAt: Date.now() + 12 * 3600_000 };
  sessions.set(t, s);
  user.last_login_at = now();
  return { token: t, ...s, user };
}

const RANK = { viewer: 0, operator: 1, administrator: 2 };

/** Access per route template, mirroring crates/api/src/routes.rs. */
/** Access per operation, read from the contract's `x-sfd-access` (so it cannot drift). */
function accessFor(method, template, op) {
  if (op?.operationId === 'decideEscalation') return accessConfig.approval;
  if (op?.operationId === 'tailEvents') return accessConfig.tail;
  const a = op?.['x-sfd-access'];
  if (a && typeof a === 'object') {
    if (a.public === true || a.role === 'public') return 'public';
    if (a.session === true || a.role === 'session') return 'session';
    if (typeof a.role === 'string') return a.role;
  }
  const key = `${method} ${template}`;
  if (['GET /v1/setup', 'POST /v1/setup', 'POST /v1/auth/login', 'GET /v1/health'].includes(key)) return 'public';
  if (['POST /v1/auth/logout', 'GET /v1/auth/session', 'POST /v1/auth/password'].includes(key)) return 'session';
  return 'viewer';
}

const TRANSITIONS = {
  open: ['acknowledged', 'investigating', 'resolved', 'suppressed', 'false_positive'],
  acknowledged: ['investigating', 'resolved', 'suppressed', 'false_positive'],
  investigating: ['acknowledged', 'resolved', 'suppressed', 'false_positive'],
  resolved: ['open'],
  suppressed: ['open'],
  false_positive: ['open'],
};
const ACTION_TO = { acknowledge: 'acknowledged', investigate: 'investigating', resolve: 'resolved', suppress: 'suppressed', mark_false_positive: 'false_positive', reopen: 'open' };
const CLOSED = ['resolved', 'suppressed', 'false_positive'];
const SEVS = ['info', 'low', 'medium', 'high', 'critical'];

function addRevision(f, change, actor) {
  f.revision += 1;
  f.updated_at = now();
  const r = { finding_id: f.finding_id, revision: f.revision, revised_at: f.updated_at, change, actor };
  db.revisions.get(f.finding_id).push(r);
  return r;
}

let CUR = { user: 'anon', key: '' };
const cursors = new Map();
class InvalidCursor extends Error {}
let invalidCursors = 0;
function cursorScope(req, url) {
  const q = [...url.searchParams.entries()].filter(([k]) => k !== 'cursor' && k !== 'limit').sort(([a, x], [b, y]) => (a + x).localeCompare(b + y));
  return `${sessionOf(req)?.user?.user_id ?? 'anon'}|${url.pathname}|${JSON.stringify(q)}`;
}
function seal(offset) {
  const t = token(24);
  cursors.set(t, { scope: CUR.key, offset });
  return t;
}
function openCursor(url) {
  const raw = url.searchParams.get('cursor');
  if (raw === null || raw === '') return 0;
  const c = cursors.get(raw);
  if (!c || c.scope !== CUR.key) throw new InvalidCursor();
  return c.offset;
}

function list(arr, url, limit = 50) {
  const lim = Math.min(Math.max(Number(url.searchParams.get('limit') ?? limit), 1), 200);
  const start = openCursor(url);
  const items = arr.slice(start, start + lim);
  return { items, next_cursor: start + lim < arr.length ? seal(start + lim) : null };
}

function multi(url, key) {
  const vals = url.searchParams.getAll(key).flatMap((v) => v.split(',')).filter(Boolean);
  return vals.length ? vals : null;
}

function entitySummary(e) {
  return {
    type: e.type,
    id: e.id,
    first_seen: e.first_seen,
    last_seen: e.last_seen,
    classification: e.classification ?? 'unknown',
    alias_count: e.aliases.length,
    relationship_count: e.relationships.length,
    baseline_count: e.baselines.length,
  };
}

function isSyntheticFinding(f) {
  return f.pack_id === 'sfd-test' && f.type === 'sfd.synthetic_test';
}

/** Reports refused as untrusted (no or bad signature, replay, not accepted): nothing to confirm. */
const REFUSED_REPORT = /signature|replay|source_does_not_accept|no_revision/;

/** Default role clearances (ClearanceConfig::default). */
const CLEARANCE = { viewer: 'internal', operator: 'confidential', administrator: 'restricted' };
const CLASS_RANK = { public: 0, internal: 1, confidential: 2, restricted: 3, unknown: 3 };
const rankOf = (c) => CLASS_RANK[c] ?? 3;
const visibleTo = (c, clearance) => rankOf(c) <= rankOf(clearance);
const notice = (what, c, clearance) => ({ reason: 'above_clearance', message: `this ${what} is classified ${c} and your clearance is ${clearance}: metadata only`, classification: c, clearance });
const INHERITED_TEXT_KEYS = ['note', 'notes', 'detail', 'reason', 'last_error', 'dead_reason', 'receipt_detail', 'external_url', 'request_summary', 'reason_summary', 'rationale', 'summary', 'claim', 'uncertainty', 'comment'];
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const isFindingRec = (m) => 'finding_id' in m && 'dedupe_key' in m && 'title' in m;
const isObservationRec = (m) => 'observation_id' in m && 'detector_id' in m;
const isEntityRec = (m) => 'first_seen' in m && 'id' in m && 'last_seen' in m;
const typesOf = (a) => [...new Set((Array.isArray(a) ? a : []).map((e) => e?.type).filter((t) => typeof t === 'string'))].sort();

const FINDING_KEEP = ['schema_version', 'finding_id', 'revision', 'tenant_id', 'pack_id', 'type', 'severity', 'confidence', 'status', 'first_observed_at', 'last_observed_at', 'investigation_id', 'analysis_state', 'classification', 'created_at', 'updated_at', 'closed_at', 'synthetic', 'external_assertions_pending'];
const OBSERVATION_KEEP = ['schema_version', 'observation_id', 'tenant_id', 'detector_id', 'detector_version', 'window', 'signal_type', 'score', 'score_calibrated', 'created_at', 'severity', 'pack_id', 'classification'];
const ENTITY_KEEP = ['schema_version', 'tenant_id', 'type', 'first_seen', 'last_seen', 'classification', 'alias_count', 'relationship_count', 'baseline_count'];

/** Only metadata stays (the server's keep lists); texts and lists are emptied, not removed. */
function withhold(m, kind, c, clearance) {
  const types = typesOf(m.entities);
  const [keep, strings, lists] =
    kind === 'finding'
      ? [FINDING_KEEP, ['title', 'summary', 'dedupe_key'], ['entities', 'facts', 'hypotheses', 'recommended_actions', 'evidence_refs', 'external_refs']]
      : kind === 'observation'
        ? [OBSERVATION_KEEP, ['dedupe_key'], ['entities', 'evidence_refs', 'observation_refs']]
        : [ENTITY_KEEP, ['id'], ['aliases', 'relationships', 'provenance', 'observation_refs', 'baselines']];
  const had = Object.keys(m);
  for (const k of had) if (!keep.includes(k)) delete m[k];
  for (const k of strings) if (had.includes(k)) m[k] = '';
  for (const k of lists) if (had.includes(k)) m[k] = [];
  if (had.includes('attributes')) m.attributes = {};
  if (kind !== 'entity') m.entity_types = types;
  m.withheld = notice(kind, c, clearance);
}

/** The "not found" message of a by-id route whose record is above `clearance`, else null. */
function hiddenById(template, p, clearance) {
  const above = (c) => !visibleTo(c ?? 'unknown', clearance);
  const findingOf = (id) => db.findings.find((f) => f.finding_id === id);
  if (template.startsWith('/v1/findings/{id}')) {
    const f = findingOf(p.id);
    return f && above(f.classification) ? 'finding not found' : null;
  }
  if (template.startsWith('/v1/entities/{type}/{id}')) {
    const e = db.entities.find((x) => x.type === p.type && x.id === p.id);
    return e && above(e.classification) ? 'entity not found' : null;
  }
  if (template.startsWith('/v1/evidence/{id}')) {
    const e = db.evidence[p.id];
    return e && above(e.classification) ? 'evidence not found' : null;
  }
  if (template.startsWith('/v1/investigations/{id}')) {
    const i = (db.investigations ?? []).find((x) => x.summary.investigation_id === p.id);
    const f = i ? findingOf(i.summary.finding_id) : null;
    return i && f && above(f.classification) ? 'investigation not found' : null;
  }
  if (template.startsWith('/v1/deliveries/{id}')) {
    const d = db.deliveries.find((x) => x.event_id === p.id);
    const f = d ? findingOf(d.finding_id) : null;
    return d && f && above(f.classification) ? 'delivery not found' : null;
  }
  return null;
}

const higher = (a, b) => (!a ? b : !b ? a : rankOf(a) >= rankOf(b) ? a : b);

/** A finding, observation or entity the caller may not read. */
function hiddenRecord(x, clearance, floor) {
  if (!isObj(x)) return false;
  const rec = isFindingRec(x) || isObservationRec(x) || isEntityRec(x);
  return rec && !visibleTo(higher(typeof x.classification === 'string' ? x.classification : 'unknown', floor), clearance);
}

function gateValue(v, clearance, parents, inherited, floor = null) {
  if (Array.isArray(v)) {
    for (let i = v.length - 1; i >= 0; i--) if (hiddenRecord(v[i], clearance, floor)) v.splice(i, 1);
    for (const x of v) gateValue(x, clearance, parents, inherited, floor);
    return;
  }
  if (!isObj(v)) return;
  const m = v;
  const record = isFindingRec(m) ? 'finding' : isObservationRec(m) ? 'observation' : isEntityRec(m) ? 'entity' : null;
  if (record) {
    const c = higher(typeof m.classification === 'string' ? m.classification : 'unknown', floor);
    if (!visibleTo(c, clearance)) {
      withhold(m, record, c, clearance);
      return;
    }
  }
  let inh = higher(inherited, floor);
  if (!record && typeof m.finding_id === 'string') {
    const c = parents.get(m.finding_id) ?? 'unknown';
    inh = inh && rankOf(inh) > rankOf(c) ? inh : c;
  }
  if (!record && inh && !visibleTo(inh, clearance)) {
    let touched = false;
    for (const k of INHERITED_TEXT_KEYS) {
      if (typeof m[k] === 'string' || Array.isArray(m[k])) {
        m[k] = Array.isArray(m[k]) ? [] : '';
        touched = true;
      }
    }
    if (Array.isArray(m.entities) && m.entities.length) {
      m.entities = [];
      touched = true;
    }
    if (touched && 'finding_id' in m) m.withheld = notice('record', inh, clearance);
  }
  for (const x of Object.values(m)) gateValue(x, clearance, parents, inh, floor);
  if (isObj(m.profile) && isObj(m.profile.withheld) && isObj(m.ref) && 'id' in m.ref) m.ref.id = '';
}

function gateResponse(body, clearance, floor = null) {
  const parents = new Map(db.findings.map((f) => [f.finding_id, f.classification ?? 'unknown']));
  gateValue(body, clearance, parents, null, floor);
  return body;
}

const clearanceOf = (s) => CLEARANCE[s?.user?.role] ?? 'unknown';
/** The incident a finding is in, when the caller may see it. */
function incidentOf(findingId, clearance) {
  const i = (db.incidents ?? []).find((x) => x.members.some((m) => m.finding_id === findingId));
  return i && visibleTo(i.incident.classification, clearance) ? i.incident.incident_id : null;
}
function wireFact(f) {
  return f;
}
/** As the server: a report above the caller's clearance keeps its leanings and loses its text. */
function gateSwarm(detail, clearance) {
  const sw = detail.swarm;
  if (!sw) return detail;
  let top = 'public';
  for (const sp of sw.specialists ?? []) {
    const r = sp.report;
    if (!r) continue;
    top = higher(top, r.classification);
    if (!visibleTo(r.classification, clearance)) {
      sp.report = { classification: r.classification, leaning: r.leaning, leaning_applied: r.leaning_applied, facts: [], hypotheses: [], undetermined: [], withheld: notice('specialist report', r.classification, clearance) };
    }
  }
  const withheld = !visibleTo(top, clearance);
  if (withheld && sw.lead_disagreements) sw.lead_disagreements = [];
  sw.lead_disagreements_withheld = withheld;
  return detail;
}

const entityFindings = (e) => db.findings.filter((f) => f.entities.some((r) => r.type === e.type && r.id === e.id));
const entityObservations = (e) => db.observations.filter((o) => o.entities.some((r) => r.type === e.type && r.id === e.id));

/** A finding whose pack investigator does not resolve: admission cancels its investigation. */
function notEligibleInvestigation() {
  const base = F.seedInvestigations()[0];
  const id = 'inv_not_eligible_1012';
  const t = new Date(Date.now() - 40 * 60_000).toISOString();
  const detail = structuredClone(base.detail);
  detail.investigation = {
    ...detail.investigation,
    investigation_id: id,
    status: 'cancelled',
    incomplete_reason: 'admission_not_eligible',
    step_records: [
      {
        seq: 1,
        kind: 'admission',
        started_at: t,
        finished_at: t,
        outcome: 'cancelled',
        detail: 'investigator network-security/beaconing does not resolve: pack "network-security" uses scope "zeek.conn", which the deployment has not granted: add `investigations.pack_scopes: {network-security: [zeek.conn]}` (together with the pack\'s other scopes)',
        input_refs: [],
        output_refs: [],
      },
    ],
    created_at: t,
    updated_at: t,
    completed_at: t,
  };
  detail.finding_id = 'fnd_beacon_1012';
  detail.phase = 'done';
  detail.stage = 'triage';
  detail.contributions = [];
  detail.stages = [];
  detail.assessments = [];
  detail.notes = [];
  detail.outcome = { status: 'cancelled', analysis_state: 'incomplete', incomplete_reason: 'admission_not_eligible', reason: 'the pack investigator does not resolve', at: t };
  return { summary: { ...base.summary, investigation_id: id, finding_id: 'fnd_beacon_1012', status: 'cancelled', phase: 'done', stage: 'triage', analysis_state: 'incomplete', created_at: t, updated_at: t }, detail, approvals: [] };
}

/** As the server does for everyone but administrators: worker and plugin text is replaced by a category. */
const PLUGIN_KINDS = ['plugin_worker', 'worker', 'plugin', 'detector', 'correlator', 'intel', 'companion'];
function restrictWorkerText(report) {
  const hidden = [];
  for (const c of report.components ?? []) {
    if (PLUGIN_KINDS.includes(c.kind)) {
      if (c.message) hidden.push(c.message);
      if (c.last_error) hidden.push(c.last_error);
      c.message = null;
      c.last_error = null;
    }
  }
  for (const d of report.problem_details ?? []) {
    if (d.kind.startsWith('plugin.')) {
      hidden.push(d.message);
      d.message = 'A detector worker is down or failing (details are shown to administrators).';
      d.detail_restricted = true;
    }
  }
  const before = report.problems.length;
  report.problems = report.problems.filter((p) => !hidden.some((h) => h.trim() && (p.includes(h) || h.includes(p))));
  if (report.problems.length < before) report.problems.push('A detector worker or plugin reports a problem (details are shown to administrators).');
  return report;
}

function overview(url, clearance) {
  const to = url.searchParams.get('to') ? new Date(url.searchParams.get('to')) : new Date();
  const from = url.searchParams.get('from') ? new Date(url.searchParams.get('from')) : new Date(to.getTime() - 86400_000);
  const pack = url.searchParams.get('pack');
  const range = to.getTime() - from.getTime();
  let bucket = Number(url.searchParams.get('bucket_seconds') ?? 0) || Math.ceil(range / 48 / 60_000) * 60;
  bucket = Math.max(60, Math.min(86400, bucket));
  const fs = db.findings.filter((f) => (!pack || f.pack_id === pack) && !isSyntheticFinding(f) && visibleTo(f.classification ?? 'unknown', clearance));
  const counts = () => ({ info: 0, low: 0, medium: 0, high: 0, critical: 0 });
  const open = counts();
  for (const f of fs) if (!CLOSED.includes(f.status)) open[f.severity] += 1;
  const sc = new Map();
  for (const f of fs) sc.set(`${f.severity}|${f.status}`, (sc.get(`${f.severity}|${f.status}`) ?? 0) + 1);
  const buckets = [];
  for (let t = from.getTime(); t < to.getTime() && buckets.length < 500; t += bucket * 1000) {
    const c = counts();
    for (const f of fs) {
      const ct = Date.parse(f.created_at);
      if (ct >= t && ct < t + bucket * 1000) c[f.severity] += 1;
    }
    buckets.push({ start: new Date(t).toISOString(), end: new Date(Math.min(t + bucket * 1000, to.getTime())).toISOString(), counts: c });
  }
  const staleAfter = 900_000;
  const sources = db.sources.map((s) => ({
    id: s.id,
    type: s.type,
    mode: s.mode,
    state: s.state,
    last_event_at: s.last_event_at ?? null,
    lag_seconds: s.lag_seconds ?? null,
    events_per_second: s.events_per_second ?? null,
    stale: !s.last_event_at || Date.now() - Date.parse(s.last_event_at) > staleAfter,
    failing: s.failing,
    idle: s.id === 'prometheus-dc1',
    idle_since: s.id === 'prometheus-dc1' ? new Date(Date.now() - 20 * 60_000).toISOString() : null,
  }));
  const gaps = [];
  for (const p of db.coverage?.plugins ?? []) {
    if (p.status !== 'full') gaps.push({ kind: p.kind, id: p.id, pack_id: p.pack_id ?? null, status: p.status, kinds: [...(p.missing_required ?? []), ...(p.stale_required ?? []), ...(p.missing_optional ?? [])] });
  }
  if (db.scenario === 'empty') gaps.push({ kind: 'detector', id: 'outbound-volume', pack_id: 'network-security', status: 'blind', kinds: ['network.flow'] });
  const outs = db.outputs.map((o) => {
    const ds = db.deliveries.filter((d) => d.output_id === o.id);
    return { output_id: o.id, pending: o.pending, leased: 0, dead: ds.filter((d) => d.state === 'dead').length, delivered: o.delivered, oldest_pending_age_seconds: o.oldest_pending_age_seconds ?? null };
  });
  return {
    from: from.toISOString(),
    to: to.toISOString(),
    bucket_seconds: bucket,
    pack: pack ?? null,
    generated_at: now(),
    open_by_severity: open,
    status_counts: [...sc.entries()].map(([k, count]) => ({ severity: k.split('|')[0], status: k.split('|')[1], count })),
    counts_truncated: false,
    findings_over_time: buckets,
    findings_over_time_truncated: false,
    recent_findings: [...fs]
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
      .slice(0, 10)
      .map(({ initial_severity: _a, initial_confidence: _b, pending_engine_update: _c, mandatory_while_suppressed: _d, ...w }) => ({ ...w, synthetic: false })),
    sources,
    coverage_gaps: gaps,
    coverage_as_of: db.coverage?.as_of ?? null,
    packs: db.packs.map((p) => ({ id: p.id, enabled: p.enabled, coverage: p.coverage })),
    delivery: {
      dead_total: outs.reduce((n, o) => n + o.dead, 0),
      pending_total: outs.reduce((n, o) => n + o.pending, 0),
      oldest_pending_age_seconds: null,
      outputs: outs.filter((o) => o.dead || o.pending),
    },
    runtime: { status: healthNow().status, problems: healthNow().problems, problem_details: healthNow().problem_details, config_revision: db.health.config_revision, taken_at: now() },
  };
}

function report(changes, valid = true) {
  return { valid, base_revision: db.configRevisions.at(-1)?.revision ?? null, issues: valid ? [] : [{ level: 'error', path: 'definition.invalid', message: 'invalid by request' }], changes, coverage_impact: { kinds_lost: [], kinds_gained: [], newly_blind: [], newly_covered: [] }, restart_required: false };
}

const configKeys = new Map();

/** Health as reported now: seeded problems plus outputs the egress policy no longer allows. */
function healthNow() {
  const blocked = (db.blockedOutputs ?? []).map((id) => ({ kind: 'output.not_approved', severity: 'critical', subject: id, message: `output ${id}: its destination is not allowed by the egress policy`, since: db.blockedSince ?? now() }));
  const details = [...(db.healthDetails ?? []), ...blocked];
  return {
    status: blocked.length ? 'degraded' : db.health.status,
    problems: [...db.health.problems, ...blocked.map((b) => b.message)],
    problem_details: details,
  };
}

/** `/__test/rollback-widens`: restoring any revision widens egress (it re-adds a public rule). */
function rollbackWidening() {
  return db.rollbackWidens ? [{ kind: 'rule_added', id: 'allow/0', description: 'Restores a rule allowing hooks.vendor.example (public).' }] : [];
}

function egressView() {
  return { revision: db.configRevisions.at(-1)?.revision ?? null, network_mode: db.egress.network_mode, allow: db.egress.allow };
}

const ruleKey = (r) => JSON.stringify(r);

function egressPut(req, res, body, s) {
  const current = db.configRevisions.at(-1)?.revision ?? null;
  if ((body.base_revision ?? null) !== current) return error(req, res, 409, 'config_conflict', 'the configuration changed', { current_revision: current ?? 0 });
  const fields = [];
  (body.allow ?? []).forEach((r, i) => {
    if (!r.host && !r.cidr) fields.push({ path: `/allow/${String(i)}/host`, message: 'give a host or a cidr' });
    if (typeof r.host === 'string' && r.host.includes('..')) fields.push({ path: `/allow/${String(i)}/host`, message: 'not a valid host name' });
  });
  if (!['local-only', 'external'].includes(body.network_mode)) fields.push({ path: '/network_mode', message: 'local-only or external' });
  if (fields.length) return error(req, res, 422, 'validation_failed', 'the egress policy is invalid', { fields });
  const before = { network_mode: db.egress.network_mode, allow: db.egress.allow };
  const after = { network_mode: body.network_mode, allow: body.allow };
  const changes = diffDocs(before, after);
  const widening = [];
  if (before.network_mode !== 'external' && after.network_mode === 'external') widening.push({ kind: 'network_mode_external', id: 'network_mode', description: 'Allowlisted public destinations become reachable (network_mode: external).' });
  const had = new Set(before.allow.map(ruleKey));
  after.allow.forEach((r, i) => {
    if (!had.has(ruleKey(r))) widening.push({ kind: 'rule_added', id: `allow/${String(i)}`, description: `New rule for ${r.host ?? r.cidr}.` });
    if (r.allow_plaintext === true && !before.allow.some((b) => ruleKey(b) === ruleKey(r))) widening.push({ kind: 'plaintext_enabled', id: `allow/${String(i)}`, description: `Unencrypted connections to ${r.host ?? r.cidr}.` });
  });
  const hosts = new Set(after.allow.map((r) => r.host).filter(Boolean));
  const blocked = db.outputs
    .filter((o) => o.description.address_class !== 'loopback')
    .map((o) => {
      let host = '';
      try {
        host = new URL(o.description.destination).hostname;
      } catch {
        /* unknown */
      }
      return { o, host };
    })
    .filter(({ host }) => host && !hosts.has(host))
    .map(({ o, host }) => ({ component: 'output', id: o.id, destination: o.description.destination, transport: 'http', reason: `no rule allows ${host}` }));
  const result = { dry_run: Boolean(body.dry_run), report: report(changes), changes, egress_widening: widening, no_longer_allowed: blocked, applied: null };
  if (body.dry_run) return send(req, res, 200, result);
  if (widening.length && body.confirm_egress_widening !== true) return error(req, res, 409, 'egress_confirmation_required', 'this change widens egress; confirm it explicitly');
  db.egress = { network_mode: after.network_mode, allow: after.allow };
  const rev = commitConfig(`user:${s.user.user_id}`, body.comment ?? '', null);
  appendAudit(`user:${s.user.user_id}`, widening.length ? 'config.egress_widened' : 'config.changed', `config/${rev.revision}`, { changes: changes.length });
  emitChange('config.changed', 'config', String(rev.revision));
  db.blockedOutputs = blocked.map((b) => b.id);
  db.blockedSince = now();
  send(req, res, 200, { ...result, applied: { revision: rev.revision, activation: 'live', report: report(changes) } });
}
/** `/__test/outputs-undescribed`: the runtime cannot describe outputs (the dry run's `outputs` is empty). */
let outputsUndescribed = false;
/** Links to the customer's own tools (`GET /v1/links`), like the real seed plus one hostile entry. */
const DEFAULT_LINKS = [
  { purpose: 'logs', label: 'Logs in Kibana', url_template: "https://kibana.example.internal/app/discover#/?_g=(time:(from:'{from}',to:'{to}'))&_a=(query:(query:'host:{entity_id}'))" },
  { purpose: 'traces', label: 'Traces in Jaeger', url_template: 'http://127.0.0.1:16686/search?service={source_id}&start={from_ms}000&end={to_ms}000' },
  { purpose: 'metrics', label: 'Metrics in Grafana', url_template: 'https://grafana.example.internal/d/hosts?var-host={entity_id}&from={from_ms}&to={to_ms}' },
];
let links = DEFAULT_LINKS;
function configWrite(req, res, body, s, apply, describe, proposed, extraWidening = []) {
  const key = req.headers['idempotency-key'];
  if (!body.dry_run && key && configKeys.has(key)) {
    const r = configKeys.get(key);
    return send(req, res, 200, { dry_run: false, recovered: true, outputs: [], egress_widening: [], report: report([]), applied: { revision: r, activation: 'live', report: report([]) } });
  }
  const current = db.configRevisions.at(-1)?.revision ?? null;
  if ((body.base_revision ?? null) !== current) return error(req, res, 409, 'config_conflict', 'the configuration changed', { current_revision: current ?? 0 });
  const changes = describe();
  const widening = [...(db.writeWidens ? [{ kind: 'rule_added', id: 'outputs/new', description: 'The change adds a destination outside the current allowlist.' }] : []), ...extraWidening];
  if (body.dry_run) return send(req, res, 200, { dry_run: true, recovered: false, outputs: proposed ? proposed() : [], egress_widening: db.wideningOnApplyOnly ? [] : widening, report: report(changes) });
  if (widening.length && body.confirm_egress_widening !== true) return error(req, res, 409, 'egress_confirmation_required', 'this change widens egress; confirm it explicitly', { egress_widening: widening });
  apply();
  const rev = commitConfig(`user:${s.user.user_id}`, body.comment ?? '', null);
  appendAudit(`user:${s.user.user_id}`, 'config.changed', `config/${rev.revision}`, { changes: changes.length });
  emitChange('config.changed', 'config', String(rev.revision));
  if (key) configKeys.set(key, rev.revision);
  send(req, res, 200, { dry_run: false, recovered: false, outputs: [], egress_widening: [], report: report(changes), applied: { revision: rev.revision, activation: 'live', report: report(changes) } });
}

function sendEvent(res, event, data, id) {
  const schemaName = { change: 'StreamChange', ready: 'StreamReady', reset: 'StreamReset', heartbeat: 'StreamHeartbeat' }[event];
  if (schemaName) {
    const v = validator.compile(`schema ${schemaName}`, { $ref: `#/components/schemas/${schemaName}` });
    if (!v(data)) violations.push({ at: now(), kind: 'stream', problem: `${event}: ${validator.ajv.errorsText(v.errors)}` });
  }
  res.write(`${id ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function stream(req, res, url) {
  const user = sessionOf(req)?.user?.user_id ?? 'anon';
  const clearance = CLEARANCE[sessionOf(req)?.user?.role] ?? 'unknown';
  const headSeq = db.changes.at(-1)?.seq ?? 0;
  const raw = req.headers['last-event-id'] ?? url.searchParams.get('cursor');
  const known = raw ? positions.get(String(raw)) : undefined;
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive', 'x-request-id': rid() });
  res.write(`retry: 1000\n\n`);
  const head = position(headSeq, user);
  sendEvent(res, 'ready', { cursor: known && known.user === user ? String(raw) : head, head, heartbeat_seconds: HEARTBEAT_SECONDS });
  if (raw) {
    if (!known || known.user !== user) {
      sendEvent(res, 'reset', { reason: 'cursor_invalid', cursor: head });
    } else if (known.seq < db.oldestRetained - 1) {
      sendEvent(res, 'reset', { reason: 'history_unavailable', cursor: head });
    } else {
      for (const c of db.changes) {
        if (c.seq <= known.seq || !visibleTo(c.classification ?? 'unknown', clearance)) continue;
        const { cursor, wire } = changeFor(c, user);
        sendEvent(res, 'change', wire, cursor);
      }
    }
  }
  const s = { res, clearance, user };
  s.timer = setInterval(() => sendEvent(res, 'heartbeat', { at: now(), cursor: position(db.changes.at(-1)?.seq ?? 0, user) }), HEARTBEAT_SECONDS * 1000);
  streams.add(s);
  req.on('close', () => {
    clearInterval(s.timer);
    streams.delete(s);
  });
}

let tailMode = { mode: 'moderate' };
const tails = new Set();
/** Per connection: what the fake promised and sent (for the sampling-banner check). */
const tailStats = [];

function tailEvent(i, opts, attrsOverride) {
  const now = new Date().toISOString();
  // Events above the subscriber's clearance are never delivered (no withheld rows, no count).
  const hostile = opts.hostile && i % 5 === 0;
  const base = {
    event_id: `evt_${opts.run}_${String(i)}`,
    source_id: opts.source ?? (i % 3 === 0 ? 'zeek-office' : i % 3 === 1 ? 'dcgm-exporter' : 'prometheus-dc1'),
    kind: hostile ? 'network.flow‮gnp.exe' : i % 2 ? 'network.flow' : 'dns.query',
    event_time: now,
    ingest_time: now,
    entities: [{ type: 'host', id: hostile ? 'host_042​' : `10.0.0.${String(10 + (i % 5))}` }],
    timeliness: i % 11 === 0 ? 'late' : 'on_time',
    classification: 'internal',
    loop_guard: i % 97 === 0,
    attributes_truncated: false,
    original_size_bytes: 120,
  };
  const attributes =
    attrsOverride ??
    (hostile
      ? { query: '<script>window.__pwned=1</script>', msg: '\u001b[31mRED\u001b[0m', url: 'javascript:alert(1)', link: 'https://evil.example/x', zw: 'a​b' }
      : { 'id.orig_h': `10.0.0.${String(10 + (i % 5))}`, 'id.resp_h': `198.51.100.${String(i % 250)}`, orig_bytes: 1000 + i, proto: 'tcp' });
  if (attrsOverride !== undefined) {
    const json = JSON.stringify(attrsOverride);
    return { ...base, attributes: null, attributes_preview: opts.mode === 'abuse' ? json : json.slice(0, 2048), attributes_truncated: true, original_size_bytes: json.length };
  }
  return { ...base, attributes, attributes_preview: null, attributes_truncated: false, original_size_bytes: 120 };
}

function fakeTail(req, res, url) {
  const run = token(3);
  const source = url.searchParams.getAll('source')[0];
  const maxRate = url.searchParams.get('max_rate');
  const promised = Math.min(maxRate ? Math.max(1, Number(maxRate)) : 20, 20);
  const requested = maxRate ? Math.max(1, Number(maxRate)) : null;
  const opts = { ...tailMode, run, source };
  const stats = { run, requested, source: source ?? null, q: url.searchParams.get('q'), dropped: 0, delivered: 0, statuses: 0, lastDropped: 0, open: true };
  tailStats.push(stats);
  if (tailStats.length > 100) tailStats.shift();
  // Close handling first: the synchronous burst below must not hide a close that happens meanwhile.
  const timers = [];
  const entry = { res, run };
  tails.add(entry);
  const closed = () => {
    for (const t of timers) clearInterval(t);
    stats.open = false;
    tails.delete(entry);
  };
  res.on('close', closed);
  req.on('close', closed);
  req.socket.on('close', closed);
  const checked = new Set();
  const write = (event, data, schema) => {
    if (res.destroyed || req.socket.destroyed) return closed();
    if (schema && (!checked.has(event) || event === 'status')) {
      checked.add(event);
      const v = validator.compile(`schema ${schema}`, { $ref: `#/components/schemas/${schema}` });
      if (!v(data)) violations.push({ at: now(), kind: 'stream', problem: `tail ${event}: ${validator.ajv.errorsText(v.errors)}` });
    }
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  };
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
  write(
    'ready',
    {
      limits: { max_events_per_second: promised, max_bytes_per_second: 65_536, max_attribute_bytes: 2048 },
      max_backfill: 50,
      batch_interval_ms: 250,
      status_interval_ms: 1000,
      heartbeat_seconds: 15,
      filter: { sources: source ? [source] : [], kinds: url.searchParams.getAll('kind'), timeliness: url.searchParams.getAll('timeliness'), contains: url.searchParams.get('q'), entity: null },
      clearance: 'internal',
    },
    'TailReady',
  );
  let i = 0;
  const batch = (event, n, attrs) => {
    const items = [];
    for (let k = 0; k < n; k++) items.push(tailEvent(i++, opts, attrs));
    stats.delivered += n;
    write(event, { backfill: event === 'backfill', items }, 'TailBatch');
  };
  batch('backfill', opts.mode === 'quiet' ? 3 : 50);
  if (opts.mode === 'abuse') {
    for (let b = 0; b < 100; b++) batch('events', 1000);
  }
  const tick = opts.mode === 'quiet' ? 2000 : 250;
  const perTick = opts.mode === 'quiet' ? 1 : opts.mode === 'moderate' ? 5 : opts.mode === 'flood' ? Math.max(1, Math.round(promised / 4)) : Math.round(((requested ?? 20) * 10) / 4);
  const arrival = opts.mode === 'quiet' ? 0.5 : opts.mode === 'moderate' ? 20 : opts.mode === 'flood' ? 4200 : 42_000;
  if (!stats.open) return;
  const timer = setInterval(() => batch('events', perTick), tick);
  const big = opts.mode === 'abuse' ? setInterval(() => { batch('events', 1, { blob: 'X'.repeat(1_200_000) }); batch('events', 1, { blob: 'Y'.repeat(300_000) }); }, 1000) : null;
  const opened = Date.now();
  const filtered = Boolean(source || url.searchParams.getAll('kind').length || url.searchParams.get('q'));
  const status = setInterval(() => {
    const secs = (Date.now() - opened) / 1000;
    const matched = Math.max(stats.delivered, Math.round(arrival * secs));
    const dropped = matched - stats.delivered;
    const upstream = Math.round(dropped / 2);
    stats.lastDropped = dropped - stats.dropped;
    stats.dropped = dropped;
    stats.statuses++;
    write(
      'status',
      {
        at: new Date().toISOString(),
        elapsed_seconds: secs,
        matched,
        offered: stats.delivered + (dropped - upstream),
        delivered: stats.delivered,
        dropped,
        dropped_upstream: upstream,
        dropped_rate_limit: dropped - upstream,
        sampling_ratio: arrival > 100 ? 0.5 : 1,
        source_rate_per_second: stats.statuses === 1 ? null : arrival,
        source_rate_interval_seconds: stats.statuses === 1 ? null : 1,
        source_total_rate_per_second: stats.statuses === 1 ? null : filtered ? arrival * 5 : arrival,
        delivered_rate_per_second: (perTick * 1000) / tick,
      },
      'TailStatusView',
    );
  }, 1000);
  const hb = setInterval(() => res.write('event: heartbeat\ndata: {}\n\n'), 5000);
  timers.push(timer, status, hb);
  if (big) timers.push(big);
  if (res.destroyed || req.socket.destroyed) closed();
}

const requestLog = [];
async function handle(req, res) {
  const url = new URL(req.url, 'http://x');
  const path = url.pathname;
  if (!path.startsWith('/__test/')) requestLog.push(`${req.method} ${path}`);

  if (path.startsWith('/__test/')) return testControl(req, res, url);
  CUR = { key: cursorScope(req, url) };
  try {
    return await handleApi(req, res, url, path);
  } catch (e) {
    if (e instanceof InvalidCursor) {
      invalidCursors++;
      return error(req, res, 400, 'bad_request', 'invalid cursor');
    }
    throw e;
  }
}

async function handleApi(req, res, url, path) {
  if (db.hostRefused && path.startsWith('/v1/')) return error(req, res, 421, 'host_not_allowed', 'this host name is not one this server answers to');
  if (path === '/v1/events/tail' && req.method === 'GET') {
    const s = sessionOf(req);
    if (!s) return error(req, res, 401, 'unauthenticated', 'authentication required');
    if (RANK[s.user.role] < RANK[accessFor('GET', '/v1/events/tail', validator.match('GET', path).op)]) return error(req, res, 403, 'forbidden', 'not permitted for this role or token scope');
    return fakeTail(req, res, url);
  }

  const route = validator.match(req.method, path);
  if (!route) return error(req, res, 404, 'not_found', 'no such route');
  const access = accessFor(req.method, route.template, route.op);
  const s = sessionOf(req);
  const unsafe = !['GET', 'HEAD'].includes(req.method);

  let body;
  if (unsafe) {
    body = await readBody(req);
    if (body === Symbol.for('invalid')) return error(req, res, 400, 'bad_request', 'malformed JSON');
    const problem = validator.validateRequest(req.method, path, body);
    if (problem) {
      violations.push({ at: now(), kind: 'request', problem });
      return error(req, res, 422, 'validation_failed', problem);
    }
  }

  if (access !== 'public') {
    if (!s) return error(req, res, 401, 'unauthenticated', 'authentication required');
    if (unsafe && req.headers['x-csrf-token'] !== s.csrf) return error(req, res, 403, 'csrf_failed', 'missing or invalid CSRF token');
    if (access !== 'session' && access !== 'viewer' && RANK[s.user.role] < RANK[access]) return error(req, res, 403, 'forbidden', 'not permitted for this role or token scope');
  }
  const p = route.params;
  const key = `${req.method} ${route.template}`;
  const hidden = s ? hiddenById(route.template, p, CLEARANCE[s.user.role] ?? 'unknown') : null;
  if (hidden) return error(req, res, 404, 'not_found', hidden);

  switch (key) {
    case 'GET /v1/setup':
      return send(req, res, 200, { setup_complete: db.users.length > 0, setup_token_required: db.setupTokenRequired, password_policy: { min_length: 12, max_length: 1024 } });
    case 'POST /v1/setup': {
      if (db.users.length) return error(req, res, 409, 'setup_complete', 'setup is complete');
      if (body.setup_token !== db.setupToken) return error(req, res, 403, 'setup_token_required', 'the setup token is missing or wrong');
      if ([...body.password].length < 12) return error(req, res, 422, 'weak_password', 'the password must be at least 12 characters');
      const u = makeUser(body.username, 'administrator', { password: body.password });
      db.users.push(u);
      const ns = newSession(u);
      appendAudit(`user:${u.user_id}`, 'setup.completed', `user/${u.user_id}`);
      return send(req, res, 201, sessionInfo(ns), { 'set-cookie': `sfd_session=${ns.token}; HttpOnly; SameSite=Strict; Path=/` });
    }
    case 'POST /v1/auth/login': {
      const u = db.users.find((x) => x.username === body.username);
      if (!u || u.password !== body.password || u.disabled) return error(req, res, 401, 'unauthenticated', 'invalid username or password');
      const ns = newSession(u);
      return send(req, res, 200, sessionInfo(ns), { 'set-cookie': `sfd_session=${ns.token}; HttpOnly; SameSite=Strict; Path=/` });
    }
    case 'POST /v1/auth/logout':
      sessions.delete(s.token);
      res.writeHead(204, { 'set-cookie': 'sfd_session=; Max-Age=0; Path=/', 'x-request-id': rid() });
      return res.end();
    case 'GET /v1/auth/session':
      return send(req, res, 200, sessionInfo(s));
    case 'POST /v1/auth/password': {
      if (body.current_password !== s.user.password) return error(req, res, 403, 'forbidden', 'the current password is wrong');
      s.user.password = body.new_password;
      s.user.password_changed_at = now();
      for (const [t, x] of sessions) if (x.userId === s.user.user_id) sessions.delete(t);
      const ns = newSession(s.user);
      return send(req, res, 200, sessionInfo(ns), { 'set-cookie': `sfd_session=${ns.token}; HttpOnly; SameSite=Strict; Path=/` });
    }
    case 'GET /v1/capabilities':
      return send(req, res, 200, capabilitiesFor(s?.user.role ?? 'none'));
    case 'GET /v1/health': {
      const admin = s?.user?.role === 'administrator';
      let report = s ? { ...db.health, ...healthNow(), taken_at: now(), detail: admin ? { mock: true, ...(db.healthStore ? { store: db.healthStore } : {}), ...(db.healthWorkers ? { workers: db.healthWorkers } : {}) } : undefined } : null;
      if (report && !admin) report = restrictWorkerText(structuredClone(report));
      if (report && db.healthGaps && s.user.role !== 'viewer') report.coverage_gaps = db.healthGaps;
      return send(req, res, 200, { live: true, setup_complete: db.users.length > 0, report });
    }

    case 'GET /v1/findings': {
      const status = multi(url, 'status');
      const sev = multi(url, 'severity');
      const pack = multi(url, 'pack');
      // Like the server: synthetic test findings only when asked for (or when the pack filter names sfd-test).
      const withSynthetic = url.searchParams.get('include_synthetic') === 'true' || (pack ?? []).includes('sfd-test');
      let fs = db.findings.filter((f) => withSynthetic || !isSyntheticFinding(f));
      const type = multi(url, 'type');
      const an = multi(url, 'analysis_state');
      const conf = multi(url, 'confidence');
      const disp = multi(url, 'disposition');
      const prio = multi(url, 'priority');
      const q = url.searchParams.get('q')?.toLowerCase();
      const et = url.searchParams.get('entity_type');
      const eid = url.searchParams.get('entity_id');
      const from = url.searchParams.get('from');
      const sort = url.searchParams.get('sort') ?? 'updated_desc';
      if (status) fs = fs.filter((f) => status.includes(f.status));
      if (sev) fs = fs.filter((f) => sev.includes(f.severity));
      if (pack) fs = fs.filter((f) => pack.includes(f.pack_id));
      if (type) fs = fs.filter((f) => type.includes(f.type));
      if (an) fs = fs.filter((f) => an.includes(f.analysis_state));
      if (conf) fs = fs.filter((f) => conf.includes(f.confidence.level));
      if (disp) fs = fs.filter((f) => disp.includes(f.disposition?.state ?? 'none'));
      if (prio) fs = fs.filter((f) => prio.includes(f.priority ?? 'normal'));
      if ((q || (et && eid)) && s) fs = fs.filter((f) => visibleTo(f.classification ?? 'unknown', CLEARANCE[s.user.role] ?? 'unknown'));
      if (q) fs = fs.filter((f) => f.title.toLowerCase().includes(q) || f.summary.toLowerCase().includes(q));
      if (et && eid) fs = fs.filter((f) => f.entities.some((e) => e.type === et && e.id === eid));
      const key = (f) => Date.parse(sort === 'created_desc' ? f.created_at : (f.updated_at ?? f.created_at));
      if (from) fs = fs.filter((f) => key(f) >= Date.parse(from));
      if (sort === 'severity_desc') fs.sort((a, b) => SEVS.indexOf(b.severity) - SEVS.indexOf(a.severity) || key(b) - key(a));
      else fs.sort((a, b) => key(b) - key(a));
      const strip = (f) => {
        const { initial_severity: _a, initial_confidence: _b, pending_engine_update: _c, mandatory_while_suppressed: _d, ...w } = f;
        const pendingReports = (db.assertions?.[f.finding_id] ?? []).filter((a) => !a.applied && !REFUSED_REPORT.test(a.reason ?? '') && f.status !== a.asserted_status).length;
        const inc = incidentOf(f.finding_id, clearanceOf(s));
        return { ...w, synthetic: isSyntheticFinding(f), ...(pendingReports ? { external_assertions_pending: pendingReports } : {}), ...(inc ? { incident_id: inc } : {}) };
      };
      if (conf) {
        const start = url.searchParams.get('cursor') ? openCursor(url) - 1 : -1;
        if (start < 0) return send(req, res, 200, { items: [], next_cursor: fs.length ? seal(1) : null });
        const items = fs.slice(start, start + 2).map(strip);
        return send(req, res, 200, { items, next_cursor: start + 2 < fs.length ? seal(start + 3) : null });
      }
      return send(req, res, 200, list(fs.map(strip), url));
    }
    case 'GET /v1/findings/{id}': {
      const f = db.findings.find((x) => x.finding_id === p.id);
      if (!f) return error(req, res, 404, 'not_found', 'finding not found');
      const revs = db.revisions.get(f.finding_id) ?? [];
      const sevChanges = revs.filter((r) => r.change.kind === 'updated' && r.change.severity).map((r) => ({ revision: r.revision, revised_at: r.revised_at, from: r.change.severity.from, to: r.change.severity.to, reason: r.change.severity.reason ?? null, actor: r.actor ?? null }));
      const origin = {
        created_at: f.created_at,
        created_by: revs[0]?.actor ?? null,
        initial_severity: f.initial_severity ?? f.severity,
        initial_confidence: f.initial_confidence ?? f.confidence,
        last_rule: `${f.pack_id}/${f.type.split('.').pop()}`,
        severity_changes: sevChanges,
        confidence_changes: [],
        limitations: ['The rule that created the finding is not recorded separately from the rule that last updated it.'],
      };
      const { initial_severity: _is, initial_confidence: _ic, pending_engine_update: _pu, ...raw } = f;
      const wire = raw;
      const messages = [...(f.analysis_state === 'pending' ? ['2 observations are held for the current 5-minute bucket.'] : []), ...(f.status === 'suppressed' && f.mandatory_while_suppressed ? [`${String(f.mandatory_while_suppressed)} mandatory observations arrived while the finding was suppressed; they were counted and did not reopen it.`] : [])];
      const explanation = { pending: 'Analysis was requested and is queued behind 2 other investigations.', denied: 'Policy denied escalating this finding to a stronger model (egress to hosted providers is not allowed for internal data).', incomplete: 'The investigation waited for approval longer than allowed and completed without a result.' }[f.analysis_state];
      const invs = (db.investigations ?? []).filter((i) => i.summary.finding_id === f.finding_id).map((i) => i.summary);
      return send(req, res, 200, { finding: wire, synthetic: isSyntheticFinding(f), external_assertions: db.assertions?.[f.finding_id] ?? [], notes: { ...F.notes(messages), mandatory_while_suppressed: f.mandatory_while_suppressed ?? 0 }, origin, investigations: invs, incident_id: incidentOf(f.finding_id, clearanceOf(s)), analysis_explanation: explanation ? { state: f.analysis_state, message: explanation } : null }, { etag: `"${f.revision}"` });
    }
    case 'PATCH /v1/findings/{id}': {
      const f = db.findings.find((x) => x.finding_id === p.id);
      if (!f) return error(req, res, 404, 'not_found', 'finding not found');
      const im = req.headers['if-match'];
      if (!im) return error(req, res, 428, 'precondition_required', 'this write requires an If-Match header with the revision you read');
      const rev = Number(String(im).replace(/"/g, ''));
      if (rev !== f.revision) {
        const since = db.revisions.get(f.finding_id).filter((r) => r.revision > rev).map((r) => ({ revision: r.revision, revised_at: r.revised_at, change: r.change.kind, actor: r.actor?.kind ?? null, ...(r.change.fields ? { fields: r.change.fields } : {}), ...(r.evidence_added ? { evidence_added: r.evidence_added } : {}) }));
        return error(req, res, 412, 'revision_conflict', `the finding changed since revision ${rev}`, { current_revision: f.revision, changes_since: since });
      }
      if (body.action === 'confirm_disposition' || body.action === 'clear_disposition') {
        const confirm = body.action === 'confirm_disposition';
        const d = f.disposition;
        if (!d || d.state === 'cleared' || (confirm && d.state !== 'active')) {
          return error(req, res, 409, 'conflict', `finding ${f.finding_id} has no disposition ${confirm ? 'awaiting confirmation' : 'in force'}`);
        }
        const who = `user:${s.user.user_id}`;
        if (confirm) {
          d.state = 'confirmed';
          d.confirmed = { at: now(), by: who };
        } else {
          d.state = 'cleared';
          d.cleared = { at: now(), by: { kind: 'operator', id: who }, reason: 'operator' };
          f.priority = 'normal';
          for (const i of db.incidents ?? []) for (const m of i.members) if (m.finding_id === f.finding_id) m.likely_benign = false;
        }
        const kase = (db.cases ?? []).find((c) => c.finding_id === f.finding_id);
        if (kase && confirm) Object.assign(kase, { verdict: 'benign', verdict_at: now(), verdict_by: who, updated_at: now() });
        addRevision(f, { kind: 'updated', fields: confirm ? ['disposition'] : ['disposition', 'priority'] }, { kind: 'operator', id: who });
        appendAudit(who, 'finding.disposition', `finding/${f.finding_id}`, { what: confirm ? 'confirmed' : 'cleared', revision: f.revision });
        emitChange('finding.updated', 'finding', f.finding_id, { revision: f.revision, pack_id: f.pack_id, severity: f.severity, status: f.status });
        const { initial_severity: _a, initial_confidence: _b, pending_engine_update: _c, ...out } = f;
        return send(req, res, 200, out, { etag: `"${f.revision}"` });
      }
      const to = ACTION_TO[body.action];
      if (!TRANSITIONS[f.status].includes(to)) return error(req, res, 409, 'invalid_transition', `cannot ${body.action} a finding that is ${f.status}`);
      if (f.pending_engine_update) {
        delete f.pending_engine_update;
        f.facts = [...f.facts, { claim: 'Held observations applied before the status change.', evidence_refs: f.evidence_refs.slice(0, 1) }];
        addRevision(f, { kind: 'updated', fields: ['facts'] }, { kind: 'engine', component: 'finding-pipeline' });
      }
      const from = f.status;
      f.status = to;
      f.closed_at = CLOSED.includes(to) ? now() : null;
      addRevision(f, { kind: 'status_changed', from, to }, { kind: 'operator', id: `user:${s.user.user_id}` });
      appendAudit(`user:${s.user.user_id}`, 'finding.updated', `finding/${f.finding_id}`, { action: body.action, revision: f.revision });
      emitChange(to === 'resolved' ? 'finding.resolved' : 'finding.updated', 'finding', f.finding_id, { revision: f.revision, pack_id: f.pack_id, severity: f.severity, status: f.status });
      for (const o of db.outputs.filter((x) => x.enabled && x.id === 'soc-webhook')) {
        db.deliveries.push(delivery(f, o.id, 'delivered', { event_type: to === 'resolved' ? 'finding.resolved' : 'finding.updated', revision: f.revision }));
        o.delivered += 1;
      }
      const { initial_severity: _is2, initial_confidence: _ic2, pending_engine_update: _pu2, ...wire2 } = f;
      return send(req, res, 200, wire2, { etag: `"${f.revision}"` });
    }
    case 'GET /v1/findings/{id}/revisions': {
      const r = db.revisions.get(p.id);
      if (!r) return error(req, res, 404, 'not_found', 'finding not found');
      return send(req, res, 200, list(r, url, 200));
    }
    case 'GET /v1/findings/{id}/evidence': {
      const f = db.findings.find((x) => x.finding_id === p.id);
      if (!f) return error(req, res, 404, 'not_found', 'finding not found');
      const items = f.evidence_refs.map((id) => db.evidence[id]).filter(Boolean).filter((e) => visibleTo(e.classification ?? 'unknown', CLEARANCE[s?.user?.role] ?? 'unknown'));
      const missing = f.evidence_refs.filter((id) => !db.evidence[id]);
      // A missing id deleted by retention leaves a tombstone (the others were never stored).
      const fullClearance = s?.user?.role === 'administrator';
      const expired = missing.filter((id) => fullClearance && id.startsWith('ev_old_')).map((id) => ({ evidence_id: id, source_id: 'zeek-office', retrieved_at: '2026-11-01T10:00:00Z', deleted_at: '2026-12-01T00:00:00Z', expired_at: '2026-11-30T00:00:00Z', policy: 'evidence-30d', reason: 'retention period of 30 days elapsed', content_hash: 'sha256:9f2c…' }));
      return send(req, res, 200, { items, missing, expired });
    }
    case 'GET /v1/findings/{id}/entities': {
      const f = db.findings.find((x) => x.finding_id === p.id);
      if (!f) return error(req, res, 404, 'not_found', 'finding not found');
      const hiddenFinding = s && !visibleTo(f.classification ?? 'unknown', CLEARANCE[s.user.role] ?? 'unknown');
      return send(req, res, 200, {
        items: f.entities.map((r) => {
          const e = db.entities.find((x) => x.type === r.type && x.id === r.id);
          const profile = e ? entitySummary(e) : null;
          if (!hiddenFinding) return { ref: r, profile };
          const c = f.classification ?? 'unknown';
          const clearance = CLEARANCE[s.user.role];
          return { ref: { type: r.type, id: '' }, profile: profile ? { ...profile, id: '', withheld: notice('entity', c, clearance) } : null };
        }),
      });
    }
    case 'GET /v1/findings/{id}/observations': {
      const f = db.findings.find((x) => x.finding_id === p.id);
      if (!f) return error(req, res, 404, 'not_found', 'finding not found');
      const obs = db.observations.filter((o) => o.entities.some((e) => f.entities.some((x) => x.type === e.type && x.id === e.id)));
      return send(req, res, 200, { items: obs, next_cursor: null });
    }
    case 'GET /v1/findings/{id}/deliveries':
      return send(req, res, 200, list(db.deliveries.filter((d) => d.finding_id === p.id), url));
    case 'GET /v1/findings/{id}/feedback':
      return send(req, res, 200, { items: db.feedback.get(p.id) ?? [] });
    case 'POST /v1/findings/{id}/feedback': {
      const f = db.findings.find((x) => x.finding_id === p.id);
      if (!f) return error(req, res, 404, 'not_found', 'finding not found');
      const fb = { tenant_id: F.TENANT, feedback_id: 'fb_' + token(6), finding_id: f.finding_id, revision: body.revision ?? f.revision, verdict: body.verdict, note: body.note ?? null, actor: `user:${s.user.user_id}`, recorded_at: now(), finding_type: f.type, pack_id: f.pack_id, detector_ids: [] };
      db.feedback.get(f.finding_id).push(fb);
      appendAudit(`user:${s.user.user_id}`, 'finding.feedback', `finding/${f.finding_id}`, { verdict: body.verdict });
      if (body.verdict !== 'unsure') {
        let kase = db.cases.find((c) => c.finding_id === f.finding_id);
        if (!kase) {
          kase = { case_id: f.finding_id.replace(/^fnd_/, 'case_'), finding_id: f.finding_id, finding_type: f.type, finding_status: f.status, pack_id: f.pack_id, severity: f.severity, classification: f.classification ?? 'unknown', signal_types: [], entities: f.entities, indicators: [], created_at: now() };
          db.cases.push(kase);
        }
        Object.assign(kase, { verdict: body.verdict === 'benign_true_positive' ? 'benign' : body.verdict, verdict_at: now(), verdict_by: fb.actor, updated_at: now() });
      }
      return send(req, res, 201, fb);
    }
    case 'GET /v1/evidence/{id}': {
      const e = db.evidence[p.id];
      return e ? send(req, res, 200, e) : error(req, res, 404, 'not_found', 'evidence not found');
    }

    case 'GET /v1/entities': {
      const type = url.searchParams.get('type');
      const q = url.searchParams.get('q');
      let es = db.entities;
      if (type) es = es.filter((e) => e.type === type);
      if (q) es = es.filter((e) => e.id.startsWith(q));
      return send(req, res, 200, list(es.map(entitySummary), url));
    }
    case 'GET /v1/entities/{type}/{id}': {
      const e = db.entities.find((x) => x.type === p.type && x.id === p.id);
      if (!e) return error(req, res, 404, 'not_found', 'entity not found');
      const clearance = CLEARANCE[s?.user?.role] ?? 'unknown';
      const ok = (r) => visibleTo(r.classification ?? 'unknown', clearance);
      const incoming = db.entities
        .filter((x) => visibleTo(x.classification ?? 'unknown', clearance))
        .flatMap((x) => x.relationships.filter((r) => r.target.type === e.type && r.target.id === e.id).map((r) => ({ from: { type: x.type, id: x.id }, relationship: r })));
      const all = entityFindings(e);
      const vf = all.filter(ok);
      const findings = vf.slice(0, 20);
      const resume = findings.length ? all.indexOf(findings[findings.length - 1]) + 1 : all.length;
      const obs = entityObservations(e).filter(ok).slice(0, 20);
      CUR = { key: `${sessionOf(req)?.user?.user_id ?? 'anon'}|${url.pathname}/findings|[]` };
      return send(req, res, 200, { entity: e, incoming_relationships: incoming, findings, findings_next_cursor: resume < all.length && vf.length >= 20 ? seal(resume) : null, recent_observations: obs, observations_next_cursor: null });
    }
    case 'GET /v1/entities/{type}/{id}/findings':
    case 'GET /v1/entities/{type}/{id}/observations': {
      const e = db.entities.find((x) => x.type === p.type && x.id === p.id);
      if (!e) return error(req, res, 404, 'not_found', 'entity not found');
      const all = route.template.endsWith('/findings') ? entityFindings(e) : entityObservations(e);
      const start = openCursor(url);
      const limit = Math.min(db.entityPageLimit ?? 200, Number(url.searchParams.get('limit') ?? 50) || 50);
      const slice = all.slice(start, start + limit);
      const clearance = CLEARANCE[s?.user?.role] ?? 'unknown';
      const items = slice.filter((r) => visibleTo(r.classification ?? 'unknown', clearance));
      return send(req, res, 200, { items, next_cursor: start + limit < all.length ? seal(start + limit) : null });
    }
    case 'GET /v1/overview':
      return send(req, res, 200, overview(url, CLEARANCE[s?.user?.role] ?? 'unknown'));
    case 'GET /v1/coverage':
      return send(req, res, 200, { coverage: db.coverage });
    case 'GET /v1/events/stream':
      return stream(req, res, url);

    case 'GET /v1/sources':
      return send(req, res, 200, { items: db.sources.map((x) => (x.id === 'prometheus-dc1' ? { ...x, idle: true, idle_since: new Date(Date.now() - 20 * 60_000).toISOString() } : { ...x, idle: false, idle_since: null })) });
    case 'GET /v1/sources/{id}': {
      const x = db.sources.find((y) => y.id === p.id);
      return x ? send(req, res, 200, x) : error(req, res, 404, 'not_found', 'source not found');
    }
    case 'POST /v1/sources/{id}/test': {
      const x = db.sources.find((y) => y.id === p.id);
      if (!x) return error(req, res, 404, 'not_found', 'source not found');
      return send(req, res, 200, {
        ok: !x.failing,
        connected: true,
        message: x.failing ? x.last_error : `received ${2} events`,
        duration_ms: 412,
        sample: x.failing ? [] : [{ ts: 1764567000.12, 'id.orig_h': '10.0.0.13', 'id.resp_h': '198.51.100.77', user: '[redacted]' }, { ts: 1764567001.5, 'id.orig_h': '10.0.0.12', query: '<script>alert(1)</script>.example' }],
        redacted_fields: ['user'],
        schema: { ts: 'number', 'id.orig_h': 'string', 'id.resp_h': 'string', user: 'string' },
      });
    }
    case 'POST /v1/sources': {
      const def = body.definition;
      if (def.invalid) return send(req, res, 200, { dry_run: true, recovered: false, outputs: [], egress_widening: [], report: report([], false) });
      return configWrite(req, res, body, s, () => {
        db.sources.push({ id: def.id ?? 'new-source', type: def.type ?? 'jsonl', mode: 'live', enabled: true, state: 'starting', events_accepted: 0, records_rejected: 0, restarts: 0, failing: false, kinds: [], classification: def.classification ?? 'internal', config: def });
        db.configDoc.sources.push(def);
      }, () => [{ path: `/sources/${db.configDoc.sources.length}`, op: 'added', after: def }]);
    }
    case 'PATCH /v1/sources/{id}': {
      const x = db.sources.find((y) => y.id === p.id);
      if (!x) return error(req, res, 404, 'not_found', 'source not found');
      return configWrite(req, res, body, s, () => { if (body.enabled !== undefined && body.enabled !== null) { x.enabled = body.enabled; x.state = body.enabled ? 'running' : 'disabled'; const i = db.sources.indexOf(x); if (db.configDoc.sources[i]) db.configDoc.sources[i] = { ...db.configDoc.sources[i], enabled: body.enabled }; } }, () => (body.enabled !== undefined ? [{ path: `/sources/${db.sources.indexOf(x)}/enabled`, op: 'changed', before: x.enabled, after: body.enabled }] : []));
    }
    case 'GET /v1/packs':
      return send(req, res, 200, { items: db.packs });
    case 'GET /v1/packs/{id}': {
      const x = db.packs.find((y) => y.id === p.id);
      return x ? send(req, res, 200, x) : error(req, res, 404, 'not_found', 'pack not found');
    }
    case 'PATCH /v1/packs/{id}': {
      const x = db.packs.find((y) => y.id === p.id);
      if (!x) return error(req, res, 404, 'not_found', 'pack not found');
      return configWrite(req, res, body, s, () => { if (typeof body.enabled === 'boolean') { x.enabled = body.enabled; x.coverage = body.enabled ? 'full' : 'disabled'; db.configDoc.packs[x.id].enabled = body.enabled; } }, () => (typeof body.enabled === 'boolean' ? [{ path: `/packs/${x.id}/enabled`, op: 'changed', before: x.enabled, after: body.enabled }] : []));
    }
    case 'GET /v1/monitors':
      return send(req, res, 200, { items: db.monitors });
    case 'GET /v1/monitors/{id}': {
      const x = db.monitors.find((y) => y.id === p.id);
      return x ? send(req, res, 200, x) : error(req, res, 404, 'not_found', 'monitor not found');
    }
    case 'GET /v1/outputs':
      return send(req, res, 200, { items: db.outputs.map((o) => ({ ...o, dead: db.deliveries.filter((d) => d.output_id === o.id && d.state === 'dead').length })) });
    case 'POST /v1/outputs/{id}/test': {
      const x = db.outputs.find((y) => y.id === p.id);
      if (!x) return error(req, res, 404, 'not_found', 'output not found');
      return send(req, res, 200, x.breaker === 'closed' ? { outcome: 'delivered', external_id: 'TEST-1' } : { outcome: 'failed', retryable: true, message: 'HTTP 429 from destination' });
    }
    case 'POST /v1/outputs': {
      const def = body.definition;
      if (def.invalid) return send(req, res, 200, { dry_run: true, recovered: false, outputs: [], egress_widening: [], report: report([], false) });
      return configWrite(req, res, body, s, () => {
        db.configDoc.outputs.push(def);
        db.outputs.push(F.outputFromDefinition(def));
      }, () => [{ path: `/outputs/${db.configDoc.outputs.length}`, op: 'added', after: def }], () => (outputsUndescribed ? [] : [{ id: def.id ?? 'new-output', description: F.outputFromDefinition(def).description }]), [
        { kind: 'output_added', id: def.id ?? 'new-output', description: `Output ${String(def.id ?? 'new-output')} will receive findings.` },
      ]);
    }
    case 'PATCH /v1/outputs/{id}': {
      const x = db.outputs.find((y) => y.id === p.id);
      if (!x) return error(req, res, 404, 'not_found', 'output not found');
      return configWrite(req, res, body, s, () => {
        if (body.definition) Object.assign(x, F.outputFromDefinition({ ...body.definition, id: x.id }), { pending: x.pending, dead: x.dead, delivered: x.delivered });
        if (typeof body.enabled === 'boolean') x.enabled = body.enabled;
      }, () => (body.definition ? diffDocs(x.config, body.definition).map((d) => ({ ...d, path: `/outputs/${x.id}${d.path === '/' ? '' : d.path}` })) : []), () => (outputsUndescribed || !body.definition ? [] : [{ id: x.id, description: F.outputFromDefinition({ ...body.definition, id: x.id }).description }]), (() => {
        const SEV = ['info', 'low', 'medium', 'high', 'critical'];
        const before = SEV.indexOf(x.config?.min_severity ?? 'info');
        const after = body.definition ? SEV.indexOf(body.definition.min_severity ?? 'info') : before;
        const out = after >= 0 && after < before ? [{ kind: 'output_routing_broadened', id: x.id, description: `Output ${x.id} will also receive ${SEV[after]} findings.` }] : [];
        const rcpt = (c) => new Set([...(c?.to ?? []), ...(c?.cc ?? [])]);
        const was = rcpt(x.config);
        const added = body.definition ? [...rcpt(body.definition)].filter((r) => !was.has(r)) : [];
        if (added.length) out.push({ kind: 'output_destination_changed', id: x.id, description: `New recipient(s): ${added.join(', ')}.` });
        return out;
      })());
    }
    case 'GET /v1/deliveries': {
      let ds = db.deliveries;
      const st = url.searchParams.get('state');
      const out = url.searchParams.get('output');
      const fid = url.searchParams.get('finding');
      if (st) ds = ds.filter((d) => d.state === st);
      if (out) ds = ds.filter((d) => d.output_id === out);
      if (fid) ds = ds.filter((d) => d.finding_id === fid);
      return send(req, res, 200, list(ds, url));
    }
    case 'POST /v1/deliveries/{id}/retry': {
      const d = db.deliveries.find((x) => x.event_id === p.id);
      if (!d) return error(req, res, 404, 'not_found', 'delivery not found');
      if (d.state !== 'dead') return send(req, res, 200, { result: 'not_dead', state: d.state });
      const newer = db.deliveries.find((x) => x.output_id === d.output_id && x.finding_id === d.finding_id && x.state === 'delivered' && x.revision > d.revision);
      if (newer) return send(req, res, 200, { result: 'superseded', delivered_revision: newer.revision });
      d.state = 'pending';
      d.attempts = 0;
      d.updated_at = now();
      emitChange('delivery.requeued', 'delivery', d.event_id);
      setTimeout(() => {
        d.state = 'delivered';
        d.delivered_at = now();
        d.attempts = 1;
        emitChange('delivery.delivered', 'delivery', d.event_id);
      }, 500);
      return send(req, res, 200, { result: 'requeued' });
    }
    case 'GET /v1/config': {
      const r = db.configRevisions.at(-1);
      return send(req, res, 200, { revision: r ? summary(r) : null, document: db.configDoc, egress: egressView(), file_only_sections: ['secrets'], file_only_settings: ['secrets', 'workers', 'worker_detectors', 'packs.directory'] });
    }
    case 'GET /v1/egress':
      return send(req, res, 200, egressView());
    case 'PUT /v1/egress':
      return egressPut(req, res, body, s);
    case 'GET /v1/config/revisions':
      return send(req, res, 200, list([...db.configRevisions].reverse().map(summary), url));
    case 'GET /v1/config/revisions/{revision}': {
      const r = db.configRevisions.find((x) => x.revision === Number(p.revision));
      if (!r) return error(req, res, 404, 'not_found', 'revision not found');
      const base = db.configRevisions.find((x) => x.revision === r.based_on);
      return send(req, res, 200, { summary: summary(r), document: r.document, diff_base: r.based_on, diff: base ? diffDocs(base.document, r.document) : [] });
    }
    case 'POST /v1/config/revisions/{revision}/rollback': {
      const r = db.configRevisions.find((x) => x.revision === Number(p.revision));
      if (!r) return error(req, res, 404, 'not_found', 'revision not found');
      const current = db.configRevisions.at(-1).revision;
      if (body.base_revision !== current) return error(req, res, 409, 'config_conflict', 'the configuration changed', { current_revision: current });
      if (rollbackWidening().length && body.confirm_egress_widening !== true) return error(req, res, 409, 'egress_confirmation_required', 'restoring this revision widens egress; confirm it explicitly');
      const changes = diffDocs(db.configDoc, r.document);
      db.configDoc = structuredClone(r.document);
      for (const p2 of db.packs) if (db.configDoc.packs[p2.id]) p2.enabled = db.configDoc.packs[p2.id].enabled;
      const nr = commitConfig(`user:${s.user.user_id}`, body.comment ?? '', r.revision);
      appendAudit(`user:${s.user.user_id}`, 'config.rollback', `config/${nr.revision}`, { restored_from: r.revision });
      return send(req, res, 200, { revision: nr.revision, activation: 'live', report: report(changes) });
    }
    case 'GET /v1/users':
      return send(req, res, 200, list(db.users.map(userDto), url));
    case 'POST /v1/users': {
      if (db.users.some((u) => u.username === body.username)) return error(req, res, 409, 'username_taken', 'username taken');
      const u = makeUser(body.username, body.role, { password: body.password });
      db.users.push(u);
      appendAudit(`user:${s.user.user_id}`, 'user.created', `user/${u.user_id}`);
      return send(req, res, 201, userDto(u));
    }
    case 'PATCH /v1/users/{id}': {
      const u = db.users.find((x) => x.user_id === p.id);
      if (!u) return error(req, res, 404, 'not_found', 'user not found');
      const v = Number(String(req.headers['if-match'] ?? '').replace(/"/g, ''));
      if (v !== u.version) return error(req, res, 412, 'revision_conflict', 'the user changed', { current_version: u.version });
      const admins = db.users.filter((x) => x.role === 'administrator' && !x.disabled);
      if (admins.length === 1 && admins[0] === u && ((body.role && body.role !== 'administrator') || body.disabled)) return error(req, res, 409, 'last_administrator', 'this would leave no administrator');
      if (body.role) u.role = body.role;
      if (typeof body.disabled === 'boolean') u.disabled = body.disabled;
      u.version += 1;
      u.updated_at = now();
      for (const [t, x] of sessions) if (x.userId === u.user_id) sessions.delete(t);
      appendAudit(`user:${s.user.user_id}`, 'user.updated', `user/${u.user_id}`, body);
      return send(req, res, 200, userDto(u));
    }
    case 'GET /v1/tokens':
      return send(req, res, 200, list(db.tokens, url));
    case 'POST /v1/tokens': {
      const ingest = body.scopes.includes('ingest');
      if (ingest && !(Array.isArray(body.sources) && body.sources.length >= 1 && body.sources.length <= 20)) {
        return error(req, res, 422, 'validation_failed', 'an ingest token must name its sources', { fields: [{ field: 'sources', message: 'Choose 1 to 20 sources.' }] });
      }
      if (!ingest && body.sources != null) return error(req, res, 422, 'validation_failed', 'sources apply only to ingest tokens', { fields: [{ field: 'sources', message: 'Only ingest tokens have sources.' }] });
      if (body.never_expires && body.expires_at) return error(req, res, 422, 'validation_failed', 'never_expires is not allowed with expires_at', { fields: [{ field: 'expires_at', message: 'Choose an expiry or never expires, not both.' }] });
      const expires = body.never_expires ? null : (body.expires_at ?? new Date(Date.now() + 90 * 86400_000).toISOString());
      const t = { token_id: 'tok_' + token(6), name: body.name, scopes: body.scopes, created_by: `user:${s.user.user_id}`, created_at: now(), expires_at: expires, revoked_at: null, revoked_reason: null, last_used_at: null, active: true, ingest_sources: ingest ? body.sources : null, ingest_unbound: false };
      db.tokens.push(t);
      appendAudit(`user:${s.user.user_id}`, body.never_expires ? 'token.created_without_expiry' : 'token.created', `token/${t.token_id}`);
      return send(req, res, 201, { token: t, secret: 'sfd_st_' + token(32) });
    }
    case 'PUT /v1/tokens/{id}/sources': {
      const t = db.tokens.find((x) => x.token_id === p.id);
      if (!t) return error(req, res, 404, 'not_found', 'token not found');
      if (!t.scopes.includes('ingest')) return error(req, res, 422, 'validation_failed', 'not an ingest token', { fields: [{ field: 'sources', message: 'Only ingest tokens have sources.' }] });
      if (!(body.sources.length >= 1 && body.sources.length <= 64)) return error(req, res, 422, 'validation_failed', 'choose 1 to 64 sources', { fields: [{ field: 'sources', message: 'Choose 1 to 64 sources.' }] });
      t.ingest_sources = body.sources;
      t.ingest_unbound = false;
      appendAudit(`user:${s.user.user_id}`, 'token.sources_set', `token/${t.token_id}`);
      return send(req, res, 200, t);
    }
    case 'DELETE /v1/tokens/{id}': {
      const t = db.tokens.find((x) => x.token_id === p.id);
      if (!t) return error(req, res, 404, 'not_found', 'token not found');
      t.revoked_at = now();
      t.revoked_reason = 'revoked';
      t.active = false;
      res.writeHead(204, { 'x-request-id': rid() });
      return res.end();
    }
    case 'GET /v1/audit':
      return send(req, res, 200, { ...list([...db.audit].reverse().filter((r) => (!url.searchParams.get('actor') || r.actor === url.searchParams.get('actor')) && (!url.searchParams.get('action') || r.action.startsWith(url.searchParams.get('action'))) && (!url.searchParams.get('target') || r.target === url.searchParams.get('target'))), url), head_seq: db.audit.length });
    case 'GET /v1/audit/verify':
      return send(req, res, 200, { intact: true, records: db.audit.length, head_seq: db.audit.length, head_hash: db.audit.at(-1)?.hash ?? null, verified_at: now() });
    case 'GET /v1/investigations':
      return send(req, res, 200, list((db.investigations ?? []).map((i) => i.summary), url));
    case 'GET /v1/investigations/{id}': {
      const i = (db.investigations ?? []).find((x) => x.summary.investigation_id === p.id);
      return i ? send(req, res, 200, gateSwarm(structuredClone({ contributions: [], ...i.detail }), clearanceOf(s))) : error(req, res, 404, 'not_found', 'investigation not found');
    }
    case 'GET /v1/investigations/{id}/escalations': {
      const i = (db.investigations ?? []).find((x) => x.summary.investigation_id === p.id);
      return i ? send(req, res, 200, { items: i.detail.stages }) : error(req, res, 404, 'not_found', 'investigation not found');
    }
    case 'GET /v1/escalations':
      return send(req, res, 200, { items: (db.investigations ?? []).flatMap((i) => i.approvals ?? []), next_cursor: null });
    case 'GET /v1/incidents': {
      const visible = (db.incidents ?? []).filter((i) => visibleTo(i.incident.classification, clearanceOf(s))).map((i) => i.incident);
      visible.sort((a, b) => Date.parse(b.last_activity) - Date.parse(a.last_activity));
      return send(req, res, 200, list(visible, url));
    }
    case 'GET /v1/incidents/{id}': {
      const i = (db.incidents ?? []).find((x) => x.incident.incident_id === p.id);
      if (!i || !visibleTo(i.incident.classification, clearanceOf(s))) return error(req, res, 404, 'not_found', 'incident not found');
      return send(req, res, 200, i);
    }
    case 'GET /v1/knowledge/sources':
      return send(req, res, 200, { items: db.knowledgeSources ?? [] });
    case 'POST /v1/knowledge/sources/{id}/refresh': {
      if (!db.knowledgeSources) return error(req, res, 501, 'not_supported', 'no knowledge sources are configured (no `knowledge` section)');
      const src = db.knowledgeSources.find((x) => x.source_id === p.id && x.configured);
      if (!src) return error(req, res, 404, 'not_found', 'knowledge source not found');
      appendAudit(`user:${s.user.user_id}`, 'knowledge.source.refresh', `knowledge/source/${p.id}`, {});
      if (db.refreshFails) return error(req, res, 503, 'unavailable', 'the source could not be loaded: connection refused');
      if (!src.refreshable) return send(req, res, 200, { source_id: src.source_id, refreshed: false });
      Object.assign(src, { loaded_at: now(), last_attempt_at: now(), last_error: null, stale: false, records: src.records + 3 });
      db.healthDetails = (db.healthDetails ?? []).filter((d) => !(d.kind === 'knowledge.source_stale' && d.subject === `knowledge:${src.source_id}`));
      return send(req, res, 200, { source_id: src.source_id, refreshed: true, outcome: 'loaded', records: src.records });
    }
    case 'GET /v1/knowledge/facts': {
      const status = url.searchParams.get('status');
      if (status && !['proposed', 'confirmed', 'rejected'].includes(status)) return error(req, res, 422, 'validation_failed', 'status is proposed, confirmed or rejected', { fields: [{ path: 'status', message: 'status is proposed, confirmed or rejected' }] });
      const facts = db.facts.filter((f) => (!status || f.status === status) && visibleTo(f.classification, clearanceOf(s))).map(wireFact);
      facts.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
      return send(req, res, 200, list(facts, url));
    }
    case 'POST /v1/knowledge/facts': {
      const field = (path, message) => error(req, res, 422, 'validation_failed', message, { fields: [{ path, message }] });
      const classification = body.classification ?? 'internal';
      if (!(classification in CLASS_RANK) || classification === 'unknown') return field('classification', 'classification is public, internal, confidential or restricted');
      if (!visibleTo(classification, clearanceOf(s))) return field('classification', 'classification is above your clearance');
      if (!['exact', 'prefix'].includes(body.match_kind ?? 'exact')) return field('match_kind', 'match_kind is exact or prefix');
      if (!body.statement?.trim() || [...body.statement].length > 300) return field('statement', 'the statement is one sentence of at most 300 characters');
      if (body.expires_at && Date.parse(body.expires_at) <= Date.now()) return field('expires_at', 'expires_at must be in the future');
      const f = { fact_id: 'fct_' + token(8), status: 'confirmed', scope: { entity_type: body.entity_type, match_kind: body.match_kind ?? 'exact', value: body.value }, statement: body.statement, author: `user:${s.user.user_id}`, classification, created_at: now(), ...(body.expires_at ? { expires_at: body.expires_at } : {}) };
      db.facts.push(f);
      appendAudit(f.author, 'knowledge.fact.confirmed', `knowledge/fact/${f.fact_id}`, {});
      return send(req, res, 201, wireFact(f));
    }
    case 'DELETE /v1/knowledge/facts/{id}':
    case 'POST /v1/knowledge/facts/{id}/confirm':
    case 'POST /v1/knowledge/facts/{id}/reject': {
      const f = db.facts.find((x) => x.fact_id === p.id);
      if (!f || !visibleTo(f.classification, clearanceOf(s))) return error(req, res, 404, 'not_found', 'fact not found');
      const who = `user:${s.user.user_id}`;
      if (req.method === 'DELETE') {
        db.facts = db.facts.filter((x) => x !== f);
        appendAudit(who, 'knowledge.fact.removed', `knowledge/fact/${f.fact_id}`, {});
        res.writeHead(204, { 'x-request-id': rid() });
        return res.end();
      }
      const confirm = key.endsWith('/confirm');
      if (body?.expires_at && Date.parse(body.expires_at) <= Date.now()) return error(req, res, 422, 'validation_failed', 'expires_at must be in the future', { fields: [{ path: 'expires_at', message: 'expires_at must be in the future' }] });
      if (f.status !== 'proposed') return error(req, res, 409, 'conflict', `the fact is already ${f.status}; only a proposed fact can be confirmed or rejected`);
      Object.assign(f, { status: confirm ? 'confirmed' : 'rejected', decided_at: now(), decided_by: who });
      if (confirm) {
        if (body?.expires_at) f.expires_at = body.expires_at;
        else delete f.expires_at;
      }
      appendAudit(who, confirm ? 'knowledge.fact.confirmed' : 'knowledge.fact.rejected', `knowledge/fact/${f.fact_id}`, {});
      return send(req, res, 200, wireFact(f));
    }
    case 'GET /v1/cases': {
      const cases = (db.cases ?? []).filter((c) => visibleTo(c.classification, clearanceOf(s)));
      cases.sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at));
      return send(req, res, 200, list(cases, url));
    }
    case 'GET /v1/cases/{id}': {
      const c = (db.cases ?? []).find((x) => x.case_id === p.id || x.finding_id === p.id);
      if (!c || !visibleTo(c.classification, clearanceOf(s))) return error(req, res, 404, 'not_found', 'case not found');
      return send(req, res, 200, c);
    }
    case 'GET /v1/egress/types':
      return send(req, res, 200, { items: [F.EGRESS_RULE_TYPE] });
    case 'GET /v1/links':
      return send(req, res, 200, {
        items: links,
        placeholders: ['entity_type', 'entity_id', 'source_id', 'from', 'to', 'from_ms', 'to_ms'].map((name) => ({ name, description: `the ${name.replace('_', ' ')}` })),
      });
    case 'GET /v1/packs/display':
      return send(req, res, 200, { items: db.packs.map((x) => ({ id: x.id, version: x.version, enabled: x.enabled, display: x.display ?? null })) });
    case 'GET /v1/sources/types':
      return send(req, res, 200, { items: F.SOURCE_TYPES });
    case 'GET /v1/outputs/types':
      return send(req, res, 200, { items: F.OUTPUT_TYPES });
    case 'POST /v1/users/{id}/unlock': {
      const u = db.users.find((x) => x.user_id === p.id);
      if (!u) return error(req, res, 404, 'not_found', 'user not found');
      u.failed_logins = 0;
      u.locked_until = null;
      return send(req, res, 200, userDto(u));
    }
    case 'POST /v1/config/revisions/{revision}/validate-rollback': {
      const r = db.configRevisions.find((x) => x.revision === Number(p.revision));
      if (!r) return error(req, res, 404, 'not_found', 'revision not found');
      const current = db.configRevisions.at(-1).revision;
      if (body.base_revision !== current) return error(req, res, 409, 'config_conflict', 'the configuration changed', { current_revision: current });
      return send(req, res, 200, { ...report(diffDocs(db.configDoc, r.document)), egress_widening: rollbackWidening() });
    }
    case 'POST /v1/diagnostics/synthetic-finding': {
      if (db.syntheticUnsupported) return error(req, res, 501, 'not_supported', 'this runtime cannot run the synthetic check');
      const runId = 'run_' + token(6);
      const dedupe = `sfd:synthetic-check:${runId}`;
      const fid = 'fnd_synth_' + token(4);
      setTimeout(() => {
        const f = F.makeFinding({ finding_id: fid, pack_id: 'sfd-test', type: 'sfd.synthetic_test', title: '[SYNTHETIC TEST] End-to-end check', summary: 'Synthetic finding from the first-run check.', severity: 'info', confidence: { level: 'high', calibrated: false }, entities: [], evidence_refs: [], dedupe_key: dedupe, classification: 'public', created_at: now() });
        db.findings.push(f);
        db.revisions.set(f.finding_id, [{ ...F.revisionCreated(f), actor: { kind: 'engine', component: 'synthetic-check' } }]);
        db.feedback.set(f.finding_id, []);
        emitChange('finding.created', 'finding', f.finding_id, { revision: 1, pack_id: f.pack_id, severity: f.severity, status: f.status });
      }, 600);
      return send(req, res, 200, { run_id: runId, source_id: db.sources[0]?.id ?? 'synthetic', dedupe_key: dedupe, finding_id: null, event_id: 'evt_' + runId, outputs: db.outputs.map((o) => o.id), message: 'synthetic event accepted' });
    }
    default:
      return error(req, res, 501, 'not_supported', `${key} is not implemented by the mock`);
  }
}

function summary(r) {
  const { document: _d, ...rest } = r;
  return rest;
}

function userDto(u) {
  const { password: _p, ...rest } = u;
  return rest;
}

function diffDocs(a, b, path = '', out = []) {
  if (Array.isArray(a) && Array.isArray(b)) {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const p = `${path}/${String(i)}`;
      if (i >= b.length) out.push({ path: p, op: 'removed', before: a[i] });
      else if (i >= a.length) out.push({ path: p, op: 'added', after: b[i] });
      else diffDocs(a[i], b[i], p, out);
    }
    return out;
  }
  if (a && b && typeof a === 'object' && typeof b === 'object' && !Array.isArray(a) && !Array.isArray(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const p = `${path}/${k}`;
      if (!(k in b)) out.push({ path: p, op: 'removed', before: a[k] });
      else if (!(k in a)) out.push({ path: p, op: 'added', after: b[k] });
      else diffDocs(a[k], b[k], p, out);
    }
  } else if (JSON.stringify(a) !== JSON.stringify(b)) out.push({ path: path || '/', op: 'changed', before: a, after: b });
  return out;
}

async function testControl(req, res, url) {
  const body = req.method === 'POST' ? ((await readBody(req)) ?? {}) : {};
  const ok = (data = {}) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(data));
  };
  const path = url.pathname;
  if (path === '/__test/ready') return ok({ ready: true });
  if (path === '/__test/reset') {
    reset(body.scenario ?? 'seeded', body);
    violations.length = 0;
    tailMode = { mode: 'moderate' };
    accessConfig = { approval: 'administrator', tail: 'operator' };
    links = DEFAULT_LINKS;
    outputsUndescribed = false;
    for (const t of tails) t.res.destroy();
    tails.clear();
    tailStats.length = 0;
    return ok({ scenario: db.scenario });
  }
  if (path === '/__test/contract-violations') return ok(violations);
  if (path === '/__test/findings' && req.method === 'POST') {
    const f = F.makeFinding({ created_at: now(), ...body });
    db.findings.push(f);
    db.revisions.set(f.finding_id, [F.revisionCreated(f)]);
    db.feedback.set(f.finding_id, []);
    for (const id of f.evidence_refs) if (!db.evidence[id]) db.evidence[id] = F.seedEvidence().ev_dest_77 && { ...F.seedEvidence().ev_dest_77, evidence_id: id };
    emitChange('finding.created', 'finding', f.finding_id, { revision: 1, pack_id: f.pack_id, severity: f.severity, status: f.status });
    return ok(f);
  }
  let m = /^\/__test\/findings\/([^/]+)\/engine-update$/.exec(path);
  if (m) {
    const f = db.findings.find((x) => x.finding_id === decodeURIComponent(m[1]));
    if (!f) return ok({ error: 'not found' });
    f.facts = [...f.facts, { claim: 'A further 120 MB were sent to the same destination.', evidence_refs: f.evidence_refs.slice(0, 1) }];
    f.last_observed_at = now();
    addRevision(f, { kind: 'updated', fields: ['facts', 'last_observed_at'] }, { kind: 'engine', component: 'finding-pipeline' });
    if (!body.silent) emitChange('finding.updated', 'finding', f.finding_id, { revision: f.revision, pack_id: f.pack_id, severity: f.severity, status: f.status });
    return ok(f);
  }
  m = /^\/__test\/sources\/([^/]+)$/.exec(path);
  if (m) {
    const x = db.sources.find((y) => y.id === decodeURIComponent(m[1]));
    Object.assign(x, body);
    emitChange('source.updated', 'source', x.id);
    return ok(x);
  }
  m = /^\/__test\/users\/([^/]+)\/role$/.exec(path);
  if (m) {
    const u = db.users.find((x) => x.username === decodeURIComponent(m[1]));
    u.role = body.role;
    return ok({ role: u.role });
  }
  m = /^\/__test\/findings\/([^/]+)\/(pending-engine-update|evidence-update|deliver-newer)$/.exec(path);
  if (m) {
    const f = db.findings.find((x) => x.finding_id === decodeURIComponent(m[1]));
    if (m[2] === 'pending-engine-update') f.pending_engine_update = true;
    if (m[2] === 'evidence-update') {
      const r = addRevision(f, { kind: 'updated', fields: ['evidence_refs', 'facts'] }, { kind: 'engine', component: 'finding-pipeline' });
      r.evidence_added = Number(body.count ?? 3);
      if (!body.silent) emitChange('finding.updated', 'finding', f.finding_id, { revision: f.revision, pack_id: f.pack_id, severity: f.severity, status: f.status });
    }
    if (m[2] === 'deliver-newer') {
      addRevision(f, { kind: 'updated', fields: ['facts'] }, { kind: 'engine', component: 'finding-pipeline' });
      db.deliveries.push(delivery(f, body.output ?? 'vendor-slack', 'delivered', { event_type: 'finding.updated', revision: f.revision }));
    }
    return ok(f);
  }
  if (path === '/__test/burst') {
    const n = Number(body.count ?? 40);
    for (let i = 0; i < n; i++) {
      const f = db.findings[i % db.findings.length];
      emitChange('finding.updated', 'finding', f.finding_id, { revision: f.revision, pack_id: f.pack_id, severity: f.severity, status: f.status });
    }
    return ok({ emitted: n });
  }
  if (path === '/__test/synthetic-unsupported') {
    db.syntheticUnsupported = true;
    return ok({});
  }
  m = /^\/__test\/users\/([^/]+)\/lock$/.exec(path);
  if (m) {
    const u = db.users.find((x) => x.username === decodeURIComponent(m[1]));
    u.failed_logins = 5;
    u.locked_until = new Date(Date.now() + 15 * 60_000).toISOString();
    return ok({});
  }
  if (path === '/__test/requests') return ok(requestLog);
  if (path === '/__test/requests/reset') {
    requestLog.length = 0;
    return ok({});
  }
  if (path === '/__test/tail') {
    tailMode = { mode: body.mode ?? 'moderate', hostile: Boolean(body.hostile) };
    for (const t of tails) t.res.destroy();
    tails.clear();
    return ok(tailMode);
  }
  if (path === '/__test/health') {
    db.health.status = body.status ?? 'degraded';
    db.health.problems = body.problems ?? [];
    db.healthStore = body.store ?? null;
    db.healthWorkers = body.workers ?? null;
    db.healthGaps = body.coverage_gaps ?? null;
    db.healthDetails = body.details ?? [];
    return ok({ problems: db.health.problems.length });
  }
  if (path === '/__test/health-event') {
    const change = { at: now(), status: body.status ?? 'degraded', problems: body.problems ?? [], problem_details: body.problem_details ?? [], changed_components: [] };
    const v = validator.compile('schema HealthChange', { $ref: '#/components/schemas/HealthChange' });
    if (!v(change)) violations.push({ at: now(), kind: 'stream', problem: `health: ${validator.ajv.errorsText(v.errors)}` });
    db.health.status = change.status;
    db.health.problems = change.problems;
    db.healthDetails = change.problem_details;
    for (const st of streams) sendEvent(st.res, 'health', change);
    return ok({ sent: streams.size });
  }
  if (path === '/__test/knowledge') {
    if ('refresh_fails' in body) db.refreshFails = body.refresh_fails === true;
    if (body.unconfigured) db.knowledgeSources = null;
    if (body.no_facts) db.facts = [];
    return ok({});
  }
  if (path === '/__test/cursor-stats') return ok({ invalid: invalidCursors });
  if (path === '/__test/widening-on-apply-only') {
    db.wideningOnApplyOnly = body.value !== false;
    return ok({ wideningOnApplyOnly: db.wideningOnApplyOnly });
  }
  if (path === '/__test/rotate-cursors') {
    cursors.clear();
    return ok({ rotated: true });
  }
  if (path === '/__test/entity-page-limit') {
    db.entityPageLimit = body.value ?? null;
    return ok({ entityPageLimit: db.entityPageLimit });
  }
  if (path === '/__test/host-refused') {
    db.hostRefused = body.value !== false;
    return ok({ hostRefused: db.hostRefused });
  }
  if (path === '/__test/write-widens') {
    db.writeWidens = body.value !== false;
    return ok({ writeWidens: db.writeWidens });
  }
  if (path === '/__test/rollback-widens') {
    db.rollbackWidens = body.value !== false;
    return ok({ rollbackWidens: db.rollbackWidens });
  }
  if (path === '/__test/config-bump') {
    const rev = commitConfig('user:someone-else', 'concurrent change', null);
    return ok({ revision: rev.revision });
  }
  if (path === '/__test/access') {
    accessConfig = { ...accessConfig, ...body };
    return ok(accessConfig);
  }
  if (path === '/__test/links') {
    links = Array.isArray(body.items) ? body.items : DEFAULT_LINKS;
    return ok({ items: links.length });
  }
  if (path === '/__test/outputs-undescribed') {
    outputsUndescribed = body.value !== false;
    return ok({ outputsUndescribed });
  }
  if (path === '/__test/tail/connections') return ok({ open: tails.size, connections: tailStats });
  if (path === '/__test/stream/drop') {
    for (const s of streams) s.res.destroy();
    streams.clear();
    return ok({});
  }
  if (path === '/__test/stream/truncate-history') {
    db.oldestRetained = (db.changes.at(-1)?.seq ?? 0) + 1;
    return ok({ oldestRetained: db.oldestRetained });
  }
  if (path === '/__test/sessions/expire') {
    sessions.clear();
    for (const s of streams) s.res.destroy();
    streams.clear();
    return ok({});
  }
  res.writeHead(404).end();
}

reset('seeded');
const server = createServer((req, res) => {
  handle(req, res).catch((err) => {
    console.error(err);
    if (!res.headersSent) error(req, res, 500, 'internal', 'mock failure');
  });
});
server.listen(port, '127.0.0.1', () => console.log(`mock API on http://127.0.0.1:${port}`));
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => process.exit(0));

// Started by Playwright (EXIT_WITH_PARENT=1): never outlive the runner, even if it is killed.
if (process.env.EXIT_WITH_PARENT === '1') {
  const parent = process.ppid;
  setInterval(() => {
    if (process.ppid !== parent) process.exit(0);
  }, 1000).unref();
}

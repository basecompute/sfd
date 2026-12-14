/** Normalising received events into bounded display rows. */

export const BOUNDS = {
  field: 200,
  preview: 400,
  full: 8_000,
  entities: 6,
} as const;

export type LiveRow = {
  seq: number;
  source: string;
  kind: string;
  eventTime: string;
  ingestTime: string;
  entities: string;
  timeliness: string;
  classification: string;
  preview: string;
  full: string;
  truncated: boolean;
  originalSize: number | null;
  loopGuard: boolean;
  receivedAt: number;
};

// eslint-disable-next-line no-control-regex
const ANSI = /\u001B(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001B]*(?:\u0007|\u001B\\)|[@-Z\\-_])/g;

export function stripAnsi(s: string): string {
  return s.replace(ANSI, '');
}

function cut(s: string, max: number): { text: string; cut: boolean } {
  if (s.length <= max) return { text: s, cut: false };
  let end = max;
  const c = s.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end--;
  return { text: s.slice(0, end), cut: true };
}

function str(v: unknown, max: number = BOUNDS.field): string {
  if (v === null || v === undefined) return '';
  let s: string;
  if (typeof v === 'string') s = v;
  else if (typeof v === 'number' || typeof v === 'boolean') s = String(v);
  else {
    try {
      s = JSON.stringify(v) ?? '';
    } catch {
      s = '';
    }
  }
  // Cut before stripping so a huge value is never scanned in full.
  return cut(stripAnsi(cut(s, max * 2).text), max).text;
}

function rendering(v: unknown): string {
  if (typeof v === 'string') return cut(v, BOUNDS.full * 2).text;
  if (v === null || v === undefined) return '';
  try {
    return cut(JSON.stringify(v) ?? '', BOUNDS.full * 2).text;
  } catch {
    return '';
  }
}

/** Builds a bounded row from one received event (TailEventView; tolerant of missing fields). */
export function toRow(raw: unknown, seq: number, now: number): LiveRow {
  const e = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  // Events above the subscriber's clearance are never delivered: every row shows its content.
  const entitiesRaw = Array.isArray(e.entities) ? (e.entities as unknown[]) : [];
  const entities = entitiesRaw
    .slice(0, BOUNDS.entities)
    .map((x) => {
      const o = x && typeof x === 'object' ? (x as Record<string, unknown>) : {};
      return `${str(o.type, 40)}:${o.id === null || o.id === undefined ? '?' : str(o.id, 80)}`;
    })
    .join(' ');
  // Truncated events carry `attributes: null` and a plain-text prefix in `attributes_preview`: shown as inert text, never parsed.
  const previewText = typeof e.attributes_preview === 'string' ? e.attributes_preview : null;
  const body = stripAnsi(previewText !== null && (e.attributes === null || e.attributes === undefined) ? cut(previewText, BOUNDS.full * 2).text : rendering(e.attributes));
  const full = cut(body, BOUNDS.full);
  const preview = cut(full.text.replace(/\s+/g, ' '), BOUNDS.preview);
  const originalSize = typeof e.original_size_bytes === 'number' ? e.original_size_bytes : null;
  return {
    seq,
    source: str(e.source_id),
    kind: str(e.kind),
    eventTime: str(e.event_time, 40),
    ingestTime: str(e.ingest_time, 40),
    entities: entitiesRaw.length > BOUNDS.entities ? `${entities} +${String(entitiesRaw.length - BOUNDS.entities)}` : entities,
    timeliness: str(e.timeliness, 40),
    classification: str(e.classification, 40) || 'unknown',
    preview: preview.text,
    full: full.text,
    truncated: e.attributes_truncated === true || previewText !== null || full.cut || preview.cut,
    originalSize,
    loopGuard: e.loop_guard === true,
    receivedAt: now,
  };
}

/** Approximate retained size of a row in bytes (UTF-16 strings plus object overhead). */
export function rowBytes(r: LiveRow): number {
  return 160 + 2 * (r.source.length + r.kind.length + r.eventTime.length + r.ingestTime.length + r.entities.length + r.timeliness.length + r.classification.length + r.preview.length + r.full.length);
}

/** Plain-text form for copying a row. */
export function rowText(r: LiveRow): string {
  return [r.eventTime, r.source, r.kind, r.timeliness, r.classification, r.entities, r.full].filter(Boolean).join('\t');
}

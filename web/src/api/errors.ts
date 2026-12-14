/** Error normalisation. */

export type ApiErrorKind =
  | 'network'
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'conflict'
  | 'precondition_failed'
  | 'precondition_required'
  | 'validation'
  | 'rate_limited'
  | 'unavailable'
  | 'server'
  | 'invalid_response'
  | 'aborted'
  | 'unknown';

export type FieldIssue = { field: string; message: string };

/** 400 "invalid cursor": the cursor is sealed to the server's key (a restart), the user and the exact filters. */
export function isInvalidCursor(e: unknown): boolean {
  return e instanceof ApiError && e.status === 400 && /cursor/i.test(e.message);
}

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number | null;
  readonly code: string | null;
  readonly detail: string | null;
  readonly fields: FieldIssue[];
  readonly requestId: string | null;
  readonly body: unknown;
  readonly etag: string | null;
  readonly currentRevision: number | null;
  readonly changesSince: unknown[];
  readonly retryAfterSeconds: number | null;

  constructor(init: {
    kind: ApiErrorKind;
    message: string;
    status?: number | null;
    code?: string | null;
    detail?: string | null;
    fields?: FieldIssue[];
    requestId?: string | null;
    body?: unknown;
    etag?: string | null;
    currentRevision?: number | null;
    changesSince?: unknown[];
    retryAfterSeconds?: number | null;
  }) {
    super(init.message);
    this.name = 'ApiError';
    this.kind = init.kind;
    this.status = init.status ?? null;
    this.code = init.code ?? null;
    this.detail = init.detail ?? null;
    this.fields = init.fields ?? [];
    this.requestId = init.requestId ?? null;
    this.body = init.body;
    this.etag = init.etag ?? null;
    this.currentRevision = init.currentRevision ?? null;
    this.changesSince = init.changesSince ?? [];
    this.retryAfterSeconds = init.retryAfterSeconds ?? null;
  }
}

export function kindForStatus(status: number): ApiErrorKind {
  if (status === 400 || status === 422) return 'validation';
  if (status === 401) return 'unauthorized';
  if (status === 403) return 'forbidden';
  if (status === 413) return 'validation';
  if (status === 404) return 'not_found';
  if (status === 409) return 'conflict';
  if (status === 412) return 'precondition_failed';
  if (status === 428) return 'precondition_required';
  if (status === 429) return 'rate_limited';
  if (status === 501 || status === 503) return 'unavailable';
  if (status >= 500) return 'server';
  return 'unknown';
}

const defaultMessages: Record<ApiErrorKind, string> = {
  network: 'The server could not be reached.',
  unauthorized: 'Your session has ended. Sign in again.',
  forbidden: 'You are not permitted to do this (your role or this server’s configuration does not allow it).',
  not_found: 'Not found.',
  conflict: 'The request conflicts with the current state.',
  precondition_failed: 'Someone else changed this since you loaded it.',
  precondition_required: 'The server requires a revision check for this change.',
  validation: 'The request was not valid.',
  rate_limited: 'Too many requests. Wait a moment and try again.',
  unavailable: 'This is not available on this server.',
  server: 'The server failed to handle the request.',
  invalid_response: 'The server sent a response this dashboard does not understand.',
  aborted: 'The request was cancelled.',
  unknown: 'Something went wrong.',
};

function asString(v: unknown): string | null {
  return typeof v === 'string' && v.trim() !== '' ? v : null;
}

/** Builds an ApiError from an HTTP status and the parsed body. */
export function errorFromResponse(status: number, body: unknown, headers?: Headers): ApiError {
  const kind = kindForStatus(status);
  let code: string | null = null;
  let message: string | null = null;
  let detail: string | null = null;
  let requestId: string | null = headers?.get('x-request-id') ?? null;
  const fields: FieldIssue[] = [];
  let currentRevision: number | null = null;
  let changesSince: unknown[] = [];
  let retryAfterSeconds: number | null = null;
  if (body && typeof body === 'object') {
    const outer = body as Record<string, unknown>;
    const inner = (outer.error && typeof outer.error === 'object' ? outer.error : outer) as Record<string, unknown>;
    code = asString(inner.code) ?? asString(inner.type) ?? (typeof outer.error === 'string' ? outer.error : null);
    message = asString(inner.message) ?? asString(inner.title);
    detail = asString(inner.detail);
    requestId = asString(inner.request_id) ?? asString(outer.request_id) ?? requestId;
    if (typeof inner.current_revision === 'number') currentRevision = inner.current_revision;
    if (Array.isArray(inner.changes_since)) changesSince = inner.changes_since as unknown[];
    if (typeof inner.retry_after_seconds === 'number') retryAfterSeconds = inner.retry_after_seconds;
    const details = inner.details ?? inner.fields ?? inner.errors;
    if (Array.isArray(details)) {
      for (const d of details) {
        if (d && typeof d === 'object') {
          const r = d as Record<string, unknown>;
          const field = asString(r.field) ?? asString(r.path) ?? asString(r.pointer);
          const msg = asString(r.message) ?? asString(r.reason);
          if (field && msg) fields.push({ field, message: msg });
          else if (msg) detail = detail ? `${detail} ${msg}` : msg;
        }
      }
    } else if (typeof details === 'string') {
      detail = detail ? `${detail} ${details}` : details;
    }
  } else if (typeof body === 'string' && body.trim() !== '' && body.length < 500) {
    detail = body.trim();
  }
  return new ApiError({
    kind,
    status,
    code,
    message: message ?? defaultMessages[kind],
    detail,
    fields,
    requestId,
    body,
    etag: headers?.get('etag') ?? null,
    currentRevision,
    changesSince,
    retryAfterSeconds,
  });
}

export function toApiError(err: unknown): ApiError {
  if (err instanceof ApiError) return err;
  if (err instanceof DOMException && err.name === 'AbortError') {
    return new ApiError({ kind: 'aborted', message: defaultMessages.aborted });
  }
  if (err instanceof TypeError) {
    return new ApiError({ kind: 'network', message: defaultMessages.network, detail: err.message });
  }
  if (err instanceof Error) return new ApiError({ kind: 'unknown', message: err.message });
  return new ApiError({ kind: 'unknown', message: defaultMessages.unknown });
}

export type ErrorDescription = { message: string; detail: string | null; retryable: boolean; kind: ApiErrorKind };

/** Plain-language description for display. */
export function describeError(err: unknown): ErrorDescription {
  const e = toApiError(err);
  const retryable = ['network', 'server', 'rate_limited', 'unknown', 'invalid_response', 'aborted', 'unavailable'].includes(e.kind);
  const specific = ['validation', 'conflict', 'unknown', 'precondition_required'].includes(e.kind);
  const message = specific ? e.message : defaultMessages[e.kind];
  const parts: string[] = [];
  if (!specific && e.message !== message) parts.push(e.message.endsWith('.') ? e.message : `${e.message}.`);
  if (e.detail) parts.push(e.detail);
  if (e.fields.length) parts.push(e.fields.map((f) => `${f.field}: ${f.message}`).join('; '));
  if (e.requestId) parts.push(`Request ${e.requestId}.`);
  if (e.status) parts.push(`HTTP ${String(e.status)}${e.code ? ` (${e.code})` : ''}.`);
  return { message, detail: parts.join(' ') || null, retryable, kind: e.kind };
}

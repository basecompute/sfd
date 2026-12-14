import createClient, { type Middleware } from 'openapi-fetch';
import type { z } from 'zod';
import { randomId } from '@/lib/utils';
import { ApiError, errorFromResponse, toApiError } from './errors';
import type { paths } from './schema.gen';

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

type AuthState = {
  csrfToken: string | null;
  csrfHeader: string;
  onUnauthorized: (() => void) | null;
};

const auth: AuthState = { csrfToken: null, csrfHeader: 'X-CSRF-Token', onUnauthorized: null };

/** Called whenever a session is obtained or refreshed (login, setup, session fetch). */
export function setCsrf(token: string | null, header = 'X-CSRF-Token'): void {
  auth.csrfToken = token;
  auth.csrfHeader = header;
}

export function getCsrfToken(): string | null {
  return auth.csrfToken;
}

/** Registers the handler for a 401 on an authenticated request (redirect to sign-in). */
export function onUnauthorized(handler: (() => void) | null): void {
  auth.onUnauthorized = handler;
}

const hostListeners = new Set<() => void>();
let hostRefused = false;
export const hostNotAllowed = {
  set: () => {
    if (hostRefused) return;
    hostRefused = true;
    for (const l of hostListeners) l();
  },
  get: () => hostRefused,
  subscribe: (fn: () => void) => {
    hostListeners.add(fn);
    return () => {
      hostListeners.delete(fn);
    };
  },
};

const AUTH_PATHS = ['/v1/auth/login', '/v1/auth/session', '/v1/setup', '/v1/auth/password'];

export const securityMiddleware: Middleware = {
  onRequest({ request }) {
    if (UNSAFE.has(request.method)) {
      if (auth.csrfToken) request.headers.set(auth.csrfHeader, auth.csrfToken);
      if (request.method === 'POST' && !request.headers.has('Idempotency-Key')) {
        request.headers.set('Idempotency-Key', randomId());
      }
    }
    return request;
  },
  onResponse({ request, response }) {
    if (response.status === 421) hostNotAllowed.set();
    if (response.status === 401) {
      const path = new URL(request.url, window.location.origin).pathname;
      if (!AUTH_PATHS.some((p) => path === p)) auth.onUnauthorized?.();
    }
    return response;
  },
};

export const api = createClient<paths>({
  baseUrl: window.location.origin,
  credentials: 'same-origin',
  headers: { Accept: 'application/json' },
  fetch: (request: Request) => globalThis.fetch(request),
});
api.use(securityMiddleware);

type FetchResult<D, E> = { data?: D; error?: E; response: Response };

/** Awaits an openapi-fetch call and returns its data or throws a normalised `ApiError`. */
export async function call<D, E, S extends z.ZodType | undefined = undefined>(
  request: Promise<FetchResult<D, E>>,
  schema?: S,
): Promise<S extends z.ZodType ? z.output<S> : D> {
  let result: FetchResult<D, E>;
  try {
    result = await request;
  } catch (err) {
    throw toApiError(err);
  }
  const { response } = result;
  if (!response.ok) {
    throw errorFromResponse(response.status, result.error, response.headers);
  }
  if (!schema) return result.data as S extends z.ZodType ? z.output<S> : D;
  return parse(schema, result.data, response.url) as S extends z.ZodType ? z.output<S> : D;
}

/** Validates data at the boundary; a mismatch becomes an `invalid_response` ApiError. */
export function parse<S extends z.ZodType>(schema: S, data: unknown, where = 'response'): z.output<S> {
  const r = schema.safeParse(data);
  if (r.success) return r.data;
  const first = r.error.issues.slice(0, 3).map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
  if (import.meta.env.DEV) console.error('Contract mismatch', where, r.error.issues);
  throw new ApiError({
    kind: 'invalid_response',
    message: 'The server sent data this dashboard does not understand.',
    detail: first.join('; '),
  });
}

/** `If-Match` value for a finding write: the strong ETag is the quoted revision. */
export function revisionIfMatch(revision: number): string {
  return `"${String(revision)}"`;
}

/** A new idempotency key for one user action (reuse it when retrying that action). */
export function newIdempotencyKey(): string {
  return randomId();
}

import createClient from 'openapi-fetch';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { call, onUnauthorized, parse, revisionIfMatch, securityMiddleware, setCsrf } from './client';
import { ApiError, describeError, errorFromResponse, toApiError } from './errors';
import type { paths } from './schema.gen';

function json(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}

function client(handler: (req: Request) => Response | Promise<Response>) {
  const seen: Request[] = [];
  const c = createClient<paths>({
    baseUrl: 'http://localhost',
    fetch: async (req: Request) => {
      seen.push(req.clone());
      return handler(req);
    },
  });
  c.use(securityMiddleware);
  return { c, seen };
}

afterEach(() => {
  setCsrf(null);
  onUnauthorized(null);
});

describe('security middleware', () => {
  it('sends the CSRF header on state-changing requests only', async () => {
    setCsrf('tok123', 'X-CSRF-Token');
    const { c, seen } = client(() => json(200, {}));
    await c.GET('/v1/findings');
    await c.PATCH('/v1/findings/{id}', { params: { path: { id: 'f1' }, header: { 'If-Match': '"3"' } }, body: { action: 'acknowledge' } });
    expect(seen[0]!.headers.get('X-CSRF-Token')).toBeNull();
    expect(seen[1]!.headers.get('X-CSRF-Token')).toBe('tok123');
    expect(seen[1]!.headers.get('If-Match')).toBe('"3"');
  });

  it('adds an Idempotency-Key to POSTs but keeps the caller’s key for retries', async () => {
    setCsrf('t');
    const { c, seen } = client(() => json(200, { result: 'requeued' }));
    await c.POST('/v1/deliveries/{id}/retry', { params: { path: { id: 'd1' } } });
    await c.POST('/v1/deliveries/{id}/retry', { params: { path: { id: 'd1' }, header: { 'Idempotency-Key': 'same-key' } } });
    await c.POST('/v1/deliveries/{id}/retry', { params: { path: { id: 'd1' }, header: { 'Idempotency-Key': 'same-key' } } });
    expect(seen[0]!.headers.get('Idempotency-Key')).toMatch(/^[0-9a-f-]{32,36}$/);
    expect(seen[1]!.headers.get('Idempotency-Key')).toBe('same-key');
    expect(seen[2]!.headers.get('Idempotency-Key')).toBe('same-key');
  });

  it('signs out on a 401 from an authenticated request, not from the auth endpoints', async () => {
    const handler = vi.fn();
    onUnauthorized(handler);
    const { c } = client(() => json(401, { code: 'unauthenticated', message: 'authentication required', request_id: 'r1' }));
    await c.POST('/v1/auth/login', { body: { username: 'a', password: 'b' } });
    await c.GET('/v1/auth/session');
    expect(handler).not.toHaveBeenCalled();
    await c.GET('/v1/findings');
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('formats If-Match as a strong ETag', () => {
    expect(revisionIfMatch(7)).toBe('"7"');
  });
});

describe('call and error normalisation', () => {
  it('turns the uniform error body into an ApiError, including revision-conflict details', async () => {
    const { c } = client(() =>
      json(412, {
        code: 'revision_conflict',
        message: 'the finding changed since revision 3',
        request_id: 'req_1',
        current_revision: 5,
        changes_since: [{ revision: 4, revised_at: '2026-12-12T06:00:00Z', change: 'updated', actor: 'engine' }],
      }),
    );
    const err = await call(c.PATCH('/v1/findings/{id}', { params: { path: { id: 'f' }, header: { 'If-Match': '"3"' } }, body: { action: 'resolve' } })).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const e = err as ApiError;
    expect(e.kind).toBe('precondition_failed');
    expect(e.code).toBe('revision_conflict');
    expect(e.currentRevision).toBe(5);
    expect(e.changesSince).toHaveLength(1);
    expect(e.requestId).toBe('req_1');
  });

  it('keeps field errors and maps statuses to kinds', () => {
    const e = errorFromResponse(422, { code: 'validation_failed', message: 'bad', request_id: 'r', fields: [{ path: 'password', message: 'too short' }] });
    expect(e.kind).toBe('validation');
    expect(e.fields).toEqual([{ field: 'password', message: 'too short' }]);
    expect(errorFromResponse(403, { code: 'forbidden', message: 'x', request_id: 'r' }).kind).toBe('forbidden');
    expect(errorFromResponse(429, { code: 'rate_limited', message: 'x', request_id: 'r', retry_after_seconds: 30 }).retryAfterSeconds).toBe(30);
    expect(errorFromResponse(503, null).kind).toBe('unavailable');
    expect(errorFromResponse(502, '<html>bad gateway</html>').detail).toBe('<html>bad gateway</html>');
  });

  it('reports network failures as such', async () => {
    const { c } = client(() => {
      throw new TypeError('Failed to fetch');
    });
    const err = (await call(c.GET('/v1/findings')).catch((e: unknown) => e)) as ApiError;
    expect(err.kind).toBe('network');
    expect(describeError(err).retryable).toBe(true);
  });

  it('validates rendered data at the boundary', async () => {
    const schema = z.object({ items: z.array(z.object({ title: z.string() })), next_cursor: z.string().nullish() });
    const { c } = client(() => json(200, { items: [{ title: 42 }], next_cursor: null }));
    const err = (await call(c.GET('/v1/findings'), schema).catch((e: unknown) => e)) as ApiError;
    expect(err.kind).toBe('invalid_response');
    expect(err.detail).toContain('items.0.title');
    expect(parse(schema, { items: [{ title: 'ok' }] })).toEqual({ items: [{ title: 'ok' }] });
  });

  it('describes errors in plain language with the server message as detail', () => {
    const d = describeError(errorFromResponse(403, { code: 'forbidden', message: 'not permitted for this role or token scope', request_id: 'req_9' }));
    expect(d.message).toBe('You are not permitted to do this (your role or this server’s configuration does not allow it).');
    expect(d.detail).toContain('not permitted for this role');
    expect(d.detail).toContain('req_9');
    expect(toApiError(new DOMException('x', 'AbortError')).kind).toBe('aborted');
  });
});

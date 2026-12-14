#!/usr/bin/env node
import { createServer, request as httpRequest } from 'node:http';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { extname, join, resolve, normalize } from 'node:path';

const port = Number(process.env.GATEWAY_PORT ?? 4310);
let api = new URL(process.env.API_URL ?? 'http://127.0.0.1:4311');
const upstreamServesUi = process.env.UPSTREAM_SERVES_UI === '1';
const dist = resolve(process.env.DIST_DIR ?? new URL('../../dist', import.meta.url).pathname);

export const CSP_DOCUMENT =
  "default-src 'none'; script-src 'self'; style-src 'self'; " +
  "img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; worker-src 'self'; " +
  "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
export const CSP = `${CSP_DOCUMENT}; report-uri /__csp/report`;

const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

let apiDown = false;
const reports = [];
const openSockets = new Set();

function securityHeaders(res) {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
}

function serveStatic(req, res) {
  const url = new URL(req.url, 'http://x');
  let path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, '');
  let file = join(dist, path);
  if (!file.startsWith(dist) || !existsSync(file) || statSync(file).isDirectory()) {
    file = join(dist, 'index.html');
  }
  securityHeaders(res);
  res.setHeader('Content-Type', types[extname(file)] ?? 'application/octet-stream');
  res.setHeader('Cache-Control', file.includes('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache');
  res.end(readFileSync(file));
}

function sameOriginAsApi(req) {
  const headers = { ...req.headers };
  const own = `http://${String(req.headers.host)}`;
  const apiOrigin = `${api.protocol}//${api.host}`;
  if (headers.origin === own) headers.origin = apiOrigin;
  if (typeof headers.referer === 'string' && headers.referer.startsWith(`${own}/`)) headers.referer = apiOrigin + headers.referer.slice(own.length);
  return headers;
}

function proxy(req, res, { addReportUri = false } = {}) {
  if (apiDown && !addReportUri) {
    req.socket.destroy();
    return;
  }
  const upstream = httpRequest(
    {
      host: api.hostname,
      port: api.port,
      method: req.method,
      path: req.url,
      headers: sameOriginAsApi(req),
    },
    (up) => {
      const headers = { ...up.headers };
      if (addReportUri && typeof headers['content-security-policy'] === 'string') {
        headers['content-security-policy'] = `${headers['content-security-policy']}; report-uri /__csp/report`;
      }
      if (res.destroyed) {
        up.destroy();
        return;
      }
      res.writeHead(up.statusCode ?? 502, headers);
      up.pipe(res);
      openSockets.add(res.socket);
      res.on('close', () => {
        openSockets.delete(res.socket);
        up.destroy();
      });
    },
  );
  // A client that leaves before the upstream answers must not leave the upstream request open.
  res.on('close', () => {
    if (!res.headersSent || res.destroyed) upstream.destroy();
  });
  upstream.on('error', () => {
    if (!res.headersSent) {
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'bad_gateway', message: 'API unreachable' } }));
    } else res.destroy();
  });
  req.pipe(upstream);
}

const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/__csp/report' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        reports.push(JSON.parse(body));
      } catch {
        reports.push({ raw: body });
      }
      res.writeHead(204).end();
    });
    return;
  }
  if (url.pathname === '/__csp/reports') {
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(reports));
    return;
  }
  if (url.pathname === '/__csp/reset' && req.method === 'POST') {
    reports.length = 0;
    res.writeHead(204).end();
    return;
  }
  if (url.pathname === '/__gateway/api-down' && req.method === 'POST') {
    apiDown = true;
    for (const s of openSockets) s?.destroy();
    openSockets.clear();
    res.writeHead(204).end();
    return;
  }
  if (url.pathname === '/__gateway/upstream' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      api = new URL(JSON.parse(body).url);
      for (const s of openSockets) s?.destroy();
      openSockets.clear();
      res.writeHead(204).end();
    });
    return;
  }
  if (url.pathname === '/__gateway/api-up' && req.method === 'POST') {
    apiDown = false;
    res.writeHead(204).end();
    return;
  }
  if (url.pathname.startsWith('/v1/') || url.pathname === '/v1' || url.pathname.startsWith('/__test/')) {
    if (url.pathname.startsWith('/__test/')) {
      const saved = apiDown;
      apiDown = false;
      proxy(req, res);
      apiDown = saved;
      return;
    }
    proxy(req, res);
    return;
  }
  if (upstreamServesUi) proxy(req, res, { addReportUri: true });
  else serveStatic(req, res);
});

server.listen(port, '127.0.0.1', () => {
  console.log(`gateway listening on http://127.0.0.1:${port} (dist ${dist}, api ${api.href})`);
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => process.exit(0)));

// Started by Playwright (EXIT_WITH_PARENT=1): never outlive the runner, even if it is killed.
if (process.env.EXIT_WITH_PARENT === '1') {
  const parent = process.ppid;
  setInterval(() => {
    if (process.ppid !== parent) process.exit(0);
  }, 1000).unref();
}

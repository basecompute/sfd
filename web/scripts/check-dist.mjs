#!/usr/bin/env node
// No reference to any external origin (the dashboard must work disconnected and the CSP only allows 'self').
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join, resolve, dirname, extname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = resolve(here, '../dist');

const BUDGET = {
  initialJs: 200 * 1024,
  initialCss: 20 * 1024,
  anyLazyChunk: 200 * 1024,
  total: 650 * 1024,
};

// Strings that look like URLs but are never fetched: XML/SVG namespaces used by libraries when creating elements, and the W3C/WHATWG identifiers.
const INERT = [
  /^http:\/\/www\.w3\.org\//,
  /^https?:\/\/www\.w3\.org\//,
  /^http:\/\/ns\.adobe\.com\//,
  /^http:\/\/purl\.org\//,
  /^http:\/\/xmlns\.com\//,
  /^https:\/\/reactjs\.org\/docs\/error-decoder/,
  /^https:\/\/react\.dev\/errors\//,
  /^https:\/\/tanstack\.com\//,
  /^https:\/\/github\.com\/apache\/echarts/,
  /^https:\/\/echarts\.apache\.org\//,
  /^https?:\/\/json-schema\.org\//,
  /^https:\/\/tailwindcss\.com$/,
];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

const files = walk(dist);
const problems = [];
const notes = [];
const urlRe = /(?:https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?[^\s"'`)<>\\]*/gi;

for (const file of files) {
  const ext = extname(file);
  if (!['.html', '.js', '.css', '.svg', '.json', '.txt', '.webmanifest'].includes(ext)) continue;
  const text = readFileSync(file, 'utf8');
  for (const m of text.matchAll(urlRe)) {
    const url = m[0];
    const explicit = /^https?:/i.test(url);
    if (!explicit && !['.html', '.css'].includes(ext)) continue;
    if (INERT.some((re) => re.test(url))) {
      notes.push(`${relative(dist, file)}: inert ${url}`);
      continue;
    }
    problems.push(`${relative(dist, file)}: external URL ${url}`);
  }
  if (ext === '.css' && /@import\s+url\(\s*['"]?https?:/i.test(text)) {
    problems.push(`${relative(dist, file)}: CSS imports an external stylesheet`);
  }
}

const index = readFileSync(join(dist, 'index.html'), 'utf8');
if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(index)) problems.push('index.html: inline <script> found');
if (/<style[\s>]/i.test(index)) problems.push('index.html: inline <style> found');
if (/\sstyle=/i.test(index)) problems.push('index.html: inline style attribute found');
if (/\son[a-z]+=/i.test(index)) problems.push('index.html: inline event handler found');

const gz = (p) => gzipSync(readFileSync(p)).length;
const assets = files.filter((f) => /\.(js|css)$/.test(f));
const entryRefs = [...index.matchAll(/(?:src|href)="\/?([^"]+\.(?:js|css))"/g)].map((m) => join(dist, m[1]));
const initialSet = new Set(entryRefs);
let initialJs = 0;
let initialCss = 0;
for (const f of initialSet) {
  if (f.endsWith('.js')) initialJs += gz(f);
  else initialCss += gz(f);
}
let largestLazy = 0;
let largestLazyName = '';
let total = 0;
for (const f of assets) {
  const size = gz(f);
  total += size;
  if (!initialSet.has(f) && size > largestLazy) {
    largestLazy = size;
    largestLazyName = relative(dist, f);
  }
}
const kb = (n) => `${(n / 1024).toFixed(1)} KiB`;
const rows = [
  ['initial JS (gzip)', initialJs, BUDGET.initialJs],
  ['initial CSS (gzip)', initialCss, BUDGET.initialCss],
  [`largest lazy chunk (gzip) ${largestLazyName}`, largestLazy, BUDGET.anyLazyChunk],
  ['total JS+CSS (gzip)', total, BUDGET.total],
];
console.log('Bundle budget:');
for (const [name, size, budget] of rows) {
  const ok = size <= budget;
  console.log(`  ${ok ? 'ok  ' : 'OVER'} ${name}: ${kb(size)} / ${kb(budget)}`);
  if (!ok) problems.push(`budget exceeded: ${name} ${kb(size)} > ${kb(budget)}`);
}
if (notes.length) console.log(`Inert URL-like strings allowed: ${notes.length}`);
if (problems.length) {
  console.error('\ndist check FAILED:\n  ' + problems.join('\n  '));
  process.exit(1);
}
console.log('dist check passed: no external URLs, no inline script/style, within budget.');

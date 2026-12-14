import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';

const here = dirname(fileURLToPath(import.meta.url));
export const specPath = process.env.OPENAPI_PATH ?? resolve(here, '../../../crates/api/openapi.json');

export function loadSpec() {
  return JSON.parse(readFileSync(specPath, 'utf8'));
}

function templateToRegex(template) {
  const names = [];
  const src = template.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\\?\{([^}]+)\\?\}/g, (_m, name) => {
    names.push(name);
    return '([^/]+)';
  });
  return { re: new RegExp(`^${src}$`), names };
}

export class ContractValidator {
  constructor(spec = loadSpec()) {
    this.spec = spec;
    const is31 = String(spec.openapi ?? '').startsWith('3.1');
    const AjvClass = is31 ? Ajv2020 : Ajv;
    this.ajv = new AjvClass({ strict: false, allErrors: true, validateFormats: true });
    addFormats.default ? addFormats.default(this.ajv) : addFormats(this.ajv);
    for (const kw of ['example', 'examples', 'xml', 'externalDocs', 'discriminator', 'deprecated', 'readOnly', 'writeOnly', 'nullable']) {
      try {
        this.ajv.addKeyword(kw);
      } catch {
        /* already known */
      }
    }
    for (const f of ['int8', 'int16', 'int32', 'int64', 'uint', 'uint8', 'uint16', 'uint32', 'uint64', 'float', 'double']) {
      this.ajv.addFormat(f, { type: 'number', validate: (n) => Number.isFinite(n) });
    }
    for (const f of ['binary', 'byte', 'password']) this.ajv.addFormat(f, true);
    this.ajv.addSchema({ $id: 'openapi', components: spec.components ?? {} });
    this.routes = [];
    for (const [template, item] of Object.entries(spec.paths ?? {})) {
      const { re, names } = templateToRegex(template);
      for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
        if (item[method]) this.routes.push({ template, method: method.toUpperCase(), op: item[method], re, names });
      }
    }
    this.cache = new Map();
    this.failures = [];
  }

  match(method, pathname) {
    for (const r of this.routes) {
      if (r.method !== method) continue;
      const m = r.re.exec(pathname);
      if (m) {
        const params = {};
        r.names.forEach((n, i) => (params[n] = decodeURIComponent(m[i + 1])));
        return { ...r, params };
      }
    }
    return null;
  }

  rewriteRefs(schema) {
    return JSON.parse(JSON.stringify(schema).replace(/"#\/components\//g, '"openapi#/components/'));
  }

  compile(key, schema) {
    let v = this.cache.get(key);
    if (!v) {
      v = this.ajv.compile(this.rewriteRefs(schema));
      this.cache.set(key, v);
    }
    return v;
  }

  responseSchema(route, status) {
    const responses = route.op.responses ?? {};
    const res = responses[String(status)] ?? responses[`${String(status)[0]}XX`] ?? responses.default;
    if (!res) return { defined: false };
    const resolved = res.$ref ? this.resolveRef(res.$ref) : res;
    const content = resolved.content ?? {};
    const json = content['application/json'] ?? content['application/problem+json'];
    return { defined: true, schema: json?.schema ?? null, contentTypes: Object.keys(content) };
  }

  resolveRef(ref) {
    const parts = ref.replace(/^#\//, '').split('/');
    let cur = this.spec;
    for (const p of parts) cur = cur?.[p];
    return cur;
  }

  /** Returns null when valid, otherwise a description of the mismatch. */
  validateResponse(method, pathname, status, body) {
    const route = this.match(method, pathname);
    if (!route) return `undocumented operation ${method} ${pathname}`;
    const { defined, schema } = this.responseSchema(route, status);
    if (!defined) return `undocumented status ${status} for ${method} ${route.template}`;
    if (!schema || body === undefined) return null;
    const v = this.compile(`${method} ${route.template} ${status}`, schema);
    if (v(body)) return null;
    return `${method} ${route.template} ${status}: ${this.ajv.errorsText(v.errors, { separator: '; ' })}`;
  }

  validateRequest(method, pathname, body) {
    const route = this.match(method, pathname);
    if (!route) return `undocumented operation ${method} ${pathname}`;
    const rb = route.op.requestBody;
    if (!rb || body === undefined) return null;
    const resolved = rb.$ref ? this.resolveRef(rb.$ref) : rb;
    const schema = resolved.content?.['application/json']?.schema;
    if (!schema) return null;
    const v = this.compile(`req ${method} ${route.template}`, schema);
    if (v(body)) return null;
    return `request ${method} ${route.template}: ${this.ajv.errorsText(v.errors, { separator: '; ' })}`;
  }
}

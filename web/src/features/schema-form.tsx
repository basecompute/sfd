/** A guided form generated from a JSON Schema (`GET /v1/sources/types`, `GET /v1/outputs/types`). */
import * as React from 'react';
import { Checkbox, Input, Label, Select, Textarea } from '@/components/ui/input';
import { humanize } from '@/lib/text';
import { cn } from '@/lib/utils';

export type JsonSchema = {
  type?: unknown;
  title?: unknown;
  description?: unknown;
  properties?: Record<string, JsonSchema>;
  required?: unknown;
  enum?: unknown;
  const?: unknown;
  default?: unknown;
  format?: unknown;
  minimum?: unknown;
  maximum?: unknown;
  minLength?: unknown;
  maxLength?: unknown;
  pattern?: unknown;
  items?: JsonSchema;
  [k: string]: unknown;
};

type Obj = Record<string, unknown>;

const COMPLEX = ['oneOf', 'anyOf', 'allOf', '$ref', 'not', 'if', 'patternProperties', 'dependentSchemas'];

export type FieldKind = 'const' | 'secret' | 'string' | 'enum' | 'number' | 'integer' | 'boolean' | 'string-list' | 'object' | 'union' | 'alternatives' | 'map' | 'json';

/** One of several object shapes with no tag (e.g. a mapping or `{preset: name}`), told apart by its required keys. */
export type Alternative = { title: string; description: string | null; required: string[]; schema: JsonSchema };

/** A union variant, told apart by its `type` const. */
export type UnionVariant = { value: string; title: string; description: string | null; schema: JsonSchema };

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

const MAX_DEPTH = 12;

function deref(node: Obj, root: Obj, seen: Set<string>): Obj {
  let cur = node;
  for (let i = 0; i < 16 && typeof cur.$ref === 'string'; i++) {
    const ref = cur.$ref;
    const m = /^#\/(\$defs|definitions)\/([^/]+)$/.exec(ref);
    const defs = m ? (root[m[1]!] as Obj | undefined) : undefined;
    const target = m && isObj(defs) ? defs[decodeURIComponent(m[2]!)] : undefined;
    if (!isObj(target) || seen.has(ref)) return cur;
    seen.add(ref);
    const { $ref: _r, ...rest } = cur;
    cur = { ...target, ...rest };
  }
  return cur;
}

/** Turns a published schema into the plain tree the form understands. */
export function prepareSchema(schema: unknown, root: unknown = schema, depth = 0, seen: Set<string> = new Set()): JsonSchema {
  if (!isObj(schema) || !isObj(root) || depth > MAX_DEPTH) return isObj(schema) ? (schema) : {};
  let node = deref(schema, root, new Set(seen));
  const meta = (n: Obj) => ({
    ...(n.title !== undefined ? { title: n.title } : {}),
    ...(n.description !== undefined ? { description: n.description } : {}),
    ...(n.default !== undefined ? { default: n.default } : {}),
    ...(n.deprecated !== undefined ? { deprecated: n.deprecated } : {}),
  });
  for (const key of ['anyOf', 'oneOf'] as const) {
    const alts = node[key];
    if (Array.isArray(alts) && alts.length === 2) {
      const nonNull = alts.filter((a) => !(isObj(a) && a.type === 'null'));
      if (nonNull.length === 1 && isObj(nonNull[0])) {
        const { [key]: _x, ...rest } = node;
        node = { ...deref(nonNull[0], root, new Set(seen)), ...meta(rest), nullable: true };
      }
    }
  }
  if (Array.isArray(node.type)) {
    const types = (node.type as unknown[]).filter((t) => t !== 'null');
    if (types.length === 1) node = { ...node, type: types[0], nullable: true };
  }
  const out: Obj = { ...node };
  const oneOf = Array.isArray(node.oneOf) ? (node.oneOf as unknown[]).map((b) => (isObj(b) ? deref(b, root, new Set(seen)) : b)) : null;
  const stringChoice = (b: unknown) => isObj(b) && (typeof b.const === 'string' || (Array.isArray(b.enum) && b.enum.every((e) => typeof e === 'string')));
  if (oneOf && oneOf.length && oneOf.every(stringChoice)) {
    const live = (oneOf as Obj[])
      .filter((b) => b.deprecated !== true)
      .flatMap((b) => (typeof b.const === 'string' ? [b] : (b.enum as string[]).map((e) => ({ const: e }))));
    delete out.oneOf;
    out.type = 'string';
    out.enum = live.map((b) => b.const);
    out['x-enum-labels'] = Object.fromEntries(live.map((b) => [b.const, typeof b.title === 'string' ? b.title : b.const]));
    out['x-enum-descriptions'] = Object.fromEntries(live.filter((b) => typeof b.description === 'string').map((b) => [b.const, b.description]));
  } else if (oneOf && oneOf.length && oneOf.every((b) => isObj(b) && isObj(b.properties) && isObj((b.properties).type) && typeof ((b.properties).type).const === 'string')) {
    delete out.oneOf;
    out['x-union'] = (oneOf as Obj[]).map((b) => {
      const v = ((b.properties as Obj).type as Obj).const as string;
      return { value: v, title: typeof b.title === 'string' ? b.title : v, description: typeof b.description === 'string' ? b.description : null, schema: prepareSchema(b, root, depth + 1, seen) };
    }) satisfies UnionVariant[];
  }
  const alts = Array.isArray(out.anyOf) ? 'anyOf' : Array.isArray(out.oneOf) ? 'oneOf' : null;
  if (alts) {
    const branches = (out[alts] as unknown[]).map((b) => (isObj(b) ? deref(b, root, new Set(seen)) : b));
    const objects = branches.filter((b): b is Obj => isObj(b) && b.type !== 'null');
    const hasNull = branches.some((b) => isObj(b) && b.type === 'null');
    if (objects.length >= 2 && objects.every((b) => isObj(b.properties))) {
      if (alts === 'anyOf') delete out.anyOf;
      else delete out.oneOf;
      if (hasNull) out.nullable = true;
      out['x-alternatives'] = objects.map((b) => {
        const req = Array.isArray(b.required) ? (b.required as unknown[]).filter((x): x is string => typeof x === 'string') : [];
        const keys = Object.keys(b.properties as Obj);
        const title = typeof b.title === 'string' ? b.title : keys.length === 1 ? humanize(keys[0]!) : typeof b.description === 'string' ? (b.description.split(/[.:]/)[0] ?? b.description).slice(0, 60) : 'Option';
        return { title, description: typeof b.description === 'string' ? b.description : null, required: req, schema: prepareSchema(b, root, depth + 1, seen) };
      }) satisfies Alternative[];
    }
  }
  if (isObj(node.properties)) {
    out.properties = Object.fromEntries(Object.entries(node.properties).map(([k, v]) => [k, prepareSchema(v, root, depth + 1, seen)]));
  }
  if (isObj(node.items)) out.items = prepareSchema(node.items, root, depth + 1, seen);
  if (isObj(node.additionalProperties)) out.additionalProperties = prepareSchema(node.additionalProperties, root, depth + 1, seen);
  return out;
}

/** The alternative a value is in: the one whose required keys it has (the most specific). */
export function matchAlternative(alts: Alternative[], v: unknown): Alternative | undefined {
  if (!isObj(v)) return undefined;
  const fits = alts.filter((a) => a.required.length > 0 && a.required.every((k) => k in v));
  return fits.sort((a, b) => b.required.length - a.required.length)[0];
}

/** Whether `pointer` is a secret field: listed exactly, matched by a `*` segment, or marked in the schema. */
export function isSecretPointer(pointer: string, secretFields: string[], schema?: JsonSchema): boolean {
  if (isObj(schema) && schema['x-sfd-secret-ref'] === true) return true;
  const parts = pointer.split('/');
  return secretFields.some((f) => {
    if (f === pointer) return true;
    const fp = f.split('/');
    return fp.length === parts.length && fp.every((seg, i) => seg === '*' || seg === parts[i]);
  });
}

export function fieldKind(schema: JsonSchema | undefined, secret: boolean): FieldKind {
  if (secret || (isObj(schema) && schema['x-sfd-secret-ref'] === true)) return 'secret';
  if (!isObj(schema)) return 'json';
  if ('const' in schema) return 'const';
  if (Array.isArray(schema['x-union'])) return 'union';
  if (Array.isArray(schema['x-alternatives'])) return 'alternatives';
  if (COMPLEX.some((k) => k in schema)) return 'json';
  if (schema.type === 'object' && !isObj(schema.properties) && isObj(schema.additionalProperties)) {
    const vs = schema.additionalProperties as JsonSchema;
    return vs.type === 'string' || vs['x-sfd-secret-ref'] === true ? 'map' : 'json';
  }
  if (Array.isArray(schema.enum) && schema.enum.every((e) => typeof e === 'string')) return 'enum';
  switch (schema.type) {
    case 'string':
      return 'string';
    case 'number':
      return 'number';
    case 'integer':
      return 'integer';
    case 'boolean':
      return 'boolean';
    case 'array':
      return isObj(schema.items) && schema.items.type === 'string' && !COMPLEX.some((k) => k in (schema.items as Obj)) ? 'string-list' : 'json';
    case 'object':
      return isObj(schema.properties) ? 'object' : 'json';
    default:
      return 'json';
  }
}

function escapePointer(s: string): string {
  return s.replace(/~/g, '~0').replace(/\//g, '~1');
}

/** Default value for a fresh form: consts and defaults. */
export function initialValue(schema: JsonSchema): Obj {
  const out: Obj = {};
  for (const [k, s] of Object.entries(schema.properties ?? {})) {
    if (!isObj(s)) continue;
    if ('const' in s) out[k] = s.const;
    else if ('default' in s) out[k] = s.default;
    else if (s.type === 'object' && isObj(s.properties) && !Array.isArray(s['x-union'])) out[k] = initialValue(s);
  }
  return out;
}

export type FormErrors = Record<string, string>;

/** Validates a value against what the form understands. */
export function validateForm(schema: JsonSchema, value: Obj, secretFields: string[], base = ''): FormErrors {
  const errors: FormErrors = {};
  const required = Array.isArray(schema.required) ? (schema.required as string[]) : [];
  for (const [k, s] of Object.entries(schema.properties ?? {})) {
    const ptr = `${base}/${escapePointer(k)}`;
    const kind = fieldKind(s, isSecretPointer(ptr, secretFields, s));
    const v = value[k];
    const empty = v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);
    if (empty) {
      if (required.includes(k) && kind !== 'boolean') errors[ptr] = 'Required.';
      continue;
    }
    if (kind === 'secret') {
      if (typeof v !== 'string' || !/^secret:\/\/\S+$/.test(v)) errors[ptr] = 'Enter a secret reference (secret://…), never the secret itself.';
      else if (typeof s.pattern === 'string' && !safeTest(s.pattern, v)) {
        const example = Array.isArray(s.examples) && typeof s.examples[0] === 'string' ? ` such as ${s.examples[0]}` : '';
        errors[ptr] = `Not a valid secret reference${example}: secret://<name>, the name in lower-case letters, digits, ".", "_" and "-".`;
      }
    } else if (kind === 'string' && typeof v === 'string') {
      if (typeof s.minLength === 'number' && v.length < s.minLength) errors[ptr] = `At least ${String(s.minLength)} characters.`;
      else if (typeof s.maxLength === 'number' && v.length > s.maxLength) errors[ptr] = `At most ${String(s.maxLength)} characters.`;
      else if (typeof s.pattern === 'string') {
        try {
          if (!new RegExp(s.pattern, 'u').test(v)) errors[ptr] = 'Does not match the expected format.';
        } catch {
          /* an invalid pattern from the server is not the operator's problem */
        }
      }
      if (!errors[ptr] && (s.format === 'uri' || s.format === 'url')) {
        try {
          new URL(v);
        } catch {
          errors[ptr] = 'Enter an absolute URL.';
        }
      }
    } else if (kind === 'number' || kind === 'integer') {
      if (typeof v !== 'number' || !Number.isFinite(v) || (kind === 'integer' && !Number.isInteger(v))) errors[ptr] = kind === 'integer' ? 'Enter a whole number.' : 'Enter a number.';
      else if (typeof s.minimum === 'number' && v < s.minimum) errors[ptr] = `At least ${String(s.minimum)}.`;
      else if (typeof s.maximum === 'number' && v > s.maximum) errors[ptr] = `At most ${String(s.maximum)}.`;
    } else if (kind === 'string-list' && Array.isArray(v) && isSecretPointer(`${ptr}/*`, secretFields, s.items)) {
      if (v.some((x) => typeof x !== 'string' || !/^secret:\/\/\S+$/.test(x))) errors[ptr] = 'Enter secret references (secret://…), one per line, never the secrets themselves.';
    } else if (kind === 'object' && isObj(v)) {
      Object.assign(errors, validateForm(s, v, secretFields, ptr));
    } else if (kind === 'union') {
      const variant = (s['x-union'] as UnionVariant[]).find((u) => isObj(v) && u.value === v.type);
      if (!variant) errors[ptr] = 'Choose one.';
      else if (isObj(v)) Object.assign(errors, validateForm(variant.schema, v, secretFields, ptr));
    } else if (kind === 'alternatives' && isObj(v)) {
      const alt = matchAlternative(s['x-alternatives'] as Alternative[], v);
      if (alt) Object.assign(errors, validateForm(alt.schema, v, secretFields, ptr));
    } else if (kind === 'map' && isObj(v)) {
      const secretValues = isSecretPointer(`${ptr}/*`, secretFields, s.additionalProperties as JsonSchema);
      for (const [mk, mv] of Object.entries(v)) {
        if (!mk.trim()) errors[ptr] = 'Every entry needs a name.';
        else if (secretValues && (typeof mv !== 'string' || !/^secret:\/\/\S+$/.test(mv))) errors[ptr] = `"${mk}": enter a secret reference (secret://…), never the secret itself.`;
      }
    } else if (kind === 'json' && v instanceof JsonDraft) {
      errors[ptr] = `Not valid JSON: ${v.error}`;
    }
  }
  return errors;
}

function safeTest(pattern: string, v: string): boolean {
  try {
    return new RegExp(pattern, 'u').test(v);
  } catch {
    return true;
  }
}

/** A per-field JSON editor whose text does not parse yet. */
export class JsonDraft {
  constructor(
    readonly text: string,
    readonly error: string,
  ) {}
}

/** Removes empty optional values; throws on unparsed JSON drafts (validate first). */
export function toDefinition(value: Obj): Obj {
  const out: Obj = {};
  for (const [k, v] of Object.entries(value)) {
    if (v === undefined || v === '' || v instanceof JsonDraft) continue;
    out[k] = isObj(v) ? toDefinition(v) : v;
  }
  return out;
}

export function SchemaForm({
  schema,
  value,
  onChange,
  secretFields,
  errors,
  base = '',
  idPrefix,
}: {
  schema: JsonSchema;
  value: Obj;
  onChange: (v: Obj) => void;
  secretFields: string[];
  errors: FormErrors;
  base?: string;
  idPrefix?: string;
}) {
  const autoId = React.useId();
  const prefix = idPrefix ?? autoId;
  const required = Array.isArray(schema.required) ? (schema.required as string[]) : [];
  const entries = Object.entries(schema.properties ?? {})
    // Deprecated settings are not offered, unless the entry already uses one.
    .filter(([k, s]) => !(isObj(s) && s.deprecated === true && value[k] === undefined))
    .sort(([a], [b]) => Number(required.includes(b)) - Number(required.includes(a)));
  const field = ([key, s]: [string, JsonSchema]) => {
    const ptr = `${base}/${escapePointer(key)}`;
    return (
      <SchemaField
        key={key}
        name={key}
        schema={s}
        pointer={ptr}
        id={`${prefix}${ptr.replace(/[^a-zA-Z0-9]/g, '_')}`}
        required={required.includes(key)}
        secret={isSecretPointer(ptr, secretFields, s)}
        secretFields={secretFields}
        value={value[key]}
        error={errors[ptr]}
        errors={errors}
        idPrefix={prefix}
        onChange={(v) => onChange({ ...value, [key]: v })}
        nested={() => (
          <SchemaForm
            schema={s}
            value={isObj(value[key]) ? value[key] : {}}
            onChange={(v) => onChange({ ...value, [key]: v })}
            secretFields={secretFields}
            errors={errors}
            base={ptr}
            idPrefix={prefix}
          />
        )}
      />
    );
  };
  const advanced = entries.filter(([k, s]) => !required.includes(k) && ((base === '' && ADVANCED_FIELDS.has(k)) || fieldKind(s, isSecretPointer(`${base}/${escapePointer(k)}`, secretFields, s)) === 'json'));
  const main = entries.filter((e) => !advanced.includes(e));
  const advancedErrors = advanced.some(([k]) => Object.keys(errors).some((p) => p === `${base}/${escapePointer(k)}` || p.startsWith(`${base}/${escapePointer(k)}/`)));
  return (
    <div className="flex flex-col gap-3">
      {main.map(field)}
      {advanced.length ? (
        <details className="rounded-md border border-border p-3" open={advancedErrors || undefined} data-testid="advanced-fields">
          <summary className="cursor-pointer text-sm font-medium">Advanced settings ({advanced.length})</summary>
          <div className="mt-3 flex flex-col gap-3">{advanced.map(field)}</div>
        </details>
      ) : null}
    </div>
  );
}

const ADVANCED_FIELDS = new Set([
  'min_severity',
  'redaction',
  'timeout',
  'connect_timeout',
  'max_concurrency',
  'rate_limit',
  'queue_timeout',
  'max_response_bytes',
  'max_body_bytes',
  'max_retry_after',
  'ca_file',
  'events',
  'packs',
  'deliver_preliminary',
]);

function SchemaField({
  name,
  schema,
  pointer,
  id,
  required,
  secret,
  secretFields,
  value,
  error,
  errors,
  idPrefix,
  onChange,
  nested,
}: {
  name: string;
  schema: JsonSchema;
  pointer: string;
  id: string;
  required: boolean;
  secret: boolean;
  secretFields: string[];
  value: unknown;
  error: string | undefined;
  errors: FormErrors;
  idPrefix: string;
  onChange: (v: unknown) => void;
  nested: () => React.ReactNode;
}) {
  const kind = fieldKind(schema, secret);
  const title = typeof schema?.title === 'string' && schema.title.trim() ? schema.title : humanize(name);
  const description = typeof schema?.description === 'string' ? schema.description : null;
  const hintId = `${id}-hint`;
  const errId = `${id}-err`;
  const described = [description || (kind === 'enum' && typeof value === 'string' && enumDescription(schema, value)) || kind === 'secret' || kind === 'json' || kind === 'string-list' ? hintId : null, error ? errId : null].filter(Boolean).join(' ') || undefined;
  const common = { id, 'aria-describedby': described, 'aria-invalid': error ? true : undefined, 'aria-required': required || undefined };
  const hint = (
    <>
      {description ? <span className="untrusted">{description} </span> : null}
      {kind === 'enum' && typeof value === 'string' && enumDescription(schema, value) ? <span className="untrusted">{enumDescription(schema, value)} </span> : null}
      {kind === 'secret' ? <span>Secret field: enter a reference such as secret://vault/path. Plaintext secrets are rejected and never stored.</span> : null}
      {kind === 'json' ? <span>This field&rsquo;s schema is beyond the form; edit its value as JSON.</span> : null}
      {kind === 'string-list' ? <span>One value per line.</span> : null}
      {kind === 'string-list' && isSecretPointer(`${pointer}/*`, secretFields, schema.items) ? <span> Each value is a secret reference such as secret://vault/path.</span> : null}
    </>
  );

  if (kind === 'object') {
    return (
      <fieldset className="rounded-md border border-border p-3" data-field={pointer}>
        <legend className="px-1 text-xs font-medium text-fg-muted">
          {title}
          {required ? <span aria-hidden="true"> *</span> : null}
        </legend>
        {description ? <p className="mb-2 text-xs text-fg-subtle untrusted">{description}</p> : null}
        {nested()}
      </fieldset>
    );
  }

  if (kind === 'union') {
    const variants = schema['x-union'] as UnionVariant[];
    const current = isObj(value) && typeof value.type === 'string' ? variants.find((v) => v.value === value.type) : undefined;
    return (
      <fieldset className="rounded-md border border-border p-3" data-field={pointer} data-kind="union">
        <legend className="px-1 text-xs font-medium text-fg-muted">
          {title}
          {required ? <span aria-hidden="true"> *</span> : null}
        </legend>
        {description ? <p className="mb-2 text-xs text-fg-subtle untrusted">{description}</p> : null}
        <div className="mb-2 flex flex-col gap-1">
          <Label htmlFor={`${id}-variant`}>{title}: kind</Label>
          <Select
            id={`${id}-variant`}
            value={current?.value ?? ''}
            aria-invalid={error ? true : undefined}
            onChange={(e) => {
              const v = variants.find((x) => x.value === e.target.value);
              onChange(v ? { ...initialValue(v.schema), type: v.value } : undefined);
            }}
          >
            <option value="">Choose…</option>
            {variants.map((v) => (
              <option key={v.value} value={v.value}>
                {v.title}
              </option>
            ))}
          </Select>
          {current?.description ? <p className="text-xs text-fg-subtle untrusted">{current.description}</p> : null}
          {error ? <p className="text-xs font-medium text-danger-fg">{error}</p> : null}
        </div>
        {current ? (
          <SchemaForm schema={current.schema} value={isObj(value) ? value : {}} onChange={(v) => onChange(v)} secretFields={secretFields} errors={errors} base={pointer} idPrefix={idPrefix} />
        ) : null}
      </fieldset>
    );
  }

  if (kind === 'alternatives') {
    return <AlternativesField id={id} title={title} description={description} required={required} schema={schema} pointer={pointer} value={value} error={error} errors={errors} secretFields={secretFields} idPrefix={idPrefix} onChange={onChange} />;
  }

  if (kind === 'map') {
    const secretValues = isSecretPointer(`${pointer}/*`, secretFields, schema.additionalProperties as JsonSchema);
    return (
      <fieldset className="rounded-md border border-border p-3" data-field={pointer} data-kind="map">
        <legend className="px-1 text-xs font-medium text-fg-muted">
          {title}
          {required ? <span aria-hidden="true"> *</span> : null}
        </legend>
        {description ? <p className="mb-2 text-xs text-fg-subtle untrusted">{description}</p> : null}
        <KeyValueEditor id={id} value={isObj(value) ? value : {}} secret={secretValues} onChange={onChange} />
        {error ? <p className="mt-1 text-xs font-medium text-danger-fg">{error}</p> : null}
      </fieldset>
    );
  }

  if (kind === 'const') {
    return (
      <p className="text-xs text-fg-muted" data-field={pointer} data-kind="const">
        <span className="font-mono">{name}</span>: <span className="font-mono text-fg">{typeof schema.const === 'string' ? schema.const : JSON.stringify(schema.const)}</span> (set by the type)
      </p>
    );
  }
  let control: React.ReactNode;
  switch (kind) {
    case 'secret':
      control = (
        <Input
          {...common}
          value={typeof value === 'string' ? value : ''}
          onChange={(e) => onChange(e.target.value)}
          placeholder={Array.isArray(schema.examples) && typeof schema.examples[0] === 'string' ? schema.examples[0] : 'secret://…'}
          spellCheck={false}
          autoComplete="off"
          className="font-mono"
          data-secret-ref=""
        />
      );
      break;
    case 'enum':
      control = (
        <Select {...common} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(e.target.value || undefined)}>
          {required ? null : <option value="">(not set)</option>}
          {required && (value === undefined || value === '') ? <option value="">Choose…</option> : null}
          {(schema.enum as string[]).map((o) => (
            <option key={o} value={o}>
              {enumLabel(schema, o)}
            </option>
          ))}
        </Select>
      );
      break;
    case 'number':
    case 'integer':
      control = (
        <Input
          {...common}
          type="number"
          step={kind === 'integer' ? 1 : 'any'}
          min={typeof schema.minimum === 'number' ? schema.minimum : undefined}
          max={typeof schema.maximum === 'number' ? schema.maximum : undefined}
          value={typeof value === 'number' ? String(value) : ''}
          onChange={(e) => onChange(e.target.value === '' ? undefined : Number(e.target.value))}
          className="w-48"
        />
      );
      break;
    case 'boolean':
      return (
        <div className="flex items-start gap-2" data-field={pointer}>
          <Checkbox {...common} checked={value === true} onChange={(e) => onChange(e.target.checked)} className="mt-0.5" />
          <div>
            <Label htmlFor={id} className="text-sm text-fg">
              {title}
            </Label>
            {description ? (
              <p id={hintId} className="text-xs text-fg-subtle untrusted">
                {description}
              </p>
            ) : null}
          </div>
        </div>
      );
    case 'string-list':
      control = (
        <Textarea
          {...common}
          value={Array.isArray(value) ? value.join('\n') : ''}
          onChange={(e) => {
            const items = e.target.value.split('\n').map((x) => x.trim());
            onChange(items.filter(Boolean).length ? items.filter(Boolean) : undefined);
          }}
          className="min-h-16 font-mono text-xs"
        />
      );
      break;
    case 'json':
      control = <JsonField common={common} value={value} onChange={onChange} />;
      break;
    default: {
      const examples = Array.isArray(schema.examples) ? (schema.examples as unknown[]).filter((x): x is string => typeof x === 'string').slice(0, 20) : [];
      control = (
        <>
          <Input
            {...common}
            type={schema.format === 'uri' || schema.format === 'url' ? 'url' : 'text'}
            value={typeof value === 'string' ? value : ''}
            onChange={(e) => onChange(e.target.value)}
            spellCheck={false}
            list={examples.length ? `${id}-examples` : undefined}
            placeholder={typeof schema.default === 'string' ? schema.default : examples[0]}
          />
          {examples.length ? (
            <datalist id={`${id}-examples`}>
              {examples.map((x) => (
                <option key={x} value={x} />
              ))}
            </datalist>
          ) : null}
        </>
      );
    }
  }
  return (
    <div className="flex flex-col gap-1" data-field={pointer} data-kind={kind}>
      <Label htmlFor={id}>
        {title}
        {required ? <span aria-hidden="true"> *</span> : null}
        {required ? <span className="sr-only"> (required)</span> : null}
        <span className="ml-1.5 font-mono font-normal text-fg-subtle">{name}</span>
      </Label>
      {control}
      {described?.includes(hintId) ? (
        <p id={hintId} className="text-xs text-fg-subtle">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errId} className="text-xs font-medium text-danger-fg">
          {error}
        </p>
      ) : null}
    </div>
  );
}

function AlternativesField({
  id,
  title,
  description,
  required,
  schema,
  pointer,
  value,
  error,
  errors,
  secretFields,
  idPrefix,
  onChange,
}: {
  id: string;
  title: string;
  description: string | null;
  required: boolean;
  schema: JsonSchema;
  pointer: string;
  value: unknown;
  error: string | undefined;
  errors: FormErrors;
  secretFields: string[];
  idPrefix: string;
  onChange: (v: unknown) => void;
}) {
  const alts = schema['x-alternatives'] as Alternative[];
  const matched = matchAlternative(alts, value);
  const [chosen, setChosen] = React.useState<number>(() => (matched ? alts.indexOf(matched) : -1));
  const current = chosen >= 0 ? alts[chosen] : undefined;
  return (
    <fieldset className="rounded-md border border-border p-3" data-field={pointer} data-kind="alternatives">
      <legend className="px-1 text-xs font-medium text-fg-muted">
        {title}
        {required ? <span aria-hidden="true"> *</span> : null}
      </legend>
      {description ? <p className="mb-2 text-xs text-fg-subtle untrusted">{description}</p> : null}
      <div className="mb-2 flex flex-col gap-1">
        <Label htmlFor={`${id}-alt`}>{title}: form</Label>
        <Select
          id={`${id}-alt`}
          value={chosen >= 0 ? String(chosen) : ''}
          onChange={(e) => {
            const i = e.target.value === '' ? -1 : Number(e.target.value);
            setChosen(i);
            onChange(i >= 0 ? initialValue(alts[i]!.schema) : undefined);
          }}
        >
          <option value="">{required ? 'Choose…' : '(not set)'}</option>
          {alts.map((a, i) => (
            <option key={i} value={String(i)}>
              {a.title}
            </option>
          ))}
        </Select>
        {current?.description ? <p className="text-xs text-fg-subtle untrusted">{current.description}</p> : null}
        {error ? <p className="text-xs font-medium text-danger-fg">{error}</p> : null}
      </div>
      {current ? (
        <SchemaForm schema={current.schema} value={isObj(value) ? value : {}} onChange={(v) => onChange(v)} secretFields={secretFields} errors={errors} base={pointer} idPrefix={idPrefix} />
      ) : null}
    </fieldset>
  );
}

function enumLabel(schema: JsonSchema, v: string): string {
  const labels = schema['x-enum-labels'];
  return isObj(labels) && typeof labels[v] === 'string' ? labels[v] : v;
}

function enumDescription(schema: JsonSchema, v: string): string | null {
  const d = schema['x-enum-descriptions'];
  return isObj(d) && typeof d[v] === 'string' ? d[v] : null;
}

function KeyValueEditor({ id, value, secret, onChange }: { id: string; value: Obj; secret: boolean; onChange: (v: unknown) => void }) {
  const [rows, setRows] = React.useState<[string, string][]>(() => Object.entries(value).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]));
  const commit = (next: [string, string][]) => {
    setRows(next);
    const obj = Object.fromEntries(next.map(([k, v]) => [k.trim(), v]));
    onChange(next.length ? obj : undefined);
  };
  return (
    <div className="flex flex-col gap-2" data-testid="key-value-editor">
      {rows.map(([k, v], i) => (
        <div key={i} className="flex flex-wrap items-center gap-2">
          <Input aria-label={`Name ${String(i + 1)}`} id={i === 0 ? id : undefined} value={k} onChange={(e) => commit(rows.map((r, j) => (j === i ? [e.target.value, r[1]] : r)))} className="w-48 font-mono text-xs" spellCheck={false} />
          <Input
            aria-label={`Value ${String(i + 1)}`}
            value={v}
            onChange={(e) => commit(rows.map((r, j) => (j === i ? [r[0], e.target.value] : r)))}
            className="min-w-48 flex-1 font-mono text-xs"
            placeholder={secret ? 'secret://…' : undefined}
            spellCheck={false}
            autoComplete="off"
          />
          <button type="button" className="text-xs underline" onClick={() => commit(rows.filter((_, j) => j !== i))} aria-label={`Remove entry ${String(i + 1)}`}>
            Remove
          </button>
        </div>
      ))}
      <button type="button" className="self-start text-xs underline" onClick={() => setRows([...rows, ['', '']])}>
        Add an entry
      </button>
      {secret ? <p className="text-xs text-fg-subtle">Values are secret references such as secret://vault/path; plaintext secrets are rejected.</p> : null}
    </div>
  );
}

function JsonField({ common, value, onChange }: { common: Record<string, unknown>; value: unknown; onChange: (v: unknown) => void }) {
  const [text, setText] = React.useState(() => (value instanceof JsonDraft ? value.text : value === undefined ? '' : JSON.stringify(value, null, 2)));
  return (
    <Textarea
      {...common}
      value={text}
      spellCheck={false}
      className={cn('min-h-20 font-mono text-xs')}
      onChange={(e) => {
        const t = e.target.value;
        setText(t);
        if (t.trim() === '') return onChange(undefined);
        try {
          onChange(JSON.parse(t) as unknown);
        } catch (err) {
          onChange(new JsonDraft(t, (err as Error).message));
        }
      }}
    />
  );
}

/** Add a source or output, or edit an output, with a guided form generated from the type's JSON Schema (`GET /v1/{sources,outputs}/types`). */
import { EgressWideningConfirm, wideningFromConflict } from './egress-widening';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { CircleAlert, ShieldAlert } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { configTypes } from '@/api/queries';
import * as S from '@/api/schemas';
import { toast } from '@/app/toast';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Checkbox, Label, Select, Textarea } from '@/components/ui/input';
import { ValidationSummary } from './config-change';
import { initialValue, prepareSchema, SchemaForm, toDefinition, validateForm, type FormErrors } from './schema-form';

export type ResourceKind = 'sources' | 'outputs';

const SECRET_KEYS = /(pass(word)?|secret|token|api[_-]?key|private[_-]?key|credential|signing[_-]?key)/i;

/** Finds string values under secret-looking keys that are not `secret://` references. */
export function plaintextSecrets(value: unknown, path = ''): string[] {
  if (Array.isArray(value)) return value.flatMap((v, i) => plaintextSecrets(v, `${path}[${String(i)}]`));
  if (value && typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>).flatMap(([k, v]) => {
      const p = path ? `${path}.${k}` : k;
      if (typeof v === 'string' && SECRET_KEYS.test(k) && !v.startsWith('secret://') && !/^\[?redacted\]?$|^<redacted>$/i.test(v)) return [p];
      return plaintextSecrets(v, p);
    });
  }
  return [];
}

/** String values that are URLs carrying a user name or password (`scheme://user:pass@host`): refused on write. */
export function credentialUrls(value: unknown, path = ''): string[] {
  if (typeof value === 'string') return /^[a-z][a-z0-9+.-]*:\/\/[^/?#\s]*@/i.test(value.trim()) ? [path || 'value'] : [];
  if (Array.isArray(value)) return value.flatMap((v, i) => credentialUrls(v, `${path}[${String(i)}]`));
  if (value && typeof value === 'object') return Object.entries(value as Record<string, unknown>).flatMap(([k, v]) => credentialUrls(v, path ? `${path}.${k}` : k));
  return [];
}

const CLASS_ORDER = ['public', 'internal', 'confidential', 'restricted'];
export function classificationRank(c: unknown): number {
  return typeof c === 'string' ? CLASS_ORDER.indexOf(c) : -1;
}

/** Destinations found in a definition (URL- or endpoint-like string values). */
export function destinations(def: unknown): string[] {
  const out: string[] = [];
  const walk = (v: unknown, k = '') => {
    if (typeof v === 'string' && /url|endpoint|host|address|webhook/i.test(k) && !v.startsWith('secret://')) out.push(v);
    else if (v && typeof v === 'object') for (const [kk, vv] of Object.entries(v as Record<string, unknown>)) walk(vv, kk);
  };
  walk(def);
  return out;
}

/** True unless the destination is clearly loopback, private or an internal name. */
export function looksExternal(dest: string): boolean {
  let host = dest;
  try {
    host = new URL(dest.includes('://') ? dest : `tcp://${dest}`).hostname;
  } catch {
    return true;
  }
  host = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host === '::1') return false;
  if (/\.(internal|local|lan|intranet|corp|home\.arpa)$/.test(host)) return false;
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(host);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) return false;
  }
  if (/^f[cd][0-9a-f]{2}:/.test(host) || host.startsWith('fe80:')) return false;
  return true;
}

export function CreateResourceDialog({
  kind,
  open,
  onClose,
  baseRevision,
  edit,
}: {
  kind: ResourceKind;
  open: boolean;
  onClose: () => void;
  baseRevision: number | null | undefined;
  edit?: { id: string; definition: Record<string, unknown>; maxClassification: string; leavesTrustBoundary: boolean };
}) {
  const client = useQueryClient();
  const types = useQuery({ ...configTypes(kind), enabled: open });
  const label = kind === 'sources' ? 'source' : 'output';
  const [typeId, setTypeId] = React.useState<string>('');
  const [value, setValue] = React.useState<Record<string, unknown>>({});
  const [advanced, setAdvanced] = React.useState(false);
  const [text, setText] = React.useState('{}');
  const [formErrors, setFormErrors] = React.useState<FormErrors>({});
  const [report, setReport] = React.useState<S.ValidationReport | null>(null);
  const [validated, setValidated] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [ack, setAck] = React.useState(false);
  const [ackBoundary, setAckBoundary] = React.useState(false);
  const [ackRaise, setAckRaise] = React.useState(false);
  const [proposed, setProposed] = React.useState<S.ProposedOutput[]>([]);
  const [widening, setWidening] = React.useState<S.ConfigWriteResult['egress_widening']>([]);
  const [confirmWiden, setConfirmWiden] = React.useState(false);
  const applyKey = React.useRef(newIdempotencyKey());

  const items = React.useMemo(() => types.data?.items ?? [], [types.data]);
  const selected = items.find((t) => t.type === typeId) ?? null;
  const schema = React.useMemo(() => (selected && typeof selected.schema === 'object' && selected.schema !== null ? prepareSchema(selected.schema) : null), [selected]);

  React.useEffect(() => {
    if (!open) return;
    setReport(null);
    setValidated(null);
    setError(null);
    setAck(false);
    setFormErrors({});
    applyKey.current = newIdempotencyKey();
    if (edit) {
      setTypeId(typeof edit.definition.type === 'string' ? edit.definition.type : '');
      setValue(edit.definition);
      setText(JSON.stringify(edit.definition, null, 2));
    } else {
      setTypeId('');
      setValue({});
      setText('{}');
      setAdvanced(false);
    }
  }, [open, edit]);

  React.useEffect(() => {
    if (!open || edit || typeId || items.length === 0) return;
    const first = items[0]!;
    setTypeId(first.type);
    const v = initialValue(prepareSchema(first.schema));
    setValue(v);
    setText(JSON.stringify(v, null, 2));
  }, [open, edit, typeId, items]);
  React.useEffect(() => {
    if (open && types.isError) setAdvanced(true);
  }, [open, types.isError]);

  const definition = (): Record<string, unknown> | null => {
    if (advanced) {
      try {
        const d: unknown = JSON.parse(text);
        if (!d || typeof d !== 'object' || Array.isArray(d)) {
          setError('The configuration entry must be a JSON object.');
          return null;
        }
        return d as Record<string, unknown>;
      } catch (e) {
        setError(`Not valid JSON: ${(e as Error).message}`);
        return null;
      }
    }
    if (!schema) return value;
    const errs = validateForm(schema, value, selected?.secret_fields ?? []);
    setFormErrors(errs);
    if (Object.keys(errs).length) {
      setError('Correct the highlighted fields.');
      return null;
    }
    return toDefinition(value);
  };

  const send = async (dryRun: boolean) => {
    setError(null);
    const def = definition();
    if (!def) return;
    const inUrl = credentialUrls(def);
    if (inUrl.length) {
      setError(
        `A URL must not contain a user name or password (${inUrl.join(', ')}). Remove them from the URL and put the credential in a secret reference (secret://…) in its own field.`,
      );
      return;
    }
    const secrets = plaintextSecrets(def);
    if (secrets.length) {
      setError(`Use secret references (secret://…) instead of plaintext values for: ${secrets.join(', ')}.`);
      return;
    }
    setBusy(true);
    try {
      const key = dryRun ? newIdempotencyKey() : applyKey.current;
      let r: S.ConfigWriteResult;
      if (edit) {
        r = await call(
          api.PATCH('/v1/outputs/{id}', {
            params: { path: { id: edit.id }, header: { 'Idempotency-Key': key } },
            body: { base_revision: baseRevision ?? null, definition: def as Record<string, never>, dry_run: dryRun, ...(!dryRun && widening.length && confirmWiden ? { confirm_egress_widening: true } : {}) },
          }),
          S.ConfigWriteResult,
        );
      } else {
        const opts = {
          params: { header: { 'Idempotency-Key': key } },
          body: { base_revision: baseRevision ?? null, definition: def as Record<string, never>, dry_run: dryRun, ...(!dryRun && widening.length && confirmWiden ? { confirm_egress_widening: true } : {}) },
        };
        r = kind === 'sources' ? await call(api.POST('/v1/sources', opts), S.ConfigWriteResult) : await call(api.POST('/v1/outputs', opts), S.ConfigWriteResult);
      }
      setReport(r.report);
      if (dryRun) {
        setProposed(r.outputs);
        setWidening(r.egress_widening);
        setConfirmWiden(false);
        setAck(false);
        setAckBoundary(false);
        setAckRaise(false);
      }
      setValidated(JSON.stringify(def));
      if (!dryRun) {
        toast(
          r.recovered
            ? { tone: 'info', title: 'Already applied', detail: 'An earlier attempt of this change was already committed; nothing was applied again.' }
            : { tone: 'ok', title: edit ? `The ${label} was updated` : `The ${label} was added`, detail: r.applied ? `Configuration revision ${String(r.applied.revision)}.` : undefined },
        );
        void client.invalidateQueries({ queryKey: [kind] });
        void client.invalidateQueries({ queryKey: ['config'] });
        void client.invalidateQueries({ queryKey: ['overview'] });
        onClose();
      }
    } catch (e) {
      const w = wideningFromConflict(e);
      if (w?.length) {
        setWidening(w);
        setConfirmWiden(false);
      }
      if (e instanceof ApiError && e.body && typeof e.body === 'object' && 'validation' in e.body) {
        const parsed = S.ValidationReport.safeParse((e.body).validation);
        if (parsed.success) setReport(parsed.data);
      }
      setError(
        e instanceof ApiError && e.code === 'config_conflict'
          ? 'The configuration changed meanwhile. Close this dialog and try again.'
          : e instanceof ApiError && e.code === 'egress_confirmation_required'
            ? 'This change widens egress: findings would reach a destination, or a destination would receive more, than before. Read the list below, tick the confirmation and apply again.'
            : `${describeError(e).message} ${describeError(e).detail ?? ''}`,
      );
    } finally {
      setBusy(false);
    }
  };

  const validatedDef = validated ? (JSON.parse(validated) as Record<string, unknown>) : null;
  const described = (edit ? proposed.find((p) => p.id === edit.id) : undefined) ?? proposed[0];
  const desc = described?.description ?? null;
  const dests = desc ? [desc.destination] : validatedDef ? destinations(validatedDef) : [];
  const external = desc ? desc.leaves_trust_boundary : dests.some(looksExternal) || (edit?.leavesTrustBoundary ?? false);
  const newMax = desc ? desc.max_classification : typeof validatedDef?.max_classification === 'string' ? validatedDef.max_classification : null;
  const raised = edit && newMax !== null ? classificationRank(newMax) > classificationRank(edit.maxClassification) : false;
  const needsAck = kind === 'outputs' && validatedDef !== null;
  const acked = ack && (!external || ackBoundary) && (!raised || ackRaise);
  const stale = validated !== null && !busy && (() => {
    try {
      return JSON.stringify(advanced ? JSON.parse(text) : toDefinition(value)) !== validated;
    } catch {
      return true;
    }
  })();

  return (
    <Dialog
      open={open}
      onClose={onClose}
      dismissible={!busy}
      title={edit ? `Edit output ${edit.id}` : `Add a ${label}`}
      description={`Fill in the ${label}'s configuration. Validate it first; nothing changes until you apply it.`}
      size="lg"
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy} data-autofocus="">
            Cancel
          </Button>
          <Button variant="secondary" onClick={() => void send(true)} disabled={busy}>
            Validate
          </Button>
          <Button onClick={() => void send(false)} disabled={busy || !report?.valid || stale || (needsAck && !acked) || (widening.length > 0 && !confirmWiden)}>
            {edit ? 'Apply change' : `Add ${label}`}
          </Button>
        </>
      }
    >
      <div className="space-y-3" data-testid="resource-form">
        {!edit ? (
          <div className="flex flex-col gap-1">
            <Label htmlFor="res-type">Type</Label>
            <Select
              id="res-type"
              data-autofocus=""
              value={typeId}
              disabled={items.length === 0}
              onChange={(e) => {
                const t = items.find((x) => x.type === e.target.value);
                setTypeId(e.target.value);
                const v = t ? initialValue(prepareSchema(t.schema)) : {};
                setValue(v);
                setText(JSON.stringify(v, null, 2));
                setFormErrors({});
                setReport(null);
                setValidated(null);
              }}
            >
              {items.map((t) => (
                <option key={t.type} value={t.type}>
                  {t.title} ({t.type})
                </option>
              ))}
            </Select>
            {selected?.description ? <p className="text-xs text-fg-subtle untrusted">{selected.description}</p> : null}
            {types.isError ? <p className="text-xs text-warn-fg">The list of {label} types could not be loaded; use the JSON editor.</p> : null}
          </div>
        ) : null}
        <label className="flex items-center gap-2 text-sm">
          <Checkbox
            checked={advanced}
            onChange={(e) => {
              const on = e.target.checked;
              if (on) setText(JSON.stringify(toDefinition(value), null, 2));
              else {
                try {
                  const v: unknown = JSON.parse(text);
                  if (v && typeof v === 'object' && !Array.isArray(v)) setValue(v as Record<string, unknown>);
                } catch {
                  /* keep the form values */
                }
              }
              setAdvanced(on);
            }}
          />
          Edit as JSON (advanced)
        </label>
        {advanced || !schema ? (
          <div className="flex flex-col gap-1">
            <Label htmlFor="res-def">Configuration entry (JSON)</Label>
            <Textarea id="res-def" value={text} spellCheck={false} onChange={(e) => setText(e.target.value)} className="min-h-48 font-mono text-xs" aria-describedby="res-def-hint" />
            <p id="res-def-hint" className="text-xs text-fg-subtle">
              Credentials must be secret references such as <code>secret://vault/path</code>; plaintext secrets are rejected.
            </p>
          </div>
        ) : (
          <SchemaForm schema={schema} value={value} onChange={setValue} secretFields={selected?.secret_fields ?? []} errors={formErrors} idPrefix="res" />
        )}
        {error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span className="untrusted">{error}</span>
          </Alert>
        ) : null}
        {stale ? <p className="text-xs text-warn-fg">The form changed since it was validated. Validate again before applying.</p> : null}
        {report ? <ValidationSummary report={report} /> : null}
        {report?.valid ? <EgressWideningConfirm items={widening} checked={confirmWiden} onChange={setConfirmWiden} testId="resource-egress-widening" /> : null}
        {needsAck && report?.valid ? (
          <div className={external || raised ? 'rounded-md border-2 border-danger-border bg-danger-bg p-3 text-danger-fg' : 'rounded-md border border-warn-border bg-warn-bg p-3 text-warn-fg'} data-testid="trust-boundary-confirmation" data-described={desc ? 'server' : 'estimate'}>
            <p className="flex items-center gap-2 font-semibold">
              <ShieldAlert aria-hidden="true" className="size-5" />
              {external ? 'This output leaves your trust boundary' : raised ? 'More sensitive findings will be sent' : 'Findings will be sent to this destination'}
            </p>
            <ul className="mt-1 list-disc pl-5 text-sm">
              <li>
                Destination:{' '}
                {dests.length ? (
                  dests.map((d) => (
                    <span key={d} className="mr-2">
                      <SafeText value={d} mono max={200} /> {desc ? `(${desc.address_class} address)` : looksExternal(d) ? '(not a private or internal address)' : '(private or internal address)'}
                    </span>
                  ))
                ) : (
                  'not stated in the configuration'
                )}
              </li>
              <li>
                Maximum classification delivered in full: <strong>{newMax ?? (edit ? edit.maxClassification : 'the output type default')}</strong>
                {desc ? `; above it: ${desc.on_exceed}` : ''}
              </li>
              {desc ? <li>{desc.signed ? 'Deliveries are signed.' : 'Deliveries are not signed.'}</li> : null}
              <li>
                {desc
                  ? 'Described by the server from its dry run of this change.'
                  : 'The server could not describe this output; the destination class above is the dashboard’s estimate from the configuration.'}
              </li>
            </ul>
            {external ? (
              <label className="mt-2 flex items-start gap-2 text-sm font-semibold" data-testid="ack-boundary">
                <Checkbox checked={ackBoundary} onChange={(e) => setAckBoundary(e.target.checked)} className="mt-0.5" />
                Warning: data leaves your trust boundary through this output. I accept that.
              </label>
            ) : null}
            {raised && edit && newMax !== null ? (
              <label className="mt-2 flex items-start gap-2 text-sm font-semibold" data-testid="ack-raise">
                <Checkbox checked={ackRaise} onChange={(e) => setAckRaise(e.target.checked)} className="mt-0.5" />
                Warning: the maximum classification is raised from {edit.maxClassification} to {newMax}. I accept that.
              </label>
            ) : null}
            <label className="mt-2 flex items-start gap-2 text-sm font-medium">
              <Checkbox checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-0.5" />I understand that findings up to this classification will be sent to this destination.
            </label>
          </div>
        ) : null}
      </div>
    </Dialog>
  );
}

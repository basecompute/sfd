/** Links to the customer's own log, trace and metric tools (`GET /v1/links`), configured by an administrator as URL templates with placeholders. */
import { useQuery } from '@tanstack/react-query';
import { ExternalLink as ExternalLinkIcon } from 'lucide-react';
import { api, call } from '@/api/client';
import * as S from '@/api/schemas';
import { SafeText } from '@/components/safe-text';
import { cn } from '@/lib/utils';

export type LinkContext = {
  entity_type?: string | null;
  entity_id?: string | null;
  source_id?: string | null;
  from?: string | null;
  to?: string | null;
};

export const externalLinksQuery = {
  queryKey: ['links'] as const,
  queryFn: ({ signal }: { signal: AbortSignal }) => call(api.GET('/v1/links', { signal }), S.ExternalLinks),
  staleTime: 5 * 60_000,
};

const PLACEHOLDER = /\{([a-z_]+)\}/g;
const MAX_URL = 4096;

function isLoopback(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h === '::1' || /^127(\.\d{1,3}){3}$/.test(h);
}

function values(ctx: LinkContext): Record<string, string> {
  const v: Record<string, string> = {};
  if (ctx.entity_type) v.entity_type = ctx.entity_type;
  if (ctx.entity_id) v.entity_id = ctx.entity_id;
  if (ctx.source_id) v.source_id = ctx.source_id;
  const from = ctx.from ? Date.parse(ctx.from) : NaN;
  const to = ctx.to ? Date.parse(ctx.to) : NaN;
  if (Number.isFinite(from)) {
    v.from = new Date(from).toISOString();
    v.from_ms = String(from);
  }
  if (Number.isFinite(to)) {
    v.to = new Date(to).toISOString();
    v.to_ms = String(to);
  }
  return v;
}

/** The substituted URL, or null when it must not be built. */
export function buildLinkUrl(template: string, ctx: LinkContext): string | null {
  if (template.length > 2048) return null;
  // Placeholders only after the host: the part before the first one must hold scheme://host and the start of the path, query or fragment.
  const first = template.indexOf('{');
  if (first !== -1 && !/^https?:\/\/[^/?#{}@]+[/?#]/i.test(template.slice(0, first))) return null;
  const vals = values(ctx);
  let missing = false;
  const url = template.replace(PLACEHOLDER, (_, name: string) => {
    const value = vals[name];
    if (value === undefined) {
      missing = true;
      return '';
    }
    return encodeURIComponent(value);
  });
  if (missing || url.includes('{') || url.length > MAX_URL) return null;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) return null;
  if (parsed.protocol === 'https:') return parsed.href;
  if (parsed.protocol === 'http:' && isLoopback(parsed.hostname)) return parsed.href;
  return null;
}

export type BuiltLink = { label: string; purpose: string; href: string; host: string };

export function buildLinks(items: S.ExternalLink[], ctx: LinkContext, purposes?: string[]): BuiltLink[] {
  const out: BuiltLink[] = [];
  for (const l of items.slice(0, 20)) {
    if (purposes && !purposes.includes(l.purpose)) continue;
    const href = buildLinkUrl(l.url_template, ctx);
    if (!href) continue;
    out.push({ label: l.label.slice(0, 64), purpose: l.purpose, href, host: new URL(href).host });
  }
  return out;
}

export function useExternalLinks(ctx: LinkContext, enabled = true): BuiltLink[] {
  const q = useQuery({ ...externalLinksQuery, enabled });
  return q.data ? buildLinks(q.data.items, ctx) : [];
}

/** A row of "Open in …" links for one context; renders nothing when none apply. */
export function ExternalLinks({ context, className, lead }: { context: LinkContext; className?: string; lead?: string }) {
  const links = useExternalLinks(context);
  if (links.length === 0) return null;
  return (
    <div className={cn('flex flex-wrap items-center gap-x-3 gap-y-1 text-xs', className)} data-testid="external-links">
      {lead ? <span className="text-fg-muted">{lead}</span> : null}
      {links.map((l) => (
        <a key={l.href} href={l.href} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1" data-purpose={l.purpose}>
          <ExternalLinkIcon aria-hidden="true" className="size-3.5" />
          <SafeText value={l.label} max={64} expandable={false} />
          <span className="text-fg-subtle">({l.host})</span>
          <span className="sr-only">(opens in a new tab)</span>
        </a>
      ))}
    </div>
  );
}

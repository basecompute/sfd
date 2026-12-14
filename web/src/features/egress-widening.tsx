/** The separate, unticked confirmation every egress-widening configuration write needs. */
import { ShieldAlert } from 'lucide-react';
import { SafeText } from '@/components/safe-text';
import { Checkbox } from '@/components/ui/input';
import { humanize } from '@/lib/text';

export type Widening = { kind: string; id: string; description: string };

export const WIDENING_WORDS: Record<string, string> = {
  network_mode_external: 'SFD may now connect to allowlisted public destinations (network mode external).',
  rule_added: 'A new destination becomes reachable.',
  transport_added: 'Another transport is allowed to a destination.',
  port_added: 'More ports are allowed to a destination.',
  cidr_widened: 'An address range now covers more addresses.',
  class_changed: 'A destination is approved for a different address class.',
  plaintext_enabled: 'Unencrypted connections to a destination are allowed.',
  hosted_provider_enabled: 'An external hosted model provider is enabled.',
  policy_allows_external: 'A policy allows external inference.',
  policy_allows_hosted_provider: 'A policy allows a hosted provider.',
  hosted_auto_escalation_enabled: 'Automatic escalation to hosted models is turned on.',
  egress_allowed: 'A component may now send data to a destination it could not reach before.',
  provider_enabled: 'An inference provider is turned on, so findings may be sent to it.',
  provider_zone_widened: 'An inference provider is treated as a wider zone (for example from local to hosted).',
  provider_endpoint_changed: 'An inference provider now sends requests to a different address.',
  policy_allows_more_providers: 'An inference policy now allows more providers.',
  ceiling_raised: 'More sensitive data may now be sent: the classification ceiling was raised.',
  classification_ceiling_raised: 'More sensitive data may now be sent: the classification ceiling was raised.',
  unknown_handling_relaxed: 'Data with no classification is now handled less strictly (it may be sent where it was held back).',
  projection_added: 'More fields of each record are now included in what is sent.',
  policy_scope_narrowed: 'A restricting policy now covers fewer cases, so more data falls outside it.',
  policy_removed: 'A restricting policy was removed.',
  approval_relaxed: 'Fewer approvals are needed before data is sent.',
  approval_removed: 'An approval step before data is sent was removed.',
  worker_command: 'A plugin worker runs a different command, which may reach the network.',
  output_added: 'A new output will receive findings: they leave SFD for a destination that did not get them before.',
  output_routing_broadened: 'An output will receive more findings than before (for example, a lower minimum severity or more packs).',
  output_ceiling_raised: 'An output may now receive more sensitive findings: its classification ceiling was raised.',
  output_destination_changed: 'An output now sends findings to a different destination.',
  output_redaction_relaxed: 'An output redacts less before sending findings.',
};

/** A write refused with 409 `egress_confirmation_required` lists the widening to confirm (e.g. `output_added`, `output_routing_broadened`): show it in the confirmation box. */
export function wideningFromConflict(e: unknown): Widening[] | null {
  if (!e || typeof e !== 'object' || !('code' in e) || e.code !== 'egress_confirmation_required') return null;
  const body: unknown = 'body' in e ? e.body : null;
  const items: unknown = body && typeof body === 'object' && 'egress_widening' in body ? body.egress_widening : null;
  if (!Array.isArray(items)) return [];
  const out: Widening[] = [];
  for (const w of items as unknown[]) {
    if (!w || typeof w !== 'object') continue;
    const r = w as Record<string, unknown>;
    if (typeof r.kind !== 'string') continue;
    out.push({ kind: r.kind, id: typeof r.id === 'string' ? r.id : '', description: typeof r.description === 'string' ? r.description : '' });
  }
  return out;
}

export function EgressWideningConfirm({ items, checked, onChange, testId = 'egress-widening' }: { items: Widening[]; checked: boolean; onChange: (v: boolean) => void; testId?: string }) {
  if (items.length === 0) return null;
  return (
    <div className="rounded-md border-2 border-danger-border bg-danger-bg p-3 text-danger-fg" data-testid={testId}>
      <p className="flex items-center gap-2 font-semibold">
        <ShieldAlert aria-hidden="true" className="size-5" /> This change widens egress
      </p>
      <ul className="mt-1 list-disc pl-5 text-sm">
        {items.map((w, i) => (
          <li key={i} data-kind={w.kind}>
            {WIDENING_WORDS[w.kind] ?? humanize(w.kind)} <SafeText value={w.description} max={400} />
          </li>
        ))}
      </ul>
      <label className="mt-2 flex items-start gap-2 text-sm font-semibold" data-testid="confirm-widening">
        <Checkbox checked={checked} onChange={(e) => onChange(e.target.checked)} className="mt-0.5" />I confirm this egress widening.
      </label>
    </div>
  );
}

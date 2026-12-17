/** Testing an inference provider (synthetic input only). */
import { useMutation } from '@tanstack/react-query';
import { CheckCircle2, CircleAlert, FlaskConical, KeyRound, TriangleAlert, XCircle } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { describeError } from '@/api/errors';
import * as S from '@/api/schemas';
import { useAccess } from '@/app/auth';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Checkbox, Input, Label } from '@/components/ui/input';

/** One sentence for what the test did with the stored credential. */
export function credentialSentence(c: S.CredentialUse): string {
  switch (c.use) {
    case 'not_configured':
      return 'This provider has no stored credential; the test ran without one.';
    case 'active_binding':
      return 'Tested with the stored credential, sent only to the saved endpoint it is bound to.';
    case 'confirmed':
      return 'Tested with the stored credential, sent to the proposed endpoint as you confirmed (recorded in the audit log).';
    case 'withheld':
      return `Tested without the stored credential because ${c.reason ?? 'it was not released for this endpoint'}.`;
    default:
      return `Credential: ${c.use}${c.reason ? ` (${c.reason})` : ''}.`;
  }
}

function Check({ label, check }: { label: string; check: { ok: boolean; message: string } | null | undefined }) {
  if (!check) {
    return (
      <li className="flex items-start gap-1.5">
        <XCircle aria-hidden="true" className="mt-0.5 size-4 text-fg-subtle" />
        <span>
          <strong className="font-medium">{label}:</strong> not run.
        </span>
      </li>
    );
  }
  const Icon = check.ok ? CheckCircle2 : XCircle;
  return (
    <li className="flex items-start gap-1.5" data-check={label.toLowerCase()} data-ok={check.ok}>
      <Icon aria-hidden="true" className={check.ok ? 'mt-0.5 size-4 text-ok-fg' : 'mt-0.5 size-4 text-danger-fg'} />
      <span>
        <strong className="font-medium">{label}:</strong> {check.ok ? 'passed' : 'failed'}. <SafeText value={check.message} max={400} />
      </span>
    </li>
  );
}

export function ProviderTestDialog({ provider, savedDefinition, onClose }: { provider: S.ProviderView; savedDefinition: Record<string, unknown> | null; onClose: () => void }) {
  const isAdmin = useAccess().role === 'administrator';
  const [endpoint, setEndpoint] = React.useState(provider.endpoint);
  const [sendCredential, setSendCredential] = React.useState(false);
  const proposed = endpoint.trim() !== provider.endpoint;
  const run = useMutation({
    mutationFn: () =>
      call(
        api.POST('/v1/inference/providers/{id}/test', {
          params: { path: { id: provider.id } },
          body: proposed
            ? {
                definition: { ...(savedDefinition ?? {}), endpoint: endpoint.trim() } as unknown as Record<string, never>,
                ...(sendCredential ? { confirm_send_credential: true } : {}),
              }
            : {},
        }),
        S.ProviderTestResult,
      ),
  });
  const r = run.data;
  const excluded = !provider.enabled ? 'This provider is disabled' : null;
  return (
    <Dialog
      open
      onClose={onClose}
      title={`Test provider ${provider.id}`}
      description="Synthetic input only: no finding or telemetry is sent."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Close
          </Button>
          <Button onClick={() => run.mutate()} disabled={run.isPending || !endpoint.trim()}>
            <FlaskConical aria-hidden="true" /> {run.isPending ? 'Testing…' : proposed ? 'Test the proposed endpoint' : 'Test'}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        <div className="flex flex-col gap-1">
          <Label htmlFor="provider-test-endpoint">Endpoint</Label>
          <Input id="provider-test-endpoint" data-autofocus="" className="font-mono" value={endpoint} onChange={(e) => { setEndpoint(e.target.value); setSendCredential(false); }} spellCheck={false} />
          <span className="text-xs text-fg-muted">Change it to try a different address before saving it. The saved configuration is not changed.</span>
        </div>
        {proposed && provider.credential_ref ? (
          <div className="space-y-2 rounded-md border border-border bg-surface-2 p-2" data-testid="provider-test-credential-choice">
            <p className="flex items-start gap-1.5">
              <KeyRound aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
              This endpoint differs from the saved one, so the test runs without the stored credential.
            </p>
            {isAdmin ? (
              <label className="flex items-start gap-2 font-medium" data-testid="confirm-send-credential">
                <Checkbox checked={sendCredential} onChange={(e) => setSendCredential(e.target.checked)} className="mt-0.5" />
                Send the stored credential to this endpoint
              </label>
            ) : null}
            {sendCredential ? (
              <Alert tone="warn">
                <TriangleAlert aria-hidden="true" />
                <span>
                  The credential <code>{provider.credential_ref}</code> will be sent to <SafeText value={endpoint.trim()} mono max={200} /> if the address passes the
                  egress check. Only do this for an endpoint you trust with it; the destination is recorded in the audit log.
                </span>
              </Alert>
            ) : null}
          </div>
        ) : null}
        {excluded ? (
          <p className="text-fg-muted" data-testid="provider-test-excluded">
            {excluded}: the test checks egress, health and model discovery, but no generation is attempted.
          </p>
        ) : null}
        {run.isError ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>{describeError(run.error).message}</span>
          </Alert>
        ) : null}
        {r ? (
          <div className="space-y-2" data-testid="provider-test-result">
            <ul className="space-y-1">
              <Check label="Egress" check={r.egress} />
              <Check label="Health" check={r.health} />
              {r.generation ? (
                <Check label="Generation" check={r.generation} />
              ) : (
                <li className="flex items-start gap-1.5 text-fg-muted" data-testid="provider-test-no-generation">
                  <XCircle aria-hidden="true" className="mt-0.5 size-4" />
                  <span>
                    <strong className="font-medium">Generation:</strong> not attempted:{' '}
                    {!r.egress.ok
                      ? 'the destination did not pass the egress check.'
                      : !r.health.ok
                        ? 'the health check failed.'
                        : 'the provider is disabled or not allowed by policy, so only health and discovery ran.'}
                  </span>
                </li>
              )}
            </ul>
            <p className="flex items-start gap-1.5" data-testid="provider-test-credential" data-use={r.credential.use}>
              <KeyRound aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
              <SafeText value={credentialSentence(r.credential)} max={600} />
            </p>
          </div>
        ) : null}
      </div>
    </Dialog>
  );
}

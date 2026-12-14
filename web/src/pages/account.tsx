/** The signed-in user's account: identity, session expiry, password change. */
import { useQuery } from '@tanstack/react-query';
import { CircleAlert, KeyRound } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import * as S from '@/api/schemas';
import { roleLabel, setupQuery, useAcceptSession, useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { Field } from '@/components/form';
import { PageHeader, Properties } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { formatAbsolute, formatRelative } from '@/lib/time';
import { useNow } from '@/lib/use-now';

function codePoints(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

export function AccountPage() {
  useDocumentTitle('Account');
  const access = useAccess();
  const now = useNow();
  const s = access.session;
  return (
    <>
      <PageHeader title="Account" />
      <div className="grid max-w-4xl gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Signed in</CardTitle>
          </CardHeader>
          <CardContent>
            <Properties
              items={[
                ['Username', <SafeText key="u" value={s.user.username} />],
                ['Role', roleLabel(s.user.role)],
                ['Tenant', <SafeText key="t" value={s.tenant_id} mono />],
                ['Session expires', `${formatAbsolute(s.expires_at)} (${formatRelative(s.expires_at, now)})`],
                ...(s.idle_expires_at ? ([['Idle expiry', `${formatAbsolute(s.idle_expires_at)}; extended by activity`]] as [string, string][]) : []),
                ['Server', `${s.capabilities.server_version} · API v${String(s.capabilities.api_version)}`],
              ]}
            />
          </CardContent>
        </Card>
        <ChangePassword />
      </div>
    </>
  );
}

function ChangePassword() {
  const accept = useAcceptSession();
  const policy = useQuery(setupQuery).data?.password_policy;
  const [current, setCurrent] = React.useState('');
  const [next, setNext] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);
  const min = policy?.min_length ?? 12;
  const max = policy?.max_length ?? 1024;
  const submit = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    setError(null);
    if (codePoints(next) < min || codePoints(next) > max) return setError(`The new password must be ${String(min)} to ${String(max)} characters.`);
    if (next !== confirm) return setError('The new passwords do not match.');
    setBusy(true);
    try {
      const session = await call(api.POST('/v1/auth/password', { body: { current_password: current, new_password: next } }), S.Session);
      accept(session);
      setCurrent('');
      setNext('');
      setConfirm('');
      toast({ tone: 'ok', title: 'Password changed', detail: 'Your other sessions were signed out.' });
    } catch (err) {
      if (err instanceof ApiError && (err.kind === 'unauthorized' || err.code === 'forbidden')) setError('The current password is not correct.');
      else if (err instanceof ApiError && err.code === 'weak_password') setError(err.message);
      else setError(`${describeError(err).message} ${describeError(err).detail ?? ''}`);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>Change password</CardTitle>
      </CardHeader>
      <CardContent>
        <form onSubmit={(e) => void submit(e)} className="space-y-3" noValidate>
          <Field label="Current password">{(p) => <Input {...p} type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />}</Field>
          <Field label="New password" hint={`${String(min)} to ${String(max)} characters.`}>
            {(p) => <Input {...p} type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />}
          </Field>
          <Field label="Confirm new password">{(p) => <Input {...p} type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />}</Field>
          {error ? (
            <Alert tone="danger" role="alert">
              <CircleAlert aria-hidden="true" />
              <span>{error}</span>
            </Alert>
          ) : null}
          <Button type="submit" disabled={busy || !current || !next}>
            <KeyRound aria-hidden="true" /> {busy ? 'Changing…' : 'Change password'}
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

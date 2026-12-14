import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { CircleAlert, ShieldCheck } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import * as S from '@/api/schemas';
import { setupQuery, useAcceptSession } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { ErrorPanel } from '@/components/data-region';
import { Field } from '@/components/form';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Skeleton } from '@/components/ui/skeleton';
import { AuthFrame } from './sign-in';

const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$/;

function codePoints(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

export function SetupPage() {
  useDocumentTitle('First-run setup');
  const status = useQuery(setupQuery);
  const navigate = useNavigate();
  const client = useQueryClient();
  const accept = useAcceptSession();
  const [username, setUsername] = React.useState('admin');
  const [password, setPassword] = React.useState('');
  const [confirm, setConfirm] = React.useState('');
  const [token, setToken] = React.useState('');
  const [touched, setTouched] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = React.useState<Record<string, string>>({});
  const [busy, setBusy] = React.useState(false);

  if (status.isPending) {
    return (
      <AuthFrame title="First-run setup">
        <div role="status" className="space-y-2">
          <span className="sr-only">Loading setup status…</span>
          <Skeleton className="h-8" />
          <Skeleton className="h-8" />
        </div>
      </AuthFrame>
    );
  }
  if (status.isError) {
    return (
      <AuthFrame title="First-run setup">
        <ErrorPanel error={status.error} what="the setup status" onRetry={() => void status.refetch()} />
      </AuthFrame>
    );
  }
  const s = status.data;
  if (s.setup_complete) {
    return (
      <AuthFrame title="Setup is complete">
        <p className="text-sm text-fg-muted">An administrator already exists. Sign in with your account; an administrator can create more users.</p>
        <Link to="/sign-in" className="mt-3 inline-block underline">
          Go to sign-in
        </Link>
      </AuthFrame>
    );
  }
  const { min_length: min, max_length: max } = s.password_policy;
  const clientErrors: Record<string, string> = {};
  if (!USERNAME_RE.test(username)) clientErrors.username = 'Use 1-64 letters, digits or . _ @ + -, starting with a letter or digit.';
  if (codePoints(password) < min) clientErrors.password = `At least ${String(min)} characters.`;
  else if (codePoints(password) > max) clientErrors.password = `At most ${String(max)} characters.`;
  if (confirm !== password) clientErrors.confirm = 'The passwords do not match.';
  if (!token.trim()) clientErrors.setup_token = 'Enter the setup token.';
  const errors = touched ? { ...clientErrors, ...fieldErrors } : fieldErrors;

  const submit = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    setTouched(true);
    setError(null);
    setFieldErrors({});
    if (Object.keys(clientErrors).length) return;
    setBusy(true);
    try {
      const session = await call(
        api.POST('/v1/setup', {
          body: { username, password, setup_token: token.trim() },
        }),
        S.Session,
      );
      accept(session);
      client.setQueryData(qk.setup, { ...s, setup_complete: true });
      void navigate({ to: '/getting-started', replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'setup_complete') {
          void status.refetch();
          return;
        }
        if (err.code?.startsWith('setup_token') || err.kind === 'forbidden') {
          // One message for missing, wrong and expired: never reveal which.
          setFieldErrors({ setup_token: 'The setup token was not accepted. Check that you copied the current token in full; a new one is issued when the daemon restarts.' });
          return;
        }
        if (err.code === 'weak_password') {
          setFieldErrors({ password: err.message });
          return;
        }
        if (err.fields.length) {
          const fe: Record<string, string> = {};
          for (const f of err.fields) fe[f.field] = f.message;
          setFieldErrors(fe);
          return;
        }
      }
      const d = describeError(err);
      setError(`${d.message}${d.detail ? ` ${d.detail}` : ''}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame title="Create the administrator">
      <p className="mb-4 text-sm text-fg-muted">
        This is a new installation. Create the first administrator account; you will be signed in and guided through
        connecting a source.
      </p>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3" noValidate>
        <Field label="Username" error={errors.username}>
          {(p) => <Input {...p} autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} />}
        </Field>
        <Field label="Password" hint={`${String(min)} to ${String(max)} characters.`} error={errors.password}>
          {(p) => <Input {...p} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
        <Field label="Confirm password" error={errors.confirm}>
          {(p) => <Input {...p} type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />}
        </Field>
        <Field
          label="Setup token"
          hint="A one-time token proves you operate this server. The daemon prints it when it first starts (look for “setup token” in its output) and writes it to the setup-token file in its data directory; it can also be set in the configuration."
          error={errors.setup_token}
        >
          {(p) => <Input {...p} autoComplete="off" spellCheck={false} className="font-mono" value={token} onChange={(e) => setToken(e.target.value)} />}
        </Field>
        {error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>{error}</span>
          </Alert>
        ) : null}
        <Button type="submit" disabled={busy} className="mt-1">
          <ShieldCheck aria-hidden="true" /> {busy ? 'Creating…' : 'Create administrator and sign in'}
        </Button>
      </form>
    </AuthFrame>
  );
}

import { useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { CircleAlert, Info, LogIn } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { describeError, ApiError } from '@/api/errors';
import * as S from '@/api/schemas';
import { useAcceptSession } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { Field } from '@/components/form';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { safeReturnPath } from '@/lib/url';

export function AuthFrame({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <main id="main" className="flex min-h-screen items-start justify-center bg-bg px-4 pt-[12vh]">
      <div className="w-full max-w-sm">
        <div className="mb-5 flex items-center gap-2">
          <img src="/favicon.svg" alt="" width={28} height={28} />
          <span className="text-base font-semibold">Superfluid Defence</span>
        </div>
        <div className="rounded-lg border border-border bg-surface p-5">
          <h1 className="mb-4 text-lg font-semibold">{title}</h1>
          {children}
        </div>
      </div>
    </main>
  );
}

export function SignInPage() {
  useDocumentTitle('Sign in');
  const search = useSearch({ from: '/sign-in' });
  const navigate = useNavigate();
  const accept = useAcceptSession();
  const client = useQueryClient();
  const [username, setUsername] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);
  const [busy, setBusy] = React.useState(false);

  const submit = async (e: React.SyntheticEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const session = await call(api.POST('/v1/auth/login', { body: { username, password } }), S.Session);
      accept(session);
      await client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'session' });
      const to = safeReturnPath(search.redirect);
      void navigate({ href: to, replace: true });
    } catch (err) {
      setPassword('');
      if (err instanceof ApiError && (err.kind === 'unauthorized' || err.kind === 'validation')) {
        setError('The username or password is not correct.');
      } else if (err instanceof ApiError && err.kind === 'rate_limited') {
        setError(`Too many attempts. ${err.retryAfterSeconds ? `Try again in ${String(err.retryAfterSeconds)} seconds.` : 'Try again later.'}`);
      } else {
        const d = describeError(err);
        setError(`${d.message}${d.detail ? ` ${d.detail}` : ''}`);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame title="Sign in">
      {search.reason === 'expired' ? (
        <Alert tone="warn" className="mb-4" role="status">
          <Info aria-hidden="true" />
          <span>Your session ended. Sign in again to continue where you were.</span>
        </Alert>
      ) : search.reason === 'signed_out' ? (
        <Alert tone="neutral" className="mb-4" role="status">
          <Info aria-hidden="true" />
          <span>You are signed out.</span>
        </Alert>
      ) : null}
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3" noValidate>
        <Field label="Username">
          {(p) => <Input {...p} autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} required />}
        </Field>
        <Field label="Password">
          {(p) => (
            <Input {...p} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          )}
        </Field>
        {error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>{error}</span>
          </Alert>
        ) : null}
        <Button type="submit" disabled={busy || !username || !password} className="mt-1">
          <LogIn aria-hidden="true" /> {busy ? 'Signing in…' : 'Sign in'}
        </Button>
      </form>
    </AuthFrame>
  );
}

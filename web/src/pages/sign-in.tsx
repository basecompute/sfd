import { useQueryClient } from '@tanstack/react-query';
import { useNavigate, useSearch } from '@tanstack/react-router';
import { CircleAlert, Info, LogIn } from 'lucide-react';
import * as React from 'react';
import { api, call } from '@/api/client';
import { describeError, ApiError } from '@/api/errors';
import * as S from '@/api/schemas';
import { useAcceptSession } from '@/app/auth';
import panelImage from '@/assets/sign-in-panel.jpg';
import { useDocumentTitle } from '@/app/title';
import { BrandLockup, BrandWordmark } from '@/components/brand';
import { Field } from '@/components/form';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { safeReturnPath } from '@/lib/url';

/**
 * The signed-out frame, after shadcn/ui's authentication example: a brand panel on the left (wide
 * screens), the form centred on a solid colour on the right. The panel is the same in both themes
 * and follows basecompute.co/sfd: the photo, faint and desaturated, over Base Compute's deep blue
 * (#001a28), fading into the blue at the bottom where the product name and line sit.
 */export function AuthFrame({ title, description, children }: { title: string; description?: string; children: React.ReactNode }) {
  return (
    <main id="main" className="grid min-h-screen auth-surface lg:grid-cols-2">
      <div className="relative hidden flex-col justify-between overflow-hidden p-10 text-[#f1eadc] auth-panel lg:flex">
        <img src={panelImage} alt="" decoding="async" className="pointer-events-none absolute inset-0 size-full object-cover object-top opacity-[0.12] mix-blend-luminosity" />
        <div aria-hidden="true" className="auth-panel-scrim absolute inset-0" />
        <div className="relative flex items-center gap-3">
          <img src="/favicon.svg" alt="" width={32} height={32} className="size-8 rounded-lg" />
          <BrandWordmark className="h-4 w-auto text-white" />
        </div>
        <div className="relative max-w-md space-y-3">
          <p className="text-3xl leading-tight font-semibold tracking-tight text-[#e8ffbd]">Superfluid Defence</p>
          <p className="text-base leading-relaxed text-[#f1eadc]">What needs attention now, and how much of the environment is actually being watched.</p>
        </div>
      </div>
      <div className="flex items-center justify-center px-4 py-12 sm:px-8">
        <div className="w-full max-w-[22rem]">
          <div className="mb-8 flex items-center justify-center gap-2.5 lg:hidden">
            <BrandLockup />
          </div>
          <div className="mb-6 text-center">
            <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
            {description ? <p className="mt-2 text-sm text-fg-muted">{description}</p> : null}
          </div>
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
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-4" noValidate>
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
        <Button type="submit" disabled={busy || !username || !password} className="mt-1 w-full">
          <LogIn aria-hidden="true" /> {busy ? 'Signing in…' : 'Sign in'}
        </Button>
      </form>
    </AuthFrame>
  );
}

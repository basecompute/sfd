/** Session, permission and capability awareness. */
import { queryOptions, useQuery, useQueryClient } from '@tanstack/react-query';
import * as React from 'react';
import { api, call, setCsrf } from '@/api/client';
import { ApiError } from '@/api/errors';
import { qk } from '@/api/keys';
import * as S from '@/api/schemas';

export async function fetchSession(): Promise<S.Session | null> {
  try {
    const session = await call(api.GET('/v1/auth/session'), S.Session);
    setCsrf(session.csrf_token, session.csrf_header);
    return session;
  } catch (err) {
    if (err instanceof ApiError && err.kind === 'unauthorized') {
      setCsrf(null);
      return null;
    }
    throw err;
  }
}

export const sessionQuery = queryOptions({
  queryKey: qk.session,
  queryFn: fetchSession,
  staleTime: 60_000,
  retry: (n, err) => !(err instanceof ApiError && err.kind !== 'network' && err.kind !== 'server') && n < 2,
});

export const setupQuery = queryOptions({
  queryKey: qk.setup,
  queryFn: () => call(api.GET('/v1/setup'), S.SetupStatus),
  staleTime: 30_000,
});

/** Stores a session obtained from login/setup/password change. */
export function useAcceptSession(): (s: S.Session) => void {
  const client = useQueryClient();
  return React.useCallback(
    (s: S.Session) => {
      setCsrf(s.csrf_token, s.csrf_header);
      client.setQueryData(qk.session, s);
    },
    [client],
  );
}

export type Access = {
  session: S.Session;
  /** For display only ("Operator"); never for decisions. */
  role: string;
  features: Record<string, boolean>;
  has: (feature: string) => boolean;
  permissions: Record<string, boolean>;
  can: (permission: S.Permission) => boolean;
};

const AccessContext = React.createContext<Access | null>(null);

export function AccessProvider({ session, children }: { session: S.Session; children: React.ReactNode }) {
  const value = React.useMemo<Access>(() => {
    const features = session.capabilities.features;
    const permissions = session.capabilities.permissions;
    return {
      session,
      role: session.user.role,
      features,
      has: (f) => features[f] === true,
      permissions,
      can: (p) => permissions[p] === true,
    };
  }, [session]);
  return <AccessContext.Provider value={value}>{children}</AccessContext.Provider>;
}

/** The approvals queue (`listPendingEscalations`, permission `list_approval_queue`). */
export function canSeeApprovals(access: Pick<Access, 'can'>): boolean {
  return access.can('list_approval_queue');
}

export function useAccess(): Access {
  const ctx = React.useContext(AccessContext);
  if (!ctx) throw new Error('useAccess outside AccessProvider');
  return ctx;
}

/** The session from the cache (inside the authenticated layout it is always present). */
export function useSessionQuery() {
  return useQuery(sessionQuery);
}

export function roleLabel(role: string): string {
  return role === 'administrator' ? 'Administrator' : role === 'operator' ? 'Operator' : role === 'viewer' ? 'Viewer' : role;
}

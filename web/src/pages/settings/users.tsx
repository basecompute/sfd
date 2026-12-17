/** Users and roles (administrator). */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CircleAlert, UserPlus } from 'lucide-react';
import * as React from 'react';
import { api, call, newIdempotencyKey } from '@/api/client';
import { ApiError, describeError } from '@/api/errors';
import { qk } from '@/api/keys';
import { users } from '@/api/queries';
import * as S from '@/api/schemas';
import { roleLabel, setupQuery, useAccess } from '@/app/auth';
import { useDocumentTitle } from '@/app/title';
import { toast } from '@/app/toast';
import { DataRegion, RegionFreshness } from '@/components/data-region';
import { Field } from '@/components/form';
import { HealthBadge } from '@/components/indicators';
import { PageHeader, PageStatus, pageHeaderWithStatus } from '@/components/page';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { Input, Select } from '@/components/ui/input';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { formatAbsolute } from '@/lib/time';

const ROLES = ['viewer', 'operator', 'administrator'] as const;

export function UsersPage() {
  useDocumentTitle('Users and roles');
  const q = useQuery(users());
  const access = useAccess();
  const [creating, setCreating] = React.useState(false);
  const [confirm, setConfirm] = React.useState<{ user: S.User; patch: { role?: string; disabled?: boolean }; title: string; text: string } | null>(null);
  const client = useQueryClient();
  const update = useMutation({
    mutationFn: (v: { user: S.User; patch: { role?: string; disabled?: boolean } }) =>
      call(
        api.PATCH('/v1/users/{id}', {
          params: { path: { id: v.user.user_id }, header: { 'If-Match': `"${String(v.user.version)}"`, 'Idempotency-Key': newIdempotencyKey() } },
          body: v.patch as { role?: 'viewer' },
        }),
        S.User,
      ),
    onSuccess: (u) => toast({ tone: 'ok', title: `Updated ${u.username}`, detail: 'Their sessions were signed out.' }),
    onError: (e) => {
      const msg =
        e instanceof ApiError && e.code === 'last_administrator'
          ? 'This would leave no enabled administrator.'
          : e instanceof ApiError && (e.kind === 'precondition_failed' || e.code === 'revision_conflict')
            ? 'The user was changed by someone else. The list has been refreshed; review and try again.'
            : describeError(e).message;
      toast({ tone: 'danger', title: 'User not updated', detail: msg });
    },
    onSettled: () => void client.invalidateQueries({ queryKey: qk.users }),
  });
  const unlock = useMutation({
    mutationFn: (u: S.User) => call(api.POST('/v1/users/{id}/unlock', { params: { path: { id: u.user_id }, header: { 'Idempotency-Key': newIdempotencyKey() } } }), S.User),
    onSuccess: (u) => toast({ tone: 'ok', title: `Unlocked ${u.username}`, detail: 'Failed sign-ins were cleared; their sessions are unaffected.' }),
    onError: (e) => toast({ tone: 'danger', title: 'User not unlocked', detail: describeError(e).message }),
    onSettled: () => void client.invalidateQueries({ queryKey: qk.users }),
  });
  return (
    <>
      <PageHeader title="Users and roles" className={pageHeaderWithStatus} />
      <PageStatus
        actions={
          <Button onClick={() => setCreating(true)}>
            <UserPlus aria-hidden="true" /> Add user
          </Button>
        }
      >
        <RegionFreshness query={q} />
      </PageStatus>
      <DataRegion query={q} label="Users" hideFreshness>
        {(d) => (
          <Table framed>
            <caption className="sr-only">Users</caption>
            <THead>
              <TR>
                <TH>User</TH>
                <TH>Role</TH>
                <TH>State</TH>
                <TH>Last sign-in</TH>
                <TH>Password changed</TH>
                <TH>
                  <span className="sr-only">Actions</span>
                </TH>
              </TR>
            </THead>
            <TBody>
              {d.items.map((u) => {
                const self = u.user_id === access.session.user.user_id;
                return (
                  <TR key={u.user_id}>
                    <TD className="whitespace-nowrap">
                      <SafeText value={u.username} max={64} />
                      {self ? <span className="ml-1 text-xs text-fg-muted">(you)</span> : null}
                    </TD>
                    <TD>
                      <Select
                        aria-label={`Role of ${u.username}`}
                        value={u.role}
                        disabled={update.isPending}
                        onChange={(e) => setConfirm({ user: u, patch: { role: e.target.value }, title: 'Change this user’s role?', text: `From ${roleLabel(u.role)} to ${roleLabel(e.target.value)}. They will be signed out everywhere.` })}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {roleLabel(r)}
                          </option>
                        ))}
                      </Select>
                    </TD>
                    <TD>
                      {u.disabled ? (
                        <HealthBadge value="disabled" label="Disabled" />
                      ) : u.locked_until ? (
                        <HealthBadge value="degraded" label={`Locked until ${formatAbsolute(u.locked_until)}`} />
                      ) : (
                        <HealthBadge value="ok" label="Active" />
                      )}
                      {u.failed_logins ? <span className="ml-1 text-xs text-fg-muted">{u.failed_logins} failed sign-ins</span> : null}
                    </TD>
                    <TD className="whitespace-nowrap">{u.last_login_at ? formatAbsolute(u.last_login_at) : 'Never'}</TD>
                    <TD className="whitespace-nowrap">{formatAbsolute(u.password_changed_at)}</TD>
                    <TD className="flex flex-wrap gap-1.5">
                      {u.locked_until || u.failed_logins > 0 ? (
                        <Button variant="secondary" disabled={unlock.isPending} onClick={() => unlock.mutate(u)} aria-label={`Unlock ${u.username}`}>
                          Unlock
                        </Button>
                      ) : null}
                      <Button
                        variant="secondary"
                        disabled={update.isPending}
                        onClick={() =>
                          setConfirm({
                            user: u,
                            patch: { disabled: !u.disabled },
                            title: u.disabled ? 'Enable this user?' : 'Disable this user?',
                            text: u.disabled ? 'They will be able to sign in again.' : 'They are signed out everywhere and cannot sign in.',
                          })
                        }
                      >
                        {u.disabled ? 'Enable' : 'Disable'}
                      </Button>
                    </TD>
                  </TR>
                );
              })}
            </TBody>
          </Table>
        )}
      </DataRegion>
      <Dialog
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        role="alertdialog"
        title={confirm?.title ?? ''}
        description={confirm ? <SafeText value={confirm.user.username} /> : null}
        footer={
          <>
            <Button variant="secondary" onClick={() => setConfirm(null)} data-autofocus="">
              Cancel
            </Button>
            <Button
              // Disabling someone is destructive (red, as revoking a token is); enabling or a role change is the primary action.
              variant={confirm?.patch.disabled === true ? 'destructive' : 'default'}
              onClick={() => {
                if (confirm) update.mutate({ user: confirm.user, patch: confirm.patch });
                setConfirm(null);
              }}
            >
              {confirm?.patch.disabled === true ? 'Disable user' : confirm?.patch.disabled === false ? 'Enable user' : 'Change role'}
            </Button>
          </>
        }
      >
        <p className="text-sm">{confirm?.text}</p>
      </Dialog>
      <CreateUserDialog open={creating} onClose={() => setCreating(false)} />
    </>
  );
}

function CreateUserDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const client = useQueryClient();
  const policy = useQuery(setupQuery).data?.password_policy;
  const [username, setUsername] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [role, setRole] = React.useState<string>('viewer');
  const [error, setError] = React.useState<string | null>(null);
  const keyRef = React.useRef(newIdempotencyKey());
  React.useEffect(() => {
    if (open) {
      setUsername('');
      setPassword('');
      setRole('viewer');
      setError(null);
      keyRef.current = newIdempotencyKey();
    }
  }, [open]);
  const create = useMutation({
    mutationFn: () =>
      call(api.POST('/v1/users', { params: { header: { 'Idempotency-Key': keyRef.current } }, body: { username, password, role: role as 'viewer' } }), S.User),
    onSuccess: (u) => {
      toast({ tone: 'ok', title: `Created ${u.username}` });
      void client.invalidateQueries({ queryKey: qk.users });
      onClose();
    },
    onError: (e) => setError(e instanceof ApiError && e.code === 'username_taken' ? 'That username is taken.' : `${describeError(e).message} ${describeError(e).detail ?? ''}`),
  });
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Add user"
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => create.mutate()} disabled={create.isPending || !username || !password}>
            {create.isPending ? 'Creating…' : 'Create user'}
          </Button>
        </>
      }
    >
      <form className="space-y-3" onSubmit={(e) => (e.preventDefault(), create.mutate())}>
        <Field label="Username">{(p) => <Input {...p} data-autofocus="" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} maxLength={64} />}</Field>
        <Field label="Initial password" hint={policy ? `${String(policy.min_length)} to ${String(policy.max_length)} characters. Share it securely; the user can change it.` : undefined}>
          {(p) => <Input {...p} type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
        <Field label="Role">
          {(p) => (
            <Select {...p} value={role} onChange={(e) => setRole(e.target.value)} className="w-full">
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {roleLabel(r)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {error ? (
          <Alert tone="danger" role="alert">
            <CircleAlert aria-hidden="true" />
            <span>{error}</span>
          </Alert>
        ) : null}
      </form>
    </Dialog>
  );
}

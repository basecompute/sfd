import { useQuery } from '@tanstack/react-query';
import { currentConfig } from '@/api/queries';
import { useAccess } from '@/app/auth';

/** The current configuration revision (`undefined` while unknown), for `base_revision`. */
export function useConfigRevision(): number | null | undefined {
  const access = useAccess();
  const q = useQuery({ ...currentConfig(), enabled: access.can('administer_configuration') && access.has('configuration') });
  if (!q.data) return undefined;
  return q.data.revision?.revision ?? null;
}

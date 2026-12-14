/** Demo awareness: whether the server reports a demo deployment, and its note about inference (`demo_note`, e.g. a SCRIPTED model server). */
import { useQuery } from '@tanstack/react-query';
import { FlaskConical } from 'lucide-react';
import { health } from '@/api/queries';
import { sessionQuery } from '@/app/auth';
import { SafeText } from '@/components/safe-text';
import { Alert } from '@/components/ui/alert';

export type DemoInfo = { demo: boolean; banner: string | null; note: string | null };

export function demoInfo(detail: unknown, serverVersion: string | undefined): DemoInfo {
  const d = detail && typeof detail === 'object' && !Array.isArray(detail) ? (detail as Record<string, unknown>) : {};
  const demo = d.demo === true || /\(demo\)/i.test(serverVersion ?? '');
  return {
    demo,
    banner: typeof d.banner === 'string' ? d.banner : null,
    note: typeof d.demo_note === 'string' ? d.demo_note : null,
  };
}

export function useDemoInfo(): DemoInfo {
  const { data: session } = useQuery(sessionQuery);
  const h = useQuery({ ...health(), staleTime: 60_000 });
  return demoInfo(h.data?.report?.detail, session?.capabilities.server_version);
}

/** Shown wherever inference health or model output appears on a demo server. */
export function DemoInferenceNote() {
  const info = useDemoInfo();
  if (!info.demo) return null;
  return (
    <Alert tone="warn" data-testid="demo-inference-note">
      <FlaskConical aria-hidden="true" />
      <span>
        <strong className="font-semibold">Demo inference, not a real deployment.</strong>{' '}
        {info.note ? <SafeText value={info.note} max={400} /> : 'Model output on this demo server may come from a scripted model server with canned replies.'}
      </span>
    </Alert>
  );
}

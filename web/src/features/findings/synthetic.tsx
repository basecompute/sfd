/** Synthetic test findings (the setup checklist's end-to-end check, output tests). */
import { FlaskConical } from 'lucide-react';
import { Pill } from '@/components/indicators';

export const SYNTHETIC_TYPE = 'sfd.synthetic_test';

export function isSynthetic(f: { synthetic?: boolean | null }): boolean {
  return f.synthetic === true;
}

export function TestBadge() {
  return <Pill tone="info" icon={FlaskConical} label="Test" title="Synthetic test finding from the end-to-end check; not a real detection" className="font-bold tracking-wide" />;
}

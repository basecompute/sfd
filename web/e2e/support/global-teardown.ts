/** Removes the run-private copies made by the global setup. */
import { rmSync } from 'node:fs';

export default function globalTeardown() {
  const dir = process.env.SFD_E2E_BIN_DIR;
  if (dir && dir.includes('sfd-e2e-bin-')) rmSync(dir, { recursive: true, force: true });
}

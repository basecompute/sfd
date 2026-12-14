import { spawn, type ChildProcess, type SpawnOptions } from 'node:child_process';
import { resolve } from 'node:path';

const WATCHDOG = resolve(import.meta.dirname, 'watchdog.mjs');
const live = new Set<ChildProcess>();

function killGroup(proc: ChildProcess, signal: NodeJS.Signals) {
  if (proc.pid === undefined) return;
  try {
    process.kill(-proc.pid, signal);
  } catch {
    /* already gone */
  }
}

process.on('exit', () => {
  for (const p of live) killGroup(p, 'SIGKILL');
});

export type Spawned = { proc: ChildProcess; output: () => string };

/** Starts `command` in its own process group under the watchdog; output is drained and kept (bounded). */
export function spawnGroup(command: string, args: string[], options: Pick<SpawnOptions, 'env' | 'cwd'> = {}): Spawned {
  const proc = spawn(process.execPath, [WATCHDOG, command, ...args], { ...options, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
  live.add(proc);
  proc.once('exit', () => live.delete(proc));
  let buf = '';
  const keep = (c: Buffer) => {
    buf = (buf + c.toString()).slice(-64_000);
  };
  proc.stdout?.on('data', keep);
  proc.stderr?.on('data', keep);
  return { proc, output: () => buf };
}

/** SIGTERM to the group, up to 15 s for it to exit, then SIGKILL. */
export async function stopGroup(proc: ChildProcess): Promise<void> {
  if (proc.exitCode !== null || proc.signalCode !== null) return;
  const exited = new Promise((r) => proc.once('exit', r));
  killGroup(proc, 'SIGTERM');
  await Promise.race([exited, new Promise((r) => setTimeout(r, 15_000))]);
  if (proc.exitCode === null && proc.signalCode === null) {
    killGroup(proc, 'SIGKILL');
    await Promise.race([exited, new Promise((r) => setTimeout(r, 2_000))]);
  }
  live.delete(proc);
}

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '../../..');
const SOURCE = process.env.E2E_BIN_SOURCE;

function build(args: string[]) {
  if (process.env.E2E_SKIP_BUILD === '1' || SOURCE) return;
  const r = spawnSync('cargo', ['build', ...args], { cwd: ROOT, stdio: ['ignore', 'ignore', 'pipe'], encoding: 'utf8', timeout: 20 * 60_000 });
  if (r.status !== 0) throw new Error(`cargo build ${args.join(' ')} failed:\n${(r.stderr ?? '').slice(-3000)}`);
}

function snapshot(src: string, dir: string, name: string) {
  const dest = join(dir, name);
  copyFileSync(src, dest);
  chmodSync(dest, 0o755);
  const st = statSync(src);
  const sha256 = createHash('sha256').update(readFileSync(dest)).digest('hex');
  return { name, source: src, built_at: st.mtime.toISOString(), sha256, copy: dest };
}

export default function globalSetup() {
  const backend = process.env.E2E_BACKEND ?? 'mock';
  if (backend !== 'real' && backend !== 'demo') return;
  const dir = mkdtempSync(join(tmpdir(), 'sfd-e2e-bin-'));
  process.env.SFD_E2E_BIN_DIR = dir;
  const record: Record<string, unknown> = { backend, at: new Date().toISOString(), dir };
  if (backend === 'real') {
    build(['-p', 'sfd-api', '--features', 'ui-test-fixtures', '--example', 'ui_test_server']);
    const b = snapshot(SOURCE ? join(SOURCE, 'ui_test_server') : join(ROOT, 'target/debug/examples/ui_test_server'), dir, 'ui_test_server');
    process.env.SFD_UI_TEST_SERVER = b.copy;
    record.binaries = [b];
  } else {
    build(['-p', 'sfd-daemon', '--bin', 'sfd']);
    const b = snapshot(SOURCE ? join(SOURCE, 'sfd') : join(ROOT, 'target/debug/sfd'), dir, 'sfd');
    const packs = join(dir, 'packs');
    mkdirSync(packs);
    cpSync(SOURCE ? join(SOURCE, 'packs') : join(ROOT, 'packs'), packs, { recursive: true });
    process.env.SFD_BIN = b.copy;
    process.env.SFD_PACKS = packs;
    record.binaries = [b];
    record.packs = packs;
  }
  mkdirSync(resolve(import.meta.dirname, '../../test-results'), { recursive: true });
  writeFileSync(resolve(import.meta.dirname, '../../test-results/binaries.json'), `${JSON.stringify(record, null, 2)}\n`);
  for (const b of record.binaries as { name: string; built_at: string; sha256: string }[]) console.log(`[e2e] ${b.name} built ${b.built_at} sha256 ${b.sha256} (run-private copy)`);
}

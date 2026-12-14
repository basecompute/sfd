import { spawn } from 'node:child_process';

const [cmd, ...args] = process.argv.slice(2);
const parent = process.ppid;
const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
child.stdout.on('data', (c) => process.stdout.write(c));
child.stderr.on('data', (c) => process.stderr.write(c));
let done = false;
const stop = (why) => {
  if (done) return;
  done = true;
  try {
    child.kill('SIGTERM');
  } catch {}
  setTimeout(() => {
    try {
      child.kill('SIGKILL');
    } catch {}
    process.exit(why === 'child' ? 0 : 1);
  }, 3000).unref();
};
child.on('exit', (code) => {
  done = true;
  process.exit(code ?? 1);
});
process.stdin.on('end', () => stop('parent'));
process.stdin.on('close', () => stop('parent'));
process.stdin.resume();
setInterval(() => {
  if (process.ppid !== parent) stop('parent');
}, 1000).unref();
for (const s of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(s, () => stop('signal'));

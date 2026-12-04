import fs from 'node:fs';

const argv = process.argv.slice(2);
const option = (name, fallback = undefined) => {
  const index = argv.indexOf(name);
  return index >= 0 ? (argv[index + 1] ?? fallback) : fallback;
};
const captureFile = option('--capture-file');
const delayMs = Number(option('--delay-ms', '0'));
const chunks = [];
for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
const rawStdin = Buffer.concat(chunks).toString('utf8');
const payload = JSON.parse(rawStdin);
const record = (type) => {
  if (!captureFile) return;
  fs.appendFileSync(
    captureFile,
    `${JSON.stringify({
      type,
      pid: process.pid,
      at: Date.now(),
      payload,
      rawStdin,
      bunBeBun: process.env.BUN_BE_BUN ?? null,
    })}\n`,
    { mode: 0o600 },
  );
};

record('start');
const pidFile = option('--pid-file');
if (pidFile) fs.writeFileSync(pidFile, `${process.pid}\n`, { mode: 0o600 });
if (argv.includes('--ignore-sigterm')) process.on('SIGTERM', () => {});
const gateFile = option('--gate-file');
if (gateFile) {
  while (!fs.existsSync(gateFile)) {
    await new Promise(resolve => setTimeout(resolve, 20));
  }
}
if (delayMs > 0) await new Promise(resolve => setTimeout(resolve, delayMs));
if (argv.includes('--large-output')) process.stderr.write('x'.repeat(200_000));
if (argv.includes('--fail-with-secret')) {
  process.stderr.write('credential=postHookTestCredential123456\n');
}
if (argv.includes('--fail')) process.exitCode = 7;
record('end');

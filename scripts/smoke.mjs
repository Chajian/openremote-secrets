import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { cpSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const temp = mkdtempSync(join(tmpdir(), 'ors-build-'));
const root = fileURLToPath(new URL('../', import.meta.url));
try {
  for (const item of ['package.json', 'package-lock.json', 'src', 'migrations', 'web']) {
    cpSync(join(root, item), join(temp, item), { recursive: true });
  }
  execFileSync('npm', ['ci', '--offline', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'],
    { cwd: temp, stdio: 'inherit' });
  const socket = createServer();
  await new Promise(resolve => socket.listen(0, '127.0.0.1', resolve));
  const { port } = socket.address();
  await new Promise(resolve => socket.close(resolve));
  const child = spawn(process.execPath, ['src/main.mjs', 'serve'], {
    cwd: temp,
    env: {
      PATH: process.env.PATH, HOST: '127.0.0.1', PORT: String(port),
      SECRETS_ENV: 'qa', PUBLIC_ORIGIN: 'https://secrets.example.invalid',
      TENANT_ID: '00000000-0000-4000-8000-000000000000', DB_PATH: join(temp, 'smoke.sqlite'),
      AWS_REGION: 'us-west-2', KMS_KEY_ARN: 'arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab',
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let logs = '';
  child.stderr.on('data', value => { logs += value.toString(); });
  const exit = once(child, 'exit');
  try {
    const address = 'http://127.0.0.1:' + port;
    let readiness;
    for (let i = 0; i < 60; i++) {
      try {
        readiness = await fetch(address + '/readyz');
        break;
      } catch {
        if (child.exitCode !== null) break;
        await setTimeout(50);
      }
    }
    assert.equal(readiness?.status, 200);
    assert.deepEqual(await readiness.json(), { status: 'ready', kms: 'unverified' });
    assert.deepEqual(await (await fetch(address + '/healthz')).json(), { status: 'live' });
    assert.equal((await fetch(address + '/internal/v1/actions')).status, 404);
    assert.equal((await fetch(address + '/')).status, 200);
    assert.equal((await fetch(address + '/webauthn.js')).status, 200);
    assert.ok(logs.includes('STARTED'));
    console.log('Standalone production-dependency smoke passed. No cloud credentials or Core configuration supplied.');
  } finally {
    child.kill('SIGTERM');
    assert.deepEqual(await exit, [0, null]);
  }
} finally {
  rmSync(temp, { recursive: true, force: true });
}

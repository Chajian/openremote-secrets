import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openJournal, openRunnerWorker } from './runner-worker.mjs';

function temporary(t) {
  const directory = mkdtempSync(join(tmpdir(), 'ors-p12-worker-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('P12 worker journal reserves a slot durably and rejects a competing request after reopen', t => {
  const journalPath = join(temporary(t), 'worker.sqlite');
  const one = openJournal(journalPath);
  const two = openJournal(journalPath);
  const key = randomUUID();
  try {
    assert.equal(one.reserve('target-a', key), true);
    assert.equal(two.reserve('target-b', randomUUID()), false);
    const initial = one.read();
    const manager = { id: 501, system_id: 'r_example' };
    assert.equal(two.move(initial, 'REGISTERED', manager), true);
    assert.equal(one.move(initial, 'REGISTERED', { ...manager, id: 502 }), false);
  } finally { one.close(); two.close(); }
  const reopened = openJournal(journalPath);
  try {
    assert.equal(reopened.read().manager_id, 501);
    assert.equal(reopened.reserve('target-a', key), false);
    assert.equal(reopened.reserve('target-a', randomUUID()), false);
  } finally { reopened.close(); }
  assert.equal(statSync(journalPath).mode & 0o077, 0);
});

test('P12 worker journal refuses symlinks and a non-private existing file', t => {
  const directory = temporary(t);
  const original = join(directory, 'preserve');
  const alias = join(directory, 'alias.sqlite');
  writeFileSync(original, 'preserve', { mode: 0o644 });
  symlinkSync(original, alias);
  assert.throws(() => openJournal(alias), { code: 'ELOOP' });
  chmodSync(original, 0o644);
  assert.throws(() => openJournal(original), /policy rejected/);
  assert.equal(readFileSync(original, 'utf8'), 'preserve');
});

const binary = process.env.ORS_QA_RUNNER_BINARY;
const actual = { skip: !binary, timeout: 25_000 };
const projectId = 2;
const runnerId = 83;
const managerId = 501;

async function fixture(t) {
  const directory = temporary(t);
  const workerDirectory = join(directory, 'worker');
  mkdirSync(workerDirectory, { mode: 0o700 });
  const certificate = join(directory, 'fixture.pem');
  const privateKey = join(directory, 'fixture.key');
  execFileSync(process.env.ORS_QA_OPENSSL || 'openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=P12 disposable',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-out', certificate, '-keyout', privateKey,
  ], { stdio: 'ignore', env: { ...process.env, LD_LIBRARY_PATH: process.env.ORS_QA_OPENSSL_LIB ?? '' } });
  chmodSync(certificate, 0o600);
  const ca = readFileSync(certificate);
  const token = 'glrt-p12-fixture-' + randomBytes(24).toString('base64url');
  const config = join(workerDirectory, 'config.toml');
  const journal = join(workerDirectory, 'worker.sqlite');
  const stats = { verify: 0, unregister: 0, unexpected: 0, processesScanned: 0, plaintext: 0 };
  const state = { manager: null, lostRegister: false, lostUnregister: false, deniedReads: false,
    denyAfterVerify: false, wrongProject: false };
  let error = false;
  const service = createServer({ cert: ca, key: readFileSync(privateKey) }, (req, res) => {
    void call(req, res).catch(() => { error = true; res.destroy(); });
  });
  function scanRunner() {
    for (const entry of readdirSync('/proc').filter(name => /^\d+$/.test(name))) {
      try {
        const cmd = readFileSync('/proc/' + entry + '/cmdline');
        if (cmd.subarray(0, cmd.indexOf(0)).toString() !== binary) continue;
        const env = readFileSync('/proc/' + entry + '/environ');
        stats.processesScanned++;
        stats.plaintext += Number(cmd.includes(token)) + Number(env.includes(token));
      } catch (failure) { if (!['ENOENT', 'EACCES'].includes(failure.code)) throw failure; }
    }
  }
  async function call(req, res) {
    const send = body => res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    if (req.method === 'GET') {
      if (state.deniedReads) return res.writeHead(503).end();
      if (req.url === '/api/v4/runners/83') return send({
        id: runnerId, runner_type: 'project_type', locked: true, run_untagged: false,
        access_level: 'ref_protected', projects: [{ id: state.wrongProject ? projectId + 1 : projectId }],
      });
      if (req.url === '/api/v4/runners/83/managers') return send(state.manager ? [state.manager] : []);
    }
    const content = [];
    let length = 0;
    for await (const chunk of req) {
      length += chunk.length;
      if (length > 8192) throw Error('Fixture input overflow');
      content.push(chunk);
    }
    const body = JSON.parse(Buffer.concat(content).toString('utf8'));
    if (body.token !== token || !/^[rs]_[A-Za-z0-9]+$/.test(body.system_id ?? '')) return res.writeHead(403).end();
    scanRunner();
    if (req.method === 'POST' && req.url === '/api/v4/runners/verify') {
      if (state.manager?.system_id && body.system_id !== state.manager.system_id) return res.writeHead(403).end();
      stats.verify++;
      state.manager = { id: managerId, system_id: body.system_id };
      if (state.denyAfterVerify && stats.verify === 2) state.deniedReads = true;
      if (state.lostRegister) return req.socket.destroy();
      return send({ id: runnerId, token });
    }
    if (req.method === 'DELETE' && req.url === '/api/v4/runners/managers' && state.manager?.system_id === body.system_id) {
      stats.unregister++;
      state.manager = null;
      if (state.lostUnregister) return req.socket.destroy();
      return res.writeHead(204).end();
    }
    stats.unexpected++;
    res.writeHead(404).end();
  }
  service.listen(0, '127.0.0.1');
  await once(service, 'listening');
  t.after(async () => {
    service.closeAllConnections();
    await new Promise(resolve => service.close(resolve));
    assert.equal(error, false);
    assert.equal(stats.plaintext, 0);
    assert.equal(stats.unexpected, 0);
  });
  const options = {
    directory: workerDirectory, binary, certificate, certificateSha: createHash('sha256').update(ca).digest('hex'),
    origin: 'https://127.0.0.1:' + service.address().port, projectId, runnerId,
  };
  return { options, config, journal, state, stats, token: () => Buffer.from(token),
    inConfig: () => readFileSync(config).includes(token), inJournal: () => readFileSync(journal).includes(token) };
}

async function using(qa, run) {
  const worker = await openRunnerWorker(qa.options);
  try { return await run(worker); } finally { worker.close(); }
}

test('P12 official CLI pins one project and manager, uses private config, then unregisters only that manager', actual, async t => {
  const qa = await fixture(t);
  const key = randomUUID();
  const mask = process.umask(0o022);
  try { await assert.rejects(openRunnerWorker(qa.options), /policy rejected/); }
  finally { process.umask(mask); }
  await assert.rejects(openRunnerWorker({ ...qa.options, origin: 'https://198.51.100.6:8443' }), /policy rejected/);
  await assert.rejects(openRunnerWorker({ ...qa.options, certificateSha: '0'.repeat(64) }), /policy rejected/);
  await using(qa, async worker => {
    qa.state.wrongProject = true;
    await assert.rejects(worker.register(key, qa.token()), /policy rejected/);
    assert.equal(qa.stats.verify, 0);
    qa.state.wrongProject = false;
    const token = qa.token();
    assert.equal(await worker.register(key, token), 'REGISTERED');
    assert.equal(token.every(value => value === 0), true);
    assert.equal(qa.inConfig(), true);
    assert.equal(statSync(qa.config).mode & 0o077, 0);
    assert.equal(qa.inJournal(), false);
    assert.equal(qa.stats.verify, 2);
  });
  await using(qa, async worker => {
    const recorded = qa.state.manager;
    qa.state.manager = { ...recorded, id: managerId + 1 };
    assert.equal(await worker.reconcile(key), 'UNKNOWN');
    await assert.rejects(worker.unregister(key), /policy rejected/);
    assert.equal(qa.stats.unregister, 0);
    qa.state.manager = recorded;
    assert.equal(await worker.register(key, qa.token()), 'REGISTERED_RECORDED');
    assert.equal(await worker.reconcile(key), 'REGISTERED');
    assert.equal(await worker.register(randomUUID(), qa.token()), 'TARGET_FROZEN');
    assert.equal(await worker.unregister(key), 'REMOVED');
    assert.equal(await worker.reconcile(key), 'REMOVED');
    assert.equal(qa.state.manager, null);
    assert.equal(qa.inConfig(), false);
    assert.equal(await worker.unregister(key), 'REMOVED_RECORDED');
    assert.equal(qa.stats.verify, 2);
    assert.equal(qa.stats.unregister, 1);
    assert.equal(qa.stats.processesScanned >= 3, true);
  });
});

test('P12 completed registration with missing readback reconciles without a second registration', actual, async t => {
  const qa = await fixture(t);
  const key = randomUUID();
  qa.state.denyAfterVerify = true;
  await using(qa, async worker => assert.equal(await worker.register(key, qa.token()), 'UNKNOWN'));
  assert.equal(qa.inConfig(), true);
  assert.equal(qa.stats.verify, 2);
  qa.state.deniedReads = false;
  await using(qa, async worker => {
    assert.equal(await worker.register(key, qa.token()), 'UNKNOWN');
    assert.equal(await worker.reconcile(key), 'REGISTERED');
    assert.equal(qa.stats.verify, 2);
    assert.equal(await worker.unregister(key), 'REMOVED');
  });
});

test('P12 lost register acknowledgement reserves the same slot after reopen without reissuing the CLI', actual, async t => {
  const qa = await fixture(t);
  const key = randomUUID();
  qa.state.lostRegister = true;
  await using(qa, async worker => assert.equal(await worker.register(key, qa.token()), 'UNKNOWN'));
  assert.equal(qa.state.manager?.id, managerId);
  const verify = qa.stats.verify;
  qa.state.lostRegister = false;
  await using(qa, async worker => {
    assert.equal(await worker.register(key, qa.token()), 'UNKNOWN');
    assert.equal(await worker.register(randomUUID(), qa.token()), 'TARGET_FROZEN');
    assert.equal(await worker.reconcile(key), 'UNKNOWN');
    assert.equal(await worker.unregister(key), 'UNKNOWN');
  });
  assert.equal(qa.stats.verify, verify);
  assert.equal(qa.stats.unregister, 0);
  assert.equal(qa.inJournal(), false);
});

test('P12 lost unregister acknowledgement remains unknown when the private configuration still has the identity', actual, async t => {
  const qa = await fixture(t);
  const key = randomUUID();
  await using(qa, async worker => {
    assert.equal(await worker.register(key, qa.token()), 'REGISTERED');
    qa.state.lostUnregister = true;
    assert.equal(await worker.unregister(key), 'UNKNOWN');
  });
  assert.equal(qa.state.manager, null);
  assert.equal(qa.stats.unregister, 1);
  assert.equal(qa.inConfig(), true);
  await using(qa, async worker => {
    assert.equal(await worker.reconcile(key), 'UNKNOWN');
    assert.equal(await worker.unregister(key), 'UNKNOWN');
    assert.equal(await worker.register(randomUUID(), qa.token()), 'TARGET_FROZEN');
  });
  assert.equal(qa.stats.unregister, 1);
  assert.equal(qa.inJournal(), false);
});

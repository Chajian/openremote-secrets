import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { fork } from 'node:child_process';
import { once } from 'node:events';
import { config, ephemeralDir, fixtureService, testProvider } from './fixture.mjs';
import { encryptionContext, guardProvider } from '../src/kms.mjs';
import { configFromEnv } from '../src/config.mjs';
import { backupDb, openDb, recoverRequests, servingLock } from '../src/db.mjs';
import { freezeOwner, issueBootstrap } from '../src/identity.mjs';

async function harness(t, options) {
  const { dir, remove } = ephemeralDir();
  const cfg = config(dir);
  const raw = testProvider(cfg.keyId);
  const service = await fixtureService(cfg, raw, { worker: false, ...options });
  t.after(async () => { await service.close(); remove(); });
  return { cfg, dir, raw, ...service };
}

function owner(service, now = Date.now()) {
  const ownerId = randomUUID();
  const factor = 'test-factor';
  const session = 'test-session';
  service.db.prepare('INSERT INTO owner(id, singleton) VALUES (?, 1)').run(ownerId);
  service.db.prepare('INSERT INTO authenticators(id, owner_id, public_key, counter, transports, created_at) VALUES (?, ?, ?, 0, ?, ?)')
    .run(factor, ownerId, Buffer.from([1]), '[]', now);
  service.db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?)')
    .run(session, ownerId, factor, 'csrf', now + 900_000, now + 900_000);
  return { id: session, owner_id: ownerId, authenticator_id: factor };
}

async function bind(service, session, value = 'synthetic.' + randomUUID()) {
  const { id } = await service.vault.persist(session, { alias: 'Synthetic credential', kind: 'synthetic', value });
  const target = service.queue.addTarget(session.owner_id, { alias: 'Local fixture', fixture: 'loopback', secretId: id });
  const input = { requestKey: randomUUID(), actionId: 'mock.disk.v1', targetRef: target.id, params: { volumeRef: 'root' } };
  return { id, input };
}

test('T03 KMS fails closed, rejects new concurrent work, then half-opens without retries', async () => {
  let now = 1;
  let calls = 0;
  let fail = true;
  let release;
  const raw = {
    keyId: 'fixture',
    async open() {
      calls++;
      if (fail) throw Error('redacted transport failure');
      await new Promise(resolve => { release = resolve; });
      return Buffer.from('test');
    },
  };
  const guarded = guardProvider(raw, () => now);
  for (let i = 0; i < 5; i++) await assert.rejects(guarded.open(Buffer.alloc(0), {}), { code: 'DEPENDENCY_UNAVAILABLE' });
  assert.equal(calls, 3);
  assert.equal(guarded.status(), 'degraded');
  now += 30_001;
  fail = false;
  const first = guarded.open(Buffer.alloc(0), {});
  await assert.rejects(guarded.open(Buffer.alloc(0), {}), { code: 'DEPENDENCY_UNAVAILABLE' });
  release();
  assert.equal((await first).toString(), 'test');
  assert.equal(calls, 4);
  assert.equal(guarded.status(), 'available');

  let held;
  const concurrent = guardProvider({
    keyId: 'fixture', open: async () => { await new Promise(resolve => { held = resolve; }); },
  });
  // Local overload must reject before consulting the provider.
  const waits = [];
  const releases = [];
  for (let i = 0; i < 4; i++) {
    waits.push(concurrent.open(Buffer.alloc(0), {}));
    releases.push(held);
  }
  await assert.rejects(concurrent.open(Buffer.alloc(0), {}), { code: 'DEPENDENCY_UNAVAILABLE' });
  for (const unblock of releases) unblock();
  await Promise.all(waits);
});

test('T05 wrong cookie/token, guessed or forwarded request and foreign owner expose no record', async t => {
  const service = await harness(t);
  const session = owner(service);
  const { input } = await bind(service, session);
  const request = service.queue.create(session.owner_id, input);
  const path = '/v1/requests/' + request.id;
  const anonymous = await service.app.inject({ url: path });
  assert.equal(anonymous.statusCode, 401);
  assert.equal(anonymous.body.includes(request.id), false);
  const withToken = await service.app.inject({ url: path, headers: { authorization: 'Bearer remote-control-only' } });
  assert.equal(withToken.statusCode, 403);
  assert.throws(() => service.queue.get(randomUUID(), request.id), { code: 'NOT_FOUND' });
  assert.throws(() => service.queue.get(session.owner_id, randomUUID()), { code: 'NOT_FOUND' });
});

test('T06 bad origin, missing CSRF, additional connection/client fields are rejected; rotation fails stale approval', async t => {
  const service = await harness(t);
  const entry = await service.app.inject({ url: '/v1/session' });
  const cookie = entry.headers['set-cookie'].split(';')[0];
  const csrf = entry.json().csrf;
  const inject = headers => service.app.inject({
    method: 'POST', url: '/v1/auth/begin', headers: { cookie, ...headers }, payload: {},
  });
  assert.equal((await inject({ origin: 'https://different.invalid', 'x-csrf-token': csrf })).statusCode, 403);
  assert.equal((await inject({ origin: service.cfg.origin })).statusCode, 403);
  const invalid = await service.app.inject({
    method: 'POST', url: '/v1/auth/begin',
    headers: { cookie, origin: service.cfg.origin, 'x-csrf-token': csrf },
    payload: { deviceId: 'relay', authRef: 'foreign' },
  });
  assert.equal(invalid.statusCode, 400);
  assert.equal(invalid.body.includes('foreign'), false);

  const session = owner(service);
  const { id, input } = await bind(service, session);
  const request = service.queue.create(session.owner_id, input);
  const bound = service.queue.pending(session.owner_id, request.id);
  await service.vault.persist(session, { expectedVersion: 1, value: 'synthetic.' + randomUUID() }, id);
  assert.throws(() => service.queue.approve(session, { id: session.authenticator_id }, bound), { code: 'STATE_CONFLICT' });
  assert.equal(service.queue.get(session.owner_id, request.id).reasonCode, 'CREDENTIAL_ROTATED');
});

test('T07 concurrency, idempotency conflict, distinct same-target key and a restart do not duplicate work', async t => {
  const service = await harness(t);
  const session = owner(service);
  const { input } = await bind(service, session);
  const request = service.queue.create(session.owner_id, input);
  assert.equal(service.queue.create(session.owner_id, input).id, request.id);
  assert.throws(() => service.queue.create(session.owner_id, { ...input, targetRef: randomUUID() }), { code: 'STATE_CONFLICT' });
  assert.throws(() => service.queue.create(session.owner_id, { ...input, requestKey: randomUUID() }), { code: 'STATE_CONFLICT' });
  const row = service.queue.pending(session.owner_id, request.id);
  service.queue.approve(session, { id: session.authenticator_id }, row);
  const barrier = new Int32Array(new SharedArrayBuffer(8));
  const workers = Array.from({ length: 4 }, () => new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./claim-worker.mjs', import.meta.url), {
      workerData: { config: service.cfg, barrier: barrier.buffer, count: 25 },
    });
    t.after(() => worker.terminate());
    worker.on('error', reject);
    worker.on('message', result => {
      if (result === 'ready' && Atomics.load(barrier, 0) === 4) {
        Atomics.store(barrier, 1, 1);
        Atomics.notify(barrier, 1);
      }
      if (result.claimed !== undefined) resolve(result.claimed);
    });
  }));
  assert.equal((await Promise.all(workers)).reduce((sum, count) => sum + count, 0), 1);
  recoverRequests(service.db, Date.now());
  assert.equal(service.queue.get(session.owner_id, request.id).state, 'UNKNOWN');
  assert.equal(service.queue.claim(), undefined);
  assert.throws(() => service.queue.create(session.owner_id, { ...input, requestKey: randomUUID() }), { code: 'STATE_CONFLICT' });
  assert.throws(() => servingLock(service.cfg.dbPath), /already in service/);
});

test('T08 ciphertext binding rejects wrong tenant, owner, version, env and tampering; stored marker stays absent', async t => {
  const service = await harness(t);
  const session = owner(service);
  const marker = 'synthetic.' + randomUUID();
  const { id, input } = await bind(service, session, marker);
  const request = service.queue.create(session.owner_id, input);
  const row = service.queue.pending(session.owner_id, request.id);
  service.queue.approve(session, { id: session.authenticator_id }, row);
  await service.queue.tick();
  assert.deepEqual(service.queue.get(session.owner_id, request.id).result,
    { capacityBytes: 1024, usedBytes: 256, availableBytes: 768 });
  const version = service.db.prepare('SELECT * FROM secret_versions WHERE secret_id=?').get(id);
  const associated = encryptionContext(service.cfg, session.owner_id, id, 1);
  for (const changed of [{ tenantId: randomUUID() }, { ownerId: randomUUID() }, { version: '2' }, { env: 'qa' }]) {
    await assert.rejects(service.raw.open(version.cipher, { ...associated, ...changed }));
  }
  const flipped = Buffer.from(version.cipher);
  flipped[flipped.length - 1] ^= 1;
  await assert.rejects(service.raw.open(flipped, associated));
  const backup = join(service.dir, 'backup.sqlite');
  await backupDb(service.db, backup);
  for (const path of [service.cfg.dbPath, service.cfg.dbPath + '-wal', service.cfg.dbPath + '-shm', backup]) {
    if (existsSync(path)) assert.equal(readFileSync(path).includes(marker), false, 'zero plaintext hits in database files');
  }
  assert.equal(JSON.stringify(service.vault.metadata(session.owner_id)).includes(marker), false);
  assert.equal(JSON.stringify(service.queue.list(session.owner_id)).includes(marker), false);
  assert.equal(JSON.stringify(service.db.prepare('SELECT * FROM audit').all()).includes(marker), false);
});

test('T14 online backup restore invalidates old sessions and queued approvals, with wrong environment refused', async t => {
  const service = await harness(t);
  const session = owner(service);
  const { input } = await bind(service, session);
  const pending = service.queue.create(session.owner_id, input);
  const snapshot = join(service.dir, 'restored.sqlite');
  const started = performance.now();
  await backupDb(service.db, snapshot);
  assert.throws(() => openDb({ ...service.cfg, dbPath: snapshot, environment: 'qa' }), /binding mismatch/);
  const restored = openDb({ ...service.cfg, dbPath: snapshot });
  try {
    recoverRequests(restored, Date.now(), true);
    assert.equal(restored.prepare('SELECT count(*) AS n FROM sessions').get().n, 0);
    const row = restored.prepare('SELECT state, reason FROM requests WHERE id=?').get(pending.id);
    assert.equal(row.state, 'EXPIRED');
    assert.equal(row.reason, 'RESTORED_AUTHORIZATION_LOST');
    assert.equal(restored.prepare('SELECT status FROM secrets').get().status, 'DISABLED');
    t.diagnostic('Online backup and isolated recovery completed in ' + Math.round(performance.now() - started) + ' ms; pending record retained');
  } finally {
    restored.close();
  }
});

test('T16 malformed and oversized action results are withheld and UNKNOWN is not automatically replayed', async t => {
  for (const response of [new Error('upstream marker'), { capacityBytes: 1, usedBytes: 2 }, { extra: 'x'.repeat(9000) }]) {
    let calls = 0;
    const service = await harness(t, { fixtures: new Map([['loopback', async () => {
      calls++;
      if (response instanceof Error) throw response;
      return response;
    }]]) });
    const session = owner(service);
    const { input } = await bind(service, session);
    const request = service.queue.create(session.owner_id, input);
    service.queue.approve(session, { id: session.authenticator_id }, service.queue.pending(session.owner_id, request.id));
    await service.queue.tick();
    await service.queue.tick();
    const view = service.queue.get(session.owner_id, request.id);
    assert.equal(view.state, 'UNKNOWN');
    assert.equal(view.result, null);
    assert.equal(JSON.stringify(view).includes('upstream marker'), false);
    assert.equal(calls, 1);
  }
});

test('Production configuration requires real AWS KMS key ARN and prohibits test provider and optional integrations', () => {
  const env = {
    PUBLIC_ORIGIN: 'https://secrets.example.invalid', SECRETS_ENV: 'qa', TENANT_ID: randomUUID(), DB_PATH: '/tmp/example.sqlite',
    AWS_REGION: 'us-west-2', KMS_KEY_ARN: 'arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab',
  };
  assert.equal(configFromEnv(env).keyId, env.KMS_KEY_ARN);
  for (const forbidden of [
    { KMS_PROVIDER: 'mock' }, { SECRETS_MODE: 'integrated' }, { AWS_ENDPOINT_URL_KMS: 'http://localhost' },
    { AWS_ACCESS_KEY_ID: 'example' }, { KMS_KEY_ARN: '' }, { PUBLIC_ORIGIN: 'http://localhost' },
  ]) assert.throws(() => configFromEnv({ ...env, ...forbidden }));
});

test('T22 bootstrap expiry and stale window, no automatic reopen; owner freeze disables all sessions', async t => {
  let now = Date.now();
  const service = await harness(t, { clock: () => now });
  const initial = await service.app.inject({ url: '/v1/session' });
  const csrf = initial.json().csrf;
  const makeSetup = code => service.app.inject({
    method: 'POST', url: '/v1/setup', payload: { code },
    headers: { cookie: initial.headers['set-cookie'].split(';')[0], 'x-csrf-token': csrf, origin: service.cfg.origin },
  });
  assert.equal((await makeSetup('ABCDEFGHIJKLMNOPQRSTUV')).statusCode, 403);
  const prior = issueBootstrap(service.db, now);
  const current = issueBootstrap(service.db, now);
  assert.equal((await makeSetup(prior)).statusCode, 403);
  assert.equal((await makeSetup(current)).statusCode, 200);
  now += 601_000;
  assert.equal((await makeSetup(current)).statusCode, 401);
  const session = owner(service, now);
  assert.throws(() => issueBootstrap(service.db, now), { code: 'STATE_CONFLICT' });
  freezeOwner(service.db, now);
  assert.equal(service.db.prepare('SELECT frozen FROM owner').get().frozen, 1);
  assert.equal(service.db.prepare('SELECT count(*) AS n FROM sessions WHERE owner_id=?').get(session.owner_id).n, 0);
  assert.throws(() => issueBootstrap(service.db, now), { code: 'STATE_CONFLICT' });
});

test('T07 actual worker SIGKILL after RUNNING persists UNKNOWN without redispatch', { timeout: 12_000 }, async t => {
  const { dir, remove } = ephemeralDir();
  t.after(remove);
  const cfg = config(dir);
  const raw = testProvider(cfg.keyId);
  const initial = await fixtureService(cfg, raw, { worker: false });
  const session = owner(initial);
  const { input } = await bind(initial, session);
  const request = initial.queue.create(session.owner_id, input);
  initial.queue.approve(session, { id: session.authenticator_id }, initial.queue.pending(session.owner_id, request.id));
  await initial.close();

  const child = fork(new URL('./process-worker.mjs', import.meta.url), { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
  t.after(() => child.kill('SIGKILL'));
  const exited = once(child, 'exit');
  child.send(cfg);
  const [signal] = await Promise.race([once(child, 'message'), exited]);
  assert.equal(signal, 'running');
  child.kill('SIGKILL');
  assert.deepEqual(await exited, [null, 'SIGKILL']);

  const restarted = await fixtureService(cfg, raw, { worker: false });
  try {
    const result = restarted.queue.get(session.owner_id, request.id);
    assert.equal(result.state, 'UNKNOWN');
    assert.equal(result.reasonCode, 'PROCESS_OUTCOME_UNKNOWN');
    await restarted.queue.tick();
    assert.equal(restarted.queue.get(session.owner_id, request.id).state, 'UNKNOWN');
  } finally {
    await restarted.close();
  }
});

test('T22 simultaneous setup completions from different sessions create exactly one owner', async t => {
  const service = await harness(t);
  const code = issueBootstrap(service.db, Date.now());
  const setup = async () => {
    const response = await service.app.inject({ url: '/v1/session' });
    const headers = { cookie: response.headers['set-cookie'].split(';')[0] };
    const session = service.identity.session({ headers });
    return { session, ...(await service.identity.setupBegin(session, code)) };
  };
  const [a, b] = await Promise.all([setup(), setup()]);
  // The browser test verifies actual WebAuthn signatures; this case isolates the competing database writes.
  service.identity.verifyRegistration = async () => {
    await new Promise(resolve => setImmediate(resolve));
    return { id: randomUUID(), publicKey: Buffer.from([1]), counter: 0 };
  };
  const response = { header() {} };
  const completed = await Promise.allSettled([a, b].map(input => service.identity.setupFinish(input.session, response, input)));
  assert.equal(completed.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM owner').get().n, 1);
  assert.equal(service.db.prepare('SELECT COUNT(*) AS n FROM bootstrap').get().n, 0);
  assert.throws(() => issueBootstrap(service.db, Date.now()), { code: 'STATE_CONFLICT' });
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { once, EventEmitter } from 'node:events';
import { createServer } from 'node:https';
import ssh2 from 'ssh2';
import { buildCatalog, diskAction, assignAction } from '../src/executors/catalog.mjs';
import { config, ephemeralDir, fixtureService, localCertificate, testProvider } from './fixture.mjs';

async function harness(t, catalog, folder = ephemeralDir()) {
  const cfg = config(folder.dir);
  const service = await fixtureService(cfg, testProvider(cfg.keyId), { worker: false, executors: catalog });
  t.after(async () => { await service.close(); folder.remove(); });
  const owner = randomUUID();
  const now = Date.now();
  service.db.prepare('INSERT INTO owner(id,singleton) VALUES (?,1)').run(owner);
  service.db.prepare('INSERT INTO authenticators(id,owner_id,public_key,counter,transports,created_at) VALUES (?,?,?,0,?,?)')
    .run('factor', owner, Buffer.from([1]), '[]', now);
  service.db.prepare('INSERT INTO sessions VALUES (?,?,?,?,?,?)').run('session', owner, 'factor', 'x', now + 900_000, now + 900_000);
  return { ...service, session: { id: 'session', owner_id: owner } };
}

async function target(service, kind, value, fixture) {
  const { session } = service;
  const secret = await service.vault.persist(session, { alias: 'Fixture credential', kind, value });
  return service.queue.addTarget(session.owner_id, { alias: 'Fixture', fixture, secretId: secret.id });
}

function approve(service, actionId, targetRef, params) {
  const { queue, session } = service;
  const record = queue.create(session.owner_id, { requestKey: randomUUID(), actionId, targetRef, params });
  queue.approve(session, { id: 'factor' }, queue.pending(session.owner_id, record.id));
  return record;
}

const publicKey = key => ssh2.utils.parseKey(key.public).getPublicSSH();
const hostPin = key => 'SHA256:' + createHash('sha256').update(publicKey(key)).digest('base64').slice(0, -1);

test('P05/S1 T09 actual executor dials only its pinned SSH target, emits fixed command and discards raw output', async t => {
  const host = ssh2.utils.generateKeyPairSync('ed25519');
  const client = ssh2.utils.generateKeyPairSync('ed25519');
  const accepted = publicKey(client);
  const commands = [];
  let mode = 'pass';
  let actionConnections = 0;
  const events = new EventEmitter();
  const server = new ssh2.Server({ hostKeys: [host.private] }, connection => {
    connection.on('error', () => {});
    connection.on('close', () => events.emit('closed'));
    connection.on('authentication', ctx => {
      if (ctx.method !== 'publickey' || ctx.username !== 'fixture' || !accepted.equals(ctx.key.data)) return ctx.reject();
      if (ctx.signature && !ssh2.utils.parseKey(ctx.key.data).verify(ctx.blob, ctx.signature, ctx.hashAlgo)) return ctx.reject();
      ctx.accept();
    });
    connection.on('ready', () => {
      actionConnections++;
      connection.on('session', open => open().on('exec', (accept, _, info) => {
        commands.push(info.command);
        const stream = accept();
        if (mode === 'hold') {
          events.emit('waiting');
          return;
        }
        const output = 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/fixture 1024 256 768 25% /\n';
        stream.write(mode === 'large' ? 'x'.repeat(9000) : output);
        stream.exit(0);
        stream.end();
      }));
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));

  const policy = { ref: 'ssh-fixture', actionId: diskAction, address: '127.0.0.1', port: server.address().port,
    username: 'fixture', hostFingerprint: hostPin(host) };
  const wrong = { ...policy, ref: 'wrong-host', hostFingerprint: hostPin(ssh2.utils.generateKeyPairSync('ed25519')) };
  const service = await harness(t, buildCatalog([policy, wrong], { enableSsh: true }));
  const good = await target(service, 'ssh_private_key', client.private, policy.ref);
  const unknown = await target(service, 'ssh_private_key', client.private, wrong.ref);
  assert.throws(() => approve(service, diskAction, good.id, { volumeRef: '/forbidden' }), { code: 'INVALID_INPUT' });

  const one = approve(service, diskAction, good.id, { volumeRef: 'root' });
  assert.equal(actionConnections, 0);
  await service.queue.tick();
  assert.deepEqual(service.queue.get(service.session.owner_id, one.id).result,
    { capacityBytes: 1048576, usedBytes: 262144, availableBytes: 786432 }, JSON.stringify([service.queue.get(service.session.owner_id, one.id).reasonCode, actionConnections, commands]));
  assert.equal(JSON.stringify(service.queue.get(service.session.owner_id, one.id)).includes('/dev/fixture'), false);
  const two = approve(service, diskAction, unknown.id, { volumeRef: 'root' });
  await service.queue.tick();
  assert.equal(service.queue.get(service.session.owner_id, two.id).state, 'FAILED');
  assert.equal(actionConnections, 1);
  mode = 'large';
  const big = approve(service, diskAction, good.id, { volumeRef: 'root' });
  await service.queue.tick();
  assert.equal(service.queue.get(service.session.owner_id, big.id).result, null);
  assert.equal(service.queue.get(service.session.owner_id, big.id).state, 'FAILED');
  mode = 'hold';
  const ongoing = approve(service, diskAction, good.id, { volumeRef: 'root' });
  const started = once(events, 'waiting');
  const task = service.queue.tick();
  await started;
  const closed = once(events, 'closed');
  service.queue.reject(service.session.owner_id, ongoing.id, 'cancel');
  await task;
  await closed;
  assert.equal(service.queue.get(service.session.owner_id, ongoing.id).state, 'CANCELLED');
  assert.deepEqual(commands, ['LC_ALL=C df -Pk /', 'LC_ALL=C df -Pk /', 'LC_ALL=C df -Pk /']);
});

test('P06/R1 T11 T16 actual TLS calls restrict project, assign once and reconcile a lost reply by reading', async t => {
  const folder = ephemeralDir();
  const tls = localCertificate(folder.dir);
  const runner = { id: 41, runner_type: 'project_type' };
  const upstream = { source: [runner], target: [], locked: true, loseReply: false, writes: 0, failGet: false, namespace: 3 };
  const server = createServer(tls, async (request, reply) => {
    if (request.headers['private-token'] !== 'synthetic-gitlab-access-value') return reply.writeHead(403).end();
    const path = new URL(request.url, 'https://fixture.invalid').pathname;
    const send = (status, data) => reply.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(data));
    if (upstream.failGet && request.method === 'GET') return send(429, { error: 'upstream-sensitive-body' });
    if (path === '/api/v4/projects/1' || path === '/api/v4/projects/2') {
      return send(200, { id: Number(path.at(-1)), namespace: { id: upstream.namespace }, visibility: 'private', archived: false });
    }
    if (path === '/api/v4/runners/41') {
      return send(200, { ...runner, locked: upstream.locked, access_level: 'ref_protected', run_untagged: false,
        tag_list: ['protected-job'], projects: [{ id: 1 }, ...(upstream.target.length ? [{ id: 2 }] : [])] });
    }
    if (path === '/api/v4/projects/1/runners') return send(200, upstream.source);
    if (path === '/api/v4/projects/2/runners') {
      if (request.method === 'GET') return send(200, upstream.target);
      if (request.method !== 'POST') return send(404, {});
      const input = [];
      for await (const chunk of request) input.push(chunk);
      assert.equal(request.headers['content-type'], 'application/x-www-form-urlencoded');
      assert.deepEqual([...new URLSearchParams(Buffer.concat(input).toString())], [['runner_id', '41']]);
      upstream.writes++;
      upstream.target = [runner];
      if (upstream.loseReply) return request.socket.destroy();
      return send(201, runner);
    }
    return send(404, {});
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const policy = { ref: 'gitlab-fixture', actionId: assignAction, origin: 'https://127.0.0.1:' + server.address().port,
    sourceProjectId: 1, projectId: 2, namespaceId: 3, runnerId: 41, tags: ['protected-job'] };
  const service = await harness(t, buildCatalog([policy, { ...policy, ref: 'same-relation' }], { enableAssign: true, ca: tls.cert }), folder);
  const bound = await target(service, 'gitlab_api_token', 'synthetic-gitlab-access-value', policy.ref);
  const equivalent = await target(service, 'gitlab_api_token', 'synthetic-gitlab-access-value', 'same-relation');
  const view = req => service.queue.get(service.session.owner_id, req.id);
  const locked = approve(service, assignAction, bound.id, {});
  await service.queue.tick();
  assert.equal(view(locked).reasonCode, 'GITLAB_POLICY_REJECTED');
  assert.equal(upstream.writes, 0);
  upstream.locked = false;
  upstream.failGet = true;
  const limited = approve(service, assignAction, bound.id, {});
  await service.queue.tick();
  assert.equal(view(limited).reasonCode, 'GITLAB_QUERY_FAILED');
  assert.equal(JSON.stringify(view(limited)).includes('upstream-sensitive-body'), false);
  upstream.failGet = false;
  upstream.namespace = 4;
  const untrusted = approve(service, assignAction, bound.id, {});
  await service.queue.tick();
  assert.equal(view(untrusted).reasonCode, 'GITLAB_POLICY_REJECTED');
  assert.equal(upstream.writes, 0);
  upstream.namespace = 3;
  upstream.loseReply = true;
  const lost = approve(service, assignAction, bound.id, {});
  await service.queue.tick();
  assert.equal(view(lost).state, 'UNKNOWN');
  assert.equal(upstream.writes, 1);
  assert.throws(() => approve(service, assignAction, bound.id, {}), { code: 'STATE_CONFLICT' });
  assert.throws(() => approve(service, assignAction, equivalent.id, {}), { code: 'STATE_CONFLICT' });
  await service.queue.tick();
  assert.equal(upstream.writes, 1);
  const reconciled = await service.queue.reconcile(service.session, service.queue.row(service.session.owner_id, lost.id));
  assert.equal(reconciled.result.relation, 'CONFIRMED_PRESENT');
  assert.equal(upstream.writes, 1);
  const again = approve(service, assignAction, bound.id, {});
  await service.queue.tick();
  assert.equal(view(again).result.relation, 'ALREADY_PRESENT');
  assert.deepEqual(upstream.source, [runner]);
  assert.equal(upstream.writes, 1);
});

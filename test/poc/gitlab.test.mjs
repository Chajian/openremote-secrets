import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';

async function gitlabFixture(t) {
  const upstream = { source: new Set([41]), target: new Set(), creations: new Map() };
  const server = createServer((request, reply) => {
    const url = new URL(request.url, 'http://fixture.invalid');
    if (request.headers['private-token'] !== 'synthetic-fixture-api-token') {
      reply.writeHead(403).end();
      return;
    }
    if (request.method === 'GET' && url.pathname === '/projects/1/runners') {
      reply.end(JSON.stringify([...upstream.source]));
    } else if (request.method === 'GET' && url.pathname === '/projects/2/runners') {
      reply.end(JSON.stringify([...upstream.target]));
    } else if (request.method === 'POST' && url.pathname === '/projects/2/runners/41') {
      upstream.target.add(41);
      reply.writeHead(201).end();
    } else if (request.method === 'DELETE' && url.pathname === '/projects/2/runners/41') {
      upstream.target.delete(41);
      reply.writeHead(204).end();
    } else if (request.method === 'POST' && url.pathname === '/user/runners') {
      const id = 100 + upstream.creations.size;
      const stage = request.headers['fixture-stage'];
      upstream.creations.set(id, { stage });
      // The simulated upstream has accepted the write, but its response is lost.
      request.socket.destroy();
    } else {
      reply.writeHead(404).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return {
    upstream,
    call(path, method = 'GET', extras = {}) {
      return fetch('http://127.0.0.1:' + server.address().port + path, {
        method, headers: { 'Private-Token': 'synthetic-fixture-api-token', ...extras },
        signal: AbortSignal.timeout(2000),
      });
    },
  };
}

test('P01 B1 synthetic project assignment verifies relationship and removes only its own addition', async t => {
  const { call } = await gitlabFixture(t);
  assert.deepEqual(await (await call('/projects/1/runners')).json(), [41]);
  assert.deepEqual(await (await call('/projects/2/runners')).json(), []);
  assert.equal((await call('/projects/2/runners/41', 'POST')).status, 201);
  assert.equal((await call('/projects/2/runners/41', 'POST')).status, 201);
  assert.deepEqual(await (await call('/projects/2/runners')).json(), [41]);
  assert.deepEqual(await (await call('/projects/1/runners')).json(), [41]);
  assert.equal((await call('/projects/2/runners/41', 'DELETE')).status, 204);
  assert.deepEqual(await (await call('/projects/2/runners')).json(), []);
  assert.deepEqual(await (await call('/projects/1/runners')).json(), [41]);
  assert.equal((await call('/projects/2/runners/41', 'POST', { 'Private-Token': 'wrong-fixture-token' })).status, 403);
});

test('P01 B3 local response loss freezes operations after create, deliver, and load', async t => {
  const { call, upstream } = await gitlabFixture(t);
  // This is a fixture-only state model, not a GitLab or macOS registration implementation.
  const ledger = new Map();
  async function submit(target, key, stage) {
    const prior = ledger.get(target);
    if (prior) return prior.key === key ? prior.state : 'TARGET_FROZEN';
    const entry = { key, state: 'RUNNING' };
    ledger.set(target, entry);
    try {
      await call('/user/runners', 'POST', { 'Fixture-Stage': stage });
    } catch {
      entry.state = 'UNKNOWN';
    }
    return entry.state;
  }
  for (const stage of ['CREATED', 'DELIVERED', 'REGISTERED']) {
    const key = randomUUID();
    const baseline = upstream.creations.size;
    assert.equal(await submit(stage, key, stage), 'UNKNOWN');
    assert.equal(await submit(stage, key, stage), 'UNKNOWN');
    assert.equal(await submit(stage, randomUUID(), stage), 'TARGET_FROZEN');
    assert.equal(upstream.creations.size, baseline + 1);
  }
  assert.deepEqual([...upstream.creations.values()].map(value => value.stage), ['CREATED', 'DELIVERED', 'REGISTERED']);
});

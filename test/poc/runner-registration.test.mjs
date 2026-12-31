import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, readFileSync } from 'node:fs';
import { createServer, request } from 'node:https';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ephemeralDir, localCertificate } from '../fixture.mjs';

const projectId = 2;
const worker = 'qa-dedicated-runner';
const systemId = 's_qa_dedicated_runner';
const managerId = 501;

// The registered worker below is an in-memory model. It is deliberately unreachable
// through either project's app and cannot read or change any real runner configuration.
async function registrationFixture(t, directory, lostAt, { isolated = true } = {}) {
  const tls = localCertificate(directory);
  const token = 'synthetic-' + randomBytes(24).toString('hex');
  const existing = { id: 41, description: 'existing', runner_type: 'project_type', projects: [{ id: projectId }] };
  const runners = [existing];
  const managers = [];
  const counts = { create: 0, deliver: 0, activate: 0 };
  let dedicatedConfig;
  let loaded;
  const server = createServer(tls, async (input, reply) => {
    const url = new URL(input.url, 'https://fixture.invalid');
    const send = value => reply.setHeader('content-type', 'application/json').end(JSON.stringify(value));
    if (input.method === 'POST' && url.pathname === '/api/v4/user/runners') {
      const chunks = [];
      for await (const chunk of input) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks));
      if (body.project_id !== projectId || body.runner_type !== 'project_type') {
        return reply.writeHead(400).end();
      }
      const runner = { id: 100 + counts.create++, description: body.description,
        runner_type: 'project_type', projects: [{ id: projectId }] };
      runners.push(runner);
      if (lostAt === 'CREATING') return input.socket.destroy();
      reply.statusCode = 201;
      return send({ id: runner.id, token });
    }
    if (input.method === 'GET' && url.pathname === '/api/v4/projects/2/runners') {
      return send(runners.filter(runner => runner.projects.some(project => project.id === projectId))
        .map(({ id, description, runner_type }) => ({ id, description, runner_type })));
    }
    if (input.method === 'GET' && url.pathname === '/api/v4/runners/100') return send(runners[1]);
    if (input.method === 'GET' && url.pathname === '/api/v4/runners/100/managers') return send(managers);
    reply.writeHead(404).end();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));

  return {
    runners, managers, counts,
    preflight: () => isolated,
    call(path, payload) {
      return new Promise((resolve, reject) => {
        const req = request({ hostname: '127.0.0.1', port: server.address().port, ca: tls.cert,
          path: '/api/v4/' + path, method: payload ? 'POST' : 'GET', signal: AbortSignal.timeout(2_000),
        }, reply => {
          const chunks = [];
          reply.on('data', chunk => chunks.push(chunk));
          reply.on('aborted', () => reject(Error('Fixture response lost')));
          reply.on('error', reject);
          reply.on('end', () => {
            if (reply.statusCode !== (payload ? 201 : 200)) return reject(Error('Fixture response denied'));
            try { resolve(JSON.parse(Buffer.concat(chunks))); } catch { reject(Error('Fixture response invalid')); }
          });
        });
        req.on('error', reject);
        req.end(payload && JSON.stringify(payload));
      });
    },
    deliver(destination, runnerId, material) {
      if (destination !== worker || dedicatedConfig || runners[1]?.id !== runnerId || material !== token) {
        throw Error('Fixture delivery denied');
      }
      counts.deliver++;
      dedicatedConfig = { runnerId, material };
      return lostAt !== 'DELIVERING';
    },
    activate(destination) {
      if (destination !== worker || !dedicatedConfig || loaded) throw Error('Fixture activation denied');
      counts.activate++;
      loaded = { id: managerId, system_id: systemId, runnerId: dedicatedConfig.runnerId };
      managers.push({ id: managerId, system_id: systemId, status: 'online' });
      return lostAt !== 'ACTIVATING';
    },
    attemptFixtureDelivery(destination, runnerId) { return this.deliver(destination, runnerId, token); },
    observedManager() { return loaded; },
    containsCredential(path) { return readFileSync(path).includes(token); },
  };
}

function ledger(path) {
  const db = new DatabaseSync(path);
  chmodSync(path, 0o600);
  db.exec(`CREATE TABLE IF NOT EXISTS registration (
    worker TEXT PRIMARY KEY, request_key TEXT NOT NULL, correlation TEXT NOT NULL,
    stage TEXT NOT NULL, runner_id INTEGER
  ) STRICT`);
  return db;
}

async function attempt(db, qa, key) {
  if (!qa.preflight()) return 'PREFLIGHT_DENIED';
  const correlation = randomUUID();
  const reserved = db.prepare(
    "INSERT INTO registration VALUES (?, ?, ?, 'CREATING', NULL) ON CONFLICT(worker) DO NOTHING",
  ).run(worker, key, correlation);
  if (reserved.changes !== 1) {
    return db.prepare('SELECT request_key FROM registration WHERE worker=?').get(worker).request_key === key ?
      'UNKNOWN' : 'TARGET_FROZEN';
  }
  let creation;
  try {
    creation = await qa.call('user/runners', { runner_type: 'project_type', project_id: projectId, description: correlation });
  } catch {
    return 'UNKNOWN';
  }
  db.prepare("UPDATE registration SET stage='DELIVERING', runner_id=? WHERE worker=?").run(creation.id, worker);
  if (!qa.deliver(worker, creation.id, creation.token)) return 'UNKNOWN';
  db.prepare("UPDATE registration SET stage='ACTIVATING' WHERE worker=?").run(worker);
  return qa.activate(worker) ? 'AWAITING_VERIFICATION' : 'UNKNOWN';
}

async function observe(db, qa) {
  const entry = db.prepare('SELECT * FROM registration WHERE worker=?').get(worker);
  const listed = await qa.call('projects/' + projectId + '/runners');
  const candidates = listed.filter(runner => runner.description === entry.correlation && runner.runner_type === 'project_type');
  if (candidates.length !== 1) return 'UNKNOWN';
  const [runner] = candidates;
  if (!Number.isSafeInteger(runner.id) || entry.runner_id !== null && runner.id !== entry.runner_id) return 'UNKNOWN';
  const details = await qa.call('runners/' + runner.id);
  if (details.id !== runner.id || details.description !== entry.correlation || details.runner_type !== 'project_type' ||
      details.projects?.length !== 1 || details.projects[0]?.id !== projectId) return 'UNKNOWN';
  if (entry.stage === 'CREATING') return 'CREDENTIAL_RECOVERY_REQUIRED';
  if (entry.stage !== 'ACTIVATING') return 'UNKNOWN';
  const local = qa.observedManager();
  if (local?.runnerId !== runner.id || local.system_id !== systemId) return 'UNKNOWN';
  const results = await qa.call('runners/' + runner.id + '/managers');
  if (results.length !== 1) return 'UNKNOWN';
  const [upstream] = results;
  return upstream.id === local.id && upstream.system_id === systemId && upstream.status === 'online' ?
    'REGISTRATION_OBSERVED' : 'UNKNOWN';
}

for (const phase of ['CREATING', 'DELIVERING', 'ACTIVATING']) {
  test('R2 QA freezes ' + phase + ' after response loss and uses read-only evidence after reopening SQLite', async t => {
    const directory = ephemeralDir();
    const path = join(directory.dir, 'registration.sqlite');
    const qa = await registrationFixture(t, directory.dir, phase);
    const key = randomUUID();
    let db = ledger(path);
    t.after(() => { db.close(); directory.remove(); });
    const existing = structuredClone(qa.runners[0]);
    const expectedWrites = {
      create: 1, deliver: Number(phase !== 'CREATING'), activate: Number(phase === 'ACTIVATING'),
    };

    assert.equal(await attempt(db, qa, key), 'UNKNOWN');
    db.close();
    db = ledger(path);
    assert.equal(db.prepare('SELECT stage FROM registration WHERE worker=?').get(worker).stage, phase);
    assert.deepEqual(await Promise.all([attempt(db, qa, key), attempt(db, qa, randomUUID())]),
      ['UNKNOWN', 'TARGET_FROZEN']);

    if (phase === 'CREATING') {
      assert.equal(await observe(db, qa), 'CREDENTIAL_RECOVERY_REQUIRED');
      assert.throws(() => qa.attemptFixtureDelivery(worker, existing.id), /denied/);
      qa.runners.push({ ...qa.runners[1], id: 101 });
      assert.equal(await observe(db, qa), 'UNKNOWN');
      qa.runners.pop();
    } else if (phase === 'DELIVERING') {
      assert.equal(await observe(db, qa), 'UNKNOWN');
      assert.throws(() => qa.attemptFixtureDelivery('other-worker', qa.runners[1].id), /denied/);
    } else {
      assert.throws(() => qa.attemptFixtureDelivery(worker, existing.id), /denied/);
      assert.throws(() => qa.attemptFixtureDelivery(worker, qa.runners[1].id), /denied/);
      const [manager] = qa.managers;
      for (const [field, invalid] of [['id', 999], ['system_id', 's_other'], ['status', 'offline']]) {
        qa.managers[0] = { ...manager, [field]: invalid };
        assert.equal(await observe(db, qa), 'UNKNOWN');
      }
      qa.managers[0] = manager;
      qa.runners[1].projects = [{ id: projectId }, { id: 3 }];
      assert.equal(await observe(db, qa), 'UNKNOWN');
      qa.runners[1].projects = [{ id: 3 }];
      assert.equal(await observe(db, qa), 'UNKNOWN');
      qa.runners[1].projects = [{ id: projectId }];
      assert.equal(await observe(db, qa), 'REGISTRATION_OBSERVED');
    }
    assert.deepEqual(qa.counts, expectedWrites);
    assert.deepEqual(qa.runners[0], existing);
    assert.equal(qa.containsCredential(path), false);
  });
}

test('R2 QA rejects a missing isolation preflight without reserving or creating a runner', async t => {
  const directory = ephemeralDir();
  const path = join(directory.dir, 'registration.sqlite');
  const qa = await registrationFixture(t, directory.dir, 'CREATING', { isolated: false });
  const db = ledger(path);
  t.after(() => { db.close(); directory.remove(); });
  assert.equal(await attempt(db, qa, randomUUID()), 'PREFLIGHT_DENIED');
  assert.equal(db.prepare('SELECT count(*) AS total FROM registration').get().total, 0);
  assert.deepEqual(qa.counts, { create: 0, deliver: 0, activate: 0 });
  assert.equal(qa.runners.length, 1);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import ssh2 from 'ssh2';
const { Server, Client, utils } = ssh2;

const { generateKeyPairSync, parseKey } = utils;
const b64 = bytes => createHash('sha256').update(bytes).digest('base64');
const volumeTemplate = 'df -Pk /';

async function sshFixture(t, verifyClient, commandHandler, { singleSession = false } = {}) {
  const hostKey = generateKeyPairSync('ed25519');
  const server = new Server({ hostKeys: [hostKey.private], ident: 'ors-local-fixture' }, connection => {
    connection.on('error', () => {});
    connection.on('authentication', ctx => {
      if (ctx.method !== 'publickey') return ctx.reject(['publickey']);
      if (ctx.signature && parseKey(ctx.key.data).verify(ctx.blob, ctx.signature, ctx.hashAlgo) !== true) {
        return ctx.reject(['publickey']);
      }
      if (!verifyClient(ctx, connection)) return ctx.reject(['publickey']);
      ctx.accept();
    });
    connection.on('ready', () => {
      let opened = false;
      connection.on('session', (accept, reject) => {
        if (singleSession && opened) return reject();
        opened = true;
        const session = accept();
        session.on('pty', (_, reject) => reject());
        session.on('shell', (_, reject) => reject());
        session.on('exec', (acceptExec, rejectExec, info) => commandHandler(acceptExec, rejectExec, info));
      });
    });
    connection.on('tcpip', (_, reject) => reject());
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return { port: server.address().port, fingerprint: b64(parseKey(hostKey.public).getPublicSSH()) };
}

async function command(host, privateKey, template, fingerprint = host.fingerprint, username = 'fixture') {
  const connection = new Client();
  const result = await new Promise((resolve, reject) => {
    connection.once('error', reject);
    connection.once('ready', () => {
      connection.exec(template, (error, stream) => {
        if (error) {
          reject(error);
          return;
        }
        let text = '';
        stream.on('data', bytes => {
          text += bytes.toString();
          if (text.length > 1024) {
            reject(Error('Output limit'));
            connection.end();
          }
        });
        stream.once('close', () => resolve(text));
      });
    });
    connection.connect({
      host: '127.0.0.1', port: host.port, username, privateKey,
      readyTimeout: 1000, hostVerifier: presented => b64(presented) === fingerprint,
    });
  }).finally(() => connection.end());
  return result;
}

test('P01 A1 synthetic loopback SSH pins host, verifies client and runs only fixed disk template', async t => {
  const clientKey = generateKeyPairSync('ed25519');
  const allowed = parseKey(clientKey.public).getPublicSSH();
  let authorized = 0;
  const host = await sshFixture(t, ctx => ctx.username === 'fixture' && ctx.key.data.equals(allowed), (accept, reject, info) => {
    if (info.command !== volumeTemplate) return reject();
    authorized++;
    const output = accept();
    output.end('/dev/mock 1024 256 768 25% /\n');
    output.exit(0);
  });
  const result = await command(host, clientKey.private, volumeTemplate);
  const fields = /^\/dev\/mock (\d+) (\d+) (\d+) (\d+)% \/\n$/.exec(result);
  assert.ok(fields);
  assert.deepEqual(fields.slice(1).map(Number), [1024, 256, 768, 25]);
  await assert.rejects(command(host, clientKey.private, volumeTemplate, 'wrong-host-pin'));
  await assert.rejects(command(host, clientKey.private, 'free-form fixture request'));
  const wrongClient = generateKeyPairSync('ed25519');
  await assert.rejects(command(host, wrongClient.private, volumeTemplate));
  assert.equal(authorized, 1);
});

// All authority, including the current Core connection and the approved key, is supplied
// by this local fixture. The old Agent offers no such trusted S2 worker receipt.
function proofPayload(binding, challenge, fingerprint) {
  return Buffer.from(JSON.stringify([
    'openremote-s2-qa-v1', binding.core, binding.device, binding.generation,
    binding.operation, binding.approval, binding.target, binding.targetPort,
    binding.targetFingerprint, binding.relayFingerprint, challenge.nonce, challenge.expiresAt, fingerprint,
  ]));
}

function simulateGrant(binding, expectedKey, connection, currentConnection, ttl = 5_000) {
  const challenge = { nonce: randomBytes(32).toString('base64url'), expiresAt: Date.now() + ttl };
  const available = () => currentConnection() === connection && !connection.signal.aborted &&
    Date.now() < challenge.expiresAt;
  const keyFingerprint = b64(expectedKey);
  let state = 'PENDING';
  return {
    challenge,
    prove(key, device, generation, signature) {
      if (state !== 'PENDING' || !available() || device !== binding.device ||
          generation !== binding.generation || !key.equals(expectedKey) ||
          parseKey(key).verify(proofPayload(binding, challenge, keyFingerprint), signature) !== true) return false;
      state = 'PROVEN';
      return true;
    },
    authenticate(ctx, socket) {
      if (state !== 'PROVEN' || !available() || ctx.username !== binding.operation ||
          !ctx.key.data.equals(expectedKey)) return false;
      // SSH's unsigned public-key query must never consume the grant. Only the fixture's
      // independently verified, signed SSH session authentication can consume it.
      if (ctx.signature) {
        state = 'SPENT';
        const terminate = () => socket.end();
        const timeout = setTimeout(terminate, challenge.expiresAt - Date.now());
        connection.signal.addEventListener('abort', terminate, { once: true });
        socket.once('close', () => {
          clearTimeout(timeout);
          connection.signal.removeEventListener('abort', terminate);
        });
      }
      return true;
    },
  };
}

async function s2Fixture(t) {
  const keys = generateKeyPairSync('ed25519');
  const publicKey = parseKey(keys.public).getPublicSSH();
  const privateKey = parseKey(keys.private);
  const connection = new AbortController();
  let current = connection;
  let grant;
  const host = await sshFixture(t, (ctx, socket) => grant?.authenticate(ctx, socket),
    (accept, reject, info) => {
      if (info.command !== 'probe') return reject();
      accept().end('bound\n');
    }, { singleSession: true });
  const binding = {
    core: 'qa-core', device: 'qa-device', generation: 1, operation: randomUUID(),
    approval: randomBytes(32).toString('base64url'), target: 'approved.invalid', targetPort: 22,
    targetFingerprint: b64(randomBytes(32)), relayFingerprint: host.fingerprint,
  };
  return {
    host, binding, publicKey, keys, connection,
    replaceConnection() {
      current = new AbortController();
      connection.abort();
    },
    createGrant(ttl) {
      grant = simulateGrant(binding, publicKey, connection, () => current, ttl);
      return grant;
    },
    sign(challenge, changes = {}) {
      return privateKey.sign(proofPayload({ ...binding, ...changes }, challenge, b64(publicKey)));
    },
  };
}

test('S2 QA rejects mismatched approval and fresh-connection proof, and consumes signed SSH once', async t => {
  const qa = await s2Fixture(t);
  const { host, binding, publicKey, keys } = qa;
  const expired = qa.createGrant(0);
  assert.equal(expired.prove(publicKey, binding.device, binding.generation, qa.sign(expired.challenge)), false);
  const grant = qa.createGrant();
  const useGrant = (privateKey = keys.private, pin = host.fingerprint, operation = binding.operation) =>
    command(host, privateKey, 'probe', pin, operation);
  const prove = (signature, key = publicKey, device = binding.device, generation = binding.generation) =>
    grant.prove(key, device, generation, signature);

  await assert.rejects(useGrant());
  for (const field of Object.keys(binding)) {
    assert.equal(prove(qa.sign(grant.challenge, { [field]: 'changed' })), false, field);
  }
  const signature = qa.sign(grant.challenge);
  const replacement = generateKeyPairSync('ed25519');
  assert.equal(prove(signature, parseKey(replacement.public).getPublicSSH()), false);
  assert.equal(prove(signature, publicKey, 'wrong-device'), false);
  assert.equal(prove(signature, publicKey, binding.generation + 1), false);
  assert.equal(prove(parseKey(replacement.private).sign(proofPayload(binding, grant.challenge, b64(publicKey)))), false);
  assert.equal(prove(qa.sign({ ...grant.challenge, nonce: 'other-challenge' })), false);
  assert.equal(prove(signature), true);
  assert.equal(prove(signature), false);

  await assert.rejects(useGrant(replacement.private));
  await assert.rejects(useGrant(keys.private, 'wrong-relay-pin'));
  await assert.rejects(useGrant(keys.private, host.fingerprint, 'other-operation'));
  const attempts = await Promise.allSettled([useGrant(), useGrant()]);
  assert.deepEqual(attempts.filter(result => result.status === 'fulfilled').map(result => result.value), ['bound\n']);
  await assert.rejects(useGrant());
});

test('S2 QA rejects a proven grant after the original Core connection is replaced', async t => {
  const qa = await s2Fixture(t);
  const grant = qa.createGrant();
  assert.equal(grant.prove(qa.publicKey, qa.binding.device, qa.binding.generation, qa.sign(grant.challenge)), true);
  qa.replaceConnection();
  await assert.rejects(command(qa.host, qa.keys.private, 'probe', qa.host.fingerprint, qa.binding.operation));
});

for (const end of ['disconnect', 'deadline']) {
  test('S2 QA denies SSH forwarding and closes an authenticated session on ' + end, async t => {
    const qa = await s2Fixture(t);
    const grant = qa.createGrant(end === 'deadline' ? 1_000 : 5_000);
    assert.equal(grant.prove(qa.publicKey, qa.binding.device, qa.binding.generation, qa.sign(grant.challenge)), true);
    const transport = new Client();
    transport.on('error', () => {});
    t.after(() => transport.end());
    const ready = once(transport, 'ready');
    const closed = once(transport, 'close');
    transport.connect({
      host: '127.0.0.1', port: qa.host.port, username: qa.binding.operation, privateKey: qa.keys.private,
      readyTimeout: 1_000, hostVerifier: key => b64(key) === qa.host.fingerprint,
    });
    await ready;
    await assert.rejects(new Promise((resolve, reject) =>
      transport.forwardOut('127.0.0.1', 1000, '127.0.0.1', 22, error => error ? reject(error) : resolve())));
    await assert.rejects(new Promise((resolve, reject) =>
      transport.forwardIn('127.0.0.1', 0, error => error ? reject(error) : resolve())));
    if (end === 'disconnect') qa.connection.abort();
    await closed;
    await assert.rejects(command(qa.host, qa.keys.private, 'probe', qa.host.fingerprint, qa.binding.operation));
  });
}

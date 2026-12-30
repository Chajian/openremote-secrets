import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, randomUUID } from 'node:crypto';
import ssh2 from 'ssh2';
const { Server, Client, utils } = ssh2;

const { generateKeyPairSync, parseKey } = utils;
const b64 = bytes => createHash('sha256').update(bytes).digest('base64');
const volumeTemplate = 'df -Pk /';

async function sshFixture(t, verifyClient, commandHandler) {
  const hostKey = generateKeyPairSync('ed25519');
  const server = new Server({ hostKeys: [hostKey.private], ident: 'ors-local-fixture' }, connection => {
    connection.on('error', () => {});
    connection.on('authentication', ctx => {
      if (ctx.method !== 'publickey' || !verifyClient(ctx)) return ctx.reject(['publickey']);
      if (!ctx.signature) return ctx.accept();
      if (!parseKey(ctx.key.data).verify(ctx.blob, ctx.signature, ctx.hashAlgo)) return ctx.reject(['publickey']);
      ctx.accept();
    });
    connection.on('ready', () => {
      connection.on('session', accept => {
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

test('P01 A2 SSH-02 synthetic binding rejects a changed key or connection generation and replay', async t => {
  const approvedKey = generateKeyPairSync('ed25519');
  const replacement = generateKeyPairSync('ed25519');
  const approvedPub = parseKey(approvedKey.public).getPublicSSH();
  const task = randomUUID();
  let generation = 1;
  let record;
  let hits = 0;
  const host = await sshFixture(t, ctx => (
    ctx.username === task && record?.approved && !record.used && record.generation === generation &&
    record.publicKey.equals(ctx.key.data)
  ), (accept, reject, info) => {
    if (!record?.approved || record.used || record.generation !== generation || info.command !== 'probe') return reject();
    record.used = true;
    hits++;
    accept().end('bound\n');
  });
  await assert.rejects(command(host, approvedKey.private, 'probe', host.fingerprint, task));
  const prepared = { publicKey: approvedPub, generation, approved: false, used: false };
  assert.notEqual(b64(prepared.publicKey), b64(parseKey(replacement.public).getPublicSSH()));
  record = { ...prepared, approved: true };
  await assert.rejects(command(host, replacement.private, 'probe', host.fingerprint, task));
  generation++;
  await assert.rejects(command(host, approvedKey.private, 'probe', host.fingerprint, task));
  record = { publicKey: approvedPub, generation, approved: true, used: false };
  const attempts = await Promise.allSettled([
    command(host, approvedKey.private, 'probe', host.fingerprint, task),
    command(host, approvedKey.private, 'probe', host.fingerprint, task),
  ]);
  assert.equal(attempts.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(hits, 1);
  await assert.rejects(command(host, approvedKey.private, 'probe', host.fingerprint, task));
});

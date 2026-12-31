import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { setTimeout } from 'node:timers/promises';
import { config, fixtureService, localCertificate, testProvider } from './fixture.mjs';
import { openDb } from '../src/db.mjs';
import { CoreIntegration } from '../src/core-integration.mjs';
import { sha } from '../src/common.mjs';

const coreRoot = process.env.ODR_CORE_CHECKOUT;
if (!coreRoot) throw Error('Set ODR_CORE_CHECKOUT to the verified Core feature checkout');
const load = path => import(pathToFileURL(join(coreRoot, 'apps/server/src', path)).href);
const [{ buildApp }, { createDatabase }, { OwnerRepository }, { SessionRepository }, { OAuthClientRepository }] =
  await Promise.all(['app.ts', 'db/database.ts', 'auth/owner-repository.ts', 'auth/session-repository.ts', 'oauth/client-repository.ts'].map(load));

async function port() {
  const socket = createServer();
  await new Promise(resolve => socket.listen(0, '127.0.0.1', resolve));
  const choice = socket.address().port;
  await new Promise(resolve => socket.close(resolve));
  return choice;
}

function unpack(payload) {
  const event = payload.split(/\r?\n/).find(line => line.startsWith('data: '));
  return JSON.parse(event ? event.slice(6) : payload);
}

test('T01 T02 T04 T05 T20 T23 two real local services over mTLS preserve normal MCP and expire a lost authRef', { timeout: 180_000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ors-core-e2e-'));
  const tls = { ...localCertificate(dir), minVersion: 'TLSv1.2', requestCert: true, rejectUnauthorized: true };
  tls.ca = tls.cert;
  const certificate = new (await import('node:crypto')).X509Certificate(tls.cert);
  const peerPins = [createHash('sha256').update(certificate.raw).digest('hex')];
  const callbackPort = await port();
  const internalPort = await port();
  const deployment = 'local-core-fixture';
  const coreOrigin = 'https://core.example.invalid';
  const browserOrigin = 'https://secrets.example.invalid';
  const configPath = join(dir, 'core-fixture.json');
  writeFileSync(configPath, JSON.stringify({
    deployment, origin: 'https://127.0.0.1:' + internalPort, browserOrigin,
    callbackHost: '127.0.0.1', callbackPort, caFile: join(dir, 'loopback.pem'),
    certificateFile: join(dir, 'loopback.pem'), keyFile: join(dir, 'loopback.key'), peerPins,
  }), { mode: 0o600 });
  const coreDb = createDatabase(':memory:');
  const users = new OwnerRepository(coreDb);
  const owner = users.findOrCreateGitHubUser('100', 'synthetic-owner');
  const unlinked = users.findOrCreateGitHubUser('101', 'synthetic-other');
  const coreSessions = new SessionRepository(coreDb);
  const coreOwnerCookie = 'odr_session=' + coreSessions.createOwnerSession(owner.id);
  const clientStore = new OAuthClientRepository(coreDb);
  const client = clientStore.create({
    redirectUris: ['https://client.example.invalid/callback'], grantTypes: ['authorization_code'],
    responseTypes: ['code'], tokenEndpointAuthMethod: 'none',
  });
  function token(account) {
    clientStore.approveClient(client.clientId, account.id);
    const bearer = 'test-fixture-' + randomUUID();
    coreDb.prepare(
      "INSERT INTO oauth_tokens(id,token_type,token_hash,client_id,owner_id,resource,scope,expires_at,revoked_at,parent_id) " +
      "VALUES(?, 'access', ?, ?, ?, ?, 'mcp', ?, NULL, NULL)",
    ).run(randomUUID(), sha(bearer), client.clientId, account.id, coreOrigin + '/mcp', Date.now() + 120_000);
    return bearer;
  }
  const bearer = token(owner);
  const foreign = token(unlinked);
  const baseCore = { databasePath: ':memory:', publicBaseUrl: new URL(coreOrigin), environment: 'test' };
  let base = buildApp({ db: coreDb, config: baseCore });
  let core;
  let secrets;
  let bridge;
  let messageId = 0;
  t.after(async () => {
    bridge?.close();
    if (core) await core.close();
    if (base) await base.close();
    if (secrets) await secrets.close();
    coreDb.close();
    rmSync(dir, { recursive: true, force: true });
  });
  async function mcp(app, rpcMethod, params, token = bearer) {
    const response = await app.inject({
      method: 'POST', url: '/mcp',
      headers: { host: 'core.example.invalid', authorization: 'Bearer ' + token,
        accept: 'application/json, text/event-stream', 'content-type': 'application/json' },
      payload: { jsonrpc: '2.0', id: ++messageId, method: rpcMethod, params },
    });
    assert.equal(response.statusCode, 200);
    return unpack(response.body);
  }
  const call = (app, name, args = {}, tok) => mcp(app, 'tools/call', { name, arguments: args }, tok);
  const baseTools = (await mcp(base, 'tools/list', {})).result.tools;
  assert.equal(baseTools.some(tool => tool.name === 'odr_request_secret_use'), false);

  const cfg = { ...config(dir, browserOrigin), rpId: 'secrets.example.invalid', mode: 'integrated' };
  const localOwner = randomUUID();
  const seed = openDb(cfg);
  const now = Date.now();
  const browserToken = randomUUID().replaceAll('-', '') + 'ABCDEFGHIJK';
  const browserSession = sha(browserToken);
  seed.prepare('INSERT INTO owner(id,singleton) VALUES (?,1)').run(localOwner);
  seed.prepare('INSERT INTO authenticators(id,owner_id,public_key,counter,transports,created_at) VALUES (?,?,?,0,?,?)')
    .run('factor', localOwner, Buffer.from([1]), '[]', now);
  seed.prepare('INSERT INTO sessions VALUES (?,?,?,?,?,?)').run(browserSession, localOwner, 'factor', 'fixture-csrf', now + 900_000, now + 900_000);
  seed.close();
  // fixtureService owns the queue's actual DatabaseSync handle. Create the bridge with a second handle to the same local DB.
  const bridgeDb = openDb(cfg, { existing: true });
  t.after(() => bridgeDb.close());
  bridge = new CoreIntegration({ db: bridgeDb, config: cfg, settings: {
    deployment, coreOrigin, callbackOrigin: 'https://127.0.0.1:' + callbackPort,
    listenHost: '127.0.0.1', listenPort: internalPort, tls, peerPins, coreOwnerId: owner.id, localOwnerId: localOwner,
    clientIds: [client.clientId], allowedTargets: ['approved-fixture'],
  } });
  let dispatches = 0;
  const executors = new Map([['approved-fixture', {
    actionId: 'ssh.disk.v1', kind: 'synthetic', binding: 'fixture-policy',
    params: { volumeRef: 'root' }, permission: 'read-only',
    run: async () => {
      dispatches++;
      return { capacityBytes: 1024, usedBytes: 256, availableBytes: 768 };
    },
  }]]);
  let denyKms = false;
  const localKms = testProvider(cfg.keyId);
  secrets = await fixtureService(cfg, { ...localKms, async open(cipher, context) {
    if (denyKms) throw Error('Synthetic KMS denial');
    return localKms.open(cipher, context);
  } }, { integration: bridge, worker: false, executors });
  await bridge.listen(secrets.queue);
  const localSession = { id: browserSession, owner_id: localOwner };
  const key = await secrets.vault.persist(localSession, { alias: 'Synthetic credential', kind: 'synthetic', value: 'synthetic.core-fixture-token' });
  const target = secrets.queue.addTarget(localOwner, { alias: 'Loopback demo', fixture: 'approved-fixture', secretId: key.id });
  core = buildApp({ db: coreDb, config: { ...baseCore, secretsConfigPath: configPath } });
  await core.ready();
  await setTimeout(40);
  const enabledTools = (await mcp(core, 'tools/list', {})).result.tools;
  assert.deepEqual(enabledTools.filter(tool => !tool.name.includes('secret_')), baseTools);
  assert.equal(enabledTools.length, baseTools.length + 3);
  assert.equal((await call(core, 'odr_list_secret_actions', {}, foreign)).result.isError, true);
  const available = await call(core, 'odr_list_secret_actions');
  assert.equal(available.result.structuredContent.actions[0].targetRef, target.id);

  const originalInternal = bridge.internal.bind(bridge);
  let loseAcknowledgement = true;
  bridge.internal = async (queue, path, body) => {
    const value = await originalInternal(queue, path, body);
    if (path === '/internal/v1/requests' && loseAcknowledgement) {
      loseAcknowledgement = false;
      return [503, { code: 'UNAVAILABLE' }];
    }
    return value;
  };
  const matching = { actionId: 'ssh.disk.v1', targetRef: target.id, requestKey: randomUUID(), params: { volumeRef: 'root' } };
  const lost = await call(core, 'odr_request_secret_use', matching);
  assert.equal(lost.result.isError, true);
  const persisted = secrets.queue.list(localOwner, true)[0];
  assert.equal(persisted.state, 'PENDING');
  const waiting = await bridge.fetch('/internal/v1/credentials/check', bridge.callback(secrets.queue.row(localOwner, persisted.id)));
  assert.equal(waiting.status, 503);
  const remote = await call(core, 'odr_request_secret_use', matching);
  const { requestId } = remote.result.structuredContent;
  assert.equal(requestId, persisted.id);
  assert.equal(remote.result.structuredContent.state, 'PENDING');
  assert.equal((await call(core, 'odr_request_secret_use', matching)).result.structuredContent.requestId, requestId);
  assert.equal((await call(core, 'odr_get_secret_operation', { requestId })).result.structuredContent.state, 'PENDING');
  assert.equal((await call(core, 'odr_get_secret_operation', { requestId }, foreign)).result.isError, true);
  const browserHeaders = { cookie: '__Host-ors=' + browserToken, origin: browserOrigin, 'x-csrf-token': 'fixture-csrf' };
  const before = await secrets.app.inject({ url: '/v1/requests/' + requestId, headers: browserHeaders });
  assert.equal(before.statusCode, 404);
  async function webLink(id) {
    const initiated = await secrets.app.inject({
      method: 'POST', url: '/v1/integrations/core/begin', headers: browserHeaders, payload: { returnId: id },
    });
    assert.equal(initiated.statusCode, 200);
    const approval = new URL(initiated.json().url);
    const coreHeaders = { host: 'core.example.invalid', cookie: coreOwnerCookie, origin: coreOrigin };
    const page = await core.inject({ url: approval.pathname + approval.search, headers: coreHeaders });
    assert.equal(page.statusCode, 200);
    const csrf = /name="csrf" value="([^"]+)"/.exec(page.body)[1];
    const confirmation = await core.inject({
      method: 'POST', url: approval.pathname, headers: coreHeaders,
      payload: { ...Object.fromEntries(approval.searchParams), csrf },
    });
    assert.equal(confirmation.statusCode, 303);
    const callback = new URL(confirmation.headers.location);
    const cookie = initiated.headers['set-cookie'].split(';')[0];
    const linked = await secrets.app.inject({ url: callback.pathname + callback.search, headers: { cookie } });
    assert.equal(linked.statusCode, 303);
    assert.equal((await secrets.app.inject({ url: callback.pathname + callback.search, headers: { cookie } })).statusCode, 403);
  }

  await webLink(requestId);
  const detail = await secrets.app.inject({ url: '/v1/requests/' + requestId, headers: browserHeaders });
  assert.equal(detail.statusCode, 200);
  assert.equal(detail.json().source, 'core');
  const state = await secrets.queue.forBrowser(localSession, requestId, true);
  secrets.queue.approve(localSession, { id: 'factor' }, state.row, state.web);
  await secrets.queue.tick();
  assert.equal(dispatches, 0);
  await secrets.queue.tickCore();
  assert.equal(dispatches, 1);
  const complete = await call(core, 'odr_get_secret_operation', { requestId });
  assert.equal(complete.result.structuredContent.state, 'SUCCEEDED');
  assert.equal(Object.hasOwn(complete.result.structuredContent, 'result'), false);

  const denied = await call(core, 'odr_request_secret_use', { ...matching, requestKey: randomUUID() });
  const deniedId = denied.result.structuredContent.requestId;
  const deniedRow = await secrets.queue.forBrowser(localSession, deniedId, true);
  secrets.queue.approve(localSession, { id: 'factor' }, deniedRow.row, deniedRow.web);
  denyKms = true;
  await secrets.queue.tickCore();
  denyKms = false;
  assert.equal((await call(core, 'odr_get_secret_operation', { requestId: deniedId })).result.structuredContent.reasonCode,
    'DEPENDENCY_UNAVAILABLE');
  assert.equal(dispatches, 1);

  const next = await call(core, 'odr_request_secret_use', { ...matching, requestKey: randomUUID() });
  const nextId = next.result.structuredContent.requestId;
  await core.close();
  core = buildApp({ db: coreDb, config: { ...baseCore, secretsConfigPath: configPath } });
  await core.ready();
  await setTimeout(40);
  await webLink(nextId);
  const expired = await secrets.app.inject({ url: '/v1/requests/' + nextId, headers: browserHeaders });
  assert.equal(expired.statusCode, 200);
  assert.equal(expired.json().state, 'EXPIRED');
  assert.equal(expired.json().reasonCode, 'AUTH_CONTEXT_LOST');
  const oldApproval = await secrets.app.inject({ method: 'POST', url: '/v1/requests/' + nextId + '/challenge', headers: browserHeaders, payload: {} });
  assert.equal(oldApproval.statusCode, 410);
  assert.equal((await call(core, 'odr_get_secret_operation', { requestId }, bearer)).result.isError, true);

  bridge.close();
  await setTimeout(20);
  const fault = await call(core, 'odr_list_secret_actions');
  assert.equal(fault.result.isError, true);
  async function ordinaryCalls(app) {
    const millis = [];
    for (let i = 0; i < 1000; i++) {
      const begin = performance.now();
      const ordinary = await call(app, 'list_devices');
      assert.equal(Boolean(ordinary.result.isError), false);
      millis.push(performance.now() - begin);
    }
    millis.sort((a, b) => a - b);
    return [499, 949, 989].map(index => Number(millis[index].toFixed(2)));
  }
  if (process.env.ORS_LOAD_TEST === 'true') {
    const disabled = await ordinaryCalls(base);
    const faulted = await ordinaryCalls(core);
    t.diagnostic('1000 ordinary calls each; disabled/down P50/P95/P99 ms: ' +
      JSON.stringify({ disabled, down: faulted }));
  }
  const ordinary = await call(core, 'list_devices');
  assert.equal(Boolean(ordinary.result.isError), false);
  assert.deepEqual((await mcp(core, 'tools/list', {})).result.tools, enabledTools);
  assert.equal(dispatches, 1);
});

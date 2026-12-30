import Fastify from 'fastify';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { Fault, expired, forbidden, invalid, overloaded, unavailable } from './common.mjs';
import { Identity } from './identity.mjs';
import { Vault } from './vault.mjs';
import { RequestQueue } from './requests.mjs';
import { schemaOk } from './db.mjs';
import * as schema from './schemas.mjs';

const assets = [
  ['/', '../web/index.html', 'text/html; charset=utf-8'],
  ['/ui.js', '../web/ui.js', 'text/javascript; charset=utf-8'],
  ['/style.css', '../web/style.css', 'text/css; charset=utf-8'],
  ['/webauthn.js', '../node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js', 'text/javascript; charset=utf-8'],
];

export async function createApp({
  db, config, kms, clock = Date.now, fixtures, executors, integration, https, worker = true, describe, log = () => {},
}) {
  if (fixtures && config.environment !== 'test') throw Error('Fixtures require the isolated test environment');
  if (kms.keyId !== config.keyId) throw Error('Configured provider key mismatch');
  const app = Fastify({
    logger: false,
    https,
    bodyLimit: 40_960,
    requestTimeout: 15_000,
    connectionTimeout: 20_000,
    keepAliveTimeout: 5_000,
    maxRequestsPerSocket: 100,
    genReqId: () => randomUUID(),
    requestIdHeader: false,
    trustProxy: false,
    ajv: { customOptions: { removeAdditional: false, coerceTypes: false, useDefaults: false } },
  });
  const identity = new Identity({ db, config, clock });
  const vault = new Vault({ db, config, kms, clock, fixtures });
  const queue = new RequestQueue({ db, config, kms, clock, fixtures, executors, integration });
  const limits = new Map();
  let limitWindow = -1;

  app.addHook('onRequest', async (request, reply) => {
    reply.headers({
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'X-Frame-Options': 'DENY',
      'Strict-Transport-Security': 'max-age=31536000',
    });
    if (!request.url.startsWith('/v1/')) return;
    if (request.headers.authorization !== undefined) throw forbidden();
    if (request.headers['sec-fetch-site'] === 'cross-site') throw forbidden();
    const slot = Math.floor(clock() / 60_000);
    if (slot !== limitWindow) {
      limits.clear();
      limitWindow = slot;
    }
    const count = limits.get(request.ip) ?? 0;
    if (count >= 180 || !count && limits.size >= 1000) throw overloaded();
    limits.set(request.ip, count + 1);
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      if (request.headers.origin !== config.origin) throw forbidden();
      if (request.headers['content-type']?.split(';')[0] !== 'application/json') throw invalid();
    }
  });

  function respondError(request, reply, error) {
    const result = { code: error.code, correlationId: request.id, retryable: error.retryable };
    if (error.status === 429) {
      result.retryAfter = 60;
      reply.header('Retry-After', '60');
    }
    return reply.code(error.status).send(result);
  }

  app.setErrorHandler((error, request, reply) => {
    if (error instanceof Fault) return respondError(request, reply, error);
    if (error.validation || ['FST_ERR_CTP_INVALID_JSON_BODY', 'FST_ERR_CTP_EMPTY_JSON_BODY', 'FST_ERR_CTP_INVALID_MEDIA_TYPE',
      'FST_ERR_CTP_BODY_TOO_LARGE', 'FST_ERR_CTP_INVALID_CONTENT_LENGTH'].includes(error.code)) {
      return respondError(request, reply, invalid());
    }
    log({ code: 'INTERNAL_FAILURE', correlationId: request.id });
    return respondError(request, reply, unavailable());
  });
  app.setNotFoundHandler((request, reply) => respondError(request, reply, new Fault(404, 'NOT_FOUND')));

  function route(method, path, description, options, handle) {
    const { owner = true, session = true, body, params, replySchema, status = 200 } = options;
    const write = method !== 'GET';
    const response = { 400: schema.error, 401: schema.error, 403: schema.error,
      404: schema.error, 409: schema.error, 410: schema.error, 429: schema.error, 503: schema.error };
    if (replySchema) response[status] = replySchema;
    describe?.({ method, path, description, owner, session, write, body, params, response, status });
    app.route({
      method, url: path,
      schema: { response, ...(body ? { body } : {}), ...(params ? { params } : {}) },
      handler: async (request, reply) => {
        const current = session ? identity.require(request, { owner, write }) : null;
        const value = await handle({ request, reply, current, body: request.body, id: request.params?.id });
        return reply.code(status).send(value);
      },
    });
  }

  const index = readFileSync(new URL('../web/index.html', import.meta.url));
  app.get('/requests/:id', { schema: { params: schema.idParam } },
    (_, reply) => reply.type('text/html; charset=utf-8').send(index));
  for (const [path, file, type] of assets) {
    const bytes = readFileSync(new URL(file, import.meta.url));
    app.get(path, (_, reply) => reply.type(type).send(bytes));
  }
  route('GET', '/healthz', 'Process is live', { session: false, replySchema: schema.object({ status: schema.text }) },
    () => ({ status: 'live' }));
  route('GET', '/readyz', 'Local storage and configuration are ready', {
    session: false, replySchema: schema.object({ status: schema.text, kms: schema.text }),
  }, () => {
    if (!schemaOk(db)) throw unavailable();
    return { status: 'ready', kms: kms.status() };
  });
  route('GET', '/v1/session', 'Initialize or inspect browser session', { session: false, replySchema: schema.sessionInfo },
    ({ request, reply }) => identity.sessionInfo(request, reply));
  route('POST', '/v1/setup', 'Start owner registration with a console-issued code', {
    owner: false, body: schema.object({ code: schema.base64url(22) }), replySchema: schema.options,
  }, ({ current, body }) => identity.setupBegin(current, body.code));
  route('POST', '/v1/setup/finish', 'Verify and atomically register the sole owner', {
    owner: false, body: schema.register, replySchema: schema.sessionInfo,
  }, ({ current, reply, body }) => identity.setupFinish(current, reply, body));
  route('POST', '/v1/auth/begin', 'Start a local passkey sign-in', {
    owner: false, body: schema.empty, replySchema: schema.options,
  }, ({ current }) => {
    if (current.owner_id) throw forbidden();
    return identity.authentication(current, 'login');
  });
  route('POST', '/v1/auth/finish', 'Verify the local passkey and rotate the session', {
    owner: false, body: schema.authenticate, replySchema: schema.sessionInfo,
  }, ({ current, reply, body }) => identity.loginFinish(current, reply, body));
  route('POST', '/v1/auth/logout', 'Revoke the current session and its unclaimed approval', {
    body: schema.empty, status: 204,
  }, ({ current, reply }) => identity.logout(current, reply));

  route('POST', '/v1/auth/challenge', 'Create a challenge for one sensitive management operation', {
    body: schema.stepup, replySchema: schema.options,
  }, ({ current, body }) => {
    const needsId = !['target-add', 'secret-add', 'factor-add'].includes(body.operation);
    if (needsId !== Boolean(body.objectId)) throw invalid();
    return identity.authentication(current, 'management', body.operation + ':' + (body.objectId ?? ''));
  });

  function stepup(current, operation, proof, objectId = '') {
    return identity.authorize(current, 'management', operation + ':' + objectId, proof);
  }

  route('GET', '/v1/authenticators', 'List this owner’s passkey registrations', {
    replySchema: schema.list(schema.object({ id: schema.factorId, createdAt: schema.number, disabled: schema.boolean, current: schema.boolean })),
  }, ({ current }) => identity.factorList(current));
  route('POST', '/v1/authenticators/begin', 'Start enrollment of a backup passkey', {
    body: schema.stepPayload({}), replySchema: schema.options,
  }, async ({ current, body }) => {
    await stepup(current, 'factor-add', body.proof);
    return identity.registration(current, 'backup', current.owner_id);
  });
  route('POST', '/v1/authenticators/finish', 'Register the verified backup passkey', {
    body: schema.register, status: 204,
  }, ({ current, body }) => identity.backupFinish(current, body));
  route('POST', '/v1/authenticators/:id/disable', 'Disable another passkey and invalidate its sessions', {
    params: schema.factorParam, body: schema.stepPayload({}), status: 204,
  }, async ({ current, id, body }) => {
    const verifier = await stepup(current, 'factor-disable', body.proof, id);
    if (verifier.id === id) throw forbidden();
    identity.disableFactor(current, id);
  });

  route('GET', '/v1/secrets', 'List credential metadata without ciphertext or cleartext', {
    replySchema: schema.list(schema.secret),
  }, ({ current }) => vault.metadata(current.owner_id));
  route('POST', '/v1/secrets', 'Encrypt and store a newly introduced credential', {
    body: schema.stepPayload({ alias: schema.alias, kind: schema.credentialKind, value: schema.secretValue }),
    replySchema: schema.versionResponse, status: 201,
  }, async ({ current, body }) => {
    await stepup(current, 'secret-add', body.proof);
    return vault.persist(current, body);
  });
  route('POST', '/v1/secrets/:id/versions', 'Replace a credential version with optimistic concurrency control', {
    params: schema.idParam, body: schema.stepPayload({ expectedVersion: schema.version, value: schema.secretValue }),
    replySchema: schema.versionResponse, status: 201,
  }, async ({ current, id, body }) => {
    await stepup(current, 'secret-rotate', body.proof, id);
    return vault.persist(current, body, id);
  });
  for (const [operation, status, method, suffix] of [
    ['disable', 'DISABLED', 'POST', '/disable'],
    ['revoke', 'REVOKED', 'POST', '/revoke'],
    ['delete', 'DELETED', 'DELETE', ''],
  ]) {
    route(method, '/v1/secrets/:id' + suffix, 'Apply credential lifecycle operation ' + operation, {
      params: schema.idParam, body: schema.stepPayload({}), status: 204,
    }, async ({ current, id, body }) => {
      await stepup(current, 'secret-' + operation, body.proof, id);
      vault.setStatus(current, id, status);
    });
  }
  route('GET', '/v1/targets/fixtures', 'List server-configured synthetic targets in the test harness', {
    replySchema: schema.list(schema.fixture),
  }, () => queue.fixtureList());
  route('GET', '/v1/targets/policies', 'List approved configured target references and matching credential kinds', {
    replySchema: schema.list(schema.object({ ref: schema.fixture, kind: schema.credentialKind, actionId: schema.actionId })),
  }, () => [...queue.catalog].map(([ref, policy]) => ({ ref, kind: policy.kind, actionId: policy.actionId })));
  route('GET', '/v1/targets', 'List this owner’s targets', {
    replySchema: schema.list(schema.target),
  }, ({ current }) => queue.targets(current.owner_id));
  route('POST', '/v1/targets', 'Register a fixed synthetic fixture and credential binding', {
    body: schema.stepPayload({ alias: schema.alias, fixture: schema.fixture, secretId: schema.uuid }),
    replySchema: schema.idResponse, status: 201,
  }, async ({ current, body }) => {
    await stepup(current, 'target-add', body.proof);
    return queue.addTarget(current.owner_id, body);
  });
  route('GET', '/v1/actions', 'List eligible configured actions and bounded parameters', {
    replySchema: schema.list(schema.action),
  }, ({ current }) => queue.actions(current.owner_id));
  route('POST', '/v1/requests', 'Persist an idempotent operation request', {
    body: schema.object({
      requestKey: schema.uuid, actionId: schema.actionId,
      targetRef: schema.uuid, params: schema.requestParams,
    }),
    replySchema: schema.request, status: 202,
  }, ({ current, body }) => queue.create(current.owner_id, body));
  route('GET', '/v1/requests', 'List this owner’s approval and execution history', {
    replySchema: schema.list(schema.request),
  }, async ({ current }) => {
    let permitCore = false;
    if (integration) {
      try { permitCore = Boolean(await integration.browser(current)); } catch { /* Local history remains available. */ }
    }
    return queue.list(current.owner_id, permitCore);
  });
  route('GET', '/v1/requests/:id', 'Read request state and any unexpired allowlisted result', {
    params: schema.idParam, replySchema: schema.request,
  }, async ({ current, id }) => queue.view((await queue.forBrowser(current, id)).row));
  route('POST', '/v1/requests/:id/challenge', 'Bind a new passkey challenge to the immutable request', {
    params: schema.idParam, body: schema.empty, replySchema: schema.options,
  }, async ({ current, id }) => {
    await queue.forBrowser(current, id, true);
    const row = queue.pending(current.owner_id, id);
    return identity.authentication(current, 'approval', row.digest, row.expires_at);
  });
  route('POST', '/v1/requests/:id/approve', 'Verify and approve a request exactly once', {
    params: schema.idParam, body: schema.authenticate, replySchema: schema.request,
  }, async ({ current, id, body }) => {
    const { web } = await queue.forBrowser(current, id, true);
    const row = queue.pending(current.owner_id, id);
    const verifier = await identity.authorize(current, 'approval', row.digest, body);
    if (row.expires_at <= clock()) throw expired();
    return queue.approve(current, verifier, row, web);
  });
  for (const decision of ['deny', 'cancel']) {
    route('POST', '/v1/requests/:id/' + decision, 'Record owner decision ' + decision, {
      params: schema.idParam, body: schema.empty, replySchema: schema.request,
    }, async ({ current, id }) => {
      await queue.forBrowser(current, id);
      return queue.reject(current.owner_id, id, decision);
    });
  }
  route('POST', '/v1/requests/:id/reconcile/challenge', 'Bind a read-only reconciliation challenge', {
    params: schema.idParam, body: schema.empty, replySchema: schema.options,
  }, async ({ current, id }) => {
    const { row } = await queue.forBrowser(current, id);
    if (row.state !== 'UNKNOWN' || !queue.catalog.get(row.fixture)?.reconcile) throw forbidden();
    return identity.authentication(current, 'reconcile', row.digest);
  });
  route('POST', '/v1/requests/:id/reconcile', 'Observe existing upstream assignment without reissuing it', {
    params: schema.idParam, body: schema.authenticate, replySchema: schema.request,
  }, async ({ current, id, body }) => {
    const { row } = await queue.forBrowser(current, id);
    await identity.authorize(current, 'reconcile', row.digest, body);
    return queue.reconcile(current, row);
  });
  route('GET', '/v1/audit', 'List this owner’s recent allowlisted audit events', {
    replySchema: schema.list(schema.auditEvent),
  }, ({ current }) => db.prepare(
    'SELECT recorded_at AS recordedAt, event, object_id AS objectId, action, target_id AS targetRef, outcome ' +
    'FROM audit WHERE owner_id=? ORDER BY id DESC LIMIT 100',
  ).all(current.owner_id));

  route('GET', '/v1/features', 'Report whether the current account can verify its Core identity', {
    replySchema: schema.object({ enabled: schema.boolean, linked: schema.boolean }),
  }, async ({ current }) => {
    let linked = false;
    try { linked = Boolean(await integration?.browser(current)); } catch {}
    return { enabled: Boolean(integration && integration.settings.localOwnerId === current.owner_id), linked };
  });
  if (integration) {
    route('POST', '/v1/integrations/core/begin', 'Begin explicit Core browser verification', {
      body: schema.object({ returnId: schema.uuid }, []), replySchema: schema.object({ url: schema.string(1, 500) }),
    }, ({ current, reply, body }) => integration.beginBrowser(current, reply, body.returnId));
    app.get('/integrations/core/callback', (request, reply) => integration.finishBrowser(request, reply));
  }

  if (worker) {
    let tick;
    let coreTick;
    let reportAgain = 0;
    const timer = setInterval(() => {
      if (tick) return;
      tick = queue.tick().catch(() => log({ code: 'QUEUE_FAILURE' })).finally(() => { tick = undefined; });
    }, 250);
    timer.unref();
    const coreTimer = integration ? setInterval(() => {
      if (!coreTick) coreTick = queue.tickCore().catch(() => {
        if (clock() >= reportAgain) {
          reportAgain = clock() + 60_000;
          log({ code: 'CORE_RECHECK_UNAVAILABLE' });
        }
      })
        .finally(() => { coreTick = undefined; });
    }, 500) : undefined;
    coreTimer?.unref();
    app.addHook('onClose', async () => {
      clearInterval(timer);
      if (coreTimer) clearInterval(coreTimer);
      await Promise.all([tick, coreTick]);
    });
  }
  await app.ready();
  return { app, queue, identity, vault };
}

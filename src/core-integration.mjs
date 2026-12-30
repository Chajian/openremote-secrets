import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Agent, createServer, request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { checkServerIdentity } from 'node:tls';
import { Fault, expired, forbidden, idPattern, localAction, notFound, overloaded, unavailable } from './common.mjs';
import { assignAction, diskAction } from './executors/catalog.mjs';
import { sessionForId } from './identity.mjs';

export const contractVersion = 'ors.v1';
const uuid = new RegExp(idPattern);
const hexDigest = /^[a-f0-9]{64}$/;
const authRefPattern = /^[0-9a-z-]{1,48}\.[a-f0-9-]{36}\.[a-f0-9-]{36}$/;
const noncePattern = /^[A-Za-z0-9_-]{43}$/;
const scopeKeys = ['deployment', 'ownerId', 'clientId', 'resource', 'deviceId'];
const flowCookie = '__Host-ors-core-flow';
const verifyOrigin = value => typeof value === 'string' && new URL(value).origin === value && value.startsWith('https://');
const hash = value => createHash('sha256').update(value).digest('base64url');

function exact(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}

function peerPin(certificate, pins) {
  return certificate?.raw && pins.includes(createHash('sha256').update(certificate.raw).digest('hex'));
}

export function readCoreSettings(path) {
  const input = JSON.parse(readFileSync(path, 'utf8'));
  if (!exact(input, ['deployment', 'coreOrigin', 'callbackOrigin', 'listenHost', 'listenPort', 'caFile', 'keyFile',
    'certificateFile', 'peerPins', 'coreOwnerId', 'localOwnerId', 'clientIds', 'allowedTargets']) ||
      !/^[0-9a-z-]{1,48}$/.test(input.deployment) || !verifyOrigin(input.coreOrigin) || !verifyOrigin(input.callbackOrigin) ||
      !isIP(input.listenHost) || !Number.isInteger(input.listenPort) || input.listenPort < 1 || input.listenPort > 65535 ||
      !uuid.test(input.coreOwnerId) || !uuid.test(input.localOwnerId) ||
      !Array.isArray(input.clientIds) || !input.clientIds.length || input.clientIds.length > 50 ||
      input.clientIds.some(id => typeof id !== 'string' || !id.length || id.length > 200) ||
      !Array.isArray(input.allowedTargets) || !input.allowedTargets.length || input.allowedTargets.length > 64 ||
      input.allowedTargets.some(ref => typeof ref !== 'string' || !/^[a-z0-9-]{1,40}$/.test(ref)) ||
      !Array.isArray(input.peerPins) || !input.peerPins.length || input.peerPins.length > 2 || input.peerPins.some(x => !hexDigest.test(x))) {
    throw Error('Invalid Core integration settings');
  }
  const { caFile, keyFile, certificateFile, ...config } = input;
  return {
    ...config,
    tls: {
      ca: readFileSync(caFile), key: readFileSync(keyFile), cert: readFileSync(certificateFile),
      minVersion: 'TLSv1.2', requestCert: true, rejectUnauthorized: true,
    },
  };
}

function stateOnly(record) {
  const { id: requestId, state, expiresAt, reasonCode } = record;
  return { requestId, state, expiresAt, reasonCode };
}

export class CoreIntegration {
  constructor({ settings, db, config, clock = Date.now }) {
    this.settings = settings;
    this.db = db;
    this.config = config;
    this.clock = clock;
    this.flows = new Map();
    this.webSessions = new Map();
    this.active = 0;
    this.failed = 0;
    this.circuitUntil = 0;
    this.probe = false;
    const { ca, key, cert } = settings.tls;
    this.agent = new Agent({
      ca, key, cert, maxSockets: 5, maxFreeSockets: 2, keepAlive: true, minVersion: 'TLSv1.2', rejectUnauthorized: true,
      checkServerIdentity: (host, certificate) => checkServerIdentity(host, certificate) ??
        (peerPin(certificate, settings.peerPins) ? undefined : Error('Core certificate pin mismatch')),
    });
  }

  scope(binding) {
    if (!exact(binding, scopeKeys) || binding.deployment !== this.settings.deployment ||
        binding.ownerId !== this.settings.coreOwnerId || !this.settings.clientIds.includes(binding.clientId) ||
        binding.resource !== this.settings.coreOrigin + '/mcp' || binding.deviceId !== null && !uuid.test(binding.deviceId)) throw notFound();
    const owner = this.db.prepare('SELECT id FROM owner WHERE id=? AND frozen=0').get(this.settings.localOwnerId);
    if (!owner) throw notFound();
    return {
      ownerId: owner.id,
      binding: {
        deployment: binding.deployment, ownerId: binding.ownerId, clientId: binding.clientId,
        resource: binding.resource, deviceId: binding.deviceId,
      },
    };
  }

  allowedTarget(routeRef) {
    return this.settings.allowedTargets.includes(routeRef);
  }

  async exchange(path, input) {
    const now = this.clock();
    if (this.active >= 5 || this.circuitUntil > now || this.probe) throw unavailable();
    const probe = this.circuitUntil !== 0;
    if (probe) this.probe = true;
    this.active++;
    try {
      const result = await this.fetch(path, input);
      if (result.status >= 500 || result.status === 429) throw unavailable();
      if (probe || !this.circuitUntil) { this.failed = 0; this.circuitUntil = 0; }
      return result;
    } catch {
      if (probe || !this.circuitUntil && ++this.failed >= 3) this.circuitUntil = this.clock() + 30_000;
      throw unavailable();
    } finally {
      if (probe) this.probe = false;
      this.active--;
    }
  }

  fetch(path, input) {
    const body = JSON.stringify({ version: contractVersion, ...input });
    return new Promise((resolve, reject) => {
      const client = httpsRequest(new URL(path, this.settings.callbackOrigin), {
        agent: this.agent, method: 'POST', signal: AbortSignal.timeout(1700),
        headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
      }, response => {
        let length = 0;
        const chunks = [];
        response.on('data', chunk => {
          length += chunk.length;
          if (length > 4096) {
            client.destroy();
            reject(unavailable());
          } else chunks.push(chunk);
        });
        response.on('error', reject).on('aborted', reject).on('end', () => {
          try {
            resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) });
          } catch { reject(unavailable()); }
        });
      });
      client.on('socket', socket => {
        if (!socket.connecting) return;
        const timeout = setTimeout(() => client.destroy(unavailable()), 500);
        timeout.unref();
        socket.once('secureConnect', () => clearTimeout(timeout));
        client.once('close', () => clearTimeout(timeout));
      });
      client.on('error', reject).end(body);
    });
  }

  callback(row) {
    return { authRef: row.core_ref, requestId: row.id, digest: row.digest, binding: JSON.parse(row.core_binding) };
  }

  async check(row) {
    const parsed = this.callback(row);
    this.scope(parsed.binding);
    const result = await this.exchange('/internal/v1/credentials/check', parsed);
    if (result.status === 410 && result.body?.code === 'AUTH_CONTEXT_LOST') return false;
    if (result.status !== 200 || !Number.isSafeInteger(result.body?.expiresAt) || result.body.expiresAt <= this.clock()) throw unavailable();
    return true;
  }

  async checkWeb(web) {
    if (!web || web.expiresAt <= this.clock()) return false;
    const result = await this.exchange('/internal/v1/credentials/web/check', {
      ownerId: this.settings.coreOwnerId, webRef: web.webRef,
    });
    if (result.status === 410 && result.body?.code === 'AUTH_CONTEXT_LOST') return false;
    if (result.status !== 200 || !Number.isSafeInteger(result.body?.expiresAt) || result.body.expiresAt <= this.clock()) throw unavailable();
    return true;
  }

  async browser(session) {
    if (!session || session.owner_id !== this.settings.localOwnerId) return false;
    const web = this.webSessions.get(session.id);
    if (!await this.checkWeb(web)) { this.webSessions.delete(session.id); return false; }
    return web;
  }

  async approval(row) {
    const saved = this.webSessions.get(row.approval_session);
    if (!saved || saved.webRef !== row.core_web_ref) return false;
    return await this.check(row) && await this.checkWeb(saved);
  }

  beginBrowser(session, reply, returnId) {
    if (session.owner_id !== this.settings.localOwnerId || returnId && !uuid.test(returnId)) throw notFound();
    const now = this.clock();
    for (const [state, flow] of this.flows) if (flow.expiresAt <= now) this.flows.delete(state);
    if (this.flows.size >= 128) throw overloaded();
    const state = randomBytes(32).toString('base64url');
    const verifier = randomBytes(32).toString('base64url');
    const cookie = randomBytes(32).toString('base64url');
    this.flows.set(state, { session: session.id, ownerId: session.owner_id, verifier, cookie: hash(cookie),
      returnId, expiresAt: now + 300_000 });
    reply.header('Set-Cookie', flowCookie + '=' + cookie + '; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=300');
    const url = new URL('/integrations/secrets/authorize', this.settings.coreOrigin);
    url.searchParams.set('state', state);
    url.searchParams.set('challenge', hash(verifier));
    return { url: url.toString() };
  }

  async finishBrowser(request, reply) {
    const { state, code } = request.query ?? {};
    if (!exact(request.query, ['state', 'code']) || !noncePattern.test(state) || !noncePattern.test(code)) throw forbidden();
    const values = (request.headers.cookie ?? '').split(';').map(x => x.trim()).filter(x => x.startsWith(flowCookie + '='));
    const cookie = values.length === 1 ? values[0].slice(flowCookie.length + 1) : '';
    const flow = this.flows.get(state);
    if (!flow || flow.expiresAt <= this.clock() || hash(cookie) !== flow.cookie) throw forbidden();
    this.flows.delete(state);
    if (!sessionForId(this.db, flow.session, this.clock())) throw forbidden();
    const result = await this.exchange('/internal/v1/secrets/exchange', { state, code, verifier: flow.verifier });
    const value = result.body;
    if (result.status !== 200 || value?.issuer !== this.settings.coreOrigin + '/' ||
        value.ownerId !== this.settings.coreOwnerId || !authRefPattern.test(value.webRef) ||
        !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= this.clock() ||
        !sessionForId(this.db, flow.session, this.clock())) throw forbidden();
    for (const [id, item] of this.webSessions) if (item.expiresAt <= this.clock()) this.webSessions.delete(id);
    if (this.webSessions.size >= 512) throw overloaded();
    this.webSessions.set(flow.session, { webRef: value.webRef, expiresAt: value.expiresAt });
    reply.header('Set-Cookie', flowCookie + '=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
    return reply.redirect(flow.returnId ? '/requests/' + flow.returnId : '/', 303);
  }

  async internal(queue, path, body) {
    const base = ['version', 'binding'];
    if (body?.version !== contractVersion) throw new Fault(400, 'INVALID_INPUT');
    const scoped = this.scope(body.binding);
    if (path === '/internal/v1/actions') {
      if (!exact(body, [...base, ...(Object.hasOwn(body, 'actionId') ? ['actionId'] : [])]) ||
          body.actionId && ![diskAction, assignAction].includes(body.actionId)) throw new Fault(400, 'INVALID_INPUT');
      return [200, { actions: queue.actions(scoped.ownerId).filter(item =>
        item.actionId !== localAction && (!body.actionId || body.actionId === item.actionId) &&
        this.allowedTarget(queue.targets(scoped.ownerId).find(row => row.id === item.targetRef)?.fixture)).slice(0, 20) }];
    }
    if (path === '/internal/v1/requests') {
      if (!exact(body, [...base, 'authRef', 'expiresAt', 'requestKey', 'actionId', 'targetRef', 'params']) ||
          !authRefPattern.test(body.authRef) || !body.authRef.startsWith(this.settings.deployment + '.') ||
          !Number.isSafeInteger(body.expiresAt) || body.expiresAt <= this.clock() ||
          !uuid.test(body.requestKey) || !uuid.test(body.targetRef) || ![diskAction, assignAction].includes(body.actionId) ||
          !exact(body.params, body.actionId === diskAction ? ['volumeRef'] : [])) throw new Fault(400, 'INVALID_INPUT');
      const item = queue.create(scoped.ownerId, body, { binding: scoped.binding, ref: body.authRef, expiresAt: body.expiresAt });
      return [202, { requestId: item.id, digest: queue.row(scoped.ownerId, item.id).digest, state: item.state, expiresAt: item.expiresAt }];
    }
    if (path === '/internal/v1/requests/query') {
      if (!exact(body, [...base, 'authRef', 'requestId', 'digest']) || !uuid.test(body.requestId) ||
          !authRefPattern.test(body.authRef) || !hexDigest.test(body.digest)) throw new Fault(400, 'INVALID_INPUT');
      const row = queue.row(scoped.ownerId, body.requestId);
      if (row.core_binding !== JSON.stringify(scoped.binding) || row.digest !== body.digest || row.core_ref !== body.authRef ||
          !this.allowedTarget(row.fixture)) throw notFound();
      if (!await this.check(row)) throw notFound();
      return [200, stateOnly(queue.view(row))];
    }
    throw notFound();
  }

  listen(queue) {
    this.listener = createServer(this.settings.tls, async (request, reply) => {
      const respond = (status, value) => {
        if (reply.destroyed || reply.writableEnded) return;
        reply.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(value));
      };
      if (!request.socket.authorized || !peerPin(request.socket.getPeerCertificate(), this.settings.peerPins)) {
        return respond(403, { code: 'FORBIDDEN' });
      }
      if (request.method !== 'POST' || request.headers['content-type'] !== 'application/json') {
        return respond(400, { code: 'INVALID_INPUT' });
      }
      try {
        let bytes = 0;
        const chunks = [];
        for await (const chunk of request) {
          bytes += chunk.length;
          if (bytes > 4096) return respond(400, { code: 'INVALID_INPUT' });
          chunks.push(chunk);
        }
        let value;
        try { value = JSON.parse(Buffer.concat(chunks).toString()); } catch { return respond(400, { code: 'INVALID_INPUT' }); }
        const [status, result] = await this.internal(queue, request.url, value);
        respond(status, result);
      } catch (error) {
        respond(error instanceof Fault ? error.status : 503, { code: error instanceof Fault ? error.code : 'UNAVAILABLE' });
      }
    });
    this.listener.maxConnections = 24;
    this.listener.maxRequestsPerSocket = 20;
    this.listener.requestTimeout = 2000;
    this.listener.headersTimeout = 1500;
    this.listener.setTimeout(2000, socket => socket.destroy());
    return new Promise((resolve, reject) => {
      this.listener.once('error', reject);
      this.listener.listen(this.settings.listenPort, this.settings.listenHost, () => {
        this.listener.off('error', reject);
        this.listener.on('error', () => {});
        resolve();
      });
    });
  }

  close() {
    this.agent.destroy();
    this.listener?.closeAllConnections();
    this.listener?.close();
  }
}

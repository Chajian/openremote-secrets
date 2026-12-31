import { randomUUID } from 'node:crypto';
import { audit, changeRequest, transaction } from './db.mjs';
import { sessionForId } from './identity.mjs';
import { encryptionContext } from './kms.mjs';
import { conflict, expired, forbidden, invalid, localAction, localClient, minute, notFound, sha } from './common.mjs';

import { diskAction, assignAction, mockCatalog } from './executors/catalog.mjs';

const policyVersion = 1;
const resultTtl = 15 * minute;

function requestResult(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('Invalid action result');
  if (Object.keys(value).length !== 2) throw Error('Unexpected result fields');
  const { capacityBytes, usedBytes } = value;
  if (!Number.isSafeInteger(capacityBytes) || capacityBytes <= 0 ||
      !Number.isSafeInteger(usedBytes) || usedBytes < 0 || usedBytes > capacityBytes) {
    throw Error('Invalid result fields');
  }
  return { capacityBytes, usedBytes, availableBytes: capacityBytes - usedBytes };
}

export class RequestQueue {
  constructor({ db, config, kms, clock, fixtures, executors, integration }) {
    this.db = db;
    this.config = config;
    this.kms = kms;
    this.clock = clock;
    this.catalog = executors ?? mockCatalog(fixtures);
    this.active = false;
    this.coreActive = false;
    this.integration = integration;
  }

  fixtureList() {
    return [...this.catalog.keys()];
  }

  targets(ownerId) {
    return this.db.prepare('SELECT id, alias, fixture, secret_id AS secretId FROM targets WHERE owner_id=? ORDER BY alias')
      .all(ownerId);
  }

  addTarget(ownerId, { alias, fixture, secretId }) {
    const policy = this.catalog.get(fixture);
    if (!policy) throw forbidden();
    return transaction(this.db, () => {
      const secret = this.db.prepare("SELECT id FROM secrets WHERE owner_id=? AND id=? AND status='ACTIVE' AND kind=?")
        .get(ownerId, secretId, policy.kind);
      if (!secret) throw notFound();
      if (this.db.prepare('SELECT id FROM targets WHERE owner_id=? AND fixture=?').get(ownerId, fixture)) throw conflict();
      const id = randomUUID();
      this.db.prepare('INSERT INTO targets(id, owner_id, alias, fixture, secret_id, policy_hash) VALUES (?, ?, ?, ?, ?, ?)')
        .run(id, ownerId, alias, fixture, secretId, policy.binding);
      audit(this.db, this.clock(), ownerId, 'TARGET_ADDED', id);
      return { id };
    });
  }

  actions(ownerId) {
    return this.db.prepare(
      'SELECT targets.id AS targetRef, targets.alias, targets.fixture, targets.policy_hash, secrets.kind ' +
      'FROM targets JOIN secrets ON secrets.id=targets.secret_id ' +
      "WHERE targets.owner_id=? AND secrets.status='ACTIVE' ORDER BY targets.alias",
    ).all(ownerId).flatMap(target => {
      const policy = this.catalog.get(target.fixture);
      if (!policy || policy.binding !== target.policy_hash || policy.kind !== target.kind) return [];
      return [{ actionId: policy.actionId, targetRef: target.targetRef, alias: target.alias, params: policy.params }];
    });
  }

  digest(row) {
    return sha(JSON.stringify([
      'standalone', policyVersion, this.config.environment, this.config.tenantId, row.id, row.owner_id,
      row.core_binding ? 'core' : row.source, row.client, row.resource, row.action, row.target_id, row.fixture, row.secret_id,
      row.version, row.params, row.action === assignAction ? 'assign-existing' : 'read-only', 1, row.expires_at,
      ...(row.policy_hash ? [row.policy_hash, row.policy_summary, row.effect_key ?? null] : []),
      ...(row.core_binding ? [row.core_binding, row.core_ref] : []),
    ]));
  }

  create(ownerId, { requestKey, actionId, targetRef, params }, core = null) {
    const diskParams = actionId === localAction || actionId === diskAction;
    if (diskParams ? params.volumeRef !== 'root' || Object.keys(params).length !== 1 :
        actionId !== assignAction || Object.keys(params).length !== 0) throw invalid();
    const paramsText = JSON.stringify(diskParams ? { volumeRef: 'root' } : {});
    const inputHash = sha(JSON.stringify([actionId, targetRef, paramsText, ...(core ? [core.binding.deviceId] : [])]));
    const now = this.clock();
    return transaction(this.db, () => {
      const client = core?.binding?.clientId ?? localClient;
      const resource = core?.binding?.resource ?? this.config.origin;
      const prior = this.db.prepare(
        "SELECT id, input_hash, core_ref FROM requests WHERE owner_id=? AND source='local' AND client=? AND resource=? AND request_key=?",
      ).get(ownerId, client, resource, requestKey);
      if (prior) {
        if (prior.input_hash !== inputHash || prior.core_ref !== (core?.ref ?? null)) throw conflict();
        return this.get(ownerId, prior.id);
      }
      this.expire(now);
      const target = this.db.prepare(
        "SELECT targets.*, secrets.current_version, secrets.kind FROM targets JOIN secrets ON secrets.id=targets.secret_id AND secrets.owner_id=targets.owner_id " +
        "WHERE targets.owner_id=? AND targets.id=? AND secrets.status='ACTIVE'",
      ).get(ownerId, targetRef);
      if (!target || core && !this.integration?.allowedTarget(target.fixture)) throw notFound();
      const policy = this.catalog.get(target.fixture);
      if (!policy || policy.actionId !== actionId || policy.binding !== target.policy_hash || policy.kind !== target.kind) throw forbidden();
      const summary = JSON.stringify(policy.summary ?? {});
      const busy = this.db.prepare(
        "SELECT id FROM requests WHERE (owner_id=? AND action=? AND target_id=? OR effect_key=?) " +
        "AND state IN ('PENDING','APPROVED','CLAIMED','RUNNING','CANCEL_REQUESTED','UNKNOWN')",
      ).get(ownerId, actionId, targetRef, policy.effectKey ?? null);
      if (busy) throw conflict();
      const id = randomUUID();
      const expiresAt = Math.min(now + 10 * minute, core?.expiresAt ?? Infinity);
      const coreBinding = core ? JSON.stringify(core.binding) : null;
      const digest = this.digest({
        id, owner_id: ownerId, source: 'local', client, resource, action: actionId,
        target_id: targetRef, fixture: target.fixture, secret_id: target.secret_id, version: target.current_version,
        params: paramsText, expires_at: expiresAt, policy_hash: policy.binding, policy_summary: summary,
        core_binding: coreBinding, core_ref: core?.ref, effect_key: policy.effectKey,
      });
      this.db.prepare(
        'INSERT INTO requests (id, owner_id, source, client, resource, request_key, input_hash, digest, action, target_id, ' +
        "secret_id, version, fixture, params, state, created_at, expires_at, policy_hash, policy_summary, core_binding, core_ref, effect_key) VALUES (?, ?, 'local', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?, ?, ?)",
      ).run(id, ownerId, client, resource, requestKey, inputHash, digest, actionId, targetRef,
        target.secret_id, target.current_version, target.fixture, paramsText, now, expiresAt, policy.binding, summary, coreBinding, core?.ref ?? null, policy.effectKey ?? null);
      audit(this.db, now, ownerId, 'REQUEST_PENDING', id, 'OK', { action: actionId, target_id: targetRef });
      return this.get(ownerId, id);
    });
  }

  row(ownerId, id) {
    const row = this.db.prepare(
      'SELECT requests.*, targets.alias AS target_alias FROM requests JOIN targets ON targets.id=requests.target_id ' +
      'WHERE requests.owner_id=? AND requests.id=?',
    ).get(ownerId, id);
    if (!row) throw notFound();
    return row;
  }

  view(row) {
    const now = this.clock();
    const pending = row.state === 'PENDING' || row.state === 'APPROVED';
    const elapsed = pending && (row.expires_at <= now || row.claim_until !== null && row.claim_until <= now);
    return {
      id: row.id,
      actionId: row.action,
      targetRef: row.target_id,
      targetAlias: row.target_alias,
      version: row.version,
      params: JSON.parse(row.params),
      client: row.client,
      source: row.core_binding ? 'core' : row.source,
      permission: row.action === assignAction ? 'assign-existing' : 'read-only',
      targetPolicy: JSON.parse(row.policy_summary),
      maxUses: 1,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
      state: elapsed ? 'EXPIRED' : row.state,
      reasonCode: elapsed ? 'TIME_LIMIT' : row.reason,
      result: row.result && row.finished_at + resultTtl > now ? JSON.parse(row.result) : null,
    };
  }

  get(ownerId, id) {
    return this.view(this.row(ownerId, id));
  }

  list(ownerId, permitCore = false) {
    return this.db.prepare(
      'SELECT requests.*, targets.alias AS target_alias FROM requests JOIN targets ON targets.id=requests.target_id ' +
      'WHERE requests.owner_id=? AND (core_binding IS NULL OR ?=1) ORDER BY requests.created_at DESC, requests.id LIMIT 100',
    ).all(ownerId, Number(permitCore)).map(row => this.view(row));
  }

  validTarget(row) {
    const entry = this.db.prepare(
      'SELECT targets.fixture, targets.policy_hash, secrets.kind FROM targets JOIN secrets ON secrets.id=targets.secret_id AND secrets.owner_id=targets.owner_id ' +
      "WHERE targets.id=? AND targets.owner_id=? AND targets.secret_id=? AND secrets.status='ACTIVE' AND secrets.current_version=?",
    ).get(row.target_id, row.owner_id, row.secret_id, row.version);
    const policy = this.catalog.get(row.fixture);
    return Boolean(entry && policy && entry.fixture === row.fixture && entry.kind === policy.kind &&
      entry.policy_hash === policy.binding && row.policy_hash === policy.binding &&
      policy.actionId === row.action && (policy.effectKey ?? null) === row.effect_key && this.digest(row) === row.digest &&
      (!row.core_binding || this.integration?.allowedTarget(row.fixture)));
  }

  pending(ownerId, id) {
    const row = this.row(ownerId, id);
    if (row.state === 'EXPIRED' || row.state === 'PENDING' && row.expires_at <= this.clock()) throw expired();
    if (row.state !== 'PENDING' || !this.validTarget(row)) throw conflict();
    return row;
  }

  approve(session, authenticator, original, web) {
    return transaction(this.db, () => {
      const row = this.pending(session.owner_id, original.id);
      const now = this.clock();
      if (original.digest !== row.digest || !sessionForId(this.db, session.id, now)) throw forbidden();
      const approval = this.db.prepare('SELECT id FROM authenticators WHERE id=? AND owner_id=? AND disabled=0')
        .get(authenticator.id, session.owner_id);
      if (!approval) throw forbidden();
      if (row.core_binding && !web) throw forbidden();
      this.db.prepare('UPDATE requests SET approved_at=?, claim_until=?, approval_session=?, approval_authenticator=?, core_web_ref=? WHERE id=?')
        .run(now, Math.min(row.expires_at, now + minute), session.id, approval.id, web?.webRef ?? null, row.id);
      changeRequest(this.db, row, now, 'APPROVED');
      return this.get(session.owner_id, row.id);
    });
  }

  reject(ownerId, id, decision) {
    transaction(this.db, () => {
      const row = this.row(ownerId, id);
      const now = this.clock();
      if (row.state === 'EXPIRED' || row.state === 'PENDING' && row.expires_at <= now ||
          row.state === 'APPROVED' && row.claim_until <= now) throw expired();
      if (decision === 'deny' && row.state === 'PENDING') {
        changeRequest(this.db, row, now, 'DENIED', 'OWNER_DENIED');
      } else if (decision === 'cancel' && ['PENDING', 'APPROVED', 'CLAIMED'].includes(row.state)) {
        changeRequest(this.db, row, now, 'CANCELLED', 'OWNER_CANCELLED');
      } else if (decision === 'cancel' && row.state === 'RUNNING') {
        changeRequest(this.db, row, now, 'CANCEL_REQUESTED', 'OWNER_CANCELLED');
      } else {
        throw conflict();
      }
    });
    return this.get(ownerId, id);
  }

  expire(now) {
    for (const row of this.db.prepare(
      "SELECT * FROM requests WHERE (state='PENDING' AND expires_at<=?) OR (state='APPROVED' AND claim_until<=?) LIMIT 100",
    ).all(now, now)) changeRequest(this.db, row, now, 'EXPIRED', 'TIME_LIMIT');
    this.db.prepare("UPDATE requests SET result=NULL WHERE result IS NOT NULL AND finished_at<=?").run(now - resultTtl);
  }

  authorized(row, now) {
    return row.expires_at > now && this.validTarget(row) &&
      Boolean(sessionForId(this.db, row.approval_session, now)) &&
      Boolean(this.db.prepare('SELECT id FROM authenticators WHERE owner_id=? AND id=? AND disabled=0')
        .get(row.owner_id, row.approval_authenticator));
  }

  claim(verifiedCoreId = null) {
    const now = this.clock();
    return transaction(this.db, () => {
      this.expire(now);
      const row = this.db.prepare("SELECT * FROM requests WHERE state='APPROVED' AND claim_until>? AND (core_binding IS NULL AND ? IS NULL OR id=?) ORDER BY created_at, id LIMIT 1").get(now, verifiedCoreId, verifiedCoreId);
      if (!row) return;
      if (!this.authorized(row, now)) {
        changeRequest(this.db, row, now, 'FAILED', 'AUTHORIZATION_REVOKED');
        return;
      }
      const lease = randomUUID();
      this.db.prepare('UPDATE requests SET lease_id=?, claimed_at=? WHERE id=?').run(lease, now, row.id);
      changeRequest(this.db, row, now, 'CLAIMED');
      return { ...row, state: 'CLAIMED', lease_id: lease };
    });
  }

  state(row, expected) {
    return this.db.prepare('SELECT * FROM requests WHERE id=? AND lease_id=? AND state=?')
      .get(row.id, row.lease_id, expected);
  }

  outcome(row, state, reason, result) {
    transaction(this.db, () => {
      const expected = state === 'FAILED' ? 'CLAIMED' : 'RUNNING';
      const current = this.state(row, expected) ?? this.state(row, 'CANCEL_REQUESTED') ??
        (state === 'FAILED' ? this.state(row, 'RUNNING') : undefined);
      if (!current) return;
      const now = this.clock();
      changeRequest(this.db, current, now, state, reason, result);
      if (state === 'SUCCEEDED') this.db.prepare('UPDATE secrets SET last_used_at=? WHERE id=?').run(now, row.secret_id);
    });
  }

  async run(row) {
    let value;
    try {
      if (!this.state(row, 'CLAIMED') || !this.authorized(row, this.clock())) {
        this.outcome(row, 'FAILED', 'AUTHORIZATION_REVOKED');
        return;
      }
      if (row.core_binding) {
        try {
          if (!await this.integration.approval(row)) {
            this.outcome(row, 'FAILED', 'AUTH_CONTEXT_LOST');
            return;
          }
        } catch {
          this.outcome(row, 'FAILED', 'DEPENDENCY_UNAVAILABLE');
          return;
        }
      }
      const saved = this.db.prepare('SELECT key_id, cipher FROM secret_versions WHERE secret_id=? AND version=?')
        .get(row.secret_id, row.version);
      if (!saved || saved.key_id !== this.kms.keyId) {
        this.outcome(row, 'FAILED', 'CREDENTIAL_UNAVAILABLE');
        return;
      }
      try {
        value = await this.kms.open(saved.cipher, encryptionContext(this.config, row.owner_id, row.secret_id, row.version));
      } catch {
        this.outcome(row, 'FAILED', 'DEPENDENCY_UNAVAILABLE');
        return;
      }
      if (row.core_binding) {
        try {
          if (!await this.integration.approval(row)) {
            this.outcome(row, 'FAILED', 'AUTH_CONTEXT_LOST');
            return;
          }
        } catch {
          this.outcome(row, 'FAILED', 'DEPENDENCY_UNAVAILABLE');
          return;
        }
      }
      const started = transaction(this.db, () => {
        const claimed = this.state(row, 'CLAIMED');
        if (!claimed) return false;
        const now = this.clock();
        if (!this.authorized(claimed, now)) {
          changeRequest(this.db, claimed, now, 'FAILED', 'AUTHORIZATION_REVOKED');
          return false;
        }
        this.db.prepare('UPDATE requests SET started_at=? WHERE id=?').run(now, claimed.id);
        changeRequest(this.db, claimed, now, 'RUNNING');
        return true;
      });
      if (!started) return;
      let result;
      const cancellation = new AbortController();
      const watcher = setInterval(() => {
        try {
          const running = this.state(row, 'RUNNING');
          if (!running || !this.authorized(running, this.clock())) cancellation.abort();
        } catch { cancellation.abort(); }
      }, 150);
      watcher.unref();
      try {
        const policy = this.catalog.get(row.fixture);
        const signal = AbortSignal.any([
          cancellation.signal, AbortSignal.timeout(Math.max(1, Math.min(20_000, row.expires_at - this.clock()))),
        ]);
        const valueResult = await policy.run(value, {
          signal,
          beforeWrite: async () => {
            if (row.core_binding && !await this.integration.approval(row)) throw forbidden();
            return transaction(this.db, () => {
              signal.throwIfAborted();
              const current = this.state(row, 'RUNNING');
              const now = this.clock();
              if (!current || !this.authorized(current, now) || current.write_intent_at !== null) throw forbidden();
              this.db.prepare('UPDATE requests SET write_intent_at=? WHERE id=?').run(now, row.id);
              audit(this.db, now, row.owner_id, 'WRITE_INTENT_RECORDED', row.id, 'OK', row);
            });
          },
          confirmWrite: () => transaction(this.db, () => {
            const current = this.state(row, 'RUNNING') ?? this.state(row, 'CANCEL_REQUESTED');
            if (!current || current.write_intent_at === null) throw forbidden();
            const now = this.clock();
            this.db.prepare('UPDATE requests SET write_confirmed_at=? WHERE id=?').run(now, row.id);
            audit(this.db, now, row.owner_id, 'WRITE_CONFIRMED', row.id, 'OK', row);
          }),
        });
        result = row.action === localAction ? requestResult(valueResult) : valueResult;
      } catch (error) {
        const current = this.state(row, 'RUNNING') ?? this.state(row, 'CANCEL_REQUESTED');
        if (row.action === localAction || current && current.write_intent_at !== null && row.action === assignAction) {
          this.outcome(row, 'UNKNOWN', 'ACTION_OUTCOME_UNKNOWN');
        } else if (current?.state === 'CANCEL_REQUESTED') {
          this.outcome(row, 'CANCELLED', current.reason);
        } else {
          const code = ['SSH_QUERY_FAILED', 'CREDENTIAL_FORMAT_UNSUPPORTED', 'GITLAB_POLICY_REJECTED', 'GITLAB_QUERY_FAILED'].includes(error.code) ?
            error.code : 'EXECUTOR_UNAVAILABLE';
          this.outcome(row, 'FAILED', code);
        }
        return;
      } finally {
        clearInterval(watcher);
      }
      this.outcome(row, 'SUCCEEDED', null, result);
    } finally {
      value?.fill(0);
    }
  }

  expireCore(row) {
    transaction(this.db, () => {
      const current = this.row(row.owner_id, row.id);
      if (['PENDING', 'APPROVED'].includes(current.state)) {
        changeRequest(this.db, current, this.clock(), 'EXPIRED', 'AUTH_CONTEXT_LOST');
      }
    });
  }

  async forBrowser(session, id, decision = false) {
    const row = this.row(session.owner_id, id);
    if (!row.core_binding) return { row };
    const web = await this.integration?.browser(session);
    if (!web) throw notFound();
    if (['PENDING', 'APPROVED'].includes(row.state) && !await this.integration.check(row)) {
      this.expireCore(row);
      if (decision) throw expired();
      return { row: this.row(session.owner_id, row.id), web };
    }
    return { row, web };
  }

  async tickCore() {
    if (!this.integration || this.coreActive) return;
    this.coreActive = true;
    try {
      const row = this.db.prepare(
        "SELECT * FROM requests WHERE state='APPROVED' AND core_binding IS NOT NULL AND claim_until>? ORDER BY created_at,id LIMIT 1",
      ).get(this.clock());
      if (!row) return;
      if (!await this.integration.approval(row)) {
        this.expireCore(row);
        return;
      }
      const claimed = this.claim(row.id);
      if (claimed) await this.run(claimed);
    } finally {
      this.coreActive = false;
    }
  }

  async reconcile(session, original) {
    const row = this.row(session.owner_id, original.id);
    const policy = this.catalog.get(row.fixture);
    if (row.core_binding && !await this.integration?.browser(session)) throw notFound();
    if (row.state !== 'UNKNOWN' || !policy?.reconcile || row.digest !== original.digest || !this.validTarget(row)) throw conflict();
    const saved = this.db.prepare('SELECT key_id, cipher FROM secret_versions WHERE secret_id=? AND version=?')
      .get(row.secret_id, row.version);
    if (!saved || saved.key_id !== this.kms.keyId) throw conflict();
    const value = await this.kms.open(saved.cipher, encryptionContext(this.config, row.owner_id, row.secret_id, row.version));
    try {
      if (!sessionForId(this.db, session.id, this.clock()) || !this.validTarget(row)) throw forbidden();
      const result = await policy.reconcile(value, { signal: AbortSignal.timeout(15_000) });
      return transaction(this.db, () => {
        const now = this.clock();
        if (!sessionForId(this.db, session.id, now) || !this.validTarget(row)) throw forbidden();
        const current = this.row(session.owner_id, original.id);
        if (current.state !== 'UNKNOWN' || current.digest !== row.digest) throw conflict();
        if (result) changeRequest(this.db, current, now, 'SUCCEEDED', 'RELATION_PRESENT', result);
        else audit(this.db, now, row.owner_id, 'RECONCILIATION_INCONCLUSIVE', row.id, 'UNKNOWN', row);
        return this.get(session.owner_id, row.id);
      });
    } finally {
      value.fill(0);
    }
  }

  async tick() {
    if (this.active) return;
    this.active = true;
    try {
      const row = this.claim();
      if (row) await this.run(row);
    } finally {
      this.active = false;
    }
  }
}

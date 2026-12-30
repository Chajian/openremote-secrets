import { randomUUID } from 'node:crypto';
import { audit, changeRequest, transaction } from './db.mjs';
import { sessionForId } from './identity.mjs';
import { encryptionContext } from './kms.mjs';
import { conflict, expired, forbidden, invalid, localAction, localClient, minute, notFound, sha } from './common.mjs';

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
  constructor({ db, config, kms, clock, fixtures }) {
    this.db = db;
    this.config = config;
    this.kms = kms;
    this.clock = clock;
    this.fixtures = fixtures;
    this.active = false;
  }

  fixtureList() {
    return this.fixtures ? [...this.fixtures.keys()] : [];
  }

  targets(ownerId) {
    return this.db.prepare('SELECT id, alias, fixture, secret_id AS secretId FROM targets WHERE owner_id=? ORDER BY alias')
      .all(ownerId);
  }

  addTarget(ownerId, { alias, fixture, secretId }) {
    if (!this.fixtures?.has(fixture)) throw forbidden();
    return transaction(this.db, () => {
      const secret = this.db.prepare("SELECT id FROM secrets WHERE owner_id=? AND id=? AND status='ACTIVE' AND kind='synthetic'")
        .get(ownerId, secretId);
      if (!secret) throw notFound();
      if (this.db.prepare('SELECT id FROM targets WHERE owner_id=? AND fixture=?').get(ownerId, fixture)) throw conflict();
      const id = randomUUID();
      this.db.prepare('INSERT INTO targets VALUES (?, ?, ?, ?, ?)').run(id, ownerId, alias, fixture, secretId);
      audit(this.db, this.clock(), ownerId, 'TARGET_ADDED', id);
      return { id };
    });
  }

  actions(ownerId) {
    return this.db.prepare(
      'SELECT targets.id AS targetRef, targets.alias, targets.fixture FROM targets JOIN secrets ON secrets.id=targets.secret_id ' +
      "WHERE targets.owner_id=? AND secrets.status='ACTIVE' AND secrets.kind='synthetic' ORDER BY targets.alias",
    ).all(ownerId).filter(target => this.fixtures?.has(target.fixture))
      .map(({ targetRef, alias }) => ({ actionId: localAction, targetRef, alias, params: { volumeRef: 'root' } }));
  }

  digest(row) {
    return sha(JSON.stringify([
      'standalone', policyVersion, this.config.environment, this.config.tenantId, row.id, row.owner_id,
      row.source, row.client, row.resource, row.action, row.target_id, row.fixture, row.secret_id,
      row.version, row.params, 'read-only', 1, row.expires_at,
    ]));
  }

  create(ownerId, { requestKey, actionId, targetRef, params }) {
    if (actionId !== localAction || params.volumeRef !== 'root') throw invalid();
    const paramsText = JSON.stringify({ volumeRef: 'root' });
    const inputHash = sha(JSON.stringify([actionId, targetRef, paramsText]));
    const now = this.clock();
    return transaction(this.db, () => {
      const resource = this.config.origin;
      const prior = this.db.prepare(
        "SELECT id, input_hash FROM requests WHERE owner_id=? AND source='local' AND client=? AND resource=? AND request_key=?",
      ).get(ownerId, localClient, resource, requestKey);
      if (prior) {
        if (prior.input_hash !== inputHash) throw conflict();
        return this.get(ownerId, prior.id);
      }
      this.expire(now);
      const target = this.db.prepare(
        "SELECT targets.*, secrets.current_version FROM targets JOIN secrets ON secrets.id=targets.secret_id AND secrets.owner_id=targets.owner_id " +
        "WHERE targets.owner_id=? AND targets.id=? AND secrets.status='ACTIVE' AND secrets.kind='synthetic'",
      ).get(ownerId, targetRef);
      if (!target) throw notFound();
      if (!this.fixtures?.has(target.fixture)) throw forbidden();
      const busy = this.db.prepare(
        "SELECT id FROM requests WHERE owner_id=? AND action=? AND target_id=? " +
        "AND state IN ('PENDING','APPROVED','CLAIMED','RUNNING','CANCEL_REQUESTED','UNKNOWN')",
      ).get(ownerId, actionId, targetRef);
      if (busy) throw conflict();
      const id = randomUUID();
      const expiresAt = now + 10 * minute;
      const digest = this.digest({
        id, owner_id: ownerId, source: 'local', client: localClient, resource, action: actionId,
        target_id: targetRef, fixture: target.fixture, secret_id: target.secret_id, version: target.current_version,
        params: paramsText, expires_at: expiresAt,
      });
      this.db.prepare(
        'INSERT INTO requests (id, owner_id, source, client, resource, request_key, input_hash, digest, action, target_id, ' +
        "secret_id, version, fixture, params, state, created_at, expires_at) VALUES (?, ?, 'local', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)",
      ).run(id, ownerId, localClient, resource, requestKey, inputHash, digest, actionId, targetRef,
        target.secret_id, target.current_version, target.fixture, paramsText, now, expiresAt);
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
      source: row.source,
      permission: 'read-only',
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

  list(ownerId) {
    return this.db.prepare(
      'SELECT requests.*, targets.alias AS target_alias FROM requests JOIN targets ON targets.id=requests.target_id ' +
      'WHERE requests.owner_id=? ORDER BY requests.created_at DESC, requests.id LIMIT 100',
    ).all(ownerId).map(row => this.view(row));
  }

  validTarget(row) {
    const entry = this.db.prepare(
      'SELECT targets.fixture, secrets.kind FROM targets JOIN secrets ON secrets.id=targets.secret_id AND secrets.owner_id=targets.owner_id ' +
      "WHERE targets.id=? AND targets.owner_id=? AND targets.secret_id=? AND secrets.status='ACTIVE' AND secrets.current_version=?",
    ).get(row.target_id, row.owner_id, row.secret_id, row.version);
    return entry?.fixture === row.fixture && entry.kind === 'synthetic' &&
      this.fixtures?.has(row.fixture) && this.digest(row) === row.digest;
  }

  pending(ownerId, id) {
    const row = this.row(ownerId, id);
    if (row.state === 'EXPIRED' || row.state === 'PENDING' && row.expires_at <= this.clock()) throw expired();
    if (row.state !== 'PENDING' || !this.validTarget(row)) throw conflict();
    return row;
  }

  approve(session, authenticator, original) {
    return transaction(this.db, () => {
      const row = this.pending(session.owner_id, original.id);
      const now = this.clock();
      if (original.digest !== row.digest || !sessionForId(this.db, session.id, now)) throw forbidden();
      const approval = this.db.prepare('SELECT id FROM authenticators WHERE id=? AND owner_id=? AND disabled=0')
        .get(authenticator.id, session.owner_id);
      if (!approval) throw forbidden();
      this.db.prepare('UPDATE requests SET approved_at=?, claim_until=?, approval_session=?, approval_authenticator=? WHERE id=?')
        .run(now, Math.min(row.expires_at, now + minute), session.id, approval.id, row.id);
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

  claim() {
    const now = this.clock();
    return transaction(this.db, () => {
      this.expire(now);
      const row = this.db.prepare("SELECT * FROM requests WHERE state='APPROVED' AND claim_until>? ORDER BY created_at, id LIMIT 1").get(now);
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
      const current = this.state(row, expected) ?? this.state(row, 'CANCEL_REQUESTED');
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
      try {
        const signal = AbortSignal.timeout(Math.max(1, Math.min(10_000, row.expires_at - this.clock())));
        result = requestResult(await this.fixtures.get(row.fixture)(value, signal));
      } catch {
        this.outcome(row, 'UNKNOWN', 'ACTION_OUTCOME_UNKNOWN');
        return;
      }
      this.outcome(row, 'SUCCEEDED', null, result);
    } finally {
      value?.fill(0);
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

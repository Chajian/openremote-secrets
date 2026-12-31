import { createPrivateKey, randomUUID } from 'node:crypto';
import { audit, invalidateRequests, transaction } from './db.mjs';
import { encryptionContext } from './kms.mjs';
import { conflict, invalid, notFound, unauthorized } from './common.mjs';
import { sessionForId } from './identity.mjs';
import { parseSshCredential } from './executors/ssh.mjs';

export const kinds = ['ssh_private_key', 'gitlab_api_token', 'gitlab_runner_token', 'synthetic'];

function credentialBytes(kind, value, testFixtures) {
  if (kind === 'ssh_private_key') {
    // Keep older PKCS#8 values readable, and validate OpenSSH identities with the executor's parser.
    try {
      if (value.startsWith('-----BEGIN PRIVATE KEY-----')) {
        if (!['ed25519', 'ec', 'rsa'].includes(createPrivateKey(value).asymmetricKeyType)) throw invalid();
      } else {
        parseSshCredential(value.trim());
      }
    } catch {
      throw invalid();
    }
  } else if (kind === 'synthetic') {
    if (!testFixtures || !/^synthetic\.[A-Za-z0-9._-]{12,128}$/.test(value)) throw invalid();
  } else {
    if (!['gitlab_api_token', 'gitlab_runner_token'].includes(kind) || !/^[A-Za-z0-9_-]{12,512}$/.test(value)) throw invalid();
  }
  return Buffer.from(value);
}

export class Vault {
  constructor({ db, config, kms, clock, fixtures }) {
    this.db = db;
    this.config = config;
    this.kms = kms;
    this.clock = clock;
    this.fixtures = fixtures;
  }

  metadata(ownerId) {
    return this.db.prepare(
      'SELECT id, alias, kind, current_version AS version, status, created_at AS createdAt, last_used_at AS lastUsedAt ' +
      "FROM secrets WHERE owner_id=? AND status!='DELETED' ORDER BY created_at DESC LIMIT 100",
    ).all(ownerId);
  }

  get(ownerId, id) {
    const row = this.db.prepare("SELECT * FROM secrets WHERE owner_id=? AND id=? AND status!='DELETED'").get(ownerId, id);
    if (!row) throw notFound();
    return row;
  }

  async persist(session, payload, id) {
    const { owner_id: ownerId } = session;
    const before = id ? this.get(ownerId, id) : null;
    if (before && (before.status !== 'ACTIVE' || before.current_version !== payload.expectedVersion)) throw conflict();
    const secretId = id ?? randomUUID();
    const version = before ? before.current_version + 1 : 1;
    const kind = before?.kind ?? payload.kind;
    const value = credentialBytes(kind, payload.value, Boolean(this.fixtures));
    // The application does not retain the request-body reference to the cleartext.
    delete payload.value;
    let cipher;
    try {
      cipher = await this.kms.seal(value, encryptionContext(this.config, ownerId, secretId, version));
    } finally {
      value.fill(0);
    }

    return transaction(this.db, () => {
      const now = this.clock();
      if (!sessionForId(this.db, session.id, now)) throw unauthorized();
      if (before) {
        const changed = this.db.prepare(
          "UPDATE secrets SET current_version=? WHERE id=? AND owner_id=? AND current_version=? AND status='ACTIVE'",
        ).run(version, id, ownerId, before.current_version);
        if (changed.changes !== 1) throw conflict();
        invalidateRequests(this.db, 'secret', id, now, 'CREDENTIAL_ROTATED');
      } else {
        const limit = this.db.prepare("SELECT COUNT(*) AS count FROM secrets WHERE owner_id=? AND status!='DELETED'").get(ownerId);
        if (limit.count >= 100) throw conflict();
        this.db.prepare(
          "INSERT INTO secrets(id, owner_id, alias, kind, current_version, status, created_at) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?)",
        ).run(secretId, ownerId, payload.alias, kind, version, now);
      }
      this.db.prepare('INSERT INTO secret_versions VALUES (?, ?, ?, ?, ?)')
        .run(secretId, version, this.kms.keyId, cipher, now);
      audit(this.db, now, ownerId, before ? 'SECRET_ROTATED' : 'SECRET_ADDED', secretId);
      return { id: secretId, version };
    });
  }

  setStatus(session, id, status) {
    return transaction(this.db, () => {
      const secret = this.get(session.owner_id, id);
      const now = this.clock();
      if (status === secret.status) return;
      const priorStates = { DISABLED: ['ACTIVE'], REVOKED: ['ACTIVE', 'DISABLED'], DELETED: ['DISABLED', 'REVOKED'] };
      if (!priorStates[status]?.includes(secret.status)) throw conflict();
      this.db.prepare('UPDATE secrets SET status=? WHERE id=?').run(status, id);
      invalidateRequests(this.db, 'secret', id, now, 'CREDENTIAL_' + status);
      if (status === 'DELETED') this.db.prepare('DELETE FROM secret_versions WHERE secret_id=?').run(id);
      audit(this.db, now, session.owner_id, 'SECRET_' + status, id);
    });
  }
}

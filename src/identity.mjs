import { randomBytes, randomUUID } from 'node:crypto';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { audit, invalidateRequests, transaction } from './db.mjs';
import { conflict, equalString, expired, forbidden, minute, opaqueToken, sha, unauthorized } from './common.mjs';

const cookieName = '__Host-ors';
const anonymousTtl = 10 * minute;
const sessionTtl = 8 * 60 * minute;
const idleTtl = 15 * minute;
const challengeTtl = 2 * minute;
const maxSetupAttempts = 8;

export function issueBootstrap(db, now) {
  const code = randomBytes(16).toString('base64url');
  transaction(db, () => {
    if (db.prepare('SELECT id FROM owner').get()) throw conflict();
    db.prepare('INSERT OR REPLACE INTO bootstrap VALUES (1, ?, ?, ?, 0)')
      .run(randomUUID(), sha(code), now + anonymousTtl);
    audit(db, now, null, 'BOOTSTRAP_OPENED');
  });
  return code;
}

export function freezeOwner(db, now) {
  transaction(db, () => {
    const owner = db.prepare('SELECT id FROM owner').get();
    if (!owner) throw conflict();
    db.prepare('UPDATE owner SET frozen=1 WHERE id=?').run(owner.id);
    db.prepare('DELETE FROM sessions WHERE owner_id=?').run(owner.id);
    db.prepare('UPDATE authenticators SET disabled=1 WHERE owner_id=?').run(owner.id);
    invalidateRequests(db, 'owner', owner.id, now, 'OWNER_FROZEN');
    audit(db, now, owner.id, 'OWNER_FROZEN');
  });
}

export function sessionForId(db, id, now) {
  if (!id) return;
  return db.prepare(
    'SELECT sessions.* FROM sessions LEFT JOIN owner ON owner.id=sessions.owner_id ' +
    'LEFT JOIN authenticators ON authenticators.id=sessions.authenticator_id ' +
    'WHERE sessions.id=? AND expires_at>? AND idle_until>? ' +
    'AND (sessions.owner_id IS NULL OR (owner.frozen=0 AND authenticators.disabled=0))',
  ).get(id, now, now);
}

function checkClientData(credential, origin) {
  const data = JSON.parse(Buffer.from(credential.response.clientDataJSON, 'base64url').toString('utf8'));
  if (data.crossOrigin === true || data.topOrigin && data.topOrigin !== origin) throw forbidden();
}

export class Identity {
  constructor({ db, config, clock }) {
    this.db = db;
    this.origin = config.origin;
    this.rpId = config.rpId;
    this.clock = clock;
  }

  session(request, touch = false) {
    const cookies = (request.headers.cookie ?? '').split(';').map(cookie => cookie.trim());
    const matches = cookies.filter(cookie => cookie.startsWith(cookieName + '='));
    if (matches.length !== 1) return;
    const token = matches[0].slice(cookieName.length + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return;
    const now = this.clock();
    const session = sessionForId(this.db, sha(token), now);
    if (session?.owner_id && touch) {
      this.db.prepare('UPDATE sessions SET idle_until=? WHERE id=?')
        .run(Math.min(session.expires_at, now + idleTtl), session.id);
    }
    return session;
  }

  makeSession(reply, previous, ownerId = null, authenticatorId = null) {
    const token = opaqueToken();
    const csrf = opaqueToken();
    const now = this.clock();
    const ttl = ownerId ? sessionTtl : anonymousTtl;
    transaction(this.db, () => {
      this.db.prepare('DELETE FROM sessions WHERE expires_at<=? OR idle_until<=?').run(now, now);
      if (ownerId && !this.db.prepare(
        'SELECT authenticators.id FROM authenticators JOIN owner ON owner.id=owner_id WHERE authenticators.id=? AND owner_id=? AND disabled=0 AND owner.frozen=0',
      ).get(authenticatorId, ownerId)) throw unauthorized();
      if (previous) this.db.prepare('DELETE FROM sessions WHERE id=?').run(previous.id);
      this.db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?)')
        .run(sha(token), ownerId, authenticatorId, csrf, now + ttl, now + (ownerId ? idleTtl : ttl));
      if (ownerId) audit(this.db, now, ownerId, 'SESSION_OPENED');
    });
    reply.header('Set-Cookie', cookieName + '=' + token +
      '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' + ttl / 1000);
    return { csrf, authenticated: ownerId !== null, setupRequired: !this.db.prepare('SELECT id FROM owner').get() };
  }

  sessionInfo(request, reply) {
    const session = this.session(request, true);
    if (!session) return this.makeSession(reply);
    return {
      csrf: session.csrf,
      authenticated: session.owner_id !== null,
      setupRequired: !this.db.prepare('SELECT id FROM owner').get(),
    };
  }

  require(request, { owner = false, write = false } = {}) {
    const session = this.session(request, true);
    if (!session || owner && !session.owner_id) throw unauthorized();
    if (write && !equalString(request.headers['x-csrf-token'], session.csrf)) throw forbidden();
    return session;
  }

  logout(session, reply) {
    transaction(this.db, () => {
      this.db.prepare('DELETE FROM sessions WHERE id=?').run(session.id);
      invalidateRequests(this.db, 'approvalSession', session.id, this.clock(), 'SESSION_REVOKED');
      audit(this.db, this.clock(), session.owner_id, 'SESSION_CLOSED');
    });
    reply.header('Set-Cookie', cookieName + '=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');
  }

  saveChallenge(session, purpose, subject, value, maxUntil = Infinity) {
    const now = this.clock();
    const id = randomUUID();
    const expiresAt = Math.min(now + challengeTtl, maxUntil);
    if (expiresAt <= now) throw expired();
    this.db.prepare('INSERT OR REPLACE INTO challenges VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, session.id, purpose, subject, value, expiresAt);
    return id;
  }

  consumeChallenge(session, purpose, id) {
    const row = this.db.prepare('DELETE FROM challenges WHERE id=? AND session_id=? AND purpose=? RETURNING *')
      .get(id, session.id, purpose);
    if (!row || row.expires_at <= this.clock()) throw expired();
    return row;
  }

  async registration(session, purpose, ownerId, maxUntil) {
    const existing = this.db.prepare('SELECT id, transports FROM authenticators WHERE owner_id=?').all(ownerId);
    const options = await generateRegistrationOptions({
      rpName: 'OpenRemote Secrets',
      rpID: this.rpId,
      userName: 'owner',
      userID: Buffer.from(ownerId),
      userDisplayName: 'Local owner',
      timeout: challengeTtl,
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      excludeCredentials: existing.map(item => ({ id: item.id, transports: JSON.parse(item.transports) })),
      supportedAlgorithmIDs: [-7, -257, -8],
    });
    return { challengeId: this.saveChallenge(session, purpose, ownerId, options.challenge, maxUntil), options };
  }

  async setupBegin(session, code) {
    if (session.owner_id) throw forbidden();
    const now = this.clock();
    const row = transaction(this.db, () => {
      if (this.db.prepare('SELECT id FROM owner').get()) return;
      const boot = this.db.prepare('SELECT * FROM bootstrap WHERE expires_at>? AND attempts<?').get(now, maxSetupAttempts);
      if (!boot) return;
      this.db.prepare('UPDATE bootstrap SET attempts=attempts+1').run();
      if (equalString(sha(code), boot.code_hash)) return boot;
    });
    if (!row) throw forbidden();
    return this.registration(session, 'setup', row.owner_id, row.expires_at);
  }

  async verifyRegistration(challenge, response) {
    let verified;
    try {
      checkClientData(response, this.origin);
      verified = await verifyRegistrationResponse({
        response,
        expectedChallenge: challenge.value,
        expectedOrigin: this.origin,
        expectedRPID: this.rpId,
        requireUserVerification: true,
      });
    } catch {
      throw forbidden();
    }
    if (!verified.verified || !verified.registrationInfo) throw forbidden();
    return verified.registrationInfo.credential;
  }

  insertAuthenticator(ownerId, credential, now) {
    this.db.prepare('INSERT INTO authenticators(id, owner_id, public_key, counter, transports, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(credential.id, ownerId, credential.publicKey, credential.counter, JSON.stringify(credential.transports ?? []), now);
    audit(this.db, now, ownerId, 'AUTHENTICATOR_ADDED');
  }

  async setupFinish(session, reply, { challengeId, credential }) {
    if (session.owner_id) throw forbidden();
    const challenge = this.consumeChallenge(session, 'setup', challengeId);
    const registration = await this.verifyRegistration(challenge, credential);
    const now = this.clock();
    transaction(this.db, () => {
      const boot = this.db.prepare('SELECT owner_id FROM bootstrap WHERE expires_at>?').get(now);
      if (!boot || boot.owner_id !== challenge.subject || this.db.prepare('SELECT id FROM owner').get()) throw expired();
      if (!sessionForId(this.db, session.id, now)) throw unauthorized();
      this.db.prepare('INSERT INTO owner(id, singleton) VALUES (?, 1)').run(boot.owner_id);
      this.insertAuthenticator(boot.owner_id, registration, now);
      this.db.exec("DELETE FROM bootstrap; DELETE FROM challenges WHERE purpose='setup';");
      audit(this.db, now, boot.owner_id, 'OWNER_CREATED');
    });
    return this.makeSession(reply, session, challenge.subject, registration.id);
  }

  async authentication(session, purpose, subject = '', maxUntil) {
    const options = await generateAuthenticationOptions({
      rpID: this.rpId,
      userVerification: 'required',
      timeout: challengeTtl,
    });
    return { challengeId: this.saveChallenge(session, purpose, subject, options.challenge, maxUntil), options };
  }

  async verify(session, challenge, credential) {
    const authenticator = this.db.prepare(
      'SELECT authenticators.* FROM authenticators JOIN owner ON owner.id=owner_id ' +
      'WHERE authenticators.id=? AND disabled=0 AND owner.frozen=0',
    ).get(credential.id ?? '');
    if (!authenticator || session.owner_id && authenticator.owner_id !== session.owner_id) throw forbidden();
    const userHandle = credential.response?.userHandle;
    if (userHandle && !equalString(userHandle, Buffer.from(authenticator.owner_id).toString('base64url'))) {
      throw forbidden();
    }
    let result;
    try {
      checkClientData(credential, this.origin);
      result = await verifyAuthenticationResponse({
        response: credential,
        expectedChallenge: challenge.value,
        expectedOrigin: this.origin,
        expectedRPID: this.rpId,
        credential: {
          id: authenticator.id,
          publicKey: authenticator.public_key,
          counter: authenticator.counter,
        },
        requireUserVerification: true,
      });
    } catch {
      throw forbidden();
    }
    if (!result.verified) throw forbidden();
    transaction(this.db, () => {
      if (!sessionForId(this.db, session.id, this.clock())) throw unauthorized();
      const updated = this.db.prepare(
        'UPDATE authenticators SET counter=? WHERE id=? AND counter=? AND disabled=0 ' +
        'AND EXISTS (SELECT 1 FROM owner WHERE owner.id=authenticators.owner_id AND owner.frozen=0)',
      ).run(result.authenticationInfo.newCounter, authenticator.id, authenticator.counter);
      if (updated.changes !== 1) throw forbidden();
    });
    return authenticator;
  }

  async loginFinish(session, reply, { challengeId, credential }) {
    if (session.owner_id) throw forbidden();
    const challenge = this.consumeChallenge(session, 'login', challengeId);
    const authenticator = await this.verify(session, challenge, credential);
    return this.makeSession(reply, session, authenticator.owner_id, authenticator.id);
  }

  async authorize(session, purpose, scope, { challengeId, credential }) {
    const challenge = this.consumeChallenge(session, purpose, challengeId);
    if (!equalString(challenge.subject, scope)) throw forbidden();
    return this.verify(session, challenge, credential);
  }

  async backupFinish(session, { challengeId, credential }) {
    const challenge = this.consumeChallenge(session, 'backup', challengeId);
    const registration = await this.verifyRegistration(challenge, credential);
    const now = this.clock();
    transaction(this.db, () => {
      if (!sessionForId(this.db, session.id, now)) throw unauthorized();
      const existing = this.db.prepare('SELECT COUNT(*) AS count FROM authenticators WHERE owner_id=? AND disabled=0').get(session.owner_id);
      if (existing.count >= 8 || this.db.prepare('SELECT id FROM authenticators WHERE id=?').get(registration.id)) throw conflict();
      this.insertAuthenticator(session.owner_id, registration, now);
    });
  }

  factorList(session) {
    return this.db.prepare(
      'SELECT id, created_at AS createdAt, disabled FROM authenticators WHERE owner_id=? ORDER BY created_at',
    ).all(session.owner_id).map(row => ({ ...row, disabled: Boolean(row.disabled), current: row.id === session.authenticator_id }));
  }

  disableFactor(session, id) {
    transaction(this.db, () => {
      const now = this.clock();
      const factor = this.db.prepare('SELECT id FROM authenticators WHERE owner_id=? AND id=? AND disabled=0')
        .get(session.owner_id, id);
      if (!factor || id === session.authenticator_id) throw conflict();
      const sessions = this.db.prepare('SELECT id FROM sessions WHERE authenticator_id=?').all(id);
      for (const current of sessions) invalidateRequests(this.db, 'approvalSession', current.id, now, 'AUTHENTICATOR_DISABLED');
      this.db.prepare('DELETE FROM sessions WHERE authenticator_id=?').run(id);
      this.db.prepare('UPDATE authenticators SET disabled=1 WHERE id=?').run(id);
      audit(this.db, now, session.owner_id, 'AUTHENTICATOR_DISABLED');
    });
  }
}

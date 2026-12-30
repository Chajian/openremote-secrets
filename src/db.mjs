import { DatabaseSync, backup } from 'node:sqlite';
import { chmodSync, linkSync, readFileSync, rmSync, statSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { conflict } from './common.mjs';

const migrations = [new URL('../migrations/001-initial.sql', import.meta.url), new URL('../migrations/002-executors.sql', import.meta.url),
  new URL('../migrations/003-core-context.sql', import.meta.url)];
const schemaVersion = migrations.length;

export function transaction(db, process) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = process();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

export function openDb(config, { existing = false } = {}) {
  if (existing) statSync(config.dbPath);
  const db = new DatabaseSync(config.dbPath);
  try {
    chmodSync(config.dbPath, 0o600);
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=2000;');
    const version = db.prepare('PRAGMA user_version').get().user_version;
    if (version > schemaVersion) throw Error('Unsupported database schema');
    db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
    transaction(db, () => {
      const current = db.prepare('PRAGMA user_version').get().user_version;
      for (let i = current; i < schemaVersion; i++) {
        db.exec(readFileSync(migrations[i], 'utf8'));
        db.exec('PRAGMA user_version=' + (i + 1));
      }
      const values = [config.environment, config.tenantId, config.origin, config.keyId];
      db.prepare('INSERT OR IGNORE INTO deployment VALUES (1, ?, ?, ?, ?)').run(...values);
      const record = db.prepare('SELECT environment, tenant_id, origin, key_id FROM deployment').get();
      if (Object.values(record).some((value, i) => value !== values[i])) {
        throw Error('Database deployment binding mismatch');
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function servingLock(dbPath) {
  // A separate SQLite file holds an OS-released exclusive lock for the process lifetime.
  const lock = new DatabaseSync(dbPath + '.serving');
  try {
    chmodSync(dbPath + '.serving', 0o600);
    lock.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;');
    return () => lock.close();
  } catch {
    lock.close();
    throw Error('Database already in service or unavailable');
  }
}

export function audit(db, now, ownerId, event, objectId = null, outcome = 'OK', context = {}) {
  db.prepare('INSERT INTO audit(recorded_at, owner_id, event, object_id, action, target_id, outcome) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(now, ownerId, event, objectId, context.action ?? null, context.target_id ?? null, outcome);
}

export function changeRequest(db, row, now, state, reason = null, result = null) {
  const terminal = ['SUCCEEDED', 'FAILED', 'CANCELLED', 'DENIED', 'EXPIRED', 'UNKNOWN'].includes(state);
  const update = db.prepare('UPDATE requests SET state=?, reason=?, finished_at=?, result=? WHERE id=? AND state=?')
    .run(state, reason, terminal ? now : null, result === null ? null : JSON.stringify(result), row.id, row.state);
  if (update.changes !== 1) throw conflict();
  audit(db, now, row.owner_id, 'REQUEST_' + state, row.id, reason ?? 'OK', row);
}

export function invalidateRequests(db, selector, value, now, reason) {
  const predicates = {
    secret: 'secret_id=?',
    owner: 'owner_id=?',
    approvalSession: 'approval_session=?',
  };
  for (const row of db.prepare('SELECT * FROM requests WHERE ' + predicates[selector] +
    " AND state IN ('PENDING', 'APPROVED', 'CLAIMED', 'RUNNING')").all(value)) {
    if (row.state === 'PENDING' || row.state === 'APPROVED') {
      changeRequest(db, row, now, 'CANCELLED', reason);
    } else if (row.state === 'RUNNING') {
      changeRequest(db, row, now, 'CANCEL_REQUESTED', reason);
    }
    // CLAIMED precedes any action. The worker rechecks the invalidation before RUNNING.
  }
}

export function recoverRequests(db, now, restore = false) {
  transaction(db, () => {
    for (const row of db.prepare("SELECT * FROM requests WHERE state IN ('CLAIMED','RUNNING','CANCEL_REQUESTED')").all()) {
      changeRequest(db, row, now, 'UNKNOWN', restore ? 'RESTORED_OUTCOME_UNKNOWN' : 'PROCESS_OUTCOME_UNKNOWN');
    }
    if (restore) {
      for (const row of db.prepare("SELECT * FROM requests WHERE state IN ('PENDING','APPROVED')").all()) {
        changeRequest(db, row, now, 'EXPIRED', 'RESTORED_AUTHORIZATION_LOST');
      }
      for (const credential of db.prepare("SELECT id, owner_id FROM secrets WHERE status='ACTIVE'").all()) {
        db.prepare("UPDATE secrets SET status='DISABLED' WHERE id=?").run(credential.id);
        audit(db, now, credential.owner_id, 'SECRET_DISABLED', credential.id, 'RESTORED_REVALIDATION_REQUIRED');
      }
      db.exec('DELETE FROM sessions; DELETE FROM bootstrap;');
      audit(db, now, null, 'BACKUP_RECOVERED');
    }
  });
}

export async function backupDb(db, destination) {
  const temp = destination + '.' + randomUUID() + '.tmp';
  try {
    await backup(db, temp);
    chmodSync(temp, 0o600);
    linkSync(temp, destination);
  } finally {
    rmSync(temp, { force: true });
  }
}

export function schemaOk(db) {
  return db.prepare('PRAGMA user_version').get().user_version === schemaVersion &&
    Boolean(db.prepare('SELECT id FROM deployment WHERE id=1').get());
}

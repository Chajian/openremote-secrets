CREATE TABLE deployment (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  environment TEXT NOT NULL, tenant_id TEXT NOT NULL, origin TEXT NOT NULL, key_id TEXT NOT NULL
) STRICT;
CREATE TABLE owner (
  id TEXT PRIMARY KEY, singleton INTEGER NOT NULL UNIQUE CHECK (singleton = 1),
  frozen INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0, 1))
) STRICT;
CREATE TABLE bootstrap (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  owner_id TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE authenticators (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owner(id),
  public_key BLOB NOT NULL, counter INTEGER NOT NULL, transports TEXT NOT NULL,
  created_at INTEGER NOT NULL, disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1))
) STRICT;
CREATE TABLE sessions (
  id TEXT PRIMARY KEY, owner_id TEXT REFERENCES owner(id),
  authenticator_id TEXT REFERENCES authenticators(id),
  csrf TEXT NOT NULL, expires_at INTEGER NOT NULL, idle_until INTEGER NOT NULL
) STRICT;
CREATE INDEX session_expiry ON sessions (expires_at, idle_until);
CREATE TABLE challenges (
  id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL, subject TEXT NOT NULL, value TEXT NOT NULL, expires_at INTEGER NOT NULL,
  UNIQUE(session_id, purpose)
) STRICT;
CREATE TABLE secrets (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owner(id),
  alias TEXT NOT NULL, kind TEXT NOT NULL, current_version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DISABLED', 'REVOKED', 'DELETED')),
  created_at INTEGER NOT NULL, last_used_at INTEGER
) STRICT;
CREATE TABLE secret_versions (
  secret_id TEXT NOT NULL REFERENCES secrets(id), version INTEGER NOT NULL,
  key_id TEXT NOT NULL, cipher BLOB NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (secret_id, version)
) STRICT;
CREATE TABLE targets (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owner(id),
  alias TEXT NOT NULL, fixture TEXT NOT NULL, secret_id TEXT NOT NULL REFERENCES secrets(id),
  UNIQUE(owner_id, fixture)
) STRICT;
CREATE TABLE requests (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owner(id),
  source TEXT NOT NULL CHECK (source = 'local'), client TEXT NOT NULL, resource TEXT NOT NULL,
  request_key TEXT NOT NULL, input_hash TEXT NOT NULL, digest TEXT NOT NULL, action TEXT NOT NULL,
  target_id TEXT NOT NULL REFERENCES targets(id),
  secret_id TEXT NOT NULL REFERENCES secrets(id), version INTEGER NOT NULL,
  fixture TEXT NOT NULL, params TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN (
    'PENDING', 'APPROVED', 'CLAIMED', 'RUNNING', 'SUCCEEDED', 'DENIED', 'CANCELLED',
    'CANCEL_REQUESTED', 'EXPIRED', 'FAILED', 'UNKNOWN'
  )),
  reason TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, claim_until INTEGER,
  approved_at INTEGER, approval_session TEXT, approval_authenticator TEXT,
  lease_id TEXT, claimed_at INTEGER, started_at INTEGER, finished_at INTEGER, result TEXT,
  UNIQUE(owner_id, source, client, resource, request_key)
) STRICT;
CREATE UNIQUE INDEX requests_target_lock ON requests(owner_id, action, target_id)
  WHERE state IN ('PENDING', 'APPROVED', 'CLAIMED', 'RUNNING', 'CANCEL_REQUESTED', 'UNKNOWN');
CREATE INDEX requests_queue ON requests(state, created_at);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY, recorded_at INTEGER NOT NULL, owner_id TEXT REFERENCES owner(id),
  event TEXT NOT NULL, object_id TEXT, action TEXT, target_id TEXT, outcome TEXT NOT NULL
) STRICT;
CREATE INDEX audit_owner ON audit(owner_id, id);

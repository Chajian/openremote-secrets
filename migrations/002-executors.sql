ALTER TABLE targets ADD COLUMN policy_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN policy_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE requests ADD COLUMN write_intent_at INTEGER;
ALTER TABLE requests ADD COLUMN write_confirmed_at INTEGER;
ALTER TABLE requests ADD COLUMN policy_summary TEXT NOT NULL DEFAULT '{}';
ALTER TABLE requests ADD COLUMN effect_key TEXT;
CREATE UNIQUE INDEX requests_effect_lock ON requests(effect_key)
  WHERE effect_key IS NOT NULL AND state IN ('PENDING','APPROVED','CLAIMED','RUNNING','CANCEL_REQUESTED','UNKNOWN');

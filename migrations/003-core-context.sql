ALTER TABLE requests ADD COLUMN core_binding TEXT;
ALTER TABLE requests ADD COLUMN core_ref TEXT;
ALTER TABLE requests ADD COLUMN core_web_ref TEXT;
CREATE INDEX requests_core_ref ON requests(core_ref) WHERE core_ref IS NOT NULL;

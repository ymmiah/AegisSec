-- One-time DBA migration for private, opt-in durable request handoff.
BEGIN;
CREATE SCHEMA aegissec_handoff;
CREATE TABLE aegissec_handoff.boundaries (
    tenant text PRIMARY KEY,
    key_check text NOT NULL CHECK (key_check ~ '^[0-9a-f]{64}$')
);
CREATE TABLE aegissec_handoff.requests (
    ordinal bigint GENERATED ALWAYS AS IDENTITY,
    tenant text NOT NULL REFERENCES aegissec_handoff.boundaries,
    operation text NOT NULL CHECK (operation ~ '^[0-9a-f]{64}$'),
    metadata text NOT NULL CHECK (octet_length(metadata) <= 4096),
    payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 1 AND 65536),
    tag text NOT NULL CHECK (tag ~ '^[0-9a-f]{64}$'),
    state text NOT NULL CHECK (state IN
        ('QUEUED','CLAIMED','COMMITTED','DUPLICATE','BLOCKED','UNCONFIRMED')),
    PRIMARY KEY (tenant,operation)
);
CREATE INDEX handoff_queue_order ON aegissec_handoff.requests (tenant,state,ordinal);
REVOKE ALL ON SCHEMA aegissec_handoff FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aegissec_handoff FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA aegissec_handoff FROM PUBLIC;
COMMIT;
-- DBA provisions least-privilege sender/worker roles and tenant isolation.
-- No runtime DELETE, TRUNCATE, or updates to payload/metadata/tag.
-- Payload storage is sensitive: approved encryption, backup and retention required.

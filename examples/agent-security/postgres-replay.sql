-- One-time DBA migration. Run in an approved dedicated database.
-- Do not rerun to reset state; never grant schema ownership to gateway roles.
BEGIN;
CREATE SCHEMA aegissec_replay;
CREATE TABLE aegissec_replay.boundaries (
    tenant text NOT NULL,
    audience text NOT NULL,
    last_now bigint NOT NULL DEFAULT -1,
    PRIMARY KEY (tenant, audience)
);
CREATE TABLE aegissec_replay.nonces (
    tenant text NOT NULL,
    audience text NOT NULL,
    sender text NOT NULL,
    nonce text NOT NULL CHECK (nonce ~ '^[0-9a-f]{32}$'),
    expires bigint NOT NULL,
    PRIMARY KEY (tenant, audience, sender, nonce),
    FOREIGN KEY (tenant, audience) REFERENCES aegissec_replay.boundaries
);
CREATE INDEX replay_expiry ON aegissec_replay.nonces (tenant, audience, expires);
REVOKE ALL ON SCHEMA aegissec_replay FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aegissec_replay FROM PUBLIC;
COMMIT;
-- DBA provisions a boundary and least-privilege gateway role separately.
-- Grant schema USAGE, boundaries SELECT and UPDATE(last_now),
-- nonces SELECT, INSERT, DELETE. Enforce tenant isolation via separate
-- databases/roles or independently reviewed RLS; no shared untrusted role.

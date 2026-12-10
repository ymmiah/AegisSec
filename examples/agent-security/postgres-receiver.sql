-- One-time DBA migration, following shared containment, policy and identity.
BEGIN;
CREATE SCHEMA aegissec_receiver;
CREATE TABLE aegissec_receiver.boundaries (
    tenant text PRIMARY KEY REFERENCES aegissec_control.boundaries
);
CREATE TABLE aegissec_receiver.operations (
    tenant text NOT NULL REFERENCES aegissec_receiver.boundaries,
    audience text NOT NULL,
    sender text NOT NULL,
    recipient text NOT NULL,
    operation_id text NOT NULL,
    nonce text NOT NULL CHECK (nonce ~ '^[0-9a-f]{32}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    policy_revision bigint NOT NULL,
    committed_at bigint NOT NULL,
    PRIMARY KEY (tenant,audience,sender,recipient,operation_id),
    UNIQUE (tenant,audience,sender,nonce)
);
REVOKE ALL ON SCHEMA aegissec_receiver FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aegissec_receiver FROM PUBLIC;
COMMIT;
-- DBA grants SELECT/INSERT on operations only, plus necessary control and
-- business-table access. No DELETE or UPDATE on operations by runtime roles.
-- Separate tenant databases/roles or independently reviewed RLS required.

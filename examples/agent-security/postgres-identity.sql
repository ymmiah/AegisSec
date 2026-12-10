-- One-time migration after postgres-containment.sql. No destructive reset.
BEGIN;
CREATE TABLE aegissec_control.identity_boundaries (
    tenant text NOT NULL REFERENCES aegissec_control.boundaries,
    audience text NOT NULL,
    PRIMARY KEY (tenant,audience)
);
CREATE TABLE aegissec_control.identity_principals (
    tenant text NOT NULL,
    audience text NOT NULL,
    sender text NOT NULL,
    revoked boolean NOT NULL,
    PRIMARY KEY (tenant,audience,sender),
    FOREIGN KEY (tenant,audience) REFERENCES aegissec_control.identity_boundaries
);
CREATE TABLE aegissec_control.identity_credentials (
    tenant text NOT NULL,
    audience text NOT NULL,
    key_id text NOT NULL,
    sender text NOT NULL,
    secret_ref text NOT NULL,
    fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    valid_from bigint NOT NULL,
    valid_until bigint NOT NULL CHECK (valid_until > valid_from),
    revoked boolean NOT NULL,
    PRIMARY KEY (tenant,audience,key_id),
    UNIQUE (tenant,secret_ref),
    UNIQUE (tenant,fingerprint),
    FOREIGN KEY (tenant,audience,sender) REFERENCES aegissec_control.identity_principals
);
CREATE TABLE aegissec_control.identity_audit (
    tenant text NOT NULL,
    audience text NOT NULL,
    approval_id text NOT NULL CHECK (approval_id ~ '^[0-9a-f]{32}$'),
    accepted_at bigint NOT NULL,
    action text NOT NULL CHECK (action IN ('REGISTER','ADD','REVOKE_KEY','REVOKE_SENDER')),
    sender text NOT NULL,
    key_id text NOT NULL,
    requester text NOT NULL,
    approver text NOT NULL CHECK (approver <> requester),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant,audience,approval_id),
    FOREIGN KEY (tenant,audience) REFERENCES aegissec_control.identity_boundaries
);
REVOKE ALL ON aegissec_control.identity_boundaries,aegissec_control.identity_principals,
    aegissec_control.identity_credentials,aegissec_control.identity_audit FROM PUBLIC;
COMMIT;
-- DBA grants separate read and administrative privileges. No DELETE or
-- schema ownership to runtime roles. Use tenant-isolated DBs or reviewed RLS.

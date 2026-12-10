-- One-time DBA migration in an approved dedicated database. No reset.
BEGIN;
CREATE SCHEMA aegissec_delivery;
CREATE TABLE aegissec_delivery.boundaries (
    tenant text PRIMARY KEY,
    key_check text NOT NULL CHECK (key_check ~ '^[0-9a-f]{64}$'),
    seq bigint NOT NULL CHECK (seq >= 0),
    head text NOT NULL CHECK (head ~ '^[0-9a-f]{64}$')
);
CREATE TABLE aegissec_delivery.operations (
    tenant text NOT NULL REFERENCES aegissec_delivery.boundaries,
    operation text NOT NULL CHECK (operation ~ '^[0-9a-f]{64}$'),
    state text NOT NULL CHECK (state IN ('PENDING','CONFIRMED','UNCONFIRMED')),
    PRIMARY KEY (tenant,operation)
);
CREATE TABLE aegissec_delivery.events (
    tenant text NOT NULL,
    seq bigint NOT NULL CHECK (seq > 0),
    operation text NOT NULL,
    event text NOT NULL CHECK (event IN ('PENDING','CONFIRMED','UNCONFIRMED')),
    recorded_at bigint NOT NULL,
    previous text NOT NULL CHECK (previous ~ '^[0-9a-f]{64}$'),
    tag text NOT NULL CHECK (tag ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant,seq),
    FOREIGN KEY (tenant,operation) REFERENCES aegissec_delivery.operations
);
REVOKE ALL ON SCHEMA aegissec_delivery FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aegissec_delivery FROM PUBLIC;
COMMIT;
-- Grant only required privileges to dedicated tenant roles. No DELETE,
-- UPDATE on events, TRUNCATE, or schema ownership to runtime roles.
-- Use dedicated tenant databases or independently reviewed RLS.

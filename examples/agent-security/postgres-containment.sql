-- One-time migration in a dedicated approved PostgreSQL database.
-- Do not drop or recreate an existing control plane.
BEGIN;
CREATE SCHEMA aegissec_control;
CREATE TABLE aegissec_control.boundaries (
    tenant text PRIMARY KEY,
    last_now bigint NOT NULL DEFAULT -1
);
CREATE TABLE aegissec_control.holds (
    tenant text NOT NULL REFERENCES aegissec_control.boundaries,
    protocol text NOT NULL CHECK (protocol IN ('mcp','a2a')),
    endpoint text NOT NULL,
    principal text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    hold_until bigint NOT NULL CHECK (hold_until >= 0),
    PRIMARY KEY (tenant, protocol, endpoint, principal)
);
CREATE TABLE aegissec_control.approvals (
    tenant text NOT NULL REFERENCES aegissec_control.boundaries,
    approval_id text NOT NULL CHECK (approval_id ~ '^[0-9a-f]{32}$'),
    accepted_at bigint NOT NULL,
    plan_json text NOT NULL,
    PRIMARY KEY (tenant, approval_id)
);
REVOKE ALL ON SCHEMA aegissec_control FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA aegissec_control FROM PUBLIC;
COMMIT;
-- Provision tenant rows explicitly. Separate databases or independently
-- reviewed row-level security and roles are required for tenant isolation.
-- Dispatch role: schema USAGE, boundaries SELECT and UPDATE(last_now),
-- holds SELECT. Administrative role additionally needs holds INSERT/UPDATE
-- and approvals SELECT/INSERT. Never grant DELETE or schema ownership.

-- One-time migration AFTER postgres-containment.sql.
-- Use an approved dedicated database; never reset an existing policy.
BEGIN;
CREATE TABLE aegissec_control.policy_revisions (
    tenant text NOT NULL REFERENCES aegissec_control.boundaries,
    revision bigint NOT NULL CHECK (revision >= 0),
    rules text NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (tenant, revision)
);
CREATE TABLE aegissec_control.policy_proposals (
    tenant text NOT NULL REFERENCES aegissec_control.boundaries,
    id text NOT NULL,
    expected_revision bigint NOT NULL,
    rules text NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    proposer text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    reviewer text,
    published_at bigint,
    published_revision bigint,
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, published_revision)
        REFERENCES aegissec_control.policy_revisions (tenant, revision),
    CHECK (reviewer IS NULL OR reviewer <> proposer)
);
REVOKE ALL ON aegissec_control.policy_revisions FROM PUBLIC;
REVOKE ALL ON aegissec_control.policy_proposals FROM PUBLIC;
COMMIT;
-- Separate dispatch, proposal, review and audit privileges, plus tenant
-- isolation, must be granted by the DBA. No runtime schema ownership.

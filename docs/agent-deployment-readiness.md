# V19: operations and deployment reference

This is an opt-in administrative CLI/container, not a deployed network
gateway. The existing scanner is unaffected. No real credentials or hosts
are included. Only run in an authorised dedicated environment.

## Fresh schema installation

Review all seven SQL migrations and the manifest from a trusted commit.
The manifest checks consistency, not source authenticity. Use an approved
DBA identity and a NEW dedicated PostgreSQL 17+ database. The installer
refuses existing user schemas or public relation objects, serialises
cooperating installers, and runs the seven migrations in one transaction.
It never drops, resets, upgrades or repairs existing databases.
An ambiguous commit must be investigated; do not blindly rerun.

```bash
python -m aegissec_agent.operations --dsn-file /private/admin.dsn \
  install-fresh --approve-fresh-database
```

Install reviewed Psycopg 3 separately for this optional module. Supply the
DSN in a private file, not command-line arguments, Git or logs. Explicit
Unix socket or TLS verify-full is required by the CLI. Example DSN format
(no live secrets): host=db.example.invalid dbname=aegissec user=readonly
sslmode=verify-full sslrootcert=/run/secrets/database_ca. Supply authentication
through approved private libpq credentials. Review other libpq parameters
and environment; host config and files are trusted operator inputs.
Provision tenant rows, roles, identity, replay, policy, receiver and
handoff separately using the earlier guides. No privileges or secret
material are automatically created by this installer.

## Readiness and monitoring

```bash
python -m aegissec_agent.operations --dsn-file /private/readiness.dsn \
  readiness --tenant demo --audience mcp:gateway
```

Readiness reads one repeatable-read read-only snapshot. It checks visible
schemas, primary role, server version, tenant/audience boundaries and
canonical policy digest, and reports aggregate queue state counts and
active credential count. It never outputs payloads, secret references,
credentials or connection details. Exit 2 means structural readiness
failed or unavailable; 0 means these structural checks passed, NOT that
any key, receiver, delivery worker, network path or security control is
operationally healthy. A default-deny policy and zero active credentials
are valid provisioning states; review_required flags zero credentials,
claimed/uncertain operations or failed checks. Monitor this flag and
perform separate reconciliation and integrity checks. The optional
--require-direct-ledger flag also checks its boundary. The probe does not
verify HMAC keys, policy authorisation, role grants, all table definitions,
all data integrity or business readiness. It must not be the sole release
gate or an automatic deployment trigger.

## Container reference

Build from repository root with:

```bash
docker build -f examples/agent-security/operations.Dockerfile -t aegissec-operations:dev .
```

Use compose.operations.yml for a one-shot read-only probe against an
existing approved database. Set AEGISSEC_TENANT, AEGISSEC_AUDIENCE,
AEGISSEC_READINESS_DSN_FILE and AEGISSEC_DATABASE_CA_FILE. DSN should refer
to /run/secrets/database_ca for TLS trust. Ensure the mounted files are
readable by UID 10001 without granting broad host access. Use a separate
read-only role and tenant-isolated database or reviewed RLS; no superuser
credentials for monitoring. No exposed ports, added capabilities or
writable root filesystem. The CLI is not an always-on HTTP metrics server.
The reference base image tag and dependency ranges require digest/hash
pinning and independent image scanning before production use.

## Outstanding release evidence

Require approved native SDK authentication/delegation, independently reviewed
DB grants, KMS integration, encrypted queue storage, retention, load and
partition/failover tests, independently stored audit checkpoints, and
verified backup/restore preserving replay, policy, identity and business
operation state. Never restore stale state into an active gateway.
Exercise recovery in a disposable environment first. The CI fixture tests
fresh schema installation, refusal to reinstall, boundary checks and
aggregate reports. No real disaster recovery, live deployment or stable
release is claimed. The existing V18 reconciliation and V15 audit chain
remain distinct evidence sources.

"""Opt-in database installation and read-only operational readiness evidence.

No live gateway, secret provisioning, destructive reset or automatic repair.
Run installation only on an explicitly approved fresh dedicated database.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .control_plane import PolicyRule, _digest, _encode
from .identity_registry import _id

_ROOT = Path(__file__).resolve().parent.parent
_MIGRATIONS = (
    "postgres-replay.sql", "postgres-containment.sql", "postgres-policy.sql",
    "postgres-identity.sql", "postgres-delivery.sql", "postgres-receiver.sql",
    "postgres-handoff.sql",
)
_SCHEMAS = ("aegissec_replay", "aegissec_control", "aegissec_delivery",
            "aegissec_receiver", "aegissec_handoff")
_STATES = ("QUEUED", "CLAIMED", "COMMITTED", "DUPLICATE", "BLOCKED", "UNCONFIRMED")


def migration_plan():
    """Load only repository-owned migrations with verified manifest digests."""
    manifest = {}
    for line in (_ROOT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        digest, path = line.split("  ", 1)
        if path in manifest:
            raise ValueError("Duplicate manifest entry")
        manifest[path] = digest
    result = []
    for name in _MIGRATIONS:
        relative = "examples/agent-security/" + name
        raw = (_ROOT / relative).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if manifest.get(relative) != digest:
            raise ValueError("Migration integrity check failed")
        lines = raw.decode("utf-8").splitlines()
        if lines.count("BEGIN;") != 1 or lines.count("COMMIT;") != 1:
            raise ValueError("Unexpected transaction wrapper")
        start, end = lines.index("BEGIN;"), lines.index("COMMIT;")
        if start >= end or any(line.strip() and not line.lstrip().startswith("--")
                               for line in lines[:start] + lines[end+1:]):
            raise ValueError("Unexpected migration content outside transaction")
        result.append((name, digest, "\n".join(lines[start+1:end])))
    return result


def install_fresh(connect, *, approved=False):
    """Apply all migrations in one transaction, only to an empty user schema DB."""
    if approved is not True:
        raise PermissionError("Explicit fresh database installation approval required")
    plan = migration_plan()
    with connect() as db:
        if db.autocommit:
            raise ValueError("Transactions required")
        with db.cursor() as cur:
            cur.execute("SET LOCAL lock_timeout = '2s'")
            cur.execute("SET LOCAL statement_timeout = '15s'")
            cur.execute("SET LOCAL synchronous_commit = on")
            # Serialise cooperating installers in this database.
            cur.execute("SELECT pg_advisory_xact_lock(1785219431)")
            cur.execute("SELECT nspname FROM pg_catalog.pg_namespace "
                        "WHERE nspname NOT IN ('public','information_schema') "
                        "AND left(nspname,3) <> 'pg_'")
            if cur.fetchone() is not None:
                raise ValueError("Existing user schemas; no automatic upgrade or reset")
            cur.execute("SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n "
                        "ON n.oid=c.relnamespace WHERE n.nspname='public' LIMIT 1")
            if cur.fetchone() is not None:
                raise ValueError("Existing public objects; use a dedicated fresh database")
            for _, _, sql in plan:
                cur.execute(sql)
    return {"installed": [name for name, _, _ in plan],
            "migration_digests": {name: digest for name, digest, _ in plan}}


def readiness(connect, *, tenant, audience, require_direct_ledger=False):
    """Read-only snapshot. Structural readiness is NOT production approval."""
    if not _id(tenant) or not _id(audience) or type(require_direct_ledger) is not bool:
        raise ValueError("Invalid readiness boundary")
    checks = {}
    try:
        with connect() as db:
            if db.autocommit:
                raise ValueError("Transactional snapshot required")
            with db.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cur.execute("SET LOCAL statement_timeout = '5s'")
                cur.execute("SELECT pg_is_in_recovery(),current_setting('server_version_num')::int")
                replica, version = cur.fetchone()
                checks["authoritative_primary"] = not replica
                checks["postgres_17_or_newer"] = version >= 170000
                for schema in _SCHEMAS:
                    cur.execute("SELECT to_regnamespace(%s) IS NOT NULL", (schema,))
                    checks["schema_" + schema] = cur.fetchone()[0]
                if not all(checks.values()):
                    return {"available": True, "ready": False, "checks": checks,
                            "queue_counts": {}, "review_required": True}
                queries = {
                    "control_boundary": ("SELECT 1 FROM aegissec_control.boundaries WHERE tenant=%s", (tenant,)),
                    "replay_boundary": ("SELECT 1 FROM aegissec_replay.boundaries WHERE tenant=%s AND audience=%s", (tenant,audience)),
                    "identity_boundary": ("SELECT 1 FROM aegissec_control.identity_boundaries WHERE tenant=%s AND audience=%s", (tenant,audience)),
                    "receiver_boundary": ("SELECT 1 FROM aegissec_receiver.boundaries WHERE tenant=%s", (tenant,)),
                    "handoff_boundary": ("SELECT 1 FROM aegissec_handoff.boundaries WHERE tenant=%s", (tenant,)),
                }
                if require_direct_ledger:
                    queries["direct_ledger_boundary"] = (
                        "SELECT 1 FROM aegissec_delivery.boundaries WHERE tenant=%s", (tenant,))
                for name, (sql, args) in queries.items():
                    cur.execute(sql,args)
                    checks[name] = cur.fetchone() is not None
                cur.execute("SELECT revision,rules,digest FROM aegissec_control.policy_revisions "
                            "WHERE tenant=%s ORDER BY revision DESC LIMIT 1",(tenant,))
                row = cur.fetchone()
                checks["policy_snapshot"] = False
                revision = None
                if row is not None:
                    revision, encoded, digest = row
                    checks["policy_snapshot"] = (
                        digest == _digest(tenant,revision,encoded)
                        and _encode(frozenset(PolicyRule(**item) for item in json.loads(encoded))) == encoded)
                cur.execute("SELECT state,count(*) FROM aegissec_handoff.requests "
                            "WHERE tenant=%s GROUP BY state",(tenant,))
                counts = dict(cur.fetchall())
                if any(state not in _STATES for state in counts):
                    raise ValueError("Invalid queue state")
                cur.execute("SELECT count(*) FROM aegissec_control.identity_credentials c "
                            "JOIN aegissec_control.identity_principals p ON p.tenant=c.tenant "
                            "AND p.audience=c.audience AND p.sender=c.sender "
                            "WHERE c.tenant=%s AND c.audience=%s AND NOT c.revoked AND NOT p.revoked "
                            "AND c.valid_from<=extract(epoch FROM transaction_timestamp()) "
                            "AND c.valid_until>extract(epoch FROM transaction_timestamp())",(tenant,audience))
                active_credentials = cur.fetchone()[0]
            return {"available": True, "ready": all(checks.values()), "checks": checks,
                    "policy_revision": revision, "active_credential_count": active_credentials,
                    "queue_counts": {state: counts.get(state,0) for state in _STATES},
                    "review_required": bool(counts.get("CLAIMED") or counts.get("UNCONFIRMED")
                                            or not all(checks.values()) or active_credentials == 0)}
    except Exception:
        return {"available": False, "ready": False, "reason": "READINESS_UNAVAILABLE",
                "checks": {}, "queue_counts": {}, "review_required": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dsn-file", required=True, type=Path,
                        help="Private mounted libpq DSN file; never a command-line secret")
    sub = parser.add_subparsers(dest="command", required=True)
    install = sub.add_parser("install-fresh")
    install.add_argument("--approve-fresh-database", action="store_true")
    probe = sub.add_parser("readiness")
    probe.add_argument("--tenant", required=True)
    probe.add_argument("--audience", required=True)
    probe.add_argument("--require-direct-ledger", action="store_true")
    args = parser.parse_args(argv)
    try:
        import psycopg
        with args.dsn_file.open("r", encoding="utf-8") as stream:
            dsn = stream.read(16385).strip()
        if not dsn or len(dsn) > 16384:
            raise ValueError("Invalid DSN file")
        # Require verified remote TLS, including in the reference container.
        # Local unix sockets are allowed for DBA-controlled local maintenance.
        options = psycopg.conninfo.conninfo_to_dict(dsn)
        host = options.get("host","")
        if not host.startswith("/") and options.get("sslmode") != "verify-full":
            raise ValueError("Verified TLS or explicit local Unix socket required")
        if "," in host or "hostaddr" in options or "service" in options:
            raise ValueError("Use a single explicit host")
        def connect():
            return psycopg.connect(dsn,connect_timeout=3)
        if args.command == "install-fresh":
            report = install_fresh(connect, approved=args.approve_fresh_database)
            print(json.dumps(report,sort_keys=True))
            return 0
        report = readiness(connect,tenant=args.tenant,audience=args.audience,
                           require_direct_ledger=args.require_direct_ledger)
        print(json.dumps(report,sort_keys=True))
        return 0 if report["ready"] else 2
    except Exception:
        print(json.dumps({"available":False,"reason":"OPERATIONS_FAILED"}),file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

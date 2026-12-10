"""Shared credential metadata and signed lifecycle changes.

Trusted host only; no raw keys in the database. Use the same tenant row
coordination as shared policy and containment for all administrative writes.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import asdict, dataclass, replace

from .identity_registry import _id

_HEX32 = re.compile(r"[0-9a-f]{32}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_TIME = 253402300799


@dataclass(frozen=True)
class CredentialChange:
    tenant: str
    audience: str
    sender: str
    action: str
    requester: str
    approver: str
    approval_id: str
    issued_at: int
    expires_at: int
    key_id: str = ""
    secret_ref: str = ""
    valid_from: int = 0
    valid_until: int = 0
    fingerprint: str = ""
    signature: str = ""


def _valid(plan):
    if (not isinstance(plan, CredentialChange)
            or not all(_id(v) for v in (plan.tenant, plan.audience, plan.sender,
                                       plan.requester, plan.approver))
            or plan.requester == plan.approver
            or not isinstance(plan.approval_id, str)
            or not _HEX32.fullmatch(plan.approval_id)
            or not all(type(v) is int and 0 <= v <= _MAX_TIME for v in
                       (plan.issued_at, plan.expires_at, plan.valid_from, plan.valid_until))
            or not 0 < plan.expires_at-plan.issued_at <= 300):
        return False
    if plan.action == "ADD":
        return (_id(plan.key_id) and _id(plan.secret_ref)
                and isinstance(plan.fingerprint, str) and _HEX64.fullmatch(plan.fingerprint) is not None
                and 0 < plan.valid_until-plan.valid_from <= 366*86400)
    if plan.action == "REVOKE_KEY":
        return (_id(plan.key_id) and plan.secret_ref == "" and plan.fingerprint == ""
                and plan.valid_from == plan.valid_until == 0)
    return (plan.action in ("REGISTER", "REVOKE_SENDER")
            and plan.key_id == plan.secret_ref == plan.fingerprint == ""
            and plan.valid_from == plan.valid_until == 0)


def _signed(plan):
    fields = asdict(plan)
    del fields["signature"]
    return json.dumps(["aegissec-credential-change-v1", fields], sort_keys=True,
                      ensure_ascii=True, separators=(",", ":")).encode("ascii")


def sign_credential_change(plan, key):
    """Trusted signing service: sign only after exact separate human approval."""
    if not _valid(plan) or not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("Invalid approved change or key")
    return replace(plan, signature=hmac.new(key, _signed(plan), hashlib.sha256).hexdigest())


class SharedIdentityRegistry:
    """PostgreSQL registry compatible with EnvelopeVerifier managed mode.

    Reads never acquire the tenant write lock, allowing lookup inside
    SharedPolicy.dispatch. All mutations use that lock. Standalone reads
    are snapshots, not a guarantee against concurrent revocation.
    """
    def __init__(self, coordination, *, audience, resolve_secret, requesters,
                 approver_keys, capacity=50000):
        # Lazy import avoids the verifier/transport module dependency cycle.
        from .distributed_containment import SharedContainment
        if (not isinstance(coordination, SharedContainment) or not _id(audience)
                or not callable(resolve_secret)
                or not isinstance(requesters, (set, frozenset))
                or not 1 <= len(requesters) <= 256 or not all(_id(v) for v in requesters)):
            raise ValueError("Invalid shared identity configuration")
        if (not isinstance(approver_keys, dict) or not 1 <= len(approver_keys) <= 128
                or any(not _id(name) or not isinstance(key, bytes) or len(key) < 32
                       for name, key in approver_keys.items())
                or len(set(approver_keys.values())) != len(approver_keys)
                or set(approver_keys) & requesters):
            raise ValueError("Distinct requester and approver roles required")
        if type(capacity) is not int or not 1 <= capacity <= 100000:
            raise ValueError("Invalid lifecycle capacity")
        self._coordination = coordination
        self.tenant = coordination.tenant
        self.audience = audience
        self._resolve = resolve_secret
        self._requesters = frozenset(requesters)
        self._keys = dict(approver_keys)
        self._capacity = capacity

    @property
    def _scope(self):
        return self.tenant, self.audience

    def initialise(self):
        """One-time DBA/administrator provisioning; never resets a registry."""
        with self._coordination._transaction() as (cur, _):
            cur.execute("INSERT INTO aegissec_control.identity_boundaries VALUES (%s,%s)", self._scope)

    def _check(self, cur):
        cur.execute("SELECT 1 FROM aegissec_control.identity_boundaries "
                    "WHERE tenant=%s AND audience=%s", self._scope)
        if cur.fetchone() is None:
            raise ValueError("Missing identity boundary")

    def apply(self, plan):
        if not _valid(plan) or (plan.tenant, plan.audience) != self._scope:
            return "INVALID_CREDENTIAL_CHANGE"
        key = self._keys.get(plan.approver)
        if (plan.requester not in self._requesters or key is None
                or not isinstance(plan.signature, str) or not _HEX64.fullmatch(plan.signature)
                or not hmac.compare_digest(plan.signature,
                    hmac.new(key, _signed(plan), hashlib.sha256).hexdigest())):
            return "INVALID_CREDENTIAL_APPROVAL"
        try:
            with self._coordination._transaction() as (cur, now):
                self._check(cur)
                if not plan.issued_at <= now < plan.expires_at:
                    return "APPROVAL_NOT_CURRENT"
                cur.execute("SELECT 1 FROM aegissec_control.identity_audit "
                            "WHERE tenant=%s AND audience=%s AND approval_id=%s",
                            (*self._scope, plan.approval_id))
                if cur.fetchone():
                    return "APPROVAL_REPLAY"
                cur.execute("SELECT count(*) FROM aegissec_control.identity_audit "
                            "WHERE tenant=%s AND audience=%s", self._scope)
                if cur.fetchone()[0] >= self._capacity:
                    return "AUDIT_CAPACITY_REACHED"
                cur.execute("SELECT revoked FROM aegissec_control.identity_principals "
                            "WHERE tenant=%s AND audience=%s AND sender=%s",
                            (*self._scope, plan.sender))
                principal = cur.fetchone()
                if plan.action == "REGISTER":
                    if principal is not None:
                        return "PRINCIPAL_EXISTS"
                    cur.execute("INSERT INTO aegissec_control.identity_principals VALUES (%s,%s,%s,false)",
                                (*self._scope, plan.sender))
                elif plan.action == "ADD":
                    if principal != (False,):
                        return "PRINCIPAL_NOT_ACTIVE"
                    if plan.valid_until <= now:
                        return "CREDENTIAL_ALREADY_EXPIRED"
                    secret = self._resolve(plan.secret_ref)
                    if (not isinstance(secret, bytes) or len(secret) < 32
                            or not hmac.compare_digest(hashlib.sha256(secret).hexdigest(),
                                                       plan.fingerprint)):
                        return "MANAGED_SECRET_MISMATCH"
                    cur.execute("INSERT INTO aegissec_control.identity_credentials "
                                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,false) "
                                "ON CONFLICT DO NOTHING RETURNING key_id",
                                (*self._scope, plan.key_id, plan.sender, plan.secret_ref,
                                 plan.fingerprint, plan.valid_from, plan.valid_until))
                    if cur.fetchone() is None:
                        return "CREDENTIAL_REUSE_DENIED"
                elif plan.action == "REVOKE_KEY":
                    cur.execute("UPDATE aegissec_control.identity_credentials SET revoked=true "
                                "WHERE tenant=%s AND audience=%s AND key_id=%s AND sender=%s "
                                "AND NOT revoked RETURNING key_id",
                                (*self._scope, plan.key_id, plan.sender))
                    if cur.fetchone() is None:
                        return "CREDENTIAL_NOT_ACTIVE"
                else:
                    if principal != (False,):
                        return "PRINCIPAL_NOT_ACTIVE"
                    cur.execute("UPDATE aegissec_control.identity_principals SET revoked=true "
                                "WHERE tenant=%s AND audience=%s AND sender=%s",
                                (*self._scope, plan.sender))
                # Only accepted lifecycle events, no secret reference or fingerprint
                # in exported audit. Exact approved metadata is bound by the digest.
                cur.execute("INSERT INTO aegissec_control.identity_audit VALUES "
                            "(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                            (*self._scope, plan.approval_id, now, plan.action, plan.sender,
                             plan.key_id, plan.requester, plan.approver,
                             hashlib.sha256(_signed(plan)).hexdigest()))
            return "APPLIED"
        except Exception:
            return "IDENTITY_REGISTRY_UNAVAILABLE"

    def _read(self, sender, key_id):
        # No tenant FOR UPDATE here: caller may already hold it during dispatch.
        with self._coordination._connect() as db:
            if db.autocommit:
                raise ValueError("Transactions required")
            with db.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                cur.execute("SET LOCAL statement_timeout = '3s'")
                self._check(cur)
                cur.execute("SELECT p.revoked,c.revoked,c.secret_ref,c.fingerprint,"
                            "c.valid_from,c.valid_until,"
                            "floor(extract(epoch FROM clock_timestamp()))::bigint "
                            "FROM aegissec_control.identity_credentials c "
                            "JOIN aegissec_control.identity_principals p "
                            "ON p.tenant=c.tenant AND p.audience=c.audience AND p.sender=c.sender "
                            "WHERE c.tenant=%s AND c.audience=%s AND c.sender=%s AND c.key_id=%s",
                            (*self._scope, sender, key_id))
                return cur.fetchone()

    def lookup(self, *, tenant, audience, sender, key_id, issued_at, now):
        if (tenant, audience) != self._scope:
            return None, "IDENTITY_BOUNDARY_MISMATCH"
        if not _id(sender) or not _id(key_id):
            return None, "MANAGED_KEY_ID_REQUIRED"
        try:
            row = self._read(sender, key_id)
            if row is None:
                return None, "UNKNOWN_MANAGED_CREDENTIAL"
            principal_revoked, revoked, ref, fingerprint, start, end, db_now = row
            if principal_revoked or revoked:
                return None, "CREDENTIAL_REVOKED"
            if not (start <= issued_at < end and start <= now < end and start <= db_now < end):
                return None, "CREDENTIAL_OUTSIDE_VALIDITY"
            key = self._resolve(ref)
            if (not isinstance(key, bytes) or len(key) < 32
                    or not hmac.compare_digest(hashlib.sha256(key).hexdigest(), fingerprint)):
                return None, "MANAGED_SECRET_MISMATCH"
            current = self._read(sender, key_id)
            if current is None or current[:2] != (False, False):
                return None, "CREDENTIAL_REVOKED"
            if current[2:6] != row[2:6] or not start <= current[6] < end:
                return None, "CREDENTIAL_OUTSIDE_VALIDITY"
            return key, None
        except Exception:
            return None, "IDENTITY_REGISTRY_UNAVAILABLE"

    def rotation_due(self, *, within_seconds=604800, limit=1000):
        """Read-only scheduling input; no key creation or revocation side effects."""
        if (type(within_seconds) is not int or not 1 <= within_seconds <= 30*86400
                or type(limit) is not int or not 1 <= limit <= 5000):
            raise ValueError("Invalid rotation report limits")
        with self._coordination._transaction() as (cur, now):
            self._check(cur)
            cur.execute("SELECT c.sender,c.key_id,c.valid_until "
                        "FROM aegissec_control.identity_credentials c "
                        "JOIN aegissec_control.identity_principals p "
                        "ON p.tenant=c.tenant AND p.audience=c.audience AND p.sender=c.sender "
                        "WHERE c.tenant=%s AND c.audience=%s AND NOT c.revoked AND NOT p.revoked "
                        "AND c.valid_until<=%s ORDER BY c.valid_until,c.key_id LIMIT %s",
                        (*self._scope, now + within_seconds, limit+1))
            rows = cur.fetchall()
        return {"truncated": len(rows)>limit, "records": [
            {"sender": sender, "key_id": key_id, "valid_until": until,
             "expired": until<=now} for sender,key_id,until in rows[:limit]]}

    def audit(self, *, limit=1000):
        """Trusted host must authorise audit readers independently."""
        if type(limit) is not int or not 1 <= limit <= 5000:
            raise ValueError("Invalid audit limit")
        with self._coordination._transaction() as (cur, _):
            self._check(cur)
            cur.execute("SELECT approval_id,accepted_at,action,sender,key_id,requester,approver,digest "
                        "FROM aegissec_control.identity_audit WHERE tenant=%s AND audience=%s "
                        "ORDER BY accepted_at DESC,approval_id DESC LIMIT %s", (*self._scope,limit+1))
            rows=cur.fetchall()
        fields=("approval_id","accepted_at","action","sender","key_id","requester","approver","digest")
        return {"truncated":len(rows)>limit,"records":[dict(zip(fields,row)) for row in rows[:limit]]}

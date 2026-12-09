"""Trusted, tenant/audience-bound credential registry; no stored signing keys.

The host provisions the private SQLite database and supplies an approved
secret-store resolver. Administrative methods must not be exposed to agents.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import sqlite3
from contextlib import closing
from pathlib import Path

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)


def _id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


class IdentityRegistry:
    def __init__(self, path, *, tenant, audience, resolve_secret):
        if not _id(tenant) or not _id(audience) or not callable(resolve_secret):
            raise ValueError("Invalid registry configuration")
        self.path = Path(path).resolve()
        self.tenant = tenant
        self.audience = audience
        self._resolve = resolve_secret
        with closing(self._connect()) as db:
            self._check(db)

    @classmethod
    def provision(cls, path, *, tenant, audience, resolve_secret):
        if not _id(tenant) or not _id(audience) or not callable(resolve_secret):
            raise ValueError("Invalid registry configuration")
        path = Path(path).resolve()
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE boundary (tenant TEXT, audience TEXT)")
            db.execute("INSERT INTO boundary VALUES (?,?)", (tenant, audience))
            db.execute("CREATE TABLE principals (sender TEXT PRIMARY KEY, revoked INTEGER NOT NULL)")
            db.execute("CREATE TABLE credentials (key_id TEXT PRIMARY KEY, sender TEXT NOT NULL, "
                       "secret_ref TEXT UNIQUE NOT NULL, fingerprint TEXT UNIQUE NOT NULL, "
                       "valid_from INTEGER NOT NULL, valid_until INTEGER NOT NULL, revoked INTEGER NOT NULL)")
        return cls(path, tenant=tenant, audience=audience, resolve_secret=resolve_secret)

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=2)
        try:
            db.execute("PRAGMA synchronous=FULL")
        except Exception:
            db.close()
            raise
        return db

    def _check(self, db):
        if db.execute("SELECT tenant,audience FROM boundary").fetchall() != [(self.tenant,self.audience)]:
            raise ValueError("Identity registry boundary mismatch")

    def register(self, sender):
        """Explicit trusted administrator operation. Revoked IDs cannot be reused."""
        if not _id(sender):
            raise ValueError("Invalid sender")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            db.execute("INSERT INTO principals VALUES (?,0)", (sender,))

    def add_credential(self, sender, key_id, secret_ref, *, valid_from, valid_until):
        """Provision a fresh key version; rotation can use an overlapping window."""
        if (not all(_id(v) for v in (sender,key_id,secret_ref))
                or not all(type(v) is int and 0 <= v < 2**53 for v in (valid_from,valid_until))
                or not 0 < valid_until-valid_from <= 366*86400):
            raise ValueError("Invalid credential metadata")
        key = self._resolve(secret_ref)
        if not isinstance(key,bytes) or len(key) < 32:
            raise ValueError("Secret resolver must supply a high-entropy key")
        fingerprint = hashlib.sha256(key).hexdigest()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            if db.execute("SELECT revoked FROM principals WHERE sender=?", (sender,)).fetchone() != (0,):
                raise ValueError("Unknown or revoked sender")
            db.execute("INSERT INTO credentials VALUES (?,?,?,?,?,?,0)",
                       (key_id,sender,secret_ref,fingerprint,valid_from,valid_until))

    def revoke_credential(self, key_id):
        if not _id(key_id):
            raise ValueError("Invalid key ID")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            return db.execute("UPDATE credentials SET revoked=1 WHERE key_id=?", (key_id,)).rowcount == 1

    def revoke_sender(self, sender):
        if not _id(sender):
            raise ValueError("Invalid sender")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            return db.execute("UPDATE principals SET revoked=1 WHERE sender=?", (sender,)).rowcount == 1

    def lookup(self, *, tenant, audience, sender, key_id, issued_at, now):
        """Return (key, refusal reason). Resolve only an approved stored reference."""
        if (tenant,audience)!=(self.tenant,self.audience):
            return None,"IDENTITY_BOUNDARY_MISMATCH"
        if not _id(sender) or not _id(key_id):
            return None,"MANAGED_KEY_ID_REQUIRED"
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN")
                self._check(db)
                row = db.execute(
                    "SELECT p.revoked,c.revoked,c.secret_ref,c.fingerprint,c.valid_from,c.valid_until "
                    "FROM credentials c JOIN principals p ON p.sender=c.sender "
                    "WHERE c.sender=? AND c.key_id=?", (sender,key_id)).fetchone()
            if row is None:
                return None,"UNKNOWN_MANAGED_CREDENTIAL"
            principal_revoked, revoked, ref, fingerprint, start, end = row
            if principal_revoked or revoked:
                return None,"CREDENTIAL_REVOKED"
            if not (start <= issued_at < end and start <= now < end):
                return None,"CREDENTIAL_OUTSIDE_VALIDITY"
            key = self._resolve(ref)
            if (not isinstance(key,bytes) or len(key)<32
                    or not hmac.compare_digest(hashlib.sha256(key).hexdigest(),fingerprint)):
                return None,"MANAGED_SECRET_MISMATCH"
            # Recheck revocation after secret resolution; in-flight dispatch
            # still requires coordination with administrative changes.
            with closing(self._connect()) as db:
                self._check(db)
                active = db.execute("SELECT p.revoked,c.revoked FROM credentials c "
                    "JOIN principals p ON p.sender=c.sender WHERE c.sender=? AND c.key_id=?",
                    (sender,key_id)).fetchone()
            if active != (0,0):
                return None,"CREDENTIAL_REVOKED"
            return key,None
        except Exception:
            return None,"IDENTITY_REGISTRY_UNAVAILABLE"

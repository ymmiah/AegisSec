"""Durable, atomic replay protection for a single trusted host.

Provision a dedicated database in a private host-owned directory. Share that
database between local gateway processes for the same security boundary.
No model input may select the database path or reset the database.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

# V2 accepts a maximum message age of 3600 seconds. Retain accepted nonces
# for that entire horizon, even when the current verifier uses a shorter age.
_MAX_AGE = 3600


class SQLiteReplayStore:
    def __init__(self, path: str | Path, *, tenant: str, audience: str):
        self.path = Path(path).resolve()
        self.tenant = tenant
        self.audience = audience
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT tenant, audience FROM boundary WHERE id = 1"
            ).fetchone()
            if row != (tenant, audience):
                raise ValueError("Replay database security boundary mismatch")

    @classmethod
    def provision(cls, path: str | Path, *, tenant: str, audience: str):
        """Create once, never silently replace or reset an existing database."""
        path = Path(path).resolve()
        # Exclusive creation. The parent directory must already be private.
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute(
                "CREATE TABLE boundary (id INTEGER PRIMARY KEY CHECK(id = 1), "
                "tenant TEXT NOT NULL, audience TEXT NOT NULL, last_now INTEGER NOT NULL)"
            )
            db.execute(
                "INSERT INTO boundary VALUES (1, ?, ?, -1)", (tenant, audience)
            )
            db.execute(
                "CREATE TABLE nonces (sender TEXT NOT NULL, nonce TEXT NOT NULL, "
                "expires INTEGER NOT NULL, PRIMARY KEY(sender, nonce))"
            )
            db.execute("CREATE INDEX nonce_expiry ON nonces(expires)")
        return cls(path, tenant=tenant, audience=audience)

    def _connect(self):
        # mode=rw means an absent database is an error, not a fresh replay cache.
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
        try:
            db.execute("PRAGMA synchronous = FULL")
        except Exception:
            db.close()
            raise
        return db

    def reserve(self, *, tenant: str, audience: str, sender: str, nonce: str,
                issued_at: int, now: int, capacity: int) -> str | None:
        """Reserve an authenticated nonce, returning a refusal reason or None.

        The verifier has already authenticated the envelope and checked its
        freshness. This store is a trusted host component, not a public API.
        """
        if (tenant, audience) != (self.tenant, self.audience):
            return "REPLAY_BOUNDARY_MISMATCH"
        try:
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT tenant, audience, last_now FROM boundary WHERE id = 1"
                ).fetchone()
                if row is None or row[:2] != (tenant, audience):
                    return "REPLAY_BOUNDARY_MISMATCH"
                if now < row[2]:
                    return "CLOCK_ROLLBACK"
                db.execute("UPDATE boundary SET last_now = ? WHERE id = 1", (now,))
                db.execute("DELETE FROM nonces WHERE expires < ?", (now,))
                if db.execute(
                    "SELECT 1 FROM nonces WHERE sender = ? AND nonce = ?", (sender, nonce)
                ).fetchone():
                    return "REPLAY_DETECTED"
                if db.execute("SELECT COUNT(*) FROM nonces").fetchone()[0] >= capacity:
                    return "REPLAY_CACHE_FULL"
                db.execute(
                    "INSERT INTO nonces VALUES (?, ?, ?)",
                    (sender, nonce, issued_at + _MAX_AGE),
                )
            # Return success only after the transaction has committed.
            return None
        except (sqlite3.Error, OSError, OverflowError):
            return "REPLAY_STORE_UNAVAILABLE"

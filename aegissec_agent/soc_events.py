"""Local, bounded SOC alert storage and redacted export.

Trusted host only. Use a private directory and one database per tenant.
No raw payloads, credentials, signatures, or nonces are persisted.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path

from .behaviour_monitor import Observation, SecurityEvent
from .transport_security import AuthenticatedConnection

_CODES = frozenset({
    "MESSAGE_RATE", "BYTE_VOLUME", "REFUSAL_RATE", "OPAQUE_PAYLOAD_RATE",
    "AUTHENTICATION_FAILURE_RATE", "REPLAY_RATE", "LARGE_MESSAGE_RATE",
})
_GAPS = frozenset({
    "INVALID_CONTEXT", "UNMONITORED_IDENTITY", "INVALID_DECISION",
    "CLOCK_UNAVAILABLE", "CLOCK_ROLLBACK",
})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)
_MAX_REPORT = 5000


def _valid_id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


class EventStore:
    """Persist threshold events, not every message. Export is tenant-scoped."""

    def __init__(self, path, *, tenant, redaction_key, clock=time.time,
                 capacity=50000, retention_seconds=604800):
        if not _valid_id(tenant) or not isinstance(redaction_key, bytes) or len(redaction_key) < 32:
            raise ValueError("Invalid tenant or redaction key")
        if type(capacity) is not int or not 1 <= capacity <= 100000:
            raise ValueError("Invalid capacity")
        if type(retention_seconds) is not int or not 60 <= retention_seconds <= 2592000:
            raise ValueError("Invalid retention")
        self.path = Path(path).resolve()
        self.tenant = tenant
        self._key = redaction_key
        self._clock = clock
        self._capacity = capacity
        self._retention = retention_seconds
        with closing(self._connect()) as db:
            self._check(db)

    @classmethod
    def provision(cls, path, *, tenant, redaction_key, **kwargs):
        if not _valid_id(tenant) or not isinstance(redaction_key, bytes) or len(redaction_key) < 32:
            raise ValueError("Invalid tenant or redaction key")
        path = Path(path).resolve()
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA synchronous = FULL")
            db.execute("CREATE TABLE config (tenant TEXT NOT NULL, fingerprint TEXT NOT NULL)")
            fingerprint = hmac.new(redaction_key, b"aegissec-soc-store-v1", hashlib.sha256).hexdigest()
            db.execute("INSERT INTO config VALUES (?, ?)", (tenant, fingerprint))
            db.execute(
                "CREATE TABLE events (id TEXT PRIMARY KEY, recorded_at INTEGER NOT NULL, "
                "protocol TEXT NOT NULL, endpoint TEXT NOT NULL, agent TEXT NOT NULL, "
                "code TEXT NOT NULL, threshold INTEGER NOT NULL, observed INTEGER NOT NULL, "
                "window_seconds INTEGER NOT NULL, gap_reason TEXT NOT NULL)"
            )
            db.execute("CREATE INDEX event_time ON events(recorded_at)")
        return cls(path, tenant=tenant, redaction_key=redaction_key, **kwargs)

    def _connect(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=2)
        try:
            db.execute("PRAGMA synchronous = FULL")
        except Exception:
            db.close()
            raise
        return db

    def _check(self, db):
        expected = hmac.new(self._key, b"aegissec-soc-store-v1", hashlib.sha256).hexdigest()
        rows = db.execute("SELECT tenant, fingerprint FROM config").fetchall()
        if rows != [(self.tenant, expected)]:
            raise ValueError("Event store boundary or key mismatch")

    def _alias(self, kind, value):
        message = json.dumps([kind, self.tenant, value], separators=(",", ":")).encode()
        return kind + "-" + hmac.new(self._key, message, hashlib.sha256).hexdigest()[:24]

    def _now(self):
        value = int(self._clock())
        if not 0 <= value <= 253402300799:
            raise ValueError("Invalid UTC clock")
        return value

    def record(self, connection: AuthenticatedConnection, observation: Observation) -> str:
        """Return STORED, NO_EVENTS, or explicit refusal; never upgrade a verdict."""
        if (
            not isinstance(connection, AuthenticatedConnection)
            or connection.tenant != self.tenant
            or connection.protocol not in ("mcp", "a2a")
            or not _valid_id(connection.endpoint) or not _valid_id(connection.principal)
            or not isinstance(observation, Observation)
            or type(observation.available) is not bool
            or not isinstance(observation.events, tuple) or len(observation.events) > 7
        ):
            return "INVALID_OBSERVATION"
        scope = (connection.protocol, connection.endpoint, connection.tenant, connection.principal)
        data = []
        if observation.available:
            if observation.reason != "OK":
                return "INVALID_OBSERVATION"
            seen = set()
            for event in observation.events:
                if (
                    not isinstance(event, SecurityEvent)
                    or (event.protocol, event.endpoint, event.tenant, event.principal) != scope
                    or not isinstance(event.code, str) or event.code not in _CODES
                    or event.code in seen
                    or type(event.threshold) is not int or not 1 <= event.threshold <= 10**9
                    or type(event.observed) is not int or event.observed != event.threshold
                    or type(event.window_seconds) is not int or not 1 <= event.window_seconds <= 3600
                ):
                    return "INVALID_OBSERVATION"
                seen.add(event.code)
                data.append((event.code, event.threshold, event.observed, event.window_seconds, ""))
        else:
            if observation.events or not isinstance(observation.reason, str) or observation.reason not in _GAPS:
                return "INVALID_OBSERVATION"
            data.append(("TELEMETRY_GAP", 0, 0, 0, observation.reason))
        try:
            if not data:
                with closing(self._connect()) as db:
                    self._check(db)
                    db.execute("SELECT id FROM events LIMIT 1").fetchone()
                return "NO_EVENTS"
            now = self._now()
            endpoint = self._alias("endpoint", connection.endpoint)
            agent = self._alias("agent", connection.principal)
            with closing(self._connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self._check(db)
                db.execute("DELETE FROM events WHERE recorded_at < ?", (now - self._retention,))
                if db.execute("SELECT COUNT(*) FROM events").fetchone()[0] + len(data) > self._capacity:
                    return "EVENT_STORE_FULL"
                db.executemany(
                    "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(uuid.uuid4().hex, now, connection.protocol, endpoint, agent, *row)
                     for row in data],
                )
            return "STORED"
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
            return "EVENT_STORE_UNAVAILABLE"

    def report(self, *, limit=1000):
        """Return newest retained alerts and explicit truncation metadata."""
        if type(limit) is not int or not 1 <= limit <= _MAX_REPORT:
            raise ValueError("Invalid report limit")
        now = self._now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._check(db)
            db.execute("DELETE FROM events WHERE recorded_at < ?", (now - self._retention,))
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT * FROM events ORDER BY recorded_at DESC, id DESC LIMIT ?", (limit + 1,)
            ).fetchall()
        return {
            "schema": "aegissec-agent-soc-v1",
            "generated_at": now,
            "truncated": len(rows) > limit,
            "events": [dict(row) for row in rows[:limit]],
        }

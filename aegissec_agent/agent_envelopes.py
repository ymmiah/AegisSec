"""Authenticated, transport-neutral envelopes for the communication guard.

Keys are provisioned by the trusted host, never by the model. One verifier
instance represents one tenant/audience and a local or durable replay cache.
The caller must enforce the decision before delivery.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
from dataclasses import dataclass, replace

from .communication import CommunicationDecision, CommunicationGuard
from .replay_store import SQLiteReplayStore
from .identity_registry import IdentityRegistry
from .shared_identity import SharedIdentityRegistry
from .postgres_replay import PostgresReplayStore

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)
_NONCE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SIGNATURE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_PAYLOAD = 1048576


def _identifier(value):
    return isinstance(value, str) and _IDENTIFIER.fullmatch(value) is not None


@dataclass(frozen=True)
class AgentEnvelope:
    tenant: str
    audience: str
    sender: str
    recipient: str
    nonce: str
    issued_at: int
    content_type: str
    payload: bytes
    signature: str = ""
    key_id: str = ""


def _valid_envelope(envelope):
    return (
        isinstance(envelope, AgentEnvelope)
        and all(_identifier(value) for value in (
            envelope.tenant, envelope.audience, envelope.sender, envelope.recipient
        ))
        and (envelope.key_id == "" or _identifier(envelope.key_id))
        and isinstance(envelope.nonce, str)
        and _NONCE.fullmatch(envelope.nonce) is not None
        and type(envelope.issued_at) is int
        and 0 <= envelope.issued_at < 2**53
        and isinstance(envelope.content_type, str)
        and 1 <= len(envelope.content_type) <= 128
        and all(33 <= ord(char) <= 126 for char in envelope.content_type)
        and isinstance(envelope.payload, bytes)
        and 0 < len(envelope.payload) <= _MAX_PAYLOAD
    )


def _signed_bytes(envelope):
    fields = [
        "aegissec-agent-envelope-v1", envelope.tenant, envelope.audience,
        envelope.sender, envelope.recipient, envelope.nonce,
        envelope.issued_at, envelope.content_type,
        hashlib.sha256(envelope.payload).hexdigest(),
    ]
    if envelope.key_id:
        fields[0] = "aegissec-agent-envelope-v2"
        fields.append(envelope.key_id)
    return json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def sign_envelope(envelope: AgentEnvelope, key: bytes) -> AgentEnvelope:
    """Trusted sender-side helper. Never expose signing keys to the model."""
    if not _valid_envelope(envelope):
        raise ValueError("Invalid envelope")
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("HMAC key must contain at least 32 bytes")
    signature = hmac.new(key, _signed_bytes(envelope), hashlib.sha256).hexdigest()
    return replace(envelope, signature=signature)


class EnvelopeVerifier:
    """Verify HMAC, tenant/audience, freshness and one-time nonce, then policy.

    HMAC authenticates possession of a shared secret, not a network identity.
    Only ALLOW is forwardable; REVIEW also consumes the nonce. The host must
    classify sensitive_action independently, using the exact authenticated
    message and destination. An authenticated sender is not inherently safe.
    """

    def __init__(
        self, guard: CommunicationGuard, *, tenant: str, audience: str,
        sender_keys: dict[str, bytes], max_age_seconds: int = 120,
        future_skew_seconds: int = 5, replay_capacity: int = 10000,
        clock=time.time, replay_store: SQLiteReplayStore | PostgresReplayStore | None = None,
        identity_registry: IdentityRegistry | SharedIdentityRegistry | None = None,
    ):
        if not _identifier(tenant) or not _identifier(audience):
            raise ValueError("Invalid tenant or audience")
        if not isinstance(sender_keys, dict) or any(
            not _identifier(sender) or not isinstance(key, bytes) or len(key) < 32
            for sender, key in sender_keys.items()
        ):
            raise ValueError("Invalid sender keys")
        if len(set(sender_keys.values())) != len(sender_keys):
            raise ValueError("Each sender needs a distinct key")
        if (
            type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 3600
            or type(future_skew_seconds) is not int or not 0 <= future_skew_seconds <= 60
            or type(replay_capacity) is not int or not 1 <= replay_capacity <= 100000
        ):
            raise ValueError("Invalid freshness or capacity policy")
        self._guard = guard
        self._tenant = tenant
        self._audience = audience
        self._keys = dict(sender_keys)
        if identity_registry is not None and (not isinstance(identity_registry, (IdentityRegistry, SharedIdentityRegistry))
                or sender_keys or (identity_registry.tenant, identity_registry.audience) != (tenant, audience)):
            raise ValueError("Managed identity requires a matching registry and no static keys")
        self._identity_registry = identity_registry
        self._age = max_age_seconds
        self._skew = future_skew_seconds
        self._capacity = replay_capacity
        self._clock = clock
        if replay_store is not None and not isinstance(replay_store, (SQLiteReplayStore, PostgresReplayStore)):
            raise ValueError("Invalid replay store")
        self._replay_store = replay_store
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str], int] = {}
        self._last_now = None

    def evaluate(self, envelope: AgentEnvelope, *, sensitive_action: bool):
        def blocked(reason, size=0):
            return CommunicationDecision("BLOCK", reason, size)

        if not _valid_envelope(envelope):
            return blocked("INVALID_ENVELOPE")
        size = len(envelope.payload)
        if envelope.tenant != self._tenant or envelope.audience != self._audience:
            return blocked("WRONG_SECURITY_BOUNDARY", size)
        with self._lock:
            try:
                now = int(self._clock())
            except (ValueError, TypeError, OverflowError, OSError):
                return blocked("CLOCK_UNAVAILABLE", size)
            if now < 0 or (self._last_now is not None and now < self._last_now):
                return blocked("CLOCK_ROLLBACK", size)
            self._last_now = now
            if self._identity_registry is not None:
                key, reason = self._identity_registry.lookup(
                    tenant=envelope.tenant, audience=envelope.audience, sender=envelope.sender,
                    key_id=envelope.key_id, issued_at=envelope.issued_at, now=now)
                if reason is not None:
                    return blocked(reason, size)
            else:
                if envelope.key_id:
                    return blocked("MANAGED_CREDENTIAL_UNSUPPORTED", size)
                key = self._keys.get(envelope.sender)
                if key is None:
                    return blocked("UNKNOWN_SENDER", size)
            if (
                not isinstance(envelope.signature, str)
                or _SIGNATURE.fullmatch(envelope.signature) is None
                or not hmac.compare_digest(
                    envelope.signature,
                    hmac.new(key, _signed_bytes(envelope), hashlib.sha256).hexdigest(),
                )
            ):
                return blocked("INVALID_SIGNATURE", size)
            if envelope.issued_at > now + self._skew:
                return blocked("FUTURE_MESSAGE", size)
            expiry = envelope.issued_at + self._age
            if expiry < now:
                return blocked("EXPIRED_MESSAGE", size)
            if self._replay_store is not None:
                reason = self._replay_store.reserve(
                    tenant=envelope.tenant, audience=envelope.audience,
                    sender=envelope.sender, nonce=envelope.nonce,
                    issued_at=envelope.issued_at, now=now, capacity=self._capacity,
                )
                if reason is not None:
                    return blocked(reason, size)
            else:
                nonce = (envelope.sender, envelope.nonce)
                self._seen = {item: end for item, end in self._seen.items() if end >= now}
                if nonce in self._seen:
                    return blocked("REPLAY_DETECTED", size)
                if len(self._seen) >= self._capacity:
                    return blocked("REPLAY_CACHE_FULL", size)
                # Reserve atomically before returning any decision. Never evict a
                # still-valid nonce merely to accommodate new traffic.
                self._seen[nonce] = expiry
        return self._guard.evaluate(
            envelope.sender, envelope.recipient, envelope.payload,
            content_type=envelope.content_type, sensitive_action=sensitive_action,
        )

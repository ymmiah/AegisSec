"""Bounded, metadata-only behavioural telemetry for trusted transport hosts.

Rules detect threshold crossings, not semantic intent or latent representations.
This monitor is advisory and never grants permission to forward a message.
"""
from __future__ import annotations

import math
import re
import threading
import time
from dataclasses import dataclass, field

from .communication import CommunicationDecision
from .transport_security import AuthenticatedConnection, TransportGuard

_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", re.ASCII)
Scope = tuple[str, str, str, str]  # protocol, endpoint, tenant, principal
_AUTH_FAILURES = frozenset({
    "INVALID_SIGNATURE", "UNKNOWN_SENDER", "WRONG_SECURITY_BOUNDARY",
    "TRANSPORT_IDENTITY_MISMATCH", "TRANSPORT_AUDIENCE_MISMATCH",
    "TRANSPORT_PAYLOAD_MISMATCH", "UNKNOWN_MANAGED_CREDENTIAL",
    "CREDENTIAL_REVOKED", "CREDENTIAL_OUTSIDE_VALIDITY", "MANAGED_KEY_ID_REQUIRED",
    "MANAGED_CREDENTIAL_UNSUPPORTED", "MANAGED_SECRET_MISMATCH", "IDENTITY_BOUNDARY_MISMATCH",
})
_OPAQUE_REASONS = frozenset({
    "OPAQUE_OR_UNKNOWN_FORMAT", "INVALID_UTF8", "NON_PRINTABLE_TEXT",
})


@dataclass(frozen=True)
class Thresholds:
    window_seconds: int = 60
    messages: int = 120
    payload_bytes: int = 1048576
    refusals: int = 10
    opaque_reviews: int = 5
    authentication_failures: int = 3
    replays: int = 2
    large_message_bytes: int = 32768
    large_messages: int = 5

    def __post_init__(self):
        for value in vars(self).values():
            if type(value) is not int or not 1 <= value <= 10**9:
                raise ValueError("Thresholds must be positive bounded integers")
        if self.window_seconds > 3600:
            raise ValueError("Window must be at most one hour")


@dataclass(frozen=True)
class SecurityEvent:
    protocol: str
    endpoint: str
    tenant: str
    principal: str
    code: str
    threshold: int
    observed: int
    window_seconds: int


@dataclass(frozen=True)
class Observation:
    events: tuple[SecurityEvent, ...] = ()
    available: bool = True
    reason: str = "OK"


@dataclass
class _Window:
    bucket: int
    counters: dict[str, int] = field(default_factory=dict)


class BehaviourMonitor:
    """One fixed monotonic-time window per configured authenticated identity.

    No payloads, nonce values, signatures, destinations or arbitrary model
    metadata are retained. Counters saturate at thresholds; each rule emits
    at most once per identity per window. Configure scopes at trusted startup.
    """

    def __init__(self, scopes: set[Scope], *, thresholds=Thresholds(), clock=time.monotonic):
        if not isinstance(scopes, (set, frozenset)) or not 1 <= len(scopes) <= 4096:
            raise ValueError("Configure between 1 and 4096 trusted identities")
        for scope in scopes:
            if (
                not isinstance(scope, tuple) or len(scope) != 4
                or scope[0] not in ("mcp", "a2a")
                or any(not isinstance(v, str) or _IDENTIFIER.fullmatch(v) is None
                       for v in scope)
            ):
                raise ValueError("Invalid trusted identity scope")
        if not isinstance(thresholds, Thresholds):
            raise ValueError("Invalid thresholds")
        self._scopes = frozenset(scopes)
        self._thresholds = thresholds
        self._clock = clock
        self._last_now = None
        self._windows: dict[Scope, _Window] = {}
        self._lock = threading.Lock()

    def observe(self, connection: AuthenticatedConnection,
                decision: CommunicationDecision) -> Observation:
        if not isinstance(connection, AuthenticatedConnection):
            return Observation(available=False, reason="INVALID_CONTEXT")
        scope = (connection.protocol, connection.endpoint,
                 connection.tenant, connection.principal)
        if any(not isinstance(v, str) or len(v) > 128 for v in scope):
            return Observation(available=False, reason="INVALID_CONTEXT")
        if scope not in self._scopes:
            return Observation(available=False, reason="UNMONITORED_IDENTITY")
        if (
            not isinstance(decision, CommunicationDecision)
            or decision.disposition not in ("ALLOW", "REVIEW", "BLOCK")
            or not isinstance(decision.reason, str) or len(decision.reason) > 128
            or type(decision.payload_bytes) is not int or decision.payload_bytes < 0
        ):
            return Observation(available=False, reason="INVALID_DECISION")
        t = self._thresholds
        increments = (
            ("MESSAGE_RATE", 1, t.messages),
            ("BYTE_VOLUME", min(decision.payload_bytes, t.payload_bytes), t.payload_bytes),
            ("REFUSAL_RATE", int(not decision.allowed), t.refusals),
            ("OPAQUE_PAYLOAD_RATE", int(decision.reason in _OPAQUE_REASONS), t.opaque_reviews),
            ("AUTHENTICATION_FAILURE_RATE", int(decision.reason in _AUTH_FAILURES),
             t.authentication_failures),
            ("REPLAY_RATE", int(decision.reason == "REPLAY_DETECTED"), t.replays),
            ("LARGE_MESSAGE_RATE", int(decision.payload_bytes >= t.large_message_bytes),
             t.large_messages),
        )
        with self._lock:
            try:
                now = self._clock()
                if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
                    raise ValueError("Invalid monotonic clock")
            except (TypeError, ValueError, OverflowError, OSError):
                return Observation(available=False, reason="CLOCK_UNAVAILABLE")
            if self._last_now is not None and now < self._last_now:
                return Observation(available=False, reason="CLOCK_ROLLBACK")
            self._last_now = now
            bucket = int(now // t.window_seconds)
            window = self._windows.get(scope)
            if window is None or window.bucket != bucket:
                window = self._windows[scope] = _Window(bucket)
            events = []
            for code, amount, threshold in increments:
                old = window.counters.get(code, 0)
                new = min(threshold, old + amount)
                window.counters[code] = new
                if old < threshold <= new:
                    events.append(SecurityEvent(*scope, code, threshold, new, t.window_seconds))
            return Observation(tuple(events))


@dataclass(frozen=True)
class MonitoredDecision:
    decision: CommunicationDecision
    telemetry: Observation

    @property
    def allowed(self) -> bool:
        return self.decision.allowed


class MonitoredTransport:
    """Opt-in wrapper. The original transport verdict is never upgraded.

    The host supplies authenticated connection metadata and must record
    telemetry availability and events. This is report-only; a host needing
    mandatory telemetry must additionally hold traffic when unavailable.
    """

    def __init__(self, transport: TransportGuard, monitor: BehaviourMonitor):
        self._transport = transport
        self._monitor = monitor

    def evaluate(self, connection, envelope, *, body, content_type, sensitive_action):
        decision = self._transport.evaluate(
            connection, envelope, body=body, content_type=content_type,
            sensitive_action=sensitive_action,
        )
        telemetry = self._monitor.observe(connection, decision)
        return MonitoredDecision(decision, telemetry)

"""Opt-in, single-process host dispatch gate for agent communication.

The trusted host must authenticate the connection, authorise the native
protocol request, and classify risk. This is not an MCP/A2A server.
All approval changes and sends for a boundary must use the same instance.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import Lock
from typing import Callable

from .agent_envelopes import AgentEnvelope
from .behaviour_monitor import BehaviourMonitor, MonitoredTransport
from .communication import CommunicationDecision
from .delivery_ledger import DeliveryLedger
from .secure_handoff import SecureHandoff
from .incident_containment import ContainmentStore, ContainmentTransport, ResponsePlan
from .soc_events import EventStore
from .transport_security import AuthenticatedConnection, TransportGuard


@dataclass(frozen=True)
class DispatchResult:
    delivered: bool
    disposition: str
    reason: str
    storage_status: str


class SecureDispatch:
    """Require native authorisation, policy, telemetry and storage before send.

    The callbacks are host code, never model tools. The delivery callback
    receives only the exact immutable body and authenticated routing context.
    It must perform a synchronous delivery attempt and return True only
    when delivery is confirmed. False or an exception is an unknown delivery
    outcome: do not retry automatically. No delivery is attempted on REVIEW.
    """

    def __init__(
        self, transport: TransportGuard, containment: ContainmentStore,
        monitor: BehaviourMonitor, events: EventStore, *,
        authorise: Callable[[AuthenticatedConnection, AgentEnvelope], bool],
        classify_sensitive: Callable[[AuthenticatedConnection, AgentEnvelope], bool],
        deliver: Callable[[AuthenticatedConnection, bytes, str], bool],
        delivery_ledger: DeliveryLedger | None = None,
        handoff: SecureHandoff | None = None,
    ):
        if containment.tenant != events.tenant:
            raise ValueError("Storage tenant mismatch")
        if not all(callable(f) for f in (authorise, classify_sensitive, deliver)):
            raise ValueError("Trusted callbacks required")
        self._containment = containment
        self._events = events
        self._gateway = MonitoredTransport(ContainmentTransport(transport, containment), monitor)
        self._authorise = authorise
        self._classify = classify_sensitive
        self._deliver = deliver
        if delivery_ledger is not None and (not isinstance(delivery_ledger, DeliveryLedger)
                or delivery_ledger.tenant != events.tenant):
            raise ValueError("Delivery ledger boundary mismatch")
        self._delivery_ledger = delivery_ledger
        if handoff is not None and (not isinstance(handoff, SecureHandoff)
                or handoff.tenant != events.tenant or delivery_ledger is not None):
            raise ValueError("Handoff boundary mismatch or conflicting delivery modes")
        self._handoff = handoff
        self._lock = Lock()

    def apply_approved_response(self, plan: ResponsePlan) -> str:
        """Serialise approved response changes with local synchronous dispatch."""
        with self._lock:
            return self._containment.apply(plan)

    def dispatch(self, connection: AuthenticatedConnection, envelope: AgentEnvelope) -> DispatchResult:
        def refused(reason, storage="NOT_ATTEMPTED"):
            return DispatchResult(False, "BLOCK", reason, storage)

        if (
            not isinstance(connection, AuthenticatedConnection)
            or not isinstance(envelope, AgentEnvelope)
            or connection.tenant != self._events.tenant
            or not isinstance(envelope.payload, bytes)
            or not 0 < len(envelope.payload) <= 1048576
        ):
            return refused("INVALID_DISPATCH_CONTEXT")
        with self._lock:
            try:
                if self._authorise(connection, envelope) is not True:
                    return refused("NATIVE_AUTHORISATION_DENIED")
                sensitive = self._classify(connection, envelope)
                if type(sensitive) is not bool:
                    return refused("UNKNOWN_ACTION_RISK")
            except Exception:
                return refused("NATIVE_POLICY_UNAVAILABLE")
            try:
                result = self._gateway.evaluate(
                    connection, envelope, body=envelope.payload,
                    content_type=envelope.content_type, sensitive_action=sensitive,
                )
                storage = self._events.record(connection, result.telemetry)
            except Exception:
                return refused("SECURITY_CONTROL_UNAVAILABLE")
            if not result.allowed:
                return DispatchResult(False, result.decision.disposition, result.decision.reason, storage)
            if not result.telemetry.available:
                return refused("MANDATORY_TELEMETRY_UNAVAILABLE", storage)
            if storage not in ("STORED", "NO_EVENTS"):
                return refused("MANDATORY_EVENT_STORAGE_UNAVAILABLE", storage)
            if self._handoff is not None:
                outcome = self._handoff.enqueue(connection, envelope)
                if outcome.state == "QUEUED":
                    return DispatchResult(False, "ALLOW", "HANDOFF_QUEUED", storage)
                if outcome.state == "ENQUEUE_UNCONFIRMED":
                    return DispatchResult(False, "REVIEW", "HANDOFF_ENQUEUE_UNCONFIRMED", storage)
                return refused("HANDOFF_" + outcome.state, storage)
            if self._delivery_ledger is not None:
                status = self._delivery_ledger.deliver(connection, envelope, self._deliver)
                if status == "CONFIRMED":
                    return DispatchResult(True, "ALLOW", "DELIVERED", storage)
                if status == "UNCONFIRMED":
                    return DispatchResult(False, "REVIEW", "DELIVERY_UNCONFIRMED", storage)
                return refused("DELIVERY_LEDGER_" + status, storage)
            try:
                confirmed = self._deliver(connection, envelope.payload, envelope.content_type) is True
            except Exception:
                confirmed = False
            if not confirmed:
                return DispatchResult(False, "ALLOW", "DELIVERY_UNCONFIRMED", storage)
            return DispatchResult(True, "ALLOW", "DELIVERED", storage)

"""Host-side MCP/A2A integration hooks, not a network server or SDK.

Call after native transport authentication, authorisation and protocol
validation. All connection metadata must come from the trusted host.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .agent_envelopes import AgentEnvelope, EnvelopeVerifier
from .communication import CommunicationDecision


@dataclass(frozen=True)
class AuthenticatedConnection:
    protocol: Literal["mcp", "a2a"]
    endpoint: str
    tenant: str
    principal: str
    recipient: str


class TransportGuard:
    """Bind a signed application envelope to the actual connection and body.

    A protocol-specific audience (e.g. mcp:gateway-1) must be configured on
    the EnvelopeVerifier. This is an application-side extension, not a
    standard MCP/A2A wire envelope. The host must not forward a different
    request or allow a decision to bypass native protocol permissions.
    """

    def __init__(self, verifier: EnvelopeVerifier, *, protocol: Literal["mcp", "a2a"],
                 endpoint: str):
        if protocol not in ("mcp", "a2a") or not isinstance(endpoint, str) or not endpoint:
            raise ValueError("Invalid transport configuration")
        self._verifier = verifier
        self._protocol = protocol
        self._endpoint = endpoint

    def evaluate(
        self, connection: AuthenticatedConnection, envelope: AgentEnvelope,
        *, body: bytes, content_type: str, sensitive_action: bool,
    ) -> CommunicationDecision:
        if not isinstance(body, bytes):
            return CommunicationDecision("BLOCK", "INVALID_TRANSPORT_BODY", 0)
        size = len(body)

        def refuse(reason):
            return CommunicationDecision("BLOCK", reason, size)

        if not isinstance(connection, AuthenticatedConnection) or not isinstance(envelope, AgentEnvelope):
            return refuse("INVALID_TRANSPORT_CONTEXT")
        if (
            connection.protocol != self._protocol
            or connection.endpoint != self._endpoint
            or envelope.audience != f"{self._protocol}:{self._endpoint}"
        ):
            return refuse("TRANSPORT_AUDIENCE_MISMATCH")
        if (
            connection.tenant != envelope.tenant
            or connection.principal != envelope.sender
            or connection.recipient != envelope.recipient
        ):
            return refuse("TRANSPORT_IDENTITY_MISMATCH")
        if body != envelope.payload or content_type != envelope.content_type:
            return refuse("TRANSPORT_PAYLOAD_MISMATCH")
        return self._verifier.evaluate(envelope, sensitive_action=sensitive_action)

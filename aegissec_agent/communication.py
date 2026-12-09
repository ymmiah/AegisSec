"""Opt-in policy gate for observable inter-agent messages.

Call at a trusted transport boundary before forwarding. Identity, route and
action classification must come from authenticated host-side metadata, not
from the model or message body. No network access or payload retention.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Disposition = Literal["ALLOW", "REVIEW", "BLOCK"]


@dataclass(frozen=True)
class CommunicationDecision:
    disposition: Disposition
    reason: str
    payload_bytes: int

    @property
    def allowed(self) -> bool:
        return self.disposition == "ALLOW"


class CommunicationGuard:
    """Evaluate messages against directed routes and a bounded format policy.

    REVIEW is non-forwardable, not a permission grant. Existing tool policy
    and human approval gates remain mandatory after this check.
    """

    def __init__(
        self,
        routes: set[tuple[str, str]],
        *,
        max_payload_bytes: int = 65536,
    ) -> None:
        if type(max_payload_bytes) is not int or not 1 <= max_payload_bytes <= 1048576:
            raise ValueError("max_payload_bytes must be between 1 and 1048576")
        if any(
            not isinstance(route, tuple)
            or len(route) != 2
            or any(not isinstance(agent, str) or not agent.strip() for agent in route)
            for route in routes
        ):
            raise ValueError("routes must contain pairs of non-empty agent IDs")
        self._routes = frozenset(routes)
        self._max_payload_bytes = max_payload_bytes

    def evaluate(
        self,
        sender: str,
        recipient: str,
        payload: bytes,
        *,
        content_type: str,
        sensitive_action: bool,
    ) -> CommunicationDecision:
        if not isinstance(payload, bytes):
            return CommunicationDecision("BLOCK", "INVALID_PAYLOAD", 0)
        size = len(payload)
        if size == 0 or size > self._max_payload_bytes:
            return CommunicationDecision("BLOCK", "PAYLOAD_SIZE", size)
        if (
            not isinstance(sender, str)
            or not isinstance(recipient, str)
            or (sender, recipient) not in self._routes
        ):
            return CommunicationDecision("BLOCK", "UNAUTHORISED_ROUTE", size)
        if type(sensitive_action) is not bool:
            return CommunicationDecision("BLOCK", "UNKNOWN_ACTION_RISK", size)
        if sensitive_action:
            return CommunicationDecision("REVIEW", "SENSITIVE_ACTION", size)
        # Only known text formats are eligible for forwarding. Other formats
        # may be legitimate, but require an explicit review and separate policy.
        if content_type != "text/plain":
            return CommunicationDecision("REVIEW", "OPAQUE_OR_UNKNOWN_FORMAT", size)
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return CommunicationDecision("REVIEW", "INVALID_UTF8", size)
        if not text.strip() or any(
            not char.isprintable() and char not in "\n\r\t" for char in text
        ):
            return CommunicationDecision("REVIEW", "NON_PRINTABLE_TEXT", size)
        return CommunicationDecision("ALLOW", "ROUTE_AND_FORMAT_ALLOWED", size)

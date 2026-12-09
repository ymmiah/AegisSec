"""Narrow, opt-in JSON-RPC policy profiles for authenticated host integrations.

Profiles: MCP 2025-11-25 and A2A 1.0.0 JSON-RPC. Not a protocol server,
SDK replacement, OAuth implementation or full schema validator.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass

from .agent_envelopes import AgentEnvelope
from .communication import CommunicationDecision, CommunicationGuard
from .secure_dispatch import DispatchResult, SecureDispatch
from .transport_security import AuthenticatedConnection

PROFILES = {"mcp": "2025-11-25", "a2a": "1.0.0"}
_METHODS = {"mcp": frozenset({"ping", "tools/call"}),
            "a2a": frozenset({"GetTask", "SendMessage"})}
_TARGET = re.compile(r"[A-Za-z0-9_.:-]{1,128}", re.ASCII)
_MAX_JSON = 65536
_MAX_DEPTH = 16
_MAX_NODES = 4096
_MAX_INTEGER = 2**53 - 1


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError("Non-finite number")


def _integer(value):
    if len(value) > 17:
        raise ValueError("Integer outside interoperable range")
    result = int(value)
    if abs(result) > _MAX_INTEGER:
        raise ValueError("Integer outside interoperable range")
    return result


def _validate_tree(value):
    stack = [(value, 0)]
    count = 0
    while stack:
        current, depth = stack.pop()
        count += 1
        if depth > _MAX_DEPTH or count > _MAX_NODES:
            raise ValueError("JSON complexity limit")
        if isinstance(current, dict):
            for key, item in current.items():
                stack.extend(((key, depth + 1), (item, depth + 1)))
        elif isinstance(current, list):
            stack.extend((item, depth + 1) for item in current)
        elif isinstance(current, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in current):
                raise ValueError("Invalid Unicode scalar")
        elif isinstance(current, float) and not math.isfinite(current):
            raise ValueError("Non-finite number")


@dataclass(frozen=True)
class RequestShape:
    method: str
    target: str


def request_shape(body: bytes, protocol: str) -> RequestShape:
    """Parse a single bounded request, refusing ambiguous or unsupported forms.

    This is a conservative subset. Native SDK validation and object-level
    authorisation remain compulsory; nothing here authorises tool arguments.
    """
    if not isinstance(body, bytes) or not 0 < len(body) <= _MAX_JSON:
        raise ValueError("Invalid JSON body size")
    if not isinstance(protocol, str) or protocol not in _METHODS:
        raise ValueError("Unsupported protocol")
    try:
        request = json.loads(body.decode("utf-8", "strict"),
                             object_pairs_hook=_unique_object,
                             parse_constant=_invalid_constant, parse_int=_integer)
        _validate_tree(request)
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("Invalid structured request") from exc
    if (not isinstance(request, dict)
            or set(request) - {"jsonrpc", "id", "method", "params"}
            or request.get("jsonrpc") != "2.0"
            or "id" not in request
            or not (type(request["id"]) is int or
                    isinstance(request["id"], str) and 0 < len(request["id"]) <= 128)):
        raise ValueError("Only single JSON-RPC requests are supported")
    method = request.get("method")
    if not isinstance(method, str) or method not in _METHODS[protocol]:
        raise PermissionError("Unsupported method")
    params = request.get("params", {})
    if not isinstance(params, dict):
        raise ValueError("Invalid params")
    if method == "ping":
        if params:
            raise ValueError("Unsupported ping params")
        return RequestShape(method, "")
    if method == "tools/call":
        if set(params) - {"name", "arguments"} or not isinstance(params.get("arguments", {}), dict):
            raise ValueError("Unsupported tool params")
        target = params.get("name")
    elif method == "GetTask":
        # Tenant, context and task ownership must be verified by the host.
        if set(params) - {"id", "historyLength"}:
            raise ValueError("Unsupported task params")
        if "historyLength" in params and (type(params["historyLength"]) is not int
                                           or not 0 <= params["historyLength"] <= 100):
            raise ValueError("Invalid history limit")
        target = params.get("id")
    else:
        # SendMessage is recognised but always held for review by this profile.
        # It can initiate arbitrary downstream work and is not auto-forwarded.
        if set(params) != {"message"} or not isinstance(params["message"], dict):
            raise ValueError("Unsupported message params")
        return RequestShape(method, "")
    if not isinstance(target, str) or _TARGET.fullmatch(target) is None:
        raise ValueError("Invalid target")
    return RequestShape(method, target)


@dataclass(frozen=True)
class RoutePermission:
    sender: str
    recipient: str
    method: str
    target: str = ""


class StructuredCommunicationGuard(CommunicationGuard):
    """Default-deny method/target allowlist layered over existing V1 checks.

    Configure one instance per trusted protocol/tenant/audience boundary.
    Only exact application/json is considered. Text is not a fallback path.
    """

    def __init__(self, routes, *, protocol, permissions, max_payload_bytes=_MAX_JSON):
        if not isinstance(protocol, str) or protocol not in _METHODS:
            raise ValueError("Unsupported protocol")
        if type(max_payload_bytes) is not int or not 1 <= max_payload_bytes <= _MAX_JSON:
            raise ValueError("Invalid structured payload limit")
        super().__init__(routes, max_payload_bytes=max_payload_bytes)
        if not isinstance(permissions, (set, frozenset)) or len(permissions) > 4096:
            raise ValueError("Invalid permissions")
        for rule in permissions:
            if (not isinstance(rule, RoutePermission)
                    or not isinstance(rule.sender, str) or not isinstance(rule.recipient, str)
                    or (rule.sender, rule.recipient) not in self._routes
                    or not isinstance(rule.method, str) or rule.method not in _METHODS[protocol]
                    or not isinstance(rule.target, str)):
                raise ValueError("Invalid route permission")
            needs_target = rule.method in ("tools/call", "GetTask")
            if (needs_target and _TARGET.fullmatch(rule.target) is None
                    or not needs_target and rule.target != ""):
                raise ValueError("Invalid exact target permission")
        self._protocol = protocol
        self._permissions = frozenset(permissions)

    def evaluate(self, sender, recipient, payload, *, content_type, sensitive_action):
        decision = super().evaluate(sender, recipient, payload,
                                    content_type=content_type, sensitive_action=sensitive_action)
        if decision.disposition == "BLOCK" or decision.reason == "SENSITIVE_ACTION":
            return decision
        size = decision.payload_bytes
        if content_type != "application/json":
            return CommunicationDecision("REVIEW", "STRUCTURED_FORMAT_REQUIRED", size)
        try:
            shape = request_shape(payload, self._protocol)
        except PermissionError:
            return CommunicationDecision("BLOCK", "PROTOCOL_METHOD_UNSUPPORTED", size)
        except ValueError:
            return CommunicationDecision("BLOCK", "INVALID_STRUCTURED_REQUEST", size)
        if RoutePermission(sender, recipient, shape.method, shape.target) not in self._permissions:
            return CommunicationDecision("BLOCK", "PROTOCOL_PERMISSION_DENIED", size)
        if shape.method == "SendMessage":
            return CommunicationDecision("REVIEW", "SENSITIVE_PROTOCOL_OPERATION", size)
        return CommunicationDecision("ALLOW", "STRUCTURED_POLICY_ALLOWED", size)


class ProtocolIngress:
    """Trusted host pre-dispatch hook for exact native JSON-RPC request bytes.

    Native authentication, protocol negotiation, schema/header validation and
    object/tool authorisation must occur in the host. The version argument is
    the validated SDK profile, not an unchecked request header. Only the
    signed exact body can reach SecureDispatch. No network listener is added.
    """

    def __init__(self, gateway: SecureDispatch, *, protocol: str, endpoint: str):
        if (not isinstance(protocol, str) or protocol not in PROFILES
                or not isinstance(endpoint, str) or not endpoint):
            raise ValueError("Invalid ingress configuration")
        self._gateway = gateway
        self._protocol = protocol
        self._endpoint = endpoint

    def handle(self, connection: AuthenticatedConnection, envelope: AgentEnvelope,
               *, actual_body: bytes, actual_content_type: str, validated_version: str):
        def refuse(reason):
            return DispatchResult(False, "BLOCK", reason, "NOT_ATTEMPTED")

        if (not isinstance(connection, AuthenticatedConnection)
                or not isinstance(envelope, AgentEnvelope)
                or connection.protocol != self._protocol
                or connection.endpoint != self._endpoint
                or envelope.audience != f"{self._protocol}:{self._endpoint}"):
            return refuse("INGRESS_BOUNDARY_MISMATCH")
        if validated_version != PROFILES[self._protocol]:
            return refuse("UNSUPPORTED_PROTOCOL_PROFILE")
        if (not isinstance(actual_body, bytes) or not 0 < len(actual_body) <= _MAX_JSON
                or actual_body != envelope.payload
                or actual_content_type != "application/json"
                or envelope.content_type != actual_content_type):
            return refuse("INGRESS_BODY_MISMATCH")
        # Reject malformed and unsupported forms before invoking host callbacks.
        try:
            request_shape(actual_body, self._protocol)
        except (ValueError, PermissionError):
            return refuse("INGRESS_REQUEST_REJECTED")
        return self._gateway.dispatch(connection, envelope)

# V9: structured agent protocol policy profiles

Experimental host-side integration for a deliberately narrow subset of
MCP 2025-11-25 and A2A 1.0.0 JSON-RPC requests. These are pinned profiles,
not claims of current-version compatibility or full specification support.

## Supported request policies

| Profile | Method | Exact target | Default |
| --- | --- | --- | --- |
| MCP 2025-11-25 | ping | none | deny unless configured |
| MCP 2025-11-25 | tools/call | tool name | deny unless configured |
| A2A 1.0.0 | GetTask | task ID | deny unless configured |
| A2A 1.0.0 | SendMessage | none | review even if configured |

Use a separate StructuredCommunicationGuard for each trusted
tenant/protocol/audience, with exact directed route permissions. Configure
only application/json for this profile; other formats remain held.
Reject duplicate keys, malformed UTF-8, non-finite numbers, unsafe integers,
excessive nesting/node counts, oversized bodies, batches, notifications,
responses and unsupported methods. This is intentionally stricter than
the native protocols. No wildcard tool or task grants.

```python
from aegissec_agent.structured_protocol import (
    StructuredCommunicationGuard, RoutePermission, ProtocolIngress,
)

guard = StructuredCommunicationGuard(
    {("planner", "reviewer")}, protocol="mcp",
    permissions={RoutePermission("planner", "reviewer", "tools/call", "scan")},
)
# Use guard in EnvelopeVerifier with the existing durable replay store,
# then TransportGuard and SecureDispatch. See agent-security-integration.md.
# gateway is that SecureDispatch instance with trusted host callbacks.
ingress = ProtocolIngress(gateway, protocol="mcp", endpoint="gateway")
# Call only after the host SDK has authenticated the connection, validated
# the negotiated version, method, parameters and applicable headers, and
# verified routing and object-level permissions.
result = ingress.handle(
    authenticated_connection, signed_envelope,
    actual_body=raw_request_bytes, actual_content_type="application/json",
    validated_version="2025-11-25",
)
```

The host must independently authorise the exact tool arguments or task
ownership using the native schema and policy. A method allowlist does not
prove that a tool is read-only. Sensitive operations remain held even
with an exact permission. Never use agent-supplied claims for identity,
version, routing or risk. Record pre-dispatch refusals in the host audit
stream; they do not automatically create SOC events. A2A SendMessage is
always held in this profile, not a fully validated Message schema.
No protocol metadata, task augmentation, extensions, streaming, responses,
OAuth flows, headers or transport negotiation are implemented by this hook.
Do not strip metadata or relabel native payloads to force acceptance.

The profiles are based on the official [MCP November 2025 release](
https://blog.modelcontextprotocol.io/posts/2025-11-25-first-mcp-anniversary/)
and [A2A 1.0.0 specification](https://a2a-protocol.org/v1.0.0/specification/).
The newer [MCP July 2026 revision](
https://blog.modelcontextprotocol.io/posts/2026-07-28/) has additional
lifecycle and header requirements and is not enabled by this profile.

## Verification

```bash
python -m unittest discover -s tests -p test_structured_protocol.py -v
```

Synthetic tests exercise parsing, exact method/target permissions, sensitive
operation review and the existing signed-envelope dispatch chain. They do not
prove interoperability with live SDKs.

## Next production gates

Native SDK middleware and authenticated transport interoperability tests,
managed key rotation and revocation, distributed replay and containment
state, durable delivery, complete audit logging and operator authorisation
remain required before production deployment. No stable release is implied.

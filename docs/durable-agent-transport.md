# Agent communication security V3: durable replay and transport binding

Status: opt-in host integration primitives, not a live network gateway.
Depends on V2 authenticated envelopes.

## Persistent replay protection

Use SQLite on a single trusted host to persist one-time nonces across
processes and restarts. Provision a database once in a private, host-owned
directory with restrictive filesystem permissions. Reopen it on startup;
never automatically provision on an open error. A missing, corrupt or
locked store fails closed during verification. Store only sender IDs,
nonces, expiry and boundary/time metadata. No payloads or signing keys.

All workers for the same tenant and audience must use the same database and
policy, including capacity. A transaction reserves a nonce before returning
an ALLOW or REVIEW. A persistent timestamp high-water mark rejects clock
rollback. Nonces are retained for the maximum supported envelope age (one
hour) even if the current validity window is shorter, to avoid replay when
an operator increases the validity window. This can consume more capacity
than V2; full capacity refuses messages rather than evicting live nonces.

```python
from aegissec_agent.replay_store import SQLiteReplayStore
from aegissec_agent.agent_envelopes import EnvelopeVerifier
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.transport_security import TransportGuard, AuthenticatedConnection

# One-time trusted provisioning, not at each startup:
# SQLiteReplayStore.provision("/private/replay.db", tenant="demo", audience="mcp:gateway")
store = SQLiteReplayStore("/private/replay.db", tenant="demo", audience="mcp:gateway")
# key must be loaded from the host's approved secret store.
verifier = EnvelopeVerifier(
    CommunicationGuard({("planner", "reviewer")}),
    tenant="demo", audience="mcp:gateway",
    sender_keys={"planner": key}, replay_store=store,
)
gateway = TransportGuard(verifier, protocol="mcp", endpoint="gateway")
# All connection fields must be supplied by trusted authentication/routing code.
connection = AuthenticatedConnection("mcp", "gateway", "demo", "planner", "reviewer")
# signed_envelope, actual_body, actual_content_type and sensitive_action are
# obtained/validated by the trusted host before invoking this hook.
decision = gateway.evaluate(
    connection, signed_envelope, body=actual_body,
    content_type=actual_content_type, sensitive_action=sensitive_action,
)
# Only forward this exact authenticated body when allowed and native policy permits.
```

## MCP and A2A integration boundary

The hook binds protocol, endpoint, tenant, principal, destination, content
type and exact bytes to the signed envelope. For A2A use protocol "a2a"
and a separate verifier/store with an audience such as "a2a:gateway".
It is intentionally an application-side extension, not a modification of
standard MCP or A2A wire formats.

Use the protocol SDK's native authentication, authorisation, schema and
method/tool validation, and connection-to-principal mapping first. Pass
only trusted metadata, never values asserted by the model. For application
text payloads the hook can allow the exact verified text. Native JSON-RPC
or other structured/binary bodies remain REVIEW under V1; do not relabel
them as text/plain to bypass that policy. A full protocol-aware schema and
method policy, SDK middleware, response handling, streaming and a live
proxy are not implemented here. Existing scoped tool gates remain
mandatory; ALLOW is not permission to execute a tool or action.

References:
- [MCP specification revision 2026-07-28](https://blog.modelcontextprotocol.io/posts/2026-07-28/)
- [A2A v1.0.1 core concepts](https://a2a-protocol.org/v1.0.1/topics/key-concepts/)

## Operational limits

Use only a local disk and a trusted, non-model-writable directory. SQLite
does not provide distributed replay protection across machines or network
filesystems. Do not restore stale backups, clone or reset the store while
old signed messages may still be valid. Database loss or rollback requires
an incident process and key rotation before resuming traffic. Protect
against clock changes, bound ingress before parsing, apply rate limits
and manage storage capacity. Database paths and key material must never
come from untrusted messages. The hooks assume the host already
authenticates the connection; a dataclass is not proof of identity.

No automatic quarantine, packet interception, covert-channel detection or
latent-language decoding is claimed. Next: live SDK middleware and
behavioural anomaly telemetry, then dashboard alerts and approval-bound
response.

## Verification

```bash
python -m unittest discover -s tests -p test_durable_agent_transport.py -v
```

Tests use synthetic keys, temporary local databases and simulated
authenticated transport contexts only.

# Agent communication security V2: authenticated envelopes

An opt-in, transport-neutral extension to the V1 communication guard. It is
not yet an MCP or A2A protocol adapter and is not a deployed gateway.

## Controls

- Per-sender HMAC-SHA256 keys, provisioned outside the model; never reuse a key
  between senders, tenants, environments or gateway audiences.
- Versioned deterministic signing input binds tenant, audience, sender,
  recipient, nonce, issue time, content type and SHA-256 of exact payload.
- Constant-time signature verification and fail-closed unknown identities.
- Timestamp freshness, bounded future clock skew and clock rollback refusal.
- Thread-safe, bounded replay cache: duplicate nonces are refused, valid
  nonces are never evicted to make room, and REVIEW consumes the nonce.
- The V1 directed route and format policy still applies after authentication.
  Signature validity does not authorise sensitive actions.

## Host integration

```python
import secrets
import time
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope

# Local demonstration only. Production keys come from an approved secret store.
key = secrets.token_bytes(32)
guard = CommunicationGuard({("planner", "reviewer")})
verifier = EnvelopeVerifier(
    guard, tenant="demo", audience="gateway-1", sender_keys={"planner": key}
)
message = sign_envelope(AgentEnvelope(
    "demo", "gateway-1", "planner", "reviewer", secrets.token_hex(16),
    int(time.time()), "text/plain", b"Review the scan report",
), key)
decision = verifier.evaluate(message, sensitive_action=False)
# Forward only if decision.allowed AND existing authorisation permits it.
```

The host must validate and bound wire inputs before constructing an envelope,
use TLS and authenticate the transport separately, map authenticated
connections to sender IDs, keep signing keys inaccessible to models, and
classify the exact message and action independently. Never take risk
classification or tenant membership from an agent's self-assertion. Review
must not become a bypass: any later release needs a separately authenticated,
scoped and message-bound approval. Do not log signatures, keys or payloads.

## Limits and next steps

HMAC provides shared-secret authentication, not asymmetric identity or
non-repudiation. Any holder of the sender key can forge its messages.
The replay cache is in-memory, per verifier instance; a restart or another
worker loses that protection. Do not use this as a distributed or persistent
replay guarantee. Before production, use a shared durable atomic nonce store
with bounded retention, managed key rotation and a trusted clock. Add
transport-level size limits and rate limits; replay-cache capacity is not a
rate limiter. The current cache prunes expired entries by scanning the cache;
benchmark and replace it before high-volume deployments.

No claims are made about interpreting Neuralese, detecting all covert
channels, stopping authorised malicious senders or providing compliance.

Next: protocol-specific MCP/A2A adapters with authenticated transport
identity binding, a durable replay store, then bounded behavioural telemetry,
redacted audit events and dashboard alerts.

## Tests

```bash
python -m unittest discover -s tests -p test_agent_envelopes.py -v
```

Tests use only synthetic messages and keys. See [V1](agent-communication-security.md).

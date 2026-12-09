# Agent communication security (Neuralese research)

Status: experimental, opt-in host-side policy primitive. Not a deployed
network gateway, Neuralese decoder or dashboard integration.

## Problem

Agents can exchange text, structured data, binary payloads or learned numerical
representations. Unapproved routes and opaque formats reduce auditability.
Numerical messages can be entirely legitimate. Opacity alone is not evidence
of malicious coordination. There is no universal Neuralese vocabulary.

## V1: communication guard

`aegissec_agent/communication.py` provides a standard-library-only decision
engine. It does not modify the dependency scanner or existing Harness.
An authorised embedding application calls it before forwarding a message.

```python
from aegissec_agent.communication import CommunicationGuard

guard = CommunicationGuard({("planner", "reviewer")})
decision = guard.evaluate(
    "planner", "reviewer", b"Review the dependency report",
    content_type="text/plain", sensitive_action=False,
)
if decision.allowed:
    # Host may forward under its existing authorisation and tool policies.
    pass
```

- ALLOW: configured directed route, bounded printable UTF-8 text, and known
  non-sensitive action. This is not semantic safety certification.
- REVIEW: opaque or unsupported format, invalid text, or sensitive action.
  Do not forward automatically. Review outside the model; a separate
  authenticated and scoped workflow is required for any eventual release.
- BLOCK: unknown route, invalid payload, size violation or unknown action risk.
- Default: no routes unless explicitly configured; only ALLOW is forwardable.
- Decision metadata contains disposition, reason code and payload length,
  not the payload. No network access, model calls or persistent storage.

The host must derive sender/recipient from authenticated transport identity,
validate content type, classify action risk independently of model claims,
and enforce the decision before any delivery. Do not treat a sender string as
proof of identity. Existing scope and tool gates still apply. The host should
record redacted decision metadata with an authenticated timestamp and event ID
in access-controlled audit storage, subject to retention policy. On policy
errors or unavailable telemetry, fail closed at the integration boundary.

## Threat model and limits

This can constrain observable message routes and known format violations, but
cannot see internal model activations, encrypted traffic without an approved
inspection point, out-of-band channels or hidden meanings in allowed text.
It does not detect all encoded content, prompt injection, exfiltration or
collusion. Do not claim that it understands arbitrary latent representations.
V1 does not authenticate identities, implement a transport, quarantine an
agent, persist audit records or independently verify approvals.

## Roadmap

1. Integrate authenticated adapters for MCP, A2A and internal agent buses;
   validate canonical envelopes, schemas, replay protection and tenant scope.
2. Add bounded per-route rate and volume monitoring, baseline drift and
   anomaly detection. Evaluate on benign synthetic traffic and controlled
   suspicious fixtures; record false positives and false negatives.
3. Add signed identity, short-lived human approval bound to an exact message
   and action, redacted append-only audit events and policy versioning.
4. Add a read-only SOC dashboard, alert exports and approved containment
   through the existing incident-response process. Never isolate production
   agents solely on an anomaly score.
5. Explore model-specific representation research separately; require evidence
   and reproducible benchmarks before making detection or translation claims.

## Tests

```bash
python -m unittest discover -s tests -p test_communication_guard.py -v
```

All fixtures are synthetic; no credentials or external systems are required.
The existing Validate workflow discovers these tests on pull requests.
See also [AI agent security review](../playbooks/ai-agent-security-review.md)
and [runtime harness](runtime-harness.md).

Research reference: [Translating Neuralese (ACL 2017)](https://aclanthology.org/P17-1022/).

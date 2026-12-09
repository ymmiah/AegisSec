# Agent communication security V4: behavioural monitoring

Status: opt-in, report-only, single-process threshold engine. Depends on V3.
No trained model, network interception, live SOC dashboard or latent-language
decoding is included.

## Signals

The monitor consumes trusted connection scope and the existing communication
verdict, not the message body. Each configured identity has seven bounded
counters in a fixed monotonic-time window.

| Event code | Default trigger per 60 seconds |
| --- | --- |
| MESSAGE_RATE | 120 evaluated messages |
| BYTE_VOLUME | 1 MiB of evaluated payload bytes |
| REFUSAL_RATE | 10 BLOCK or REVIEW decisions |
| OPAQUE_PAYLOAD_RATE | 5 opaque/invalid-text reason codes |
| AUTHENTICATION_FAILURE_RATE | 3 authentication/binding failures |
| REPLAY_RATE | 2 detected replays |
| LARGE_MESSAGE_RATE | 5 messages of at least 32 KiB |

Triggers are operational indicators, not evidence of an attack. The V1 format
gate reports only its chosen reason; an opaque sensitive message classified
as SENSITIVE_ACTION will count as a refusal, not an opaque-format event.
The authentication bucket groups identity, boundary and integrity failures.

Thresholds are configurable, counters saturate, and each rule emits once per
identity per window. Events include the configured protocol, endpoint,
tenant, principal, code, threshold and window duration. They contain no
payload, signature, nonce, recipient or signing key. Identity labels still
require appropriate access control and retention.

## Integrate

```python
from aegissec_agent.behaviour_monitor import (
    BehaviourMonitor, MonitoredTransport, Thresholds,
)

# transport is the existing V3 TransportGuard with authenticated host metadata.
monitor = BehaviourMonitor(
    {("mcp", "gateway", "demo", "planner")},
    thresholds=Thresholds(messages=80, refusals=5),
)
gateway = MonitoredTransport(transport, monitor)
result = gateway.evaluate(
    authenticated_connection, signed_envelope, body=actual_body,
    content_type=actual_content_type, sensitive_action=trusted_action_risk,
)
# Send result.telemetry.events to the host's approved audit/alert sink.
# Record result.telemetry.available and reason, including monitoring gaps.
# Forward only the original authenticated body if result.allowed AND native
# authorisation permits it. For mandatory telemetry, also require availability.
```

The wrapper never upgrades a BLOCK or REVIEW. This is report-only monitoring:
a telemetry gap does not itself change the original decision. Hosts with
mandatory auditing must additionally fail closed when telemetry is unavailable.
The host is responsible for durable event delivery, trusted UTC timestamps,
rate limits before parsing, and normal authorisation. Do not use model-supplied
identity assertions or arbitrary message fields to create monitoring scopes.

## Boundaries and evaluation

The monitor is process-local, allows at most 4096 preconfigured identities,
and retains only one window of seven saturating counters per identity.
A restart resets counters. Separate workers do not aggregate rates; bursts
around fixed-window boundaries may evade a threshold. Monitor metrics are
not suitable for enforcing quotas. Pre-authentication traffic is outside
this hook. A monotonic clock rollback or unconfigured identity produces an
explicit unavailable observation.

Tune thresholds on representative, authorised benign workloads and controlled
synthetic anomaly fixtures. Measure precision, recall, false positives and
missed events separately; no detection accuracy is claimed by these tests.
Do not treat a high rate, invalid UTF-8 or legitimate vector traffic as proof
of covert coordination. No automatic isolation or other production change
is permitted from an alert alone.

Next: redacted durable event sink, report export and dashboard; then approved
incident response and model-specific research benchmarks.

## Tests

```bash
python -m unittest discover -s tests -p test_behaviour_monitor.py -v
```

Tests cover synthetic threshold crossings, deduplication, resets, tenant
isolation, unavailable telemetry, concurrent updates and unchanged transport
verdicts. No live credentials or production traffic are used.

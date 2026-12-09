# Agent communication security V8: integration and release gates

Experimental single-host reference integration. The communication security
features are separate from the dependency scanner.

## Dispatch boundary

Use SecureDispatch to combine native authorisation, action classification,
containment, signed envelope verification, replay protection, behavioural
telemetry and event persistence. It requires a functioning telemetry and
event-store path before forwarding, even if no alert was generated.
All approved response changes and synchronous sends must go through the
same instance for a boundary.

The host supplies three trusted callbacks: authorise(connection, envelope),
classify_sensitive(connection, envelope), and deliver(connection, body,
content_type). Authenticate the connection and validate the exact native
request before calling the gateway; callbacks must not be model-controlled.
Authorisation must be explicit True; classification must be a bool.
Delivery must confirm the exact immutable bytes were delivered, or return
False. Never automatically retry an unconfirmed delivery: the receiving
system may already have acted. Native authorisation, schema validation,
rate limiting and tool policies remain mandatory.

The lock serialises local approval changes and synchronous delivery attempts.
It does not cover other workers, processes, external administrative writes,
asynchronous queues or in-flight operations. Callbacks must not re-enter
the gateway, must have bounded execution times and must not modify state
outside approved scope. This is not a distributed enforcement guarantee.
Use a single trusted process and local private stores; do not expose this
as an unreviewed network listener.

The SOC store is a threshold-event sink, not a complete per-message audit.
The host must audit each dispatch result, rejected ingress and approval
attempt, with trusted timestamps and correlation IDs. No event means no
threshold crossing, not proof of safety. Persisting an alert or verifying
a message does not independently authorise a tool call.

## Release validation

The Validate workflow runs the synthetic benchmark and prints its JSON
report in the job log, in addition to the existing unit test and manifest
gates. The Browser onboarding workflow now runs a dedicated SOC page test
for synthetic mode, import validation, filtering, pagination and export.
Review actual workflow results before releasing.

Open [Security operations](agent-security.html) to explore the report
dashboard. See the [benchmark guide](agent-security-benchmark.md) for
reproducible evaluation and limitations.

## Remaining production gates

- Native MCP/A2A SDK middleware and actual authenticated transport integration.
- Schema-aware structured payload policies (native JSON remains REVIEW).
- Managed identity and key rotation, shared distributed state and durable
  delivery/audit pipelines for multi-worker deployments.
- Independent threat modelling, fault injection, load testing, operator
  access control, incident authority and secure operational deployment.
- Human approval and verified deployment evidence before a stable release.

Do not claim real-world Neuralese detection or decoding accuracy.

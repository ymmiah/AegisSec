# Agent communication security V7: reproducible evaluation

This is a synthetic policy-conformance benchmark, not a dataset of real
Neuralese or confirmed attacks. The fixed fixtures cover the V1-V6 local
controls, with each evaluation using a fresh temporary directory and fixed
logical clocks. No network, external AI model, API key, customer data or
production target is needed.

## Run

From the repository root, install existing project requirements and run:

```bash
python -m aegissec_agent.communication_benchmark --iterations 10 > benchmark.json
python -m unittest discover -s tests -v
python scripts/aegissec.py validate
sha256sum --check --strict --quiet MANIFEST.sha256
```

The command exits nonzero if an exact expected disposition or reason does
not match. Each report includes Python and platform metadata, the fixture
names, expected and actual decisions, stored alert codes, accepted approval
record counts, telemetry availability, and measured evaluation duration.
The timing includes local evaluation and event recording; it excludes
database provisioning, fixture setup, report export and network I/O.
Do not compare timing across machines without controlling environment and
load. Repetition measures repeatability, not independent dataset diversity.

## Evaluation design

The sixteen deterministic fixtures cover ordinary UTF-8, legitimate opaque
content, sensitive action review, invalid UTF-8, expired/future messages,
invalid signature, tampered transport body, disallowed route, foreign tenant,
replay, approved hold/release and missing replay/containment state.

For binary metrics, a positive label means policy requires non-forwarding
(REVIEW or BLOCK). A negative label means policy permits forwarding subject
to native authorisation. This is not an attack label: legitimate opaque
traffic is a positive policy fixture. Precision, recall, accuracy, false
positive and false negative rates measure agreement with these deliberately
constructed expectations, not ability to discover malicious coordination.
Undefined ratios are null. Exact three-way dispositions and reason codes
are checked separately. The allow-all reference is a deliberately naive
mathematical comparator, not a recommended configuration or a competing
security product.

The integration exercises V3 transport, V6 containment, V4 observation and V5
event recording in that order. It verifies that a foreign tenant's refused
message is not recorded in another tenant's event database. A host must
capture rejected foreign-tenant attempts in an approved separate ingress
audit stream. The fixture never forwards traffic.

## Research limitations

No generated performance numbers are committed as evidence. Run the command
and retain the report with commit SHA, environment and test logs. The test
suite verifies deterministic synthetic expectations, not real-world
detection accuracy. A meaningful Neuralese research study would require
authorised model-specific representations, independently labelled benign and
adversarial examples, held-out evaluation, false-positive analysis across
legitimate traffic, and explicit limits on model/transport visibility.
The current format policy cannot translate arbitrary latent representations
or detect all covert communication.

## Release checklist (not completed by this document)

- Confirm full V1-V7 history and manifest integrity on the integration PR.
- Pass Python 3.11-3.13 validation and dependency checks; run and retain
  benchmark output; browser-test V5 imports, filters and exports.
- Review deployment threat model, authentication and authorisation, key
  rotation, durable storage, clock handling and audit boundaries.
- Implement and validate live native protocol middleware, exact dispatch
  binding, distributed state if required, tenant isolation and operational
  monitoring before production use.
- Review limitations, incident-response authority and recovery with owners.
- Publish only after human review and normal release approval. Do not
  represent the module as an operational Neuralese decoder or live gateway.

See [V1](agent-communication-security.md), [V2](agent-envelope-security.md),
[V3](durable-agent-transport.md), [V4](agent-behaviour-monitor.md),
[V5](agent-soc-dashboard.md) and [V6](agent-incident-response.md).

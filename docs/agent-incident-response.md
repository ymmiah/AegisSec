# Agent communication security V6: governed incident response

Status: opt-in application-boundary containment primitive. Not automatic
network quarantine, endpoint isolation, cancellation or a production rollout.

## Triage and response

| Indicator | Initial response |
| --- | --- |
| Excessive message rate or opaque-format review | Investigate workload, baseline and format policy. Do not infer malicious intent. |
| Repeated authentication or replay failures | Verify credentials, transport binding, clock and replay store. Escalate confirmed exposure. |
| Telemetry or database failure | Record the gap, investigate availability, and fail closed where required. |
| Confirmed unauthorised activity with scoped authority | Propose a bounded communication hold, evidence reference, owner and recovery criteria. |

1. Preserve redacted evidence; distinguish observed facts from hypotheses.
2. Verify incident authority, affected tenant/endpoint/agent, dependencies,
   availability impact, limits and rollback. An alert alone is not approval.
3. A separate authorised human approves the exact plan and expiry. The trusted
   signing service must verify their identity, role, tenant and requester
   separation before signing. Never give signing keys to a model.
4. Apply the signed plan using the local store. Check the response and audit
   outcome; do not report containment unless enforcement is verified.
5. Verify at the application boundary that the specified sender is held.
   In-flight work and all other transports require separate approved controls.
6. Investigate and remediate. Early release requires a fresh signed approval
   and current revision. A hold ends at its explicitly approved expiry;
   extend only with another approved plan. Reverify and record residual risk.

## Example integration

```python
from aegissec_agent.incident_containment import (
    ContainmentStore, ContainmentTransport,
)

# Provision once in a private directory using distinct approved approver keys.
# ContainmentStore.provision("/private/holds.db", tenant="demo",
#     scopes={("mcp", "gateway", "planner")}, approver_keys=approver_keys)
store = ContainmentStore(
    "/private/holds.db", tenant="demo",
    scopes={("mcp", "gateway", "planner")}, approver_keys=approver_keys,
)
# transport is the existing V3 TransportGuard; record containment decisions
# separately through the host's audit sink and V4/V5 telemetry as appropriate.
gateway = ContainmentTransport(transport, store)
# Only trusted control-plane code may submit a separately approved signed plan.
outcome = store.apply(human_approved_plan)
# Inspect store.status(authenticated_connection) and verify enforcement.
```

ResponsePlan binds incident ID, requester, distinct approver, tenant,
protocol, endpoint, principal, exact HOLD/RELEASE action, expected revision,
unique approval ID, issue/expiry times and hold end. HMAC-SHA256 binds every
field. Approvals are valid for at most five minutes; holds end within one hour
of approval issuance. These are experimental default limits, not an
organisation-wide policy. The host must authenticate the requester and
approver and keep keys separate from message-authentication and redaction keys.
HMAC proves key possession, not human identity or non-repudiation.

The SQLite transaction commits the accepted-approval record and state revision
together. Reused approvals, stale revisions, wrong scope and expired approvals
are refused. State lookup refuses on database failure or clock rollback.
No signature, credential or message body is stored. Audit contains sensitive
identity and incident references: never publish it on the documentation site.
Store capacity is bounded and refuses additional changes when full; arrange
approved archival/maintenance and an emergency response route before use.
Rejected attempts, actual dispatch decisions and enforcement evidence must be
recorded by the host; the accepted-approval log is not tamper-evident.

## Deployment boundaries

Single local host only, one trusted database per tenant, private directory,
no untrusted database paths, no reset or stale backup restore. All workers
must share the database and policy. The wrapper checks the authenticated
sender before the original transport gate and never upgrades its verdict.
This is not an atomic network dispatch: the host must serialise containment
changes with dispatch or recheck at delivery; already-running operations,
recipient-side access, other channels and infrastructure are outside scope.
The wrapper accepts the V3 verdict interface, not the V4 composite result.
Use host orchestration to capture V4 telemetry and V5 alerts for held traffic.
A model cannot be an approver. A signature is not a substitute for native
authorisation, verified scope, incident/change authority or human review.
The database and signing service must be protected from the model and from
unauthorised operators. No automatic containment is triggered by thresholds.

## Tests

```bash
python -m unittest discover -s tests -p test_incident_containment.py -v
```

Synthetic tests cover persistence, tamper rejection, separate approval,
revision checks, replay, expiry, scope, audit atomicity, concurrent requests,
clock rollback, missing state and preservation of transport policy.

Next: controlled synthetic benchmarking, limitations and reproducible
research evidence. No claim of Neuralese decoding or live attack detection.

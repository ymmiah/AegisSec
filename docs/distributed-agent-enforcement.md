# V12: shared containment and deployment validation

Experimental PostgreSQL-backed communication holds for cooperating gateway
instances. Existing SQLite mode remains unchanged. No actual deployment.

## Setup

Apply the reviewed one-time [containment migration](../examples/agent-security/postgres-containment.sql)
in a dedicated approved PostgreSQL database. Provision tenant rows and
separate least-privilege dispatch and administrator roles. Use a trusted
Psycopg 3 connection factory with verified TLS, bounded connection time,
fresh transactions and no autocommit. Provision replay state separately
using V10. Never point the integration test at a production database.

```python
from aegissec_agent.distributed_containment import SharedContainment

shared = SharedContainment(
    connect, tenant="demo",
    scopes={("mcp", "gateway", "planner")},
    approver_keys=approved_approver_keys,
)
# Call only after native SDK validation and exact signed-body binding.
# gateway is the existing V8 SecureDispatch with the V9/V10 policies.
result = shared.dispatch(gateway, authenticated_connection, signed_envelope)
# Administrative path: independently authenticate and authorise the human.
# outcome = shared.apply(exact_human_approved_plan)
```

The shared layer adds a restriction; it never replaces the local policy,
signature, replay, containment, telemetry or native authorisation checks.
Use separate trusted connection factories for dispatch and administration.
All cooperating processes must use identical scopes and the same database
primary and tenant row. The host must prevent bypass of this wrapper.

The tenant row lock coordinates healthy synchronous dispatch attempts and
approved holds/releases. The database clock governs expiry and detects
backwards clock movement. Revisions, one-time approval IDs and exact signed
plans retain V6 semantics. A successful change and its accepted-approval
audit commit together. Missing state or failed locking refuses dispatch.
Database errors after invoking dispatch mean delivery is unconfirmed;
never automatically retry. Inspect authoritative state after an uncertain
approval commit before attempting any further administrative action.

## Important limits

The tenant-wide lock serialises traffic and can limit throughput. Bound
callback runtime, DB connection time and lock wait; never call another
shared containment operation from inside a dispatch callback. A broken
connection, database failover or network partition can release a row lock
while external work continues. This is cooperative coordination, not
receiver-side fencing, exactly-once delivery, cancellation or a guarantee of
instant revocation. Production needs receiver-enforced fencing or a reviewed
durable outbox with idempotent consumers and fault-injection evidence.

The accepted-approval history is centralised for this component, not a
complete tamper-evident audit stream. The trusted host must authorise audit
access and record rejected attempts, dispatch outcomes and external
enforcement evidence. Do not publish real approvals. The migration does not
implement RLS; use dedicated tenant databases/roles or reviewed RLS.

V11 policy publication and V10 identity metadata are still local; shared
policy revisions, automated key rotation and native SDK deployment remain
outstanding. No public admin API or live network service is added.

## Verification

Default unit tests cover unavailable state, invalid approvals, scope and
configuration. The existing PostgreSQL CI service also runs a separate
integration test with two independent instances, a synthetic synchronous
dispatch, approved hold, shared denial, replay refusal, release and audit.
The fixture uses a disposable database and no real agent traffic.

```bash
python -m unittest discover -s tests -p test_distributed_containment.py -v
# In disposable CI PostgreSQL only, with AEGISSEC_TEST_POSTGRES_DSN configured:
python -m unittest discover -s tests -p postgres_containment_integration.py -v
```

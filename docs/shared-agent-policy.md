# V13: shared agent policy publication and enforcement

Experimental PostgreSQL policy registry coordinated with V12 shared
containment. It is not a network control-plane service or production deployment.

Apply postgres-policy.sql after postgres-containment.sql in an approved
dedicated database. Provision the tenant row and least-privilege roles.
Use a fresh trusted Psycopg 3 connection factory with TLS verification and
bounded connection time. Initialise the empty policy explicitly once using
the authorised provisioning path. Missing policy is a failure, never an
implicit allow.

```python
from aegissec_agent.shared_policy import SharedPolicy
from aegissec_agent.control_plane import PolicyRule

# coordination is the configured V12 SharedContainment instance.
policy = SharedPolicy(coordination, roles={
    "operator": {"proposer"}, "reviewer": {"reviewer"}, "audit": {"auditor"},
})
# One-time authorised provisioning: policy.initialise()
proposal = policy.propose("operator", "change-1",
    {PolicyRule("mcp", "gateway", "planner", "worker", "ping")},
    expected_revision=0)
review = policy.inspect("reviewer", proposal.proposal_id)
# Only after distinct authenticated human approval of exact content:
# policy.publish("reviewer", proposal.proposal_id, approved_digest=review["digest"])
# gateway is the existing native-authorised V8 SecureDispatch.
result = policy.dispatch(gateway, authenticated_connection, signed_envelope)
```

The same tenant row lock covers policy publication, containment changes and
cooperating synchronous dispatch. Policy, exact method/target, current hold
and native gateway restrictions must all permit forwarding. The revision
starts at zero (deny all); proposals are immutable and expire. Publication
records the distinct reviewer and revision atomically. Audit is tenant scoped.
A stale proposal must be reviewed again against the current revision.

Do not nest V12 shared dispatch or call the shared policy's evaluate method
from inside this wrapper. Use the ordinary SecureDispatch chain internally.
All dispatch paths must cooperate and must not bypass the shared policy.
Host authenticates native protocol and administrator identities, binds the
exact wire body, validates object/tool permissions, and records rejected
attempts. Roles are trusted configuration snapshots and must agree across
instances. A proposer and reviewer must be different authorised humans.

The transaction lock is cooperative, not a receiver-side fence: connection
loss, failover or partition can release it while external work continues.
An uncertain dispatch is not automatically retried. A failed publication
commit may be ambiguous; inspect authoritative state before further action.
No exactly-once or immediate revocation claim. Capacity and timeouts require
operational review. The migration does not install tenant RLS or grant
roles; separate tenant databases/roles or independently reviewed RLS are
required. Hashes detect inconsistent snapshots, not privileged tampering.

V10 identity metadata remains local. Shared identity lifecycle, automatic
rotation, comprehensive audit ingestion, native SDK deployment and
receiver-side fencing are still outstanding. Existing local mode is preserved.

The default unit tests exercise invalid configuration, RBAC and fail-closed
behaviour. The PostgreSQL CI service runs the policy integration after the
containment integration on a disposable database. It checks cross-instance
visibility, publication coordination, default denial and stale revisions.
No real messages or production credentials are used.

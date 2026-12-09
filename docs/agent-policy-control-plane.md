# V11: versioned agent policy control plane

Experimental, trusted-host administration library. This does not add a web
admin console, an identity provider or a distributed control-plane service.
One private SQLite database is authoritative for one tenant. Keep database
paths, actor identities and administrative calls outside model access.

## Administrative roles

- Proposer: prepares a bounded immutable policy snapshot against its expected
  active revision. Cannot publish.
- Reviewer: inspects exact proposal contents and digest and explicitly approves
  publication. Cannot propose.
- Auditor: inspects proposals and their accepted publication metadata.

The host must authenticate real administrators, map verified identities to
roles, enforce incident/change authority, and record denied attempts. The
library's role configuration is a trusted startup snapshot, not a dynamic
user directory. Do not accept a user-supplied actor string as authentication.
All cooperating processes must use the same approved role configuration.
Role changes require controlled configuration reload. Distinct identities
must represent distinct humans, not aliases for one person.

## Use

```python
from aegissec_agent.control_plane import PolicyControlPlane, PolicyRule

roles = {"operator": {"proposer"}, "reviewer": {"reviewer"}, "audit": {"auditor"}}
# One-time explicit provisioning in a private directory:
# PolicyControlPlane.provision("/private/policy.db", tenant="demo", roles=roles)
store = PolicyControlPlane("/private/policy.db", tenant="demo", roles=roles)
proposal = store.propose("operator", "change-1",
    {PolicyRule("mcp", "gateway", "planner", "worker", "tools/call", "scan")},
    expected_revision=0)
# Display the complete inspect result to the separately authenticated reviewer.
review = store.inspect("reviewer", proposal.proposal_id)
# Call publish ONLY after that reviewer explicitly approves this exact digest.
# store.publish("reviewer", proposal.proposal_id, approved_digest=review["digest"])
# Use store.restrict(native_authorise) as SecureDispatch's authorise callback.
```

Revision zero denies all structured requests. Each publication atomically adds
a new revision and records proposer, reviewer, digest and timestamps. Expired,
replayed and stale proposals are rejected. Reverting to an older policy is a
new proposal and approval, never a revision rollback. Changes are bounded to
1024 exact rules and 10,000 proposals by default. Capacity failure requires
approved maintenance; no automatic history deletion.

The policy only adds restrictions to native authorisation. MCP ping and
tools/call, and A2A GetTask are supported; exact protocol, endpoint, sender,
recipient, method and target are required. A2A SendMessage is not granted
by this control plane. Tool argument authorisation, task ownership, message
signatures, replay, containment and sensitive-operation gates remain required.
Use V9 StructuredCommunicationGuard and ProtocolIngress alongside V8 dispatch.

## Limitations

Policy checks read the current committed snapshot without caching, but a
publication can race a previously authorised delivery. The host must
serialise policy changes with dispatch, or implement an independently reviewed
distributed enforcement transaction before claiming immediate revocation.
A missing or corrupt store fails closed. Hashes detect inconsistent snapshots,
not a privileged administrator who can rewrite both contents and digest.
Use protected storage, backups, independent audit retention and operational
review. The local SQLite implementation is not a multi-host database.
No raw message payloads, signing keys or credentials are stored here.
Proposal audit records contain sensitive human identifiers and policy scope;
do not publish them or expose them to agents.

V10 PostgreSQL replay shares only replay state. Distributed containment,
distributed policy/dispatch coordination, a managed administrator identity
provider, automatic credential rotation and a secure network admin API remain
future deployment work. No stable release or live deployment is implied.

## Verification

```bash
python -m unittest discover -s tests -p test_agent_control_plane.py -v
```

Tests cover default denial, immutable proposals, role separation, exact
approval digest, expiry, concurrent publication, stale revisions, audit,
scope restrictions, native policy composition and unavailable state.

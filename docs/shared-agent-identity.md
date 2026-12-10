# V14: shared credential lifecycle

Experimental PostgreSQL-backed identity registry. It shares credential
metadata and revocation state, not secret material. Apply the identity
migration after containment in a dedicated approved database, using the
same authoritative primary as shared policy. Explicitly initialise each
tenant/audience boundary once. Use separately authorised DB roles, verified
TLS, bounded connection/secret-store timeouts and reviewed tenant isolation.

```python
from aegissec_agent.shared_identity import SharedIdentityRegistry
from aegissec_agent.agent_envelopes import EnvelopeVerifier

registry = SharedIdentityRegistry(
    coordination, audience="mcp:gateway", resolve_secret=resolve_secret,
    requesters={"operator"}, approver_keys=approved_identity_approver_keys,
)
# One-time authorised provisioning: registry.initialise()
# After independent human approval and trusted signing:
# registry.apply(signed_credential_change)
verifier = EnvelopeVerifier(guard, tenant="demo", audience="mcp:gateway",
    sender_keys={}, identity_registry=registry, replay_store=shared_replay)
# Schedule authorised read-only expiry checks:
due = registry.rotation_due(within_seconds=604800)
```

A signed CredentialChange binds tenant, audience, sender, exact action,
requester, distinct approver, single-use approval ID, five-minute maximum
approval window, and (for ADD) the immutable key ID, secret reference,
SHA-256 fingerprint and validity window. The signing service must authenticate
both humans and obtain exact approval; the library cannot do so itself.
Use separate high-entropy keys for approval and message signing. No model
access to keys, signing service, admin operations or database credentials.

Register the sender, provision a new key in the external secret store,
approve ADD with overlapping validity, move senders to the new key, verify
delivery, then approve REVOKE_KEY for the old key. REVOKE_SENDER permanently
denies all its credentials. The rotation_due report can drive a scheduler
or ticketing workflow but does not generate, distribute or revoke keys.
No automatic destructive lifecycle changes. Reuse of credential IDs or
secret references/fingerprints within the configured tenant is denied.
Database and verifier clocks must both be inside credential validity.
Managed mode never falls back to static keys. Nonces remain scoped to the
sender independently of key version.

All mutations use the same tenant row lock as shared policy and containment;
verification reads use fresh connections without acquiring that lock, to
avoid a deadlock when inside SharedPolicy.dispatch. All dispatch and
administrative paths must cooperate. Read-only lookups outside coordinated
dispatch are snapshots, not immediate revocation guarantees. Session loss or
failover can still release locks during external delivery. Receiver-side
fencing, native SDK deployment, automated key distribution, identity-provider
integration and independent production review remain necessary.

Accepted changes and audit records commit atomically. The audit stores
action, sender, key ID, actor IDs, times and approval digest but no secret
reference, fingerprint or signature. Host must audit denied attempts and
uncertain commits separately, protect metadata, and verify authoritative
state before retrying. The database is not tamper-evident. Provision
least-privilege readers/writers; the migration does not implement RLS.

Local SQLite and static-key modes are preserved. Default unit tests cover
invalid approvals and unavailable state. The disposable PostgreSQL CI test
checks two registry instances, shared replay across rotation, revocation,
expiry inventory and audit. No production credentials or traffic are used.

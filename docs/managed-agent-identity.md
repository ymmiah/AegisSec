# V10: managed agent identity and shared replay

Experimental opt-in credential lifecycle and PostgreSQL replay backend.
Existing static-key and SQLite deployments remain supported.

## Managed identity

Use IdentityRegistry in a private host-owned directory and supply a trusted
secret-store resolver. The registry stores only immutable credential IDs,
principal IDs, secret references, SHA-256 fingerprints, validity windows and
revocation state. Use independent randomly generated keys of at least 32
bytes. Fingerprints are not suitable for weak or human-chosen secrets.

```python
from aegissec_agent.identity_registry import IdentityRegistry
from aegissec_agent.agent_envelopes import EnvelopeVerifier

# One-time administrator setup (resolve_secret is trusted host code):
# registry = IdentityRegistry.provision("/private/identities.db",
#     tenant="demo", audience="mcp:gateway", resolve_secret=resolve_secret)
# registry.register("planner")
# registry.add_credential("planner", "key-v1", "vault-reference-v1",
#     valid_from=start_epoch, valid_until=end_epoch)
registry = IdentityRegistry("/private/identities.db", tenant="demo",
    audience="mcp:gateway", resolve_secret=resolve_secret)
verifier = EnvelopeVerifier(guard, tenant="demo", audience="mcp:gateway",
    sender_keys={}, identity_registry=registry, replay_store=replay)
```

Managed envelopes include key_id, signed under a separate versioned domain.
Legacy envelopes are refused in managed mode; static-key mode refuses managed
envelopes. Issue a new unique key ID and secret with an approved overlapping
validity window, switch senders, then revoke the old key. Both issuance and
verification times must be in the credential window. Replay identity is
sender plus nonce, not key ID, so rotation cannot reset replay protection.
Revocation is checked on each lookup; it does not cancel in-flight delivery.
No automatic rotation scheduler, KMS implementation, OAuth or PKI is supplied.
The host must authenticate and authorise administrators, audit changes, bind
key updates with dispatch where required and keep registry/secret references
private. Never restore stale identity state or reuse a revoked identifier.

## Optional PostgreSQL replay

Use the DBA-reviewed migration at
[postgres-replay.sql](../examples/agent-security/postgres-replay.sql).
Install an approved version of Psycopg 3 separately. Supply a fresh connection
factory with TLS verification, bounded connect timeout and least-privilege
credentials; never use the test DSN in production. Provision each boundary
explicitly. The backend serialises nonce reservation on its boundary row
with SELECT FOR UPDATE, uses parameterised statements and refuses on errors
or ambiguous commits. All cooperating workers must use the same authoritative
primary, policy, capacity and boundary; no asynchronous replica reads.

```python
from aegissec_agent.postgres_replay import PostgresReplayStore
replay = PostgresReplayStore(connect, tenant="demo", audience="mcp:gateway")
```

This shares nonce state, not containment, policy, identity or audit state
across hosts. Clock skew may cause conservative refusals. Do not claim
distributed dispatch or exactly-once delivery. Failover, transaction durability,
backup recovery, load testing, tenant-isolated database permissions, rotation
automation and native SDK integration remain deployment gates.

## Evidence

Default unittest discovery tests identity rotation, revocation, legacy
compatibility, secret mismatch, replay across key versions and unavailable
backend handling. A separate CI service uses a disposable PostgreSQL database
to exercise concurrent nonce reservation. Do not point that test at an
existing database. No successful CI run is implied by the source files.

References: [PostgreSQL row locking](https://www.postgresql.org/docs/current/explicit-locking.html)
and [Psycopg transaction management](https://www.psycopg.org/psycopg3/docs/basic/transactions.html).

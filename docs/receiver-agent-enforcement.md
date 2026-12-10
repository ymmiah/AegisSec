# V16: transactional receiver enforcement

Experimental receiver-side security for business effects that can be
performed entirely inside the same authoritative PostgreSQL transaction.
This does not add a native MCP/A2A server or provide general distributed
fencing for arbitrary remote operations.

Apply postgres-receiver.sql after the shared containment, policy and identity
migrations. Provision the receiver tenant explicitly. Use private databases,
verified TLS, separate least-privilege roles, bounded callback durations and
independently reviewed tenant isolation. The receiver must authenticate the
actual connection and validate native protocol/schema/profile before entry.

```python
from aegissec_agent.receiver_enforcement import TransactionalReceiver

receiver = TransactionalReceiver(policy, identity,
    native_authorise=authorise_exact_request,
    classify_sensitive=classify_exact_request,
    operation_identity=derive_validated_business_id,
    execute=transactional_business_handler)
# One-time authorised provisioning: receiver.initialise()
result = receiver.receive(authenticated_connection, signed_envelope,
    actual_body=raw_request_bytes, actual_content_type="application/json")
```

The receiver checks the exact wire body, freshness against database time,
current managed credential and signature, latest policy, containment and
native permissions. Sensitive or uncertain actions are not executed.
The host derives a stable business ID from validated signed content. It must
not be a model-controlled bypass or an identifier chosen independently for
each retry. The operation ID is scoped to tenant, audience, sender and
recipient. A duplicate exact request with the same ID returns DUPLICATE;
different bytes with the same ID are rejected. A reused nonce for a new
business ID is rejected. Business deduplication across different principals
requires additional application constraints.

The operation record and business effect commit together under the shared
tenant transaction. Handler must use the supplied cursor, never commit,
rollback, open another connection, call an external API, send a message or
perform any non-transactional side effect (including sequences where their
gaps matter). Only trusted reviewed application code is permitted. Returning
True confirms the handler has completed its transactional work, not that
the outer commit succeeded. COMMITTED is returned only after commit.
UNCONFIRMED requires investigation; no automatic retry. A transaction with
an ambiguous acknowledgement may have committed. A later authorised lookup
of the same exact business ID can establish duplicate status; revocation
must still take precedence over that lookup.

Use the receiver as a separate boundary. Do not invoke it synchronously
inside SharedPolicy.dispatch, which holds the same tenant lock; that
would block on the receiver transaction. The V15 sender ledger and V16
receiver are independent components, not an integrated outbox. A future
delivery protocol must release the sender lock before receiver processing
and reconcile both ledgers. No guarantee of partition-safe execution for
external effects or asynchronous failover is made. Correctness requires
one authoritative primary, durable transactions, no stale restore,
and all receiver and administrative writers cooperating. Database state
and operation history must not be reset. The schema stores request digests
and nonces, not raw payloads; metadata can still be sensitive.

Tests include a disposable PostgreSQL fixture exercising same-transaction
effects, concurrent duplicate requests, changed body conflicts, nonce
reuse, handler failure, live containment, policy publication and
credential revocation. No real agent traffic or external effects occur.
Native integration, sender-to-receiver orchestration, independent
fault-injection evidence, full audit ingestion and production readiness
remain outstanding.

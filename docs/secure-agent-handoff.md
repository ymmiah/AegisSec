# V17: durable sender-to-receiver handoff

Experimental private PostgreSQL request queue. This is not a network service,
general message broker, or production deployment. Apply postgres-handoff.sql
once, provision the tenant explicitly, and use a distinct high-entropy queue
key and verified TLS connection factories. This optional component stores
the exact signed request payload, unlike earlier metadata-only stores.
Use only approved data classes, encrypted storage/backups, least-privilege
tenant roles and reviewed retention controls. Do not store secrets in agent
messages. The schema does not implement RLS or application-level encryption.

Construct SecureHandoff and initialise it via an authorised provisioning
path. Configure SecureDispatch with handoff=queue (mutually exclusive with
delivery_ledger). The existing deliver callback is not used in handoff mode.
Call SharedPolicy.dispatch with the ordinary SecureDispatch instance.
HANDOFF_QUEUED means committed queue acceptance, NOT delivery or execution;
DispatchResult.delivered remains False. Do not retry because delivered is False.
An ambiguous enqueue acknowledgement requires investigation.

Run a separate trusted worker after the sender transaction releases its
control-plane tenant lock. Call queue.process_one(receiver, authenticate=...)
with the V16 TransactionalReceiver. The authenticate callback must validate
the queue service's authority, native protocol and permitted delegation to
the exact principal/recipient; stored strings are not native authentication.
The receiver independently checks current credentials, signature, body,
freshness, policy, containment and native permissions. The worker never
holds the queue lock while invoking the receiver. Do not invoke the worker
inside the sender dispatch callback.

A queue claim commits before receiver execution, and only QUEUED rows may
be claimed. Concurrent workers cannot both claim the same row. CLAIMED,
UNCONFIRMED and BLOCKED are not automatically retried. On crash, reconcile
the queue operation with authorised receiver business records and independent
audit evidence before any new operation. The queue records COMMITTED or
DUPLICATE only after the trusted receiver reports its result. Loss of final
queue update can leave CLAIMED even when the receiver committed. No operator
state reset, automatic retry, destructive recovery or external side effects.
The receiver's transaction is the authoritative business outcome. Queue
reports expose operation pseudonyms and state, not payload or credentials.

Record HMAC binds the immutable envelope metadata and body to the queue
operation. It does not authenticate mutable queue state or prevent rollback
by a privileged database operator. Existing V15 HMAC delivery audit is
separate and is not invoked in handoff mode. Comprehensive audit
reconciliation, independent checkpoints, queue retention/archival and
partition/failover testing remain outstanding. Queue capacity includes all
rows and fails closed when reached. Freshness is checked at the receiver;
expired queued requests are blocked, not re-signed automatically. The
queue is bounded to 64 KiB per request. No general external API exactly-once
guarantee or native MCP/A2A middleware is provided.

CI exercises the sender policy and signature gate, actual queue commit,
concurrent worker claim, transactional receiver effect, post-enqueue
revocation and abandoned claim preservation on a disposable PostgreSQL
database. No production data or traffic is involved.

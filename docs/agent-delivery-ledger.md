# V15: durable delivery tracking and tamper-evident audit

Experimental PostgreSQL delivery-attempt ledger. This is not a reliable
message queue, full enterprise audit stream or exactly-once execution system.

Apply postgres-delivery.sql once in an approved private PostgreSQL database.
Use a verified TLS connection factory, bounded connection and callback
timeouts, separate tenant roles and an independent high-entropy audit key
from the trusted secret store. The migration does not implement RLS.
Initialise the ledger explicitly and never reset or silently replace it.

```python
from aegissec_agent.delivery_ledger import DeliveryLedger

ledger = DeliveryLedger(connect, tenant="demo", audit_key=audit_key)
# Authorised one-time provisioning: ledger.initialise()
# Supply delivery_ledger=ledger when constructing SecureDispatch.
# All other mandatory controls and host callbacks remain configured.
report = ledger.verify()
# Retain (report["seq"], report["head"]) in independent trusted storage
# only after report["valid"] is True. Pass that tuple as checkpoint next time.
```

SecureDispatch invokes the ledger only after native authorisation, risk,
containment, signature, replay, telemetry and event storage checks succeed.
The ledger commits a PENDING entry before calling the existing synchronous
delivery callback. A unique keyed operation ID binds tenant, audience, sender
and nonce independently of credential version. Concurrent attempts using the
same operation ID cannot both reserve it. A callback success records CONFIRMED;
an exception or unconfirmed result records UNCONFIRMED. If persistence fails
after attempting delivery, the caller receives an uncertain result. A crash
can leave PENDING. Neither state is automatically retried. Investigate
receiver evidence and obtain explicit approval before any new operation.
A new nonce can describe the same business operation; this does not deduplicate
arbitrary business side effects.

Each event is HMAC-chained to the previous event and sequence. Verification
checks the complete bounded chain and operation projection. External trusted
checkpoints detect rollback/truncation behind the checkpoint. Without one,
a valid-prefix truncation can be undetectable. An attacker holding the audit
key can forge the chain. No non-repudiation or privileged tamper-proof claim.
Verification is a separate explicit maintenance operation, not performed in
full on every send. Restrict and monitor DB privileges; no automatic repair.
Capacity is bounded to 10,000 operations per ledger, with at most two audit
events each. Plan authorised archival and migration before capacity is reached.
Do not reset state while operations may still be replayed. Audit-key rotation
and independent checkpoint retention require a separately reviewed procedure.

This component records authorised delivery attempts, not every rejected
request, SOC alert, credential change or policy publication. Existing audit
streams remain separate; the host must collect them and protect access.
Do not publish real reports. The callback can return True only when delivery
is confirmed, not merely queued. A confirmed delivery does not prove business
execution. The database reservation cannot make an external side effect
atomic with a database commit. Receiver-enforced idempotency and fencing,
failover testing, native SDK middleware and production deployment remain
outstanding. No automatic retries or destructive recovery are implemented.

Default tests exercise refusal paths; the disposable PostgreSQL CI tests
concurrent reservation, uncertain/crash states, capacity, external anchors,
tamper detection and integration after signature verification. No live
traffic or production credentials are used.

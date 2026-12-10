# V18: handoff reconciliation and operational health evidence

Optional read-only investigation of V17 handoff queue records and V16
receiver commits, using the same authoritative PostgreSQL database.

Use a separately authorised read-only role with SELECT privileges on the
required tenant rows in both schemas, verified TLS and bounded connection
timeouts. The library sets REPEATABLE READ READ ONLY and a bounded SQL
statement timeout. A report is a consistent database snapshot, not a
real-time guarantee or a native monitoring endpoint. No migrations required.

```python
from aegissec_agent.handoff_reconciliation import HandoffReconciler

report = HandoffReconciler(queue, connect=read_only_connect).report(
    limit=100, age_seconds=120)
```

The report exposes counts, configured capacity, queue operation pseudonyms,
integrity findings and exact receiver evidence. It does not expose raw
payloads, signatures, nonces, key IDs or secrets. Treat the report as private.
The queue record HMAC is verified before matching receiver rows by tenant,
audience, sender and nonce; recipient and body digest must also match.
A match is evidence of a committed receiver record, not independent proof
of an arbitrary external side effect. Queue state itself is not MAC-protected.

Investigate CLAIMED or UNCONFIRMED entries against exact receipt evidence.
COMMITTED without a matching receipt, inconsistent body/recipient, unexpected
receipts and failed integrity checks require escalation. A DUPLICATE can
refer to the same business operation under an earlier nonce; it may lack
an exact receipt. Never infer nonexecution from absence of a nonce match.
Older queued requests are flagged using signed issuance time, not queue
insertion or claim duration. Reports can be truncated; inspect coverage
before drawing conclusions. Capacity counts include terminal records.

The tool never changes state, calls the receiver, re-signs, resends, deletes
or retries operations. A database failure produces an unavailable report,
not a healthy empty queue. The V15 direct-delivery ledger remains separate;
verify it independently using its external checkpoint. This is not a
unified enterprise audit ingestion system, automatic recovery or live SOC
integration. No receiver identity or request authorisation is bypassed.

## Operational recovery and retention

1. Stop affected workers using an authorised operational procedure if an
   integrity issue or ambiguous commit is detected. Preserve database and
   independent audit evidence.
2. Review queue state, authoritative receiver transaction history and
   application business evidence with the responsible operator.
3. Obtain explicit human approval before any new business operation.
   Do not reset a claim or reuse an ID to bypass security.
4. Use approved encrypted storage and backups. Establish data classification,
   retention periods and legal requirements before archiving. Do not delete
   operation history or truncate replay/idempotency state while it may be
   needed for duplicate protection. No automated deletion is supplied.
5. Validate availability, tenant isolation, backup/restore consistency,
   independent audit retention and receiver correctness before resuming.

The disposable CI integration tests cover matching receipts, ambiguous
claims, missing evidence, altered payloads, report truncation, capacity and
a closed connection. Full network partition, primary failover, load and
disaster-recovery experiments remain pending. No production deployment.

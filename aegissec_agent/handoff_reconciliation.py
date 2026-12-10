"""Read-only, tenant-scoped operational reconciliation of V17 and V16.

Use a trusted read-only PostgreSQL connection to the SAME authoritative
primary. Never invoke business handlers, alter records or retry requests.
"""
from __future__ import annotations

import hashlib
import hmac
import json

from .agent_envelopes import AgentEnvelope, _valid_envelope, _SIGNATURE
from .secure_handoff import SecureHandoff

_STATES = ("QUEUED", "CLAIMED", "COMMITTED", "DUPLICATE", "BLOCKED", "UNCONFIRMED")


def _classify(state, receipt, *, recipient, digest, aged):
    """Only exact nonce evidence is correlated; absence is not nonexecution."""
    if state not in _STATES:
        return "INVALID_QUEUE_STATE"
    if receipt is not None:
        if receipt[0] != recipient or receipt[1] != digest:
            return "RECEIPT_CONFLICT"
        if state == "COMMITTED":
            return "EXACT_RECEIPT_PRESENT"
        if state in ("CLAIMED", "UNCONFIRMED"):
            return "COMMIT_EVIDENCE_REVIEW"
        if state == "DUPLICATE":
            return "DUPLICATE_WITH_EXACT_RECEIPT"
        return "UNEXPECTED_RECEIPT_REVIEW"
    if state == "COMMITTED":
        return "MISSING_EXACT_RECEIPT"
    if state == "DUPLICATE":
        # A duplicate business operation can use another nonce. Never claim
        # it did not execute solely because that nonce has no receiver row.
        return "DUPLICATE_REQUIRES_BUSINESS_CORRELATION"
    if state in ("CLAIMED", "UNCONFIRMED"):
        return "OUTCOME_REVIEW"
    if state == "QUEUED":
        return "AGED_REQUEST_REVIEW" if aged else "AWAITING_WORKER"
    return "BLOCK_RECORDED_NO_EXACT_RECEIPT"


class HandoffReconciler:
    def __init__(self, queue: SecureHandoff, *, connect):
        if not isinstance(queue, SecureHandoff) or not callable(connect):
            raise ValueError("Configured queue and read-only factory required")
        self._queue = queue
        self._connect = connect

    def report(self, *, limit=100, age_seconds=120):
        """Return bounded snapshot evidence; never an automatic recovery decision.

        Age is measured from the signed envelope issuance, not claim time.
        Report only queue pseudonyms, classification and coarse metadata.
        The role must have SELECT access to both schemas, no write access.
        """
        if (type(limit) is not int or not 1 <= limit <= 1000
                or type(age_seconds) is not int or not 1 <= age_seconds <= 86400):
            raise ValueError("Invalid report bounds")
        tenant = self._queue.tenant
        try:
            with self._connect() as db:
                if db.autocommit:
                    raise ValueError("Transactional snapshot required")
                with db.cursor() as cur:
                    cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    cur.execute("SET LOCAL statement_timeout = '5s'")
                    cur.execute("SELECT key_check FROM aegissec_handoff.boundaries WHERE tenant=%s",
                                (tenant,))
                    row = cur.fetchone()
                    if row is None or not hmac.compare_digest(
                            row[0], self._queue._mac(["queue-key-v1", tenant])):
                        raise ValueError("Queue boundary unavailable")
                    cur.execute("SELECT 1 FROM aegissec_receiver.boundaries WHERE tenant=%s", (tenant,))
                    if cur.fetchone() is None:
                        raise ValueError("Receiver boundary unavailable")
                    cur.execute("SELECT floor(extract(epoch FROM transaction_timestamp()))::bigint")
                    now = cur.fetchone()[0]
                    cur.execute("SELECT state,count(*) FROM aegissec_handoff.requests "
                                "WHERE tenant=%s GROUP BY state", (tenant,))
                    counts = dict(cur.fetchall())
                    if any(state not in _STATES for state in counts):
                        raise ValueError("Invalid queue state")
                    cur.execute("SELECT operation,metadata,payload,tag,state "
                                "FROM aegissec_handoff.requests WHERE tenant=%s "
                                "ORDER BY ordinal LIMIT %s", (tenant, limit + 1))
                    rows = cur.fetchall()
                    records = []
                    for operation, metadata, payload, tag, state in rows[:limit]:
                        try:
                            payload = bytes(payload)
                            if (not 0 < len(payload) <= 65536 or len(metadata) > 4096
                                    or not hmac.compare_digest(tag, self._queue._tag(operation, metadata, payload))):
                                raise ValueError("Invalid record integrity")
                            envelope = AgentEnvelope(**json.loads(metadata), payload=payload)
                            if (not _valid_envelope(envelope) or envelope.tenant != tenant
                                    or not envelope.key_id or envelope.content_type != "application/json"
                                    or not isinstance(envelope.signature, str)
                                    or not _SIGNATURE.fullmatch(envelope.signature)
                                    or not hmac.compare_digest(operation, self._queue._operation(envelope))):
                                raise ValueError("Invalid envelope")
                        except (TypeError, ValueError, OverflowError):
                            records.append({"operation": operation, "state": state,
                                            "finding": "QUEUE_INTEGRITY_FAILURE"})
                            continue
                        # Only exact nonce matches. No receiver invocation and
                        # no attempt to rederive a business ID from user content.
                        cur.execute("SELECT recipient,request_digest,policy_revision,committed_at "
                                    "FROM aegissec_receiver.operations WHERE tenant=%s "
                                    "AND audience=%s AND sender=%s AND nonce=%s",
                                    (tenant, envelope.audience, envelope.sender, envelope.nonce))
                        receipt = cur.fetchone()
                        age = now - envelope.issued_at
                        finding = _classify(state, receipt, recipient=envelope.recipient,
                                            digest=hashlib.sha256(payload).hexdigest(),
                                            aged=age >= age_seconds)
                        records.append({"operation": operation, "state": state,
                                        "finding": finding, "issued_age_seconds": age,
                                        "exact_receipt_present": receipt is not None,
                                        "policy_revision": receipt[2] if receipt else None})
            total = sum(counts.values())
            return {"schema": "aegissec-handoff-reconciliation-v1", "available": True,
                    "snapshot_at": now, "truncated": len(rows) > limit,
                    "queue_counts": {state: counts.get(state, 0) for state in _STATES},
                    "capacity": self._queue._capacity, "total": total,
                    "capacity_reached": total >= self._queue._capacity,
                    "records": records}
        except Exception:
            # Do not expose SQL, payload, credentials or connection errors.
            return {"schema": "aegissec-handoff-reconciliation-v1", "available": False,
                    "reason": "RECONCILIATION_UNAVAILABLE", "records": []}

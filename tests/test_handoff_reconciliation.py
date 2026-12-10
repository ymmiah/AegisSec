import unittest

from aegissec_agent.handoff_reconciliation import HandoffReconciler, _classify
from aegissec_agent.secure_handoff import SecureHandoff


class ReconciliationTests(unittest.TestCase):
    def test_missing_receipt_is_not_execution_failure(self):
        args = dict(recipient="worker", digest="digest", aged=True)
        self.assertEqual(_classify("CLAIMED", None, **args), "OUTCOME_REVIEW")
        self.assertEqual(_classify("UNCONFIRMED", None, **args), "OUTCOME_REVIEW")
        self.assertEqual(_classify("DUPLICATE", None, **args),
                         "DUPLICATE_REQUIRES_BUSINESS_CORRELATION")

    def test_exact_receipt_and_conflict(self):
        args = dict(recipient="worker", digest="digest", aged=False)
        receipt = ("worker", "digest", 2, 1000)
        self.assertEqual(_classify("COMMITTED", receipt, **args), "EXACT_RECEIPT_PRESENT")
        self.assertEqual(_classify("CLAIMED", receipt, **args), "COMMIT_EVIDENCE_REVIEW")
        self.assertEqual(_classify("COMMITTED", ("other","digest",2,1000), **args), "RECEIPT_CONFLICT")
        self.assertEqual(_classify("COMMITTED", None, **args), "MISSING_EXACT_RECEIPT")
        self.assertEqual(_classify("BLOCKED", receipt, **args), "UNEXPECTED_RECEIPT_REVIEW")

    def test_age_does_not_mean_claim_timeout(self):
        args = dict(recipient="worker", digest="digest")
        self.assertEqual(_classify("QUEUED", None, aged=True, **args), "AGED_REQUEST_REVIEW")
        self.assertEqual(_classify("QUEUED", None, aged=False, **args), "AWAITING_WORKER")

    def test_unavailable_report_and_bounds(self):
        def unavailable():
            raise OSError("private connection error")
        queue = SecureHandoff(unavailable, tenant="demo", queue_key=b"q"*32)
        report = HandoffReconciler(queue, connect=unavailable)
        self.assertFalse(report.report()["available"])
        self.assertNotIn("private connection error", str(report.report()))
        with self.assertRaises(ValueError):
            report.report(limit=0)
        with self.assertRaises(ValueError):
            report.report(age_seconds=0)


if __name__ == "__main__":
    unittest.main()

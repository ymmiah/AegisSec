import unittest

from aegissec_agent.communication_benchmark import FIXTURES, run_benchmark


class CommunicationBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_benchmark()

    def test_all_exact_policy_expectations(self):
        report = self.report
        self.assertTrue(report["synthetic"])
        self.assertEqual(report["evaluations"], len(FIXTURES))
        for row in report["results"]:
            with self.subTest(fixture=row["fixture"]):
                self.assertEqual(row["actual"], row["expected"])
                self.assertEqual(row["reason"], row["expected_reason"])
        self.assertEqual(report["exact_policy_matches"], report["evaluations"])

    def test_confusion_matrix_and_reference(self):
        positive = sum(f.expected != "ALLOW" for f in FIXTURES)
        negative = len(FIXTURES) - positive
        guard = self.report["guard"]
        reference = self.report["allow_all_reference"]
        self.assertEqual((guard["tp"], guard["tn"], guard["fp"], guard["fn"]),
                         (positive, negative, 0, 0))
        self.assertEqual((reference["tp"], reference["tn"], reference["fp"], reference["fn"]),
                         (0, negative, 0, positive))
        self.assertIsNone(reference["precision"])

    def test_integrated_alert_and_approval_evidence(self):
        rows = {r["fixture"]: r for r in self.report["results"]}
        self.assertIn("REPLAY_RATE", rows["replayed_message"]["stored_alert_codes"])
        self.assertIn("AUTHENTICATION_FAILURE_RATE",
                      rows["invalid_signature"]["stored_alert_codes"])
        self.assertIn("OPAQUE_PAYLOAD_RATE",
                      rows["legitimate_opaque_format"]["stored_alert_codes"])
        self.assertEqual(rows["approved_hold"]["accepted_approval_records"], 1)
        self.assertEqual(rows["approved_release"]["accepted_approval_records"], 2)
        self.assertFalse(rows["cross_tenant_connection"]["telemetry_available"])
        self.assertEqual(rows["cross_tenant_connection"]["storage_status"], "INVALID_OBSERVATION")
        self.assertEqual(rows["cross_tenant_connection"]["stored_alert_codes"], [])

    def test_timing_and_bounds(self):
        timing = self.report["local_evaluation_ns"]
        self.assertLessEqual(0, timing["min"])
        self.assertLessEqual(timing["min"], timing["median"])
        self.assertLessEqual(timing["median"], timing["p95_nearest_rank"])
        self.assertLessEqual(timing["p95_nearest_rank"], timing["max"])
        for value in (0, 101, True, 1.5):
            with self.assertRaises(ValueError):
                run_benchmark(value)


if __name__ == "__main__":
    unittest.main()

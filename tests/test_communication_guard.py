import unittest
from dataclasses import asdict

from aegissec_agent.communication import CommunicationGuard


class CommunicationGuardTests(unittest.TestCase):
    def setUp(self):
        self.guard = CommunicationGuard({("planner", "reviewer")}, max_payload_bytes=64)

    def check(self, payload=b"Review evidence", **kwargs):
        options = dict(sender="planner", recipient="reviewer", content_type="text/plain",
                       sensitive_action=False, payload=payload)
        options.update(kwargs)
        return self.guard.evaluate(**options)

    def test_allowed_text(self):
        self.assertTrue(self.check().allowed)
        self.assertTrue(self.check("Review caf\u00e9".encode()).allowed)

    def test_directed_route(self):
        for options in ({"sender": "unknown"}, {"sender": "reviewer", "recipient": "planner"}):
            self.assertEqual(self.check(**options).disposition, "BLOCK")

    def test_default_deny(self):
        result = CommunicationGuard(set()).evaluate(
            "planner", "reviewer", b"hello", content_type="text/plain", sensitive_action=False
        )
        self.assertFalse(result.allowed)

    def test_payload_bounds_and_type(self):
        for payload in (b"", b"x" * 65, "not bytes"):
            self.assertEqual(self.check(payload).disposition, "BLOCK")
        self.assertTrue(self.check(b"x" * 64).allowed)

    def test_opaque_and_unknown_format(self):
        for content_type in ("application/octet-stream", "application/json", "", None):
            result = self.check(b"[0.12, 0.7]", content_type=content_type)
            self.assertEqual(result.disposition, "REVIEW")
            self.assertFalse(result.allowed)

    def test_invalid_text(self):
        for payload in (b"\xff", b"hello\x00", b"  "):
            self.assertEqual(self.check(payload).disposition, "REVIEW")

    def test_sensitive_actions_never_auto_forward(self):
        self.assertEqual(self.check(sensitive_action=True).disposition, "REVIEW")
        self.assertEqual(self.check(sensitive_action=None).disposition, "BLOCK")

    def test_metadata_only_decision(self):
        result = self.check(b"private contents")
        self.assertEqual(set(asdict(result)), {"disposition", "reason", "payload_bytes"})
        self.assertNotIn("private contents", repr(result))

    def test_invalid_configuration(self):
        for limit in (0, -1, True, 1048577):
            with self.assertRaises(ValueError):
                CommunicationGuard(set(), max_payload_bytes=limit)
        with self.assertRaises(ValueError):
            CommunicationGuard({("", "reviewer")})

    def test_route_snapshot(self):
        routes = {("planner", "reviewer")}
        guard = CommunicationGuard(routes)
        routes.clear()
        self.assertTrue(guard.evaluate("planner", "reviewer", b"ok",
                        content_type="text/plain", sensitive_action=False).allowed)


if __name__ == "__main__":
    unittest.main()

import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.communication import CommunicationGuard


class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.key = b"a" * 32  # synthetic fixture, never a production key
        self.guard = CommunicationGuard({("planner", "reviewer")})
        self.verifier = self.make_verifier()
        self.message = AgentEnvelope(
            "tenant-a", "gateway-a", "planner", "reviewer",
            "0" * 32, 1000, "text/plain", b"Review evidence",
        )

    def make_verifier(self, **kwargs):
        return EnvelopeVerifier(
            self.guard, tenant="tenant-a", audience="gateway-a",
            sender_keys={"planner": self.key}, clock=lambda: self.now, **kwargs,
        )

    def signed(self, **kwargs):
        return sign_envelope(replace(self.message, **kwargs), self.key)

    def check(self, envelope, risk=False):
        return self.verifier.evaluate(envelope, sensitive_action=risk)

    def test_valid_and_replay(self):
        message = self.signed()
        self.assertTrue(self.check(message).allowed)
        self.assertEqual(self.check(message).reason, "REPLAY_DETECTED")

    def test_tampered_fields(self):
        message = self.signed()
        for changes in (
            {"payload": b"changed"}, {"recipient": "other"},
            {"content_type": "application/json"}, {"issued_at": 1001},
            {"nonce": "1" * 32},
        ):
            self.assertEqual(self.check(replace(message, **changes)).reason, "INVALID_SIGNATURE")
        self.assertTrue(self.check(message).allowed)

    def test_wrong_key_and_unsigned(self):
        self.assertEqual(self.check(self.message).reason, "INVALID_SIGNATURE")
        wrong = sign_envelope(self.message, b"b" * 32)
        self.assertEqual(self.check(wrong).reason, "INVALID_SIGNATURE")

    def test_unknown_sender(self):
        self.assertEqual(self.check(self.signed(sender="other")).reason, "UNKNOWN_SENDER")

    def test_tenant_and_audience(self):
        for changes in ({"tenant": "tenant-b"}, {"audience": "gateway-b"}):
            self.assertEqual(self.check(self.signed(**changes)).reason, "WRONG_SECURITY_BOUNDARY")

    def test_freshness(self):
        self.assertEqual(self.check(self.signed(issued_at=879)).reason, "EXPIRED_MESSAGE")
        self.assertEqual(self.check(self.signed(issued_at=1006)).reason, "FUTURE_MESSAGE")
        self.assertTrue(self.check(self.signed(issued_at=880)).allowed)

    def test_valid_signature_does_not_override_route(self):
        self.assertEqual(self.check(self.signed(recipient="other")).reason, "UNAUTHORISED_ROUTE")

    def test_review_consumes_nonce(self):
        message = self.signed(content_type="application/octet-stream")
        self.assertEqual(self.check(message).disposition, "REVIEW")
        self.assertEqual(self.check(message).reason, "REPLAY_DETECTED")

    def test_sensitive_action(self):
        self.assertEqual(self.check(self.signed(), risk=True).reason, "SENSITIVE_ACTION")

    def test_capacity_and_expiry(self):
        self.verifier = self.make_verifier(replay_capacity=1)
        self.assertTrue(self.check(self.signed()).allowed)
        self.assertEqual(self.check(self.signed(nonce="1" * 32)).reason, "REPLAY_CACHE_FULL")
        self.now = 1121
        self.assertTrue(self.check(self.signed(nonce="1" * 32, issued_at=1121)).allowed)

    def test_concurrent_replay(self):
        message = self.signed()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.check, [message] * 16))
        self.assertEqual(sum(result.allowed for result in results), 1)

    def test_clock_rollback(self):
        self.assertTrue(self.check(self.signed()).allowed)
        self.now = 999
        self.assertEqual(self.check(self.signed(nonce="1" * 32)).reason, "CLOCK_ROLLBACK")

    def test_invalid_envelope_and_key(self):
        self.assertEqual(self.check(replace(self.message, nonce="bad")).reason, "INVALID_ENVELOPE")
        with self.assertRaises(ValueError):
            sign_envelope(self.message, b"short")
        with self.assertRaises(ValueError):
            EnvelopeVerifier(self.guard, tenant="tenant-a", audience="gateway-a",
                             sender_keys={"planner": self.key, "other": self.key})


if __name__ == "__main__":
    unittest.main()

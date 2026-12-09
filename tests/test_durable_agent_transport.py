import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.replay_store import SQLiteReplayStore
from aegissec_agent.transport_security import AuthenticatedConnection, TransportGuard


class DurableTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "replay.db"
        self.now = 1000
        self.key = b"k" * 32  # synthetic fixture
        self.store = SQLiteReplayStore.provision(
            self.path, tenant="demo", audience="mcp:gateway"
        )
        self.message = AgentEnvelope(
            "demo", "mcp:gateway", "planner", "reviewer", "0" * 32,
            1000, "text/plain", b"Review evidence",
        )

    def verifier(self, *, store=None, audience="mcp:gateway", **kwargs):
        return EnvelopeVerifier(
            CommunicationGuard({("planner", "reviewer")}),
            tenant="demo", audience=audience, sender_keys={"planner": self.key},
            clock=lambda: self.now, replay_store=self.store if store is None else store,
            **kwargs,
        )

    def check(self, verifier, **changes):
        return verifier.evaluate(sign_envelope(replace(self.message, **changes), self.key),
                                 sensitive_action=False)

    def test_restart_replay(self):
        self.assertTrue(self.check(self.verifier()).allowed)
        reopened = SQLiteReplayStore(self.path, tenant="demo", audience="mcp:gateway")
        self.assertEqual(self.check(self.verifier(store=reopened)).reason, "REPLAY_DETECTED")

    def test_cross_instance_concurrency(self):
        verifiers = [self.verifier() for _ in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(self.check, verifiers))
        self.assertEqual(sum(result.allowed for result in results), 1)

    def test_wrong_boundary(self):
        with self.assertRaises(ValueError):
            SQLiteReplayStore(self.path, tenant="other", audience="mcp:gateway")
        self.assertEqual(self.check(self.verifier(audience="a2a:gateway"),
                                    audience="a2a:gateway").reason, "REPLAY_BOUNDARY_MISMATCH")

    def test_no_silent_reinitialisation(self):
        with self.assertRaises(FileExistsError):
            SQLiteReplayStore.provision(self.path, tenant="demo", audience="mcp:gateway")
        self.path.unlink()
        self.assertEqual(self.check(self.verifier()).reason, "REPLAY_STORE_UNAVAILABLE")
        self.assertFalse(self.path.exists())

    def test_durable_clock_rollback(self):
        self.assertTrue(self.check(self.verifier()).allowed)
        self.now = 999
        self.assertEqual(self.check(self.verifier(), nonce="1" * 32).reason, "CLOCK_ROLLBACK")

    def test_capacity_and_retention(self):
        self.assertTrue(self.check(self.verifier(replay_capacity=1)).allowed)
        self.now = 1121
        self.assertEqual(self.check(self.verifier(replay_capacity=1),
                         nonce="1" * 32, issued_at=self.now).reason, "REPLAY_CACHE_FULL")
        # A later policy with a longer validity window cannot accept the old nonce.
        self.assertEqual(self.check(self.verifier(max_age_seconds=3600)).reason,
                         "REPLAY_DETECTED")
        self.now = 4601
        self.assertTrue(self.check(self.verifier(replay_capacity=1),
                                   nonce="1" * 32, issued_at=self.now).allowed)

    def test_review_persists(self):
        self.assertEqual(self.check(self.verifier(), content_type="application/json").disposition,
                         "REVIEW")
        self.assertEqual(self.check(self.verifier(), content_type="application/json").reason,
                         "REPLAY_DETECTED")

    def transport_check(self, protocol="mcp", connection_changes=None, body=None,
                        content_type="text/plain", risk=False):
        audience = f"{protocol}:gateway"
        store = self.store
        if protocol == "a2a":
            store = SQLiteReplayStore.provision(
                Path(self.tmp.name) / "a2a.db", tenant="demo", audience=audience
            )
        gateway = TransportGuard(self.verifier(store=store, audience=audience),
                                 protocol=protocol, endpoint="gateway")
        connection = AuthenticatedConnection(protocol, "gateway", "demo", "planner", "reviewer")
        connection = replace(connection, **(connection_changes or {}))
        message = sign_envelope(replace(self.message, audience=audience,
                                        content_type=content_type), self.key)
        return gateway.evaluate(connection, message,
                                body=message.payload if body is None else body,
                                content_type=content_type, sensitive_action=risk)

    def test_mcp_and_a2a_hooks(self):
        self.assertTrue(self.transport_check().allowed)
        self.assertTrue(self.transport_check(protocol="a2a").allowed)

    def test_transport_identity_binding(self):
        for changes in ({"principal": "other"}, {"tenant": "other"}, {"recipient": "other"}):
            self.assertEqual(self.transport_check(connection_changes=changes).reason,
                             "TRANSPORT_IDENTITY_MISMATCH")

    def test_transport_protocol_and_endpoint(self):
        for changes in ({"protocol": "a2a"}, {"endpoint": "other"}):
            self.assertEqual(self.transport_check(connection_changes=changes).reason,
                             "TRANSPORT_AUDIENCE_MISMATCH")

    def test_exact_payload_binding(self):
        self.assertEqual(self.transport_check(body=b"Changed").reason, "TRANSPORT_PAYLOAD_MISMATCH")
        self.assertTrue(self.transport_check().allowed)

    def test_opaque_and_sensitive_not_forwarded(self):
        result = self.transport_check(content_type="application/json")
        self.assertEqual(result.disposition, "REVIEW")
        self.assertFalse(result.allowed)
        result = self.transport_check(protocol="a2a", risk=True)
        self.assertEqual(result.disposition, "REVIEW")
        self.assertFalse(result.allowed)


if __name__ == "__main__":
    unittest.main()

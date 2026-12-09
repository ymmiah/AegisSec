import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.behaviour_monitor import BehaviourMonitor, MonitoredTransport, Thresholds
from aegissec_agent.communication import CommunicationDecision, CommunicationGuard
from aegissec_agent.transport_security import AuthenticatedConnection, TransportGuard


class BehaviourMonitorTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.conn = AuthenticatedConnection("mcp", "gateway", "demo", "planner", "reviewer")
        self.scope = ("mcp", "gateway", "demo", "planner")
        self.monitor = self.make_monitor()
        self.allowed = CommunicationDecision("ALLOW", "ROUTE_AND_FORMAT_ALLOWED", 10)

    def make_monitor(self, **kwargs):
        options = dict(window_seconds=10, messages=3, payload_bytes=1000,
                       refusals=2, opaque_reviews=2, authentication_failures=2,
                       replays=2, large_message_bytes=100, large_messages=2)
        options.update(kwargs)
        return BehaviourMonitor({self.scope, ("mcp", "gateway", "other", "planner")},
                                thresholds=Thresholds(**options), clock=lambda: self.now)

    def codes(self, decision=None, connection=None):
        return {e.code for e in self.monitor.observe(
            connection or self.conn, decision or self.allowed
        ).events}

    def test_rate_and_deduplication(self):
        self.assertEqual(self.codes(), set())
        self.assertEqual(self.codes(), set())
        self.assertEqual(self.codes(), {"MESSAGE_RATE"})
        self.assertEqual(self.codes(), set())

    def test_window_reset(self):
        for _ in range(3):
            self.codes()
        self.now += 10
        self.assertEqual(self.codes(), set())
        self.assertEqual(self.codes(), set())
        self.assertEqual(self.codes(), {"MESSAGE_RATE"})

    def test_tenant_isolation(self):
        self.codes()
        self.codes()
        self.assertEqual(self.codes(connection=replace(self.conn, tenant="other")), set())
        self.assertEqual(self.codes(), {"MESSAGE_RATE"})

    def test_unmonitored_identity(self):
        result = self.monitor.observe(replace(self.conn, principal="unknown"), self.allowed)
        self.assertFalse(result.available)
        self.assertEqual(result.reason, "UNMONITORED_IDENTITY")
        self.assertEqual(result.events, ())

    def test_byte_volume_and_large_message(self):
        decision = replace(self.allowed, payload_bytes=600)
        self.assertEqual(self.codes(decision), set())
        self.assertEqual(self.codes(decision), {"BYTE_VOLUME", "LARGE_MESSAGE_RATE"})

    def test_opaque_review(self):
        decision = CommunicationDecision("REVIEW", "OPAQUE_OR_UNKNOWN_FORMAT", 10)
        self.assertEqual(self.codes(decision), set())
        self.assertEqual(self.codes(decision), {"OPAQUE_PAYLOAD_RATE", "REFUSAL_RATE"})

    def test_authentication_failures(self):
        self.codes(CommunicationDecision("BLOCK", "INVALID_SIGNATURE", 10))
        self.assertEqual(self.codes(CommunicationDecision("BLOCK",
                         "TRANSPORT_IDENTITY_MISMATCH", 10)),
                         {"AUTHENTICATION_FAILURE_RATE", "REFUSAL_RATE"})

    def test_replay_rate(self):
        decision = CommunicationDecision("BLOCK", "REPLAY_DETECTED", 10)
        self.codes(decision)
        self.assertEqual(self.codes(decision), {"REPLAY_RATE", "REFUSAL_RATE"})

    def test_clock_rollback_and_invalid(self):
        self.codes()
        self.now -= 1
        self.assertEqual(self.monitor.observe(self.conn, self.allowed).reason, "CLOCK_ROLLBACK")
        self.now = float("nan")
        self.assertEqual(self.monitor.observe(self.conn, self.allowed).reason, "CLOCK_UNAVAILABLE")

    def test_concurrent_threshold_crossing(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.codes(), range(30)))
        self.assertEqual(sum("MESSAGE_RATE" in codes for codes in results), 1)

    def test_event_metadata_only(self):
        self.monitor = self.make_monitor(messages=1)
        result = self.monitor.observe(self.conn, self.allowed)
        event = asdict(result.events[0])
        self.assertEqual(set(event), {"protocol", "endpoint", "tenant", "principal",
                                      "code", "threshold", "observed", "window_seconds"})
        self.assertNotIn("reviewer", repr(result))

    def test_invalid_config_and_decision(self):
        with self.assertRaises(ValueError):
            Thresholds(messages=0)
        with self.assertRaises(ValueError):
            BehaviourMonitor(set())
        result = self.monitor.observe(self.conn, replace(self.allowed, payload_bytes=-1))
        self.assertFalse(result.available)

    def test_transport_never_upgrades_block(self):
        key = b"k" * 32
        verifier = EnvelopeVerifier(CommunicationGuard({("planner", "reviewer")}),
                                    tenant="demo", audience="mcp:gateway",
                                    sender_keys={"planner": key}, clock=lambda: self.now)
        wrapper = MonitoredTransport(TransportGuard(verifier, protocol="mcp",
                                     endpoint="gateway"), self.monitor)
        envelope = sign_envelope(AgentEnvelope("demo", "mcp:gateway", "planner", "reviewer",
                                 "0" * 32, self.now, "text/plain", b"Review evidence"), key)
        options = dict(body=envelope.payload, content_type="text/plain", sensitive_action=False)
        self.assertTrue(wrapper.evaluate(self.conn, envelope, **options).allowed)
        replay = wrapper.evaluate(self.conn, envelope, **options)
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.decision.reason, "REPLAY_DETECTED")

    def test_telemetry_unavailable_explicit(self):
        key = b"k" * 32
        verifier = EnvelopeVerifier(CommunicationGuard({("planner", "reviewer")}),
                                    tenant="demo", audience="mcp:gateway",
                                    sender_keys={"planner": key}, clock=lambda: self.now)
        monitor = BehaviourMonitor({("mcp", "gateway", "other", "planner")})
        wrapper = MonitoredTransport(TransportGuard(verifier, protocol="mcp",
                                     endpoint="gateway"), monitor)
        envelope = sign_envelope(AgentEnvelope("demo", "mcp:gateway", "planner", "reviewer",
                                 "0" * 32, self.now, "text/plain", b"Review evidence"), key)
        result = wrapper.evaluate(self.conn, envelope, body=envelope.payload,
                                  content_type="text/plain", sensitive_action=False)
        self.assertTrue(result.allowed)
        self.assertFalse(result.telemetry.available)


if __name__ == "__main__":
    unittest.main()

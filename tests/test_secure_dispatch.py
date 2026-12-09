import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.behaviour_monitor import BehaviourMonitor, Thresholds
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.incident_containment import ContainmentStore, ResponsePlan, sign_response_plan
from aegissec_agent.replay_store import SQLiteReplayStore
from aegissec_agent.secure_dispatch import SecureDispatch
from aegissec_agent.soc_events import EventStore
from aegissec_agent.transport_security import AuthenticatedConnection, TransportGuard


class SecureDispatchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        self.key = b"m" * 32
        self.approval_key = b"a" * 32
        self.conn = AuthenticatedConnection("mcp", "gateway", "demo", "planner", "reviewer")
        self.envelope = AgentEnvelope("demo", "mcp:gateway", "planner", "reviewer",
                                      "0" * 32, 1000, "text/plain", b"Review evidence")
        self.event_path = path / "events.db"
        self.events = EventStore.provision(self.event_path, tenant="demo", redaction_key=b"r"*32,
                                           clock=lambda: 1000, capacity=1)
        self.containment = ContainmentStore.provision(path / "holds.db", tenant="demo",
            scopes={("mcp", "gateway", "planner")}, approver_keys={"reviewer": self.approval_key},
            clock=lambda: 1000)
        replay = SQLiteReplayStore.provision(path / "replay.db", tenant="demo", audience="mcp:gateway")
        verifier = EnvelopeVerifier(CommunicationGuard({("planner", "reviewer")}),
            tenant="demo", audience="mcp:gateway", sender_keys={"planner": self.key},
            replay_store=replay, clock=lambda: 1000)
        self.transport = TransportGuard(verifier, protocol="mcp", endpoint="gateway")
        self.monitor = BehaviourMonitor({("mcp", "gateway", "demo", "planner")},
            thresholds=Thresholds(refusals=1), clock=lambda: 1000)
        self.sent = []

    def make_gateway(self, **kwargs):
        def deliver(conn, body, content_type):
            self.sent.append((conn, body, content_type))
            return True
        options = dict(authorise=lambda c,e: True, classify_sensitive=lambda c,e: False, deliver=deliver)
        options.update(kwargs)
        return SecureDispatch(self.transport, self.containment, self.monitor, self.events, **options)

    def dispatch(self, gateway, **changes):
        return gateway.dispatch(self.conn, sign_envelope(replace(self.envelope, **changes), self.key))

    def test_exact_delivery_and_replay(self):
        gateway = self.make_gateway()
        self.assertTrue(self.dispatch(gateway).delivered)
        self.assertEqual(self.sent, [(self.conn, self.envelope.payload, "text/plain")])
        self.assertEqual(self.dispatch(gateway).reason, "REPLAY_DETECTED")
        self.assertEqual(len(self.sent), 1)

    def test_native_denial_and_unknown_classification(self):
        self.assertEqual(self.dispatch(self.make_gateway(authorise=lambda c,e: False)).reason,
                         "NATIVE_AUTHORISATION_DENIED")
        self.assertEqual(self.dispatch(self.make_gateway(classify_sensitive=lambda c,e: None)).reason,
                         "UNKNOWN_ACTION_RISK")
        self.assertEqual(self.sent, [])

    def test_sensitive_and_opaque_never_delivered(self):
        self.assertEqual(self.dispatch(self.make_gateway(classify_sensitive=lambda c,e: True)).disposition,
                         "REVIEW")
        self.assertEqual(self.dispatch(self.make_gateway(), nonce="1"*32,
                         content_type="application/json").disposition, "REVIEW")
        self.assertEqual(self.sent, [])

    def test_missing_event_store_blocks_even_without_alert(self):
        self.event_path.unlink()
        result = self.dispatch(self.make_gateway())
        self.assertEqual(result.reason, "MANDATORY_EVENT_STORAGE_UNAVAILABLE")
        self.assertFalse(result.delivered)
        self.assertEqual(self.sent, [])

    def test_missing_telemetry_blocks(self):
        self.monitor = BehaviourMonitor({("mcp", "gateway", "demo", "other")})
        self.assertEqual(self.dispatch(self.make_gateway()).reason, "MANDATORY_TELEMETRY_UNAVAILABLE")
        self.assertEqual(self.sent, [])

    def test_approved_hold_blocks(self):
        gateway = self.make_gateway()
        plan = ResponsePlan("demo", "mcp", "gateway", "planner", "LAB-1", "operator",
                            "reviewer", "HOLD", 0, "1"*32, 1000, 1100, 1200)
        self.assertEqual(gateway.apply_approved_response(sign_response_plan(plan, self.approval_key)), "APPLIED")
        self.assertEqual(self.dispatch(gateway).reason, "AGENT_HELD")
        self.assertEqual(self.sent, [])

    def test_uncertain_delivery_not_retried(self):
        def fail(*args):
            raise OSError("synthetic delivery failure")
        gateway = self.make_gateway(deliver=fail)
        self.assertEqual(self.dispatch(gateway).reason, "DELIVERY_UNCONFIRMED")
        self.assertEqual(self.dispatch(gateway).reason, "REPLAY_DETECTED")

    def test_foreign_tenant_not_forwarded(self):
        gateway = self.make_gateway()
        result = gateway.dispatch(replace(self.conn, tenant="foreign"), sign_envelope(self.envelope, self.key))
        self.assertEqual(result.reason, "INVALID_DISPATCH_CONTEXT")
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()

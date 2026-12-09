import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.behaviour_monitor import BehaviourMonitor
from aegissec_agent.incident_containment import ContainmentStore
from aegissec_agent.replay_store import SQLiteReplayStore
from aegissec_agent.secure_dispatch import SecureDispatch
from aegissec_agent.soc_events import EventStore
from aegissec_agent.structured_protocol import (
    PROFILES, ProtocolIngress, RoutePermission, StructuredCommunicationGuard,
)
from aegissec_agent.transport_security import AuthenticatedConnection, TransportGuard


def body(method, params=None):
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params or {}}).encode()


class StructuredPolicyTests(unittest.TestCase):
    def setUp(self):
        self.guard = StructuredCommunicationGuard(
            {("planner", "reviewer")}, protocol="mcp",
            permissions={RoutePermission("planner", "reviewer", "tools/call", "scan"),
                         RoutePermission("planner", "reviewer", "ping")},
        )

    def check(self, data, **kwargs):
        options = dict(content_type="application/json", sensitive_action=False)
        options.update(kwargs)
        return self.guard.evaluate("planner", "reviewer", data, **options)

    def test_exact_allowed_tool_and_ping(self):
        self.assertTrue(self.check(body("tools/call", {"name": "scan", "arguments": {"x": 1}})).allowed)
        self.assertTrue(self.check(body("ping")).allowed)

    def test_default_deny_methods_and_targets(self):
        self.assertEqual(self.check(body("tools/call", {"name": "other"})).reason,
                         "PROTOCOL_PERMISSION_DENIED")
        self.assertEqual(self.check(body("resources/read")).reason, "PROTOCOL_METHOD_UNSUPPORTED")
        self.assertEqual(self.check(body("tools/call", {"name": "SCAN"})).reason,
                         "PROTOCOL_PERMISSION_DENIED")

    def test_duplicate_keys_including_nested(self):
        for data in (b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/call"}',
                     b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"a":1,"a":2}}}'):
            self.assertEqual(self.check(data).reason, "INVALID_STRUCTURED_REQUEST")

    def test_invalid_numbers_and_unicode(self):
        prefix = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"x":'
        for value in (b"NaN", b"1e999", b"9007199254740992", b'"\\ud800"'):
            self.assertEqual(self.check(prefix + value + b"}}}").reason, "INVALID_STRUCTURED_REQUEST")

    def test_no_batch_notifications_or_responses(self):
        for data in (b"[]", b'{"jsonrpc":"2.0","method":"ping"}',
                     b'{"jsonrpc":"2.0","id":1,"result":{}}',
                     b'{"jsonrpc":"2.0","id":true,"method":"ping"}'):
            self.assertFalse(self.check(data).allowed)

    def test_complexity_and_size(self):
        deep = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"x":' + b"["*30+b"0"+b"]"*30+b"}}}"
        self.assertEqual(self.check(deep).reason, "INVALID_STRUCTURED_REQUEST")
        self.assertEqual(self.check(b"x"*65537).reason, "PAYLOAD_SIZE")

    def test_no_format_or_sensitive_bypass(self):
        self.assertEqual(self.check(body("ping"), content_type="text/plain").disposition, "REVIEW")
        self.assertEqual(self.check(body("ping"), sensitive_action=True).reason, "SENSITIVE_ACTION")
        self.assertEqual(self.guard.evaluate("other","reviewer",body("ping"),
                         content_type="application/json",sensitive_action=False).reason,
                         "UNAUTHORISED_ROUTE")

    def test_a2a_exact_task_and_message_review(self):
        guard = StructuredCommunicationGuard({("planner","reviewer")}, protocol="a2a",
            permissions={RoutePermission("planner","reviewer","GetTask","task-1"),
                         RoutePermission("planner","reviewer","SendMessage")})
        def check(method, params):
            return guard.evaluate("planner","reviewer",body(method,params),
                                  content_type="application/json",sensitive_action=False)
        self.assertTrue(check("GetTask", {"id":"task-1","historyLength":0}).allowed)
        self.assertFalse(check("GetTask", {"id":"task-2"}).allowed)
        self.assertFalse(check("GetTask", {"id":"task-1","tenant":"other"}).allowed)
        self.assertFalse(check("tasks/get", {"id":"task-1"}).allowed)
        self.assertEqual(check("SendMessage", {"message":{}}).disposition, "REVIEW")

    def test_invalid_policy_rejected(self):
        with self.assertRaises(ValueError):
            StructuredCommunicationGuard({("planner","reviewer")}, protocol="mcp",
                permissions={RoutePermission("planner","reviewer","tools/call","*")})
        with self.assertRaises(ValueError):
            StructuredCommunicationGuard({("planner","reviewer")}, protocol="a2a",
                permissions={RoutePermission("planner","reviewer","tools/call","scan")})


class IngressIntegrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        self.key = b"m"*32
        self.conn = AuthenticatedConnection("mcp","gateway","demo","planner","reviewer")
        guard = StructuredCommunicationGuard({("planner","reviewer")}, protocol="mcp",
            permissions={RoutePermission("planner","reviewer","tools/call","scan")})
        replay = SQLiteReplayStore.provision(path/"replay.db", tenant="demo", audience="mcp:gateway")
        verifier = EnvelopeVerifier(guard,tenant="demo",audience="mcp:gateway",
            sender_keys={"planner":self.key},replay_store=replay,clock=lambda:1000)
        transport = TransportGuard(verifier,protocol="mcp",endpoint="gateway")
        containment = ContainmentStore.provision(path/"holds.db",tenant="demo",
            scopes={("mcp","gateway","planner")},approver_keys={"reviewer":b"a"*32},clock=lambda:1000)
        events = EventStore.provision(path/"events.db",tenant="demo",redaction_key=b"r"*32,clock=lambda:1000)
        monitor = BehaviourMonitor({("mcp","gateway","demo","planner")})
        self.sent = []
        gateway = SecureDispatch(transport,containment,monitor,events,
            authorise=lambda c,e: c.principal=="planner",classify_sensitive=lambda c,e:False,
            deliver=lambda c,b,t: self.sent.append(b) is None)
        self.ingress = ProtocolIngress(gateway,protocol="mcp",endpoint="gateway")
        self.message = AgentEnvelope("demo","mcp:gateway","planner","reviewer","0"*32,
                                    1000,"application/json",body("tools/call",{"name":"scan"}))

    def handle(self, envelope=None, **kwargs):
        signed = sign_envelope(envelope or self.message,self.key)
        options = dict(actual_body=signed.payload,actual_content_type="application/json",
                       validated_version=PROFILES["mcp"])
        options.update(kwargs)
        return self.ingress.handle(self.conn,signed,**options)

    def test_exact_body_delivery_and_replay(self):
        self.assertTrue(self.handle().delivered)
        self.assertEqual(self.sent,[self.message.payload])
        self.assertEqual(self.handle().reason,"REPLAY_DETECTED")

    def test_profile_and_body_mismatch(self):
        self.assertEqual(self.handle(validated_version="2026-07-28").reason,
                         "UNSUPPORTED_PROTOCOL_PROFILE")
        self.assertEqual(self.handle(actual_body=body("ping")).reason,"INGRESS_BODY_MISMATCH")
        self.assertEqual(self.sent,[])

    def test_unapproved_tool_not_delivered(self):
        msg=replace(self.message,payload=body("tools/call",{"name":"other"}))
        self.assertEqual(self.handle(msg).reason,"PROTOCOL_PERMISSION_DENIED")
        self.assertEqual(self.sent,[])


if __name__ == "__main__":
    unittest.main()

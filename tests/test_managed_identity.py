import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from aegissec_agent.agent_envelopes import AgentEnvelope, EnvelopeVerifier, sign_envelope
from aegissec_agent.communication import CommunicationGuard
from aegissec_agent.identity_registry import IdentityRegistry
from aegissec_agent.postgres_replay import PostgresReplayStore


class ManagedIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"identity.db"
        self.now=1000
        self.secrets={"ref-old":b"a"*32,"ref-new":b"b"*32}
        self.registry=IdentityRegistry.provision(self.path,tenant="demo",audience="mcp:gateway",
                                                 resolve_secret=self.secrets.get)
        self.registry.register("planner")
        self.registry.add_credential("planner","old","ref-old",valid_from=900,valid_until=1100)
        self.registry.add_credential("planner","new","ref-new",valid_from=1000,valid_until=1200)
        self.guard=CommunicationGuard({("planner","reviewer")})
        self.verifier=EnvelopeVerifier(self.guard,tenant="demo",audience="mcp:gateway",
                                       sender_keys={},identity_registry=self.registry,clock=lambda:self.now)
        self.message=AgentEnvelope("demo","mcp:gateway","planner","reviewer","0"*32,
                                   1000,"text/plain",b"Review evidence",key_id="old")

    def check(self, **changes):
        message=replace(self.message,**changes)
        key=self.secrets["ref-new" if message.key_id=="new" else "ref-old"]
        return self.verifier.evaluate(sign_envelope(message,key),sensitive_action=False)

    def test_rotation_overlap_and_replay_across_keys(self):
        self.assertTrue(self.check().allowed)
        self.assertEqual(self.check(key_id="new").reason,"REPLAY_DETECTED")
        self.assertTrue(self.check(key_id="new",nonce="1"*32).allowed)

    def test_revoke_old_key_without_restart(self):
        self.assertTrue(self.registry.revoke_credential("old"))
        self.assertEqual(self.check().reason,"CREDENTIAL_REVOKED")
        self.assertTrue(self.check(key_id="new").allowed)

    def test_sender_revocation(self):
        self.registry.revoke_sender("planner")
        self.assertEqual(self.check(key_id="new").reason,"CREDENTIAL_REVOKED")

    def test_expiration_and_not_yet_valid(self):
        self.now=999
        self.assertEqual(self.check(key_id="new",issued_at=999).reason,"CREDENTIAL_OUTSIDE_VALIDITY")
        self.now=1100
        self.assertEqual(self.check(issued_at=1099).reason,"CREDENTIAL_OUTSIDE_VALIDITY")

    def test_no_legacy_fallback(self):
        self.assertEqual(self.check(key_id="").reason,"MANAGED_KEY_ID_REQUIRED")
        self.assertEqual(self.check(key_id="unknown").reason,"UNKNOWN_MANAGED_CREDENTIAL")
        with self.assertRaises(ValueError):
            EnvelopeVerifier(self.guard,tenant="demo",audience="mcp:gateway",
                             sender_keys={"planner":b"a"*32},identity_registry=self.registry)

    def test_key_id_signature_binding(self):
        signed=sign_envelope(self.message,b"a"*32)
        self.assertEqual(self.verifier.evaluate(replace(signed,key_id="new"),
                         sensitive_action=False).reason,"INVALID_SIGNATURE")

    def test_secret_changed_or_unavailable(self):
        self.secrets["ref-old"]=b"z"*32
        self.assertEqual(self.check().reason,"MANAGED_SECRET_MISMATCH")

    def test_no_key_reuse_or_id_reuse(self):
        self.secrets["ref-copy"]=b"a"*32
        with self.assertRaises(sqlite3.IntegrityError):
            self.registry.add_credential("planner","copy","ref-copy",valid_from=1000,valid_until=1200)
        self.registry.revoke_credential("old")
        with self.assertRaises(sqlite3.IntegrityError):
            self.registry.add_credential("planner","old","ref-old",valid_from=1000,valid_until=1200)

    def test_missing_database_fails_closed(self):
        self.path.unlink()
        self.assertEqual(self.check().reason,"IDENTITY_REGISTRY_UNAVAILABLE")
        self.assertFalse(self.path.exists())

    def test_registry_boundary(self):
        with self.assertRaises(ValueError):
            IdentityRegistry(self.path,tenant="other",audience="mcp:gateway",resolve_secret=self.secrets.get)

    def test_legacy_mode_rejects_managed_message(self):
        legacy=EnvelopeVerifier(self.guard,tenant="demo",audience="mcp:gateway",
                               sender_keys={"planner":b"a"*32},clock=lambda:self.now)
        self.assertEqual(legacy.evaluate(sign_envelope(self.message,b"a"*32),
                         sensitive_action=False).reason,"MANAGED_CREDENTIAL_UNSUPPORTED")

    def test_postgres_backend_unavailable(self):
        def unavailable():
            raise OSError("synthetic unavailable")
        store=PostgresReplayStore(unavailable,tenant="demo",audience="mcp:gateway")
        verifier=EnvelopeVerifier(self.guard,tenant="demo",audience="mcp:gateway",sender_keys={},
                                  identity_registry=self.registry,replay_store=store,clock=lambda:self.now)
        self.assertEqual(verifier.evaluate(sign_envelope(self.message,b"a"*32),
                         sensitive_action=False).reason,"REPLAY_STORE_UNAVAILABLE")


if __name__=="__main__":
    unittest.main()

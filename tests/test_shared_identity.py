import unittest
from dataclasses import replace

from aegissec_agent.distributed_containment import SharedContainment
from aegissec_agent.shared_identity import CredentialChange, SharedIdentityRegistry, sign_credential_change


class SharedIdentityTests(unittest.TestCase):
    def setUp(self):
        def unavailable():
            raise OSError("Synthetic unavailable")
        coord=SharedContainment(unavailable,tenant="demo",scopes={("mcp","gateway","planner")},
                                approver_keys={"hold-reviewer":b"h"*32})
        self.key=b"a"*32
        self.registry=SharedIdentityRegistry(coord,audience="mcp:gateway",resolve_secret=lambda ref:None,
            requesters={"operator"},approver_keys={"reviewer":self.key})
        self.plan=CredentialChange("demo","mcp:gateway","planner","REGISTER","operator",
                                   "reviewer","0"*32,1000,1100)

    def test_missing_backend(self):
        self.assertEqual(self.registry.apply(sign_credential_change(self.plan,self.key)),
                         "IDENTITY_REGISTRY_UNAVAILABLE")
        self.assertEqual(self.registry.lookup(tenant="demo",audience="mcp:gateway",sender="planner",
            key_id="old",issued_at=1000,now=1000),(None,"IDENTITY_REGISTRY_UNAVAILABLE"))

    def test_signature_and_scope(self):
        self.assertEqual(self.registry.apply(self.plan),"INVALID_CREDENTIAL_APPROVAL")
        signed=sign_credential_change(self.plan,self.key)
        self.assertEqual(self.registry.apply(replace(signed,sender="other")),"INVALID_CREDENTIAL_APPROVAL")
        self.assertEqual(self.registry.apply(replace(signed,tenant="other")),"INVALID_CREDENTIAL_CHANGE")

    def test_dual_control_and_validity(self):
        for plan in (replace(self.plan,requester="reviewer"),
                     replace(self.plan,expires_at=1400),
                     replace(self.plan,action="ADD",key_id="key")):
            with self.assertRaises(ValueError):
                sign_credential_change(plan,self.key)

    def test_invalid_rotation_query(self):
        with self.assertRaises(ValueError):
            self.registry.rotation_due(within_seconds=0)


if __name__=="__main__":
    unittest.main()

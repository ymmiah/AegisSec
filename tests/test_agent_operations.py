import unittest

from aegissec_agent.operations import migration_plan, install_fresh, readiness


class OperationsTests(unittest.TestCase):
    def test_migration_plan_integrity_and_order(self):
        plan=migration_plan()
        self.assertEqual(len(plan),7)
        self.assertEqual(plan[0][0],"postgres-replay.sql")
        self.assertEqual(plan[-1][0],"postgres-handoff.sql")
        self.assertTrue(all(len(digest)==64 and "BEGIN;" not in sql and "COMMIT;" not in sql
                            for _,digest,sql in plan))

    def test_install_requires_explicit_approval(self):
        def never():
            raise AssertionError("No connection without approval")
        with self.assertRaises(PermissionError):
            install_fresh(never)

    def test_unavailable_readiness(self):
        def unavailable():
            raise OSError("sensitive private connection details")
        result=readiness(unavailable,tenant="demo",audience="mcp:gateway")
        self.assertFalse(result["available"])
        self.assertFalse(result["ready"])
        self.assertNotIn("sensitive",str(result))

    def test_invalid_boundary(self):
        with self.assertRaises(ValueError):
            readiness(lambda:None,tenant="*",audience="mcp:gateway")

if __name__=="__main__":
    unittest.main()

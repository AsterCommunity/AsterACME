"""Consumer-owned optionality must not allow local version/feature overrides."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("workspace_deps", Path(__file__).resolve().parents[1] / "check-workspace-deps.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class DependencyOwnership(unittest.TestCase):
    def test_only_workspace_inheritance_and_boolean_optionality_are_allowed(self):
        for definition in ({"workspace": True}, {"workspace": True, "optional": True}, {"workspace": True, "optional": False}):
            policy.errors.clear()
            policy.check({"dependencies": {"example": definition}}, "member")
            self.assertEqual(policy.errors, [])
        for definition in ("1", {"version": "1"}, {"workspace": True, "features": ["precheck"]}, {"workspace": True, "default-features": False}, {"workspace": False}, {"workspace": True, "optional": "yes"}):
            policy.errors.clear()
            policy.check({"dependencies": {"example": definition}}, "member")
            self.assertTrue(policy.errors)

    def test_tokio_test_util_is_the_only_local_feature_and_only_for_dev_dependencies(self):
        def errors(section, name, definition):
            policy.errors.clear()
            policy.check({section: {name: definition}}, "member")
            return list(policy.errors)

        paused_clock = {"workspace": True, "features": ["test-util"]}
        self.assertEqual(errors("dev-dependencies", "tokio", paused_clock), [])
        self.assertEqual(errors("dev-dependencies", "tokio", {**paused_clock, "optional": False}), [])
        self.assertEqual(policy.errors, [])
        policy.check({"target": {"cfg(unix)": {"dev-dependencies": {"tokio": paused_clock}}}}, "member")
        self.assertEqual(policy.errors, [])
        # Another dependency, or another tokio feature, in dev-dependencies.
        self.assertTrue(errors("dev-dependencies", "tokio-util", paused_clock))
        self.assertTrue(errors("dev-dependencies", "example", {"workspace": True, "features": ["precheck"]}))
        self.assertTrue(errors("dev-dependencies", "tokio", {"workspace": True, "features": ["test-util", "full"]}))
        self.assertTrue(errors("dev-dependencies", "tokio", {"workspace": True, "features": ["full"]}))
        self.assertTrue(errors("dev-dependencies", "tokio", {"workspace": True, "features": []}))
        # The paused clock in any dependency table that reaches a normal build.
        self.assertTrue(errors("dependencies", "tokio", paused_clock))
        self.assertTrue(errors("build-dependencies", "tokio", paused_clock))


if __name__ == "__main__":
    unittest.main()

"""Test-only cfg may gate test modules but never production items."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("test_cfg", Path(__file__).resolve().parents[1] / "check-test-cfg.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def violations(source):
    return policy.check(source.splitlines(), "lib.rs")


class TestOnlyCfg(unittest.TestCase):
    def test_test_modules_and_platform_code_compiled_in_tests_are_allowed(self):
        for source in (
            "#[cfg(test)]\nmod tests;\n",
            "#[cfg(test)]\npub(crate) mod tests;\n",
            "#[cfg(test)]\nmod tests {\n}\n",
            "#[cfg(all(test, unix))]\n// Unix-only fixtures.\nmod tests {\n}\n",
            "#[cfg(test)]\n#[path = \"x/tests.rs\"]\nmod tests;\n",
            "#[cfg(any(not(unix), test))]\nmod portable;\n",
            "#[cfg(any(test, not(unix)))]\nfn read() {}\n",
            "#[cfg(unix)]\nfn testing() {}\n",
            "#![cfg_attr(not(test), deny(clippy::unwrap_used))]\n",
            "// cfg!(test) in a comment\n",
        ):
            with self.subTest(source=source):
                self.assertEqual(violations(source), [])

    def test_test_only_production_items_and_runtime_switches_are_rejected(self):
        for source, line in (
            ("struct A {\n    #[cfg(test)]\n    path: PathBuf,\n}\n", 2),
            ("#[cfg(test)]\nuse std::time::Duration;\n", 1),
            ("    #[cfg(not(test))]\n    command.arg(WORKER);\n", 1),
            ("#[cfg(all(test, unix))]\nfn helper() {}\n", 1),
            ("impl A {\n    #[cfg(test)]\n    pub(crate) fn empty() -> Self {}\n}\n", 2),
            ("let https = https || cfg!(test);\n", 1),
        ):
            with self.subTest(source=source):
                errors = violations(source)
                self.assertEqual(len(errors), 1)
                self.assertTrue(errors[0].startswith(f"lib.rs:{line}:"))

    def test_test_sources_are_not_scanned(self):
        for relative in ("crates/a/src/tests.rs", "crates/a/src/x/tests/contract.rs", "crates/a/src/listen_default_tests.rs"):
            self.assertTrue(policy.is_test_source(policy.root / relative))
        self.assertFalse(policy.is_test_source(policy.root / "crates/a/src/testing.rs"))


if __name__ == "__main__":
    unittest.main()

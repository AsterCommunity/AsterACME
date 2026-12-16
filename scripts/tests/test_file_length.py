"""Rust files stay at or under 1000 lines, and exceptions cannot go stale."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("file_length", Path(__file__).resolve().parents[1] / "check-file-length.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

EXCEPTION = {"crates/a/src/big.rs": "#95 split"}


class FileLength(unittest.TestCase):
    def test_files_up_to_the_limit_pass(self):
        self.assertEqual(policy.check({"crates/a/src/lib.rs": 1000, "crates/a/src/tests.rs": 3}, {}), [])

    def test_files_over_the_limit_are_rejected_tests_included(self):
        for path in ("crates/a/src/lib.rs", "crates/a/src/x/tests.rs"):
            with self.subTest(path=path):
                errors = policy.check({path: 1001}, {})
                self.assertEqual(errors, [f"{path}: 1001 lines exceeds 1000; split it by related group"])

    def test_listed_exception_may_exceed_the_limit(self):
        self.assertEqual(policy.check({"crates/a/src/big.rs": 1500}, EXCEPTION), [])

    def test_exception_within_the_limit_must_be_removed(self):
        errors = policy.check({"crates/a/src/big.rs": 1000}, EXCEPTION)
        self.assertEqual(len(errors), 1)
        self.assertIn("remove its EXCEPTIONS entry (#95 split)", errors[0])

    def test_missing_exception_must_be_removed(self):
        errors = policy.check({}, EXCEPTION)
        self.assertEqual(len(errors), 1)
        self.assertIn("missing; remove the entry", errors[0])

    def test_scan_counts_physical_lines_and_skips_build_and_vendor_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for relative, content in (
                ("crates/a/src/lib.rs", b"// \xe4\xbf\x9d\xe7\x95\x99\r\n\r\nfn a() {}"),
                ("examples/b/main.rs", b"fn main() {}\n"),
                ("README.md", b"x\n" * 2000),
                ("target/debug/build/out.rs", b"x\n" * 2000),
                ("docs/node_modules/pkg/x.rs", b"x\n" * 2000),
                (".git/x.rs", b"x\n" * 2000),
            ):
                path = base / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            self.assertEqual(policy.rust_line_counts(base), {"crates/a/src/lib.rs": 3, "examples/b/main.rs": 1})

    def test_exceptions_name_the_issue_that_removes_them(self):
        for path, reason in policy.EXCEPTIONS.items():
            with self.subTest(path=path):
                self.assertRegex(reason, r"^#\d+ ")


if __name__ == "__main__":
    unittest.main()

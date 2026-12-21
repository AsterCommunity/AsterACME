"""Declared edges use Cargo's package name, even when the dependency is renamed."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("precheck", Path(__file__).resolve().parents[1] / "check-precheck-features.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


def check(owner, dependency, **metadata):
    policy.check_boundaries([
        {"name": owner, "dependencies": [{"name": dependency, "kind": None, **metadata}]},
        {"name": dependency, "dependencies": []},
    ])


class CrateBoundaries(unittest.TestCase):
    def test_allowed_edges_and_test_only_dependencies(self):
        check("aster_acme_cli", "aster_acme_cli_storage")
        check("aster_acme_protocol", "aster_acme_core")
        check("aster_acme_validation", "aster_acme", optional=True)
        check("aster_acme_dns_builtin", "aster_acme_dns")
        check("aster_acme_core", "aster_acme_cli", kind="dev")
        policy.check_boundaries([{"name": "aster_acme_core", "dependencies": [{"name": "time", "kind": None}]}])

    def test_reverse_and_cross_adapter_edges_name_both_ends(self):
        for owner, target in [
            ("aster_acme_core", "aster_acme_protocol"),
            ("aster_acme_protocol", "aster_acme"),
            ("aster_acme", "aster_acme_cli_storage"),
            ("aster_acme_cli_storage", "aster_acme_cli"),
            ("aster_acme_dns_builtin", "aster_acme_dns_http"),
            ("aster_acme_dns", "aster_acme_dns_adpp"),
        ]:
            for attrs in [{}, {"optional": True}, {"target": "cfg(windows)", "kind": "build"}, {"rename": "internal"}]:
                with self.subTest(owner=owner, target=target, attrs=attrs):
                    with self.assertRaisesRegex(SystemExit, f"forbidden dependency {owner} -> {target}"):
                        check(owner, target, **attrs)

    def test_new_members_require_an_explicit_boundary(self):
        with self.assertRaisesRegex(SystemExit, "declare the allowed workspace dependencies of new_member"):
            policy.check_boundaries([{"name": "new_member", "dependencies": []}])

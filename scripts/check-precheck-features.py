"""Check declared sibling dependencies and isolated feature builds (RFC 0002).

Cargo metadata includes renamed, optional and target-specific dependencies. Audit
normal and build edges even when disabled on this platform. This checks direct
workspace edges, not third-party internals or the semantics of an API.
"""
from pathlib import Path
import json
import subprocess

ROOT = Path(__file__).resolve().parents[1]
# The CLI composes the other members. New crates must declare an owner here.
ALLOWED = {
    "aster_acme_core": set(),
    "aster_acme_protocol": {"aster_acme_core"},
    "aster_acme_dns": set(),
    "aster_acme_dns_builtin": {"aster_acme_dns"},
    "aster_acme_dns_adpp": {"aster_acme_dns"},
    "aster_acme_dns_http": {"aster_acme_dns"},
    "aster_acme_dns_resolver": {"aster_acme_dns"},
    "aster_acme": {"aster_acme_core", "aster_acme_protocol", "aster_acme_dns"},
    "aster_acme_validation": {"aster_acme", "aster_acme_core", "aster_acme_protocol"},
    "aster_acme_cli_storage": {"aster_acme", "aster_acme_core", "aster_acme_protocol", "aster_acme_dns"},
}


def check_boundaries(packages):
    members = {package["name"] for package in packages}
    for package in packages:
        owner = package["name"]
        if owner == "aster_acme_cli":
            continue
        if owner not in ALLOWED:
            raise SystemExit(f"RFC 0002: declare the allowed workspace dependencies of {owner}")
        for edge in package["dependencies"]:
            target = edge["name"]
            if edge["kind"] != "dev" and target in members and target not in ALLOWED[owner]:
                raise SystemExit(f"RFC 0002: forbidden dependency {owner} -> {target}")


def main():
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=ROOT, check=True, text=True, encoding="utf-8", capture_output=True,
    ).stdout)
    check_boundaries(metadata["packages"])
    package_features = {package["name"]: package["features"] for package in metadata["packages"]}
    # Public builtin features select vendors; underscore-prefixed features are internal capabilities.
    builtin_features = tuple(sorted(
        feature for feature in package_features["aster_acme_dns_builtin"]
        if feature != "default" and not feature.startswith("_")
    ))
    cli_features = tuple(sorted(
        feature for feature in package_features["aster_acme_cli"] if feature.startswith("dns-")
    ))
    cases = [
        ("aster_acme", None),
        ("aster_acme", "precheck"),
        ("aster_acme", "precheck-http"),
        ("aster_acme_validation", None),
        ("aster_acme_validation", "precheck-caa"),
        ("aster_acme_validation", "precheck-dns"),
        ("aster_acme_cli_storage", None),
        ("aster_acme_cli_storage", "clap"),
        ("aster_acme_cli", None),
        ("aster_acme_cli", "precheck"),
        *(("aster_acme_cli", feature) for feature in cli_features),
        ("aster_acme_dns_builtin", None),
        *(("aster_acme_dns_builtin", feature) for feature in builtin_features),
    ]
    for package, feature in cases:
        command = ["cargo", "check", "-p", package, "--no-default-features", "--all-targets", "--locked"]
        if feature:
            command += ["--features", feature]
        subprocess.run(command, cwd=ROOT, check=True)
    # A normal workspace test compiles examples without running their test harnesses.
    subprocess.run(["cargo", "test", "--locked", "-p", "aster_acme", "--no-default-features",
                    "--example", "embedded_issuance"], cwd=ROOT, check=True)
    for feature in [None, "precheck-caa", "precheck-dns"]:
        command = ["cargo", "test", "-p", "aster_acme_validation", "--no-default-features", "--locked", "--lib"]
        if feature:
            command += ["--features", feature]
        subprocess.run(command, cwd=ROOT, check=True)
    for package in ("aster_acme", "aster_acme_validation"):
        tree = subprocess.run(
            ["cargo", "tree", "-p", package, "--no-default-features", "--locked", "--edges", "normal", "--prefix", "none", "--format", "{p}"],
            cwd=ROOT, check=True, text=True, encoding="utf-8", capture_output=True,
        ).stdout
        if any(line.split()[0] == "hickory-resolver" for line in tree.splitlines()):
            raise SystemExit(f"{package}: disabled prechecks must not include the DNS resolver")
        if package == "aster_acme_validation" and any(
            line.split()[0] in {"tokio", "tokio-util"} for line in tree.splitlines()
        ):
            raise SystemExit("validation: disabled features must not include an async runtime")
    for feature in [None, *builtin_features]:
        command = ["cargo", "test", "-p", "aster_acme_dns_builtin", "--no-default-features", "--locked", "--lib"]
        if feature:
            command += ["--features", feature]
        subprocess.run(command, cwd=ROOT, check=True)
    for feature in [None, *cli_features]:
        command = ["cargo", "test", "-p", "aster_acme_cli", "--no-default-features", "--locked", "commands::provider::tests::builtin::backend_inventory"]
        if feature:
            command += ["--features", feature]
        subprocess.run(command, cwd=ROOT, check=True)
    for features in [[], ["--all-features"]]:
        tree = subprocess.run(
            ["cargo", "tree", "-p", "aster_acme_dns_builtin", "--no-default-features", "--locked", "--edges", "normal", "--prefix", "none", "--format", "{p}", *features],
            cwd=ROOT, check=True, text=True, encoding="utf-8", capture_output=True,
        ).stdout
        if any(line.split()[0] in {"reqwest", "aster_forge_http"} for line in tree.splitlines()):
            raise SystemExit("builtin provider state machines must not acquire an HTTP client dependency")
    print("Optional precheck/provider features: all configurations compile; disabled libraries exclude Hickory and empty validation excludes Tokio; CLI resolver supports external DNS independently")


if __name__ == "__main__":
    main()

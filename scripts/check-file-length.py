"""Keep every Rust source file at or under 1000 lines.

Scope of the guard:
- It scans every `*.rs` file in the repository, production and test sources
  alike, skipping `.git`, `target` and `node_modules` directories at any depth.
- A line is a physical line of the file; blank lines and comments count.
- A file over the limit is split by related group: production code into
  submodules, tests into `x/tests/<group>.rs`.
- `EXCEPTIONS` lists the only files allowed over the limit, each with the issue
  that removes it. An exception that is missing or already within the limit is
  reported so the entry is deleted instead of going stale.
"""
import os
from pathlib import Path

root = Path(__file__).resolve().parents[1]
LIMIT = 1000
SKIPPED_DIRECTORIES = {".git", "target", "node_modules"}
EXCEPTIONS = {
    # Runnable embedder documentation: the durable composition recipe (#159)
    # lives in its doc comments. Example files may exceed the source limit.
    "crates/aster_acme/examples/embedded_issuance.rs": "#159 example carries the embedder composition recipe; remove this entry once the file is within the limit again",
}


def rust_line_counts(base):
    """Map each Rust file under `base`, as a POSIX relative path, to its line count."""
    counts = {}
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = sorted(name for name in subdirectories if name not in SKIPPED_DIRECTORIES)
        for name in sorted(files):
            if name.endswith(".rs"):
                path = Path(directory) / name
                counts[path.relative_to(base).as_posix()] = len(path.read_bytes().splitlines())
    return counts


def check(counts, exceptions):
    """Return violations for the given line counts and exception list."""
    errors = []
    for path, lines in counts.items():
        if lines > LIMIT and path not in exceptions:
            errors.append(f"{path}: {lines} lines exceeds {LIMIT}; split it by related group")
    for path, reason in exceptions.items():
        if path not in counts:
            errors.append(f"{path}: listed in EXCEPTIONS ({reason}) but missing; remove the entry")
        elif counts[path] <= LIMIT:
            errors.append(f"{path}: {counts[path]} lines is within {LIMIT}; remove its EXCEPTIONS entry ({reason})")
    return errors


def main():
    errors = check(rust_line_counts(root), EXCEPTIONS)
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Rust file length policy: OK ({len(EXCEPTIONS)} listed exceptions)")


if __name__ == "__main__":
    main()

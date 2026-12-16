"""Keep test-only code out of production functions and types.

Scope of the guard:
- It scans every `*.rs` file under `crates/` except test sources: files inside a
  `tests` directory, and files named `tests.rs` or `*_tests.rs`.
- A `#[cfg(...)]` whose predicate splits production from tests (`test`,
  `not(test)`, or `test` inside `all(...)`) may only be attached to a module
  declaration, `mod name;` or an inline `mod name { ... }`, with only other
  attributes in between. Fields, statements, `use` items, functions and impl
  blocks behind such a cfg are rejected.
- `any(test, ...)` is allowed: it compiles a real platform implementation in
  tests too (for example the portable deployment adapter on Unix), so the
  production build still contains the same code.
- `cfg!(test)` is rejected anywhere in production sources.
- `cfg_attr(test, ...)` and `cfg_attr(not(test), ...)` only toggle attributes
  such as lints and are out of scope.
- Inline `mod tests { ... }` blocks are accepted here. File length is guarded
  by `check-file-length.py`, and the large inline test modules were moved out
  in #92.
- Only single-line `#[cfg(...)]` attributes are recognised; a predicate split
  across lines is not checked.
"""
from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
cfg_attribute = re.compile(r"#!?\[cfg\((?P<predicate>.*)\)\]\s*$")
cfg_macro = re.compile(r"\bcfg!\(\s*test\s*\)")
test_word = re.compile(r"(?<![\w-])test(?![\w-])")
module_item = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*(?:;|\{)")


def is_test_source(path):
    relative = path.relative_to(root)
    return "tests" in relative.parts[:-1] or path.stem == "tests" or path.stem.endswith("_tests")


def splits_tests(predicate):
    """True when the predicate compiles code only in tests or only outside them."""
    predicate = predicate.strip()
    return bool(test_word.search(predicate)) and not predicate.startswith("any(")


def next_item(lines, index):
    """Skip attributes and comments after line `index`; return the next code line."""
    for line in lines[index + 1 :]:
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#[")):
            continue
        return stripped
    return ""


def check(lines, location):
    """Return violations in one production source given as lines."""
    errors = []
    for index, line in enumerate(lines):
        stripped = line.strip()
        where = f"{location}:{index + 1}"
        if cfg_macro.search(stripped) and not stripped.startswith("//"):
            errors.append(f"{where}: cfg!(test) switches production behaviour; prove it from outside")
        match = cfg_attribute.match(stripped)
        if match and splits_tests(match.group("predicate")) and not module_item.match(next_item(lines, index)):
            errors.append(f"{where}: test-only cfg on a production item; only `mod name;` or `mod name {{` may carry it")
    return errors


def main():
    errors = []
    for path in sorted((root / "crates").rglob("*.rs")):
        if not is_test_source(path):
            errors += check(path.read_text(encoding="utf-8").splitlines(), path.relative_to(root))
    if errors:
        raise SystemExit("\n".join(errors))
    print("Test-only cfg policy: OK")


if __name__ == "__main__":
    main()

"""Check repository-local documentation links without fetching remote resources."""
from datetime import date
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
MARKDOWN_LINK = re.compile(r"!?\[[^\]\n]*\]\(<?([^\s)>]+)>?(?:\s+[^)]*)?\)")
HTML_LINK = re.compile(r"\b(?:href|src)=[\"']([^\"']+)[\"']")


def missing_links(path):
    source = path.read_text(encoding="utf-8")
    source = re.sub(r"```.*?```", "", source, flags=re.S)
    targets = [match.group(1) for pattern in (MARKDOWN_LINK, HTML_LINK) for match in pattern.finditer(source)]
    missing = []
    for target in targets:
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc or not parsed.path:
            continue
        destination = path.parent / unquote(parsed.path)
        if not destination.exists():
            missing.append(target)
    return missing


def rfc_errors(docs):
    """Check the two project indexes and their Markdown metadata, not approvals or prose."""
    errors = []
    translations = []
    for locale, keys in [
        ("", ("编号", "状态", "日期", "跟踪 issue")),
        ("en/", ("Number", "Status", "Date", "Tracking issue")),
    ]:
        folder = docs / locale / "rfcs"
        index = folder / "index.md"
        if not index.is_file():
            errors.append(f"{index}: missing index")
            return errors
        entries = []
        seen = set()
        metadata = {}
        for page in sorted(folder.iterdir()):
            if page == index or page.suffix not in {".md", ".mdx"}:
                continue
            if not re.fullmatch(r"[0-9]{4}-[a-z0-9]+(?:-[a-z0-9]+)*\.md", page.name):
                errors.append(f"{page}: expected NNNN-slug.md")
                continue
            number = page.name[:4]
            if number == "0000":
                errors.append(f"{page}: RFC numbers start at 0001")
            if number in seen:
                errors.append(f"{page}: duplicate RFC number {number}")
            seen.add(number)
            text = page.read_text(encoding="utf-8")
            # Only the opening metadata table is authoritative, not examples below it.
            header = text.split("\n## ", 1)[0]
            fields = dict(re.findall(r"^\| ([^|\n]+) \| ([^|\n]+) \|$", header, re.M))
            identity, status, day, issue = (fields.get(key, "") for key in keys)
            if identity != f"RFC {number}" or not re.search(rf'^title: "RFC {number}: .+"$', header, re.M):
                errors.append(f"{page}: RFC number must match title and metadata")
            if status not in {"Proposed", "Accepted", "Implemented", "Withdrawn", "Superseded"}:
                errors.append(f"{page}: invalid status {status!r}")
            try:
                if date.fromisoformat(day).isoformat() != day:
                    raise ValueError
            except ValueError:
                errors.append(f"{page}: expected YYYY-MM-DD date")
            if not (page.stem == "0001-dns-provider-protocol" and issue == "—") and not re.fullmatch(
                r"\[#([1-9][0-9]*)\]\(https://github\.com/AsterCommunity/AsterACME/issues/\1\)", issue
            ):
                errors.append(f"{page}: expected a matching AsterACME tracking issue")
            metadata[page.name] = (status, day, issue)
            entries.append((f"[{number}](/{locale}rfcs/{page.stem}/)", status, issue))
        if "0001-dns-provider-protocol.md" not in metadata:
            errors.append(f"{index}: missing original RFC 0001 entry")
        rows = [
            tuple(cell.strip() for cell in row.split("|")[1:-1])
            for row in index.read_text(encoding="utf-8").splitlines()
            if row.startswith("| [")
        ]
        if not entries or any(len(row) != 4 for row in rows) or [
            (row[0], row[2], row[3]) for row in rows
        ] != entries:
            errors.append(f"{index}: index rows must match numbered pages, status and issue in order")
        translations.append(metadata)
    zh, en = translations
    for name in sorted(zh.keys() ^ en.keys()):
        errors.append(f"{name}: missing RFC translation")
    for name in sorted(zh.keys() & en.keys()):
        if zh[name] != en[name]:
            errors.append(f"{name}: Chinese and English metadata differ")
    return errors


def main():
    files = [ROOT / "AGENTS.md", ROOT / "README.md", ROOT / "README.zh.md"]
    files.extend(sorted((ROOT / "developer-docs").rglob("*.md")))
    files.extend(sorted((ROOT / "crates").glob("*/README.md")))
    failures = [f"{path.relative_to(ROOT)}: missing local link {target}" for path in files for target in missing_links(path)]
    failures.extend(rfc_errors(ROOT / "docs/src/content/docs"))
    if failures:
        raise SystemExit("\n".join(failures))
    print(f"Documentation links: {len(files)} files checked; bilingual RFC indexes verified")


if __name__ == "__main__":
    main()

"""Exercise the documented Markdown contract with a minimal bilingual RFC."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("doc_links", Path(__file__).resolve().parents[1] / "check-doc-links.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class RfcIndex(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.docs = Path(folder.name)
        self.add_rfc("0001-dns-provider-protocol", "Accepted", "—")
        self.add_rfc("0002-layers", "Proposed", "[#2](https://github.com/AsterCommunity/AsterACME/issues/2)")

    def add_rfc(self, slug, status, issue):
        for locale, fields in [
            ("", ["编号", "状态", "日期", "跟踪 issue"]),
            ("en/", ["Number", "Status", "Date", "Tracking issue"]),
        ]:
            folder = self.docs / locale / "rfcs"
            folder.mkdir(parents=True, exist_ok=True)
            number = slug[:4]
            values = [f"RFC {number}", status, "2026-12-21", issue]
            page = f'---\ntitle: "RFC {number}: Example"\n---\n\n'
            page += "".join(f"| {key} | {value} |\n" for key, value in zip(fields, values))
            (folder / f"{slug}.md").write_text(page, encoding="utf-8")
            with (folder / "index.md").open("a", encoding="utf-8") as index:
                index.write(f"| [{number}](/{locale}rfcs/{slug}/) | Example | {status} | {issue} |\n")

    def test_legacy_protocol_and_own_issues(self):
        self.assertEqual(policy.rfc_errors(self.docs), [])

    def test_missing_index_and_bad_filename(self):
        wrong = self.docs / "en/rfcs/unnumbered.md"
        wrong.write_text("# Unregistered proposal", encoding="utf-8")
        self.assertIn("NNNN-slug.md", " ".join(policy.rfc_errors(self.docs)))
        (self.docs / "en/rfcs/index.md").unlink()
        self.assertIn("missing index", " ".join(policy.rfc_errors(self.docs)))

    def test_original_number_is_reserved_even_if_both_indexes_are_changed(self):
        for folder in [self.docs / "rfcs", self.docs / "en/rfcs"]:
            (folder / "0001-dns-provider-protocol.md").unlink()
        self.add_rfc("0001-replacement", "Proposed", "—")
        diagnostics = " ".join(policy.rfc_errors(self.docs))
        self.assertIn("missing original RFC 0001", diagnostics)
        self.assertIn("tracking issue", diagnostics)

    def test_zero_is_not_a_project_number(self):
        self.add_rfc("0000-other", "Proposed", "[#3](https://github.com/AsterCommunity/AsterACME/issues/3)")
        self.assertIn("start at 0001", " ".join(policy.rfc_errors(self.docs)))

    def test_missing_translation(self):
        (self.docs / "en/rfcs/0002-layers.md").unlink()
        self.assertIn("missing RFC translation", " ".join(policy.rfc_errors(self.docs)))

    def test_number_cannot_be_reused(self):
        self.add_rfc("0002-other", "Proposed", "[#3](https://github.com/AsterCommunity/AsterACME/issues/3)")
        self.assertIn("duplicate RFC number", " ".join(policy.rfc_errors(self.docs)))

    def test_index_and_page_must_agree_in_each_language(self):
        index = self.docs / "rfcs/index.md"
        original = index.read_text(encoding="utf-8")
        for wrong in [original.replace("Proposed", "Accepted"), original.replace("/rfcs/", "/en/rfcs/"),
                      original.splitlines()[0], original + original]:
            with self.subTest(wrong=wrong):
                index.write_text(wrong, encoding="utf-8")
                self.assertIn("index rows must match", " ".join(policy.rfc_errors(self.docs)))

    def test_translated_metadata_and_valid_local_issue_are_required(self):
        page = self.docs / "en/rfcs/0002-layers.md"
        original = page.read_text(encoding="utf-8")
        for old, new, diagnostic in [
            ("Proposed", "Accepted", "metadata differ"),
            ("12-21", "12-22", "metadata differ"),
            ("12-21", "13-30", "expected YYYY-MM-DD date"),
            ("Proposed", "Merged", "invalid status"),
            ("AsterACME", "AsterForge", "matching AsterACME tracking issue"),
            ("issues/2", "issues/3", "matching AsterACME tracking issue"),
            ("RFC 0002", "RFC 0003", "RFC number must match"),
        ]:
            with self.subTest(new=new):
                page.write_text(original.replace(old, new), encoding="utf-8")
                self.assertIn(diagnostic, " ".join(policy.rfc_errors(self.docs)))

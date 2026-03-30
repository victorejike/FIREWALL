from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


class DocumentationIntegrityTests(unittest.TestCase):
    def test_all_relative_markdown_links_resolve_to_files(self):
        doc_files = [
            ROOT_DIR / "README.md",
            ROOT_DIR / "CONTRIBUTING.md",
            ROOT_DIR / "SECURITY.md",
            *sorted((ROOT_DIR / "docs").glob("*.md")),
        ]
        for md_file in doc_files:
            self.assertTrue(md_file.exists(), f"Missing doc file: {md_file}")
            text = md_file.read_text(encoding="utf-8")
            for match in LINK_RE.finditer(text):
                target = match.group(1).strip()
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (md_file.parent / target).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken link '{target}' in {md_file.relative_to(ROOT_DIR)}",
                )

    def test_readme_covers_project_home_network_and_home_lab(self):
        readme = (ROOT_DIR / "README.md").read_text(encoding="utf-8")
        for heading in ("Use It in Your Own Project", "Use It on Your Home Network", "Use It in Your Home Lab"):
            self.assertIn(heading, readme)


if __name__ == "__main__":
    unittest.main()

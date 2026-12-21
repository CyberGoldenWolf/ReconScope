from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MethodologyClassificationTests(unittest.TestCase):
    def test_brand_tag_uses_requested_wording(self):
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn("OPEN SOURCE TECHNOLOGY INTELLIGENCE", source)
        self.assertNotIn("PASSIVE ASSESSMENT</div>", source)

    def test_methodology_identifies_active_dns_enumeration(self):
        doc = (ROOT / "docs" / "methodology.md").read_text(encoding="utf-8")
        self.assertIn("## 6. Active DNS enumeration", doc)
        self.assertIn("200 common hostname prefixes", doc)
        self.assertIn("active DNS enumeration", doc)

    def test_readme_does_not_describe_tool_as_passive_only(self):
        doc = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("limited, non-intrusive active DNS enumeration", doc)
        self.assertNotIn("designed for passive reconnaissance", doc)


if __name__ == "__main__":
    unittest.main()

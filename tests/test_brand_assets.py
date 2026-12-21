from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class BrandAssetTests(unittest.TestCase):
    def test_logo_and_icon_assets_exist(self):
        self.assertTrue((ROOT / "assets" / "reconscope_logo.png").is_file())
        self.assertTrue((ROOT / "assets" / "reconscope_icon.png").is_file())

    def test_app_uses_icon_for_favicon_and_header(self):
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn('"assets" / "reconscope_icon.png"', source)
        self.assertIn('ReconScope Golden Retriever logo', source)
        self.assertIn("Open-source domain and security intelligence platform", source)


if __name__ == "__main__":
    unittest.main()

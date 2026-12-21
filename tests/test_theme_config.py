from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ThemeConfigurationTests(unittest.TestCase):
    def test_streamlit_theme_is_forced_to_dark(self):
        config = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
        self.assertIn('base = "dark"', config)
        self.assertIn('primaryColor = "#F89D46"', config)
        self.assertIn('toolbarMode = "minimal"', config)

    def test_app_hides_streamlit_top_chrome_and_has_no_light_theme_overrides(self):
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn('[data-testid="stHeader"]', app)
        self.assertIn('[data-testid="stToolbar"]', app)
        self.assertIn('#MainMenu', app)
        self.assertNotIn('html[data-theme="light"]', app)


if __name__ == "__main__":
    unittest.main()

import unittest
from pathlib import Path


class AssessmentUIIntegrationTests(unittest.TestCase):
    def test_authorization_is_bound_to_confirmed_domain_without_blur_reset(self):
        source = Path(__file__).resolve().parents[1].joinpath("app.py").read_text(encoding="utf-8")
        self.assertIn('def _clear_authorization_on_domain_edit():', source)
        self.assertIn('confirmed_domain = st.session_state.get("authorization_domain", "")', source)
        self.assertIn('current_domain != confirmed_domain', source)
        self.assertIn('def _record_authorization_change():', source)
        self.assertIn('on_change=_clear_authorization_on_domain_edit', source)
        self.assertIn('on_change=_record_authorization_change', source)
        self.assertIn('key="authorization_confirmed"', source)

    def test_one_click_assessment_button_is_wired_to_runner(self):
        source = Path(__file__).resolve().parents[1].joinpath("app.py").read_text(encoding="utf-8")
        self.assertIn('"Run All Security Tests and Generate Reports"', source)
        self.assertIn("run_full_assessment(target, progress_callback=_update_assessment_progress)", source)
        self.assertIn('"Download HTML Assessment Report"', source)
        self.assertIn('"Download JSON Assessment Report"', source)
        self.assertIn('"full_assessment_result_target"', source)


if __name__ == "__main__":
    unittest.main()


    def test_professional_brand_styles_are_present(self):
        source = Path(__file__).resolve().parents[1].joinpath("app.py").read_text(encoding="utf-8")
        self.assertIn("reconscope-brand", source)
        self.assertIn("--rs-orange: #f89d46", source)
        self.assertIn("--rs-ink: #161616", source)
        self.assertIn("OPEN SOURCE TECHNOLOGY INTELLIGENCE", source)
        self.assertIn("200 DNS patterns", source)


    def test_light_theme_and_button_contrast_overrides_are_present(self):
        source = Path(__file__).resolve().parents[1].joinpath("app.py").read_text(encoding="utf-8")
        self.assertIn('html[data-theme="light"] .stApp', source)
        self.assertIn('background: #f3f5f7 !important', source)
        self.assertIn('stButton button[kind="primary"] *', source)
        self.assertIn('color: #21170f !important', source)
        self.assertIn('html[data-theme="light"] [data-testid="stAlert"][kind="success"]', source)
        self.assertIn('html[data-theme="light"] [data-testid="stAlert"] {', source)
        self.assertIn('html[data-theme="light"] [data-testid="stAlert"][kind="warning"]', source)
        self.assertIn('html[data-theme="light"] [data-testid="stAlert"][kind="error"]', source)

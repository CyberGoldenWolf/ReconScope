from pathlib import Path
import unittest


class ShodanUIIntegrationTests(unittest.TestCase):
    def test_shodan_navigation_has_rendered_section_and_run_button(self):
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        self.assertIn('if active_section == "Shodan Intelligence":', app_source)
        self.assertIn('"Run Shodan Intelligence"', app_source)
        self.assertIn("analyze_shodan_assets(", app_source)

    def test_shodan_section_explains_prerequisite_when_no_addresses_exist(self):
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        self.assertIn("No eligible public IPv4 addresses are available yet", app_source)
        self.assertIn("DNS Intelligence", app_source)
        self.assertIn("Subdomain Discovery", app_source)

    def test_shodan_report_is_scoped_to_current_target(self):
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        self.assertIn('st.session_state["shodan_report_target"] = target', app_source)
        self.assertIn('st.session_state.get("shodan_report_target") == target', app_source)


if __name__ == "__main__":
    unittest.main()

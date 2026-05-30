"""Tests unitaires pour les contrôles de qualité PAN-OS."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from checker.parser import ConfigParser
from checker.analyzer import PolicyAnalyzer
from checker.checks.security_rules import (
    CheckAnySource, CheckAnyDestination, CheckAnyApplication,
    CheckAnyService, CheckAnyZone, CheckDisabledRules, CheckDefaultDenyAll,
    CheckLogEnd, CheckDangerousApps, CheckShadowRules,
)
from checker.checks.security_profiles import (
    CheckNoSecurityProfile, CheckDefaultProfileGroup,
)
from checker.models import Severity


FIXTURE = Path(__file__).parent / "fixtures" / "sample_config.xml"


class TestParser(unittest.TestCase):
    def setUp(self):
        self.config = ConfigParser(FIXTURE.read_text()).parse()

    def test_rule_count(self):
        # 9 règles dans le fichier fixture
        self.assertEqual(len(self.config.security_rules), 9)

    def test_disabled_rule_parsed(self):
        disabled = [r for r in self.config.security_rules if r.disabled]
        self.assertEqual(len(disabled), 1)
        self.assertEqual(disabled[0].name, "Old-Rule-Disabled")

    def test_zone_parsing(self):
        self.assertEqual(len(self.config.zones), 3)
        zone_names = {z.name for z in self.config.zones}
        self.assertIn("trust", zone_names)
        self.assertIn("untrust", zone_names)

    def test_profile_group_parsed(self):
        allow_any = next(r for r in self.config.security_rules if r.name == "Allow-Any-Any")
        self.assertEqual(allow_any.profile_group, "")
        good = next(r for r in self.config.security_rules if r.name == "Allow-HTTPS-Corp")
        self.assertEqual(good.profile_group, "strict-security")

    def test_individual_profiles_parsed(self):
        ssh = next(r for r in self.config.security_rules if r.name == "Monitoring-SSH")
        self.assertEqual(ssh.profile_spyware, "strict")
        self.assertEqual(ssh.profile_vulnerability, "strict")


class TestSecurityRuleChecks(unittest.TestCase):
    def setUp(self):
        self.config = ConfigParser(FIXTURE.read_text()).parse()

    def _run(self, check_cls):
        return check_cls().run(self.config)

    def test_any_source_detected(self):
        result = self._run(CheckAnySource)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Allow-Any-Any", rule_names)
        self.assertNotIn("Allow-HTTPS-Corp", rule_names)

    def test_any_destination_detected(self):
        result = self._run(CheckAnyDestination)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Allow-Any-Any", rule_names)
        self.assertIn("Allow-BitTorrent", rule_names)

    def test_any_application_detected(self):
        result = self._run(CheckAnyApplication)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Allow-Any-Any", rule_names)
        self.assertNotIn("Allow-HTTPS-Corp", rule_names)

    def test_any_service_with_app_detected(self):
        result = self._run(CheckAnyService)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("DNS-Internal", rule_names)

    def test_any_zone_detected(self):
        result = self._run(CheckAnyZone)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Permissive-Zone-Any", rule_names)

    def test_disabled_rules_detected(self):
        result = self._run(CheckDisabledRules)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_name, "Old-Rule-Disabled")

    def test_no_deny_all_detected(self):
        result = self._run(CheckDefaultDenyAll)
        self.assertEqual(len(result.findings), 1)

    def test_log_end_missing_detected(self):
        result = self._run(CheckLogEnd)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Monitoring-SSH", rule_names)
        self.assertNotIn("Allow-HTTPS-Corp", rule_names)

    def test_dangerous_apps_detected(self):
        result = self._run(CheckDangerousApps)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Allow-BitTorrent", rule_names)


class TestSecurityProfileChecks(unittest.TestCase):
    def setUp(self):
        self.config = ConfigParser(FIXTURE.read_text()).parse()

    def _run(self, check_cls):
        return check_cls().run(self.config)

    def test_no_security_profile_detected(self):
        result = self._run(CheckNoSecurityProfile)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("Allow-Any-Any", rule_names)
        self.assertNotIn("Allow-HTTPS-Corp", rule_names)

    def test_default_profile_group_detected(self):
        result = self._run(CheckDefaultProfileGroup)
        rule_names = {f.rule_name for f in result.findings}
        self.assertIn("DNS-Internal", rule_names)


class TestAnalyzer(unittest.TestCase):
    def test_full_analysis(self):
        xml = FIXTURE.read_text()
        analyzer = PolicyAnalyzer(xml)
        report = analyzer.run_all_checks()
        self.assertGreater(len(report.all_findings), 0)
        self.assertLessEqual(report.score, 100)
        self.assertGreaterEqual(report.score, 0)

    def test_severity_filter(self):
        xml = FIXTURE.read_text()
        analyzer = PolicyAnalyzer(xml)
        report_all = analyzer.run_all_checks(min_severity=Severity.INFO)
        report_high = analyzer.run_all_checks(min_severity=Severity.HIGH)
        self.assertGreaterEqual(
            len(report_all.all_findings),
            len(report_high.all_findings)
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

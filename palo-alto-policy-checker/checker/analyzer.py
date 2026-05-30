from __future__ import annotations

from datetime import datetime
from typing import Optional, Type

from .checks import ALL_CHECKS
from .checks.base import BaseCheck
from .models import AnalysisReport, ParsedConfig, Severity
from .parser import ConfigParser


class PolicyAnalyzer:
    """Orchestre le parsing et l'exécution de tous les contrôles."""

    def __init__(self, xml_content: str):
        self._config: ParsedConfig = ConfigParser(xml_content).parse()

    def run_all_checks(
        self,
        min_severity: Severity = Severity.INFO,
    ) -> AnalysisReport:
        severity_order = list(Severity)
        min_idx = severity_order.index(min_severity)

        report = AnalysisReport(
            device_name=self._config.device_name or "unknown",
            vsys=self._config.vsys,
            rule_count=len(self._config.security_rules),
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )

        for check_cls in ALL_CHECKS:
            check: BaseCheck = check_cls()
            if severity_order.index(check.SEVERITY) > min_idx:
                continue
            result = check.run(self._config)
            report.check_results.append(result)

        return report

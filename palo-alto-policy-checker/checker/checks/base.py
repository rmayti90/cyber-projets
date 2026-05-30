from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from ..models import CheckResult, Finding, ParsedConfig, Severity


class BaseCheck(ABC):
    CHECK_ID: str = ""
    CHECK_NAME: str = ""
    CATEGORY: str = ""
    SEVERITY: Severity = Severity.MEDIUM
    DESCRIPTION: str = ""
    RECOMMENDATION: str = ""

    def run(self, config: ParsedConfig) -> CheckResult:
        result = CheckResult(
            check_id=self.CHECK_ID,
            check_name=self.CHECK_NAME,
            category=self.CATEGORY,
            severity=self.SEVERITY,
        )
        result.findings = self._check(config)
        return result

    @abstractmethod
    def _check(self, config: ParsedConfig) -> List[Finding]:
        ...

    def _finding(self, rule_name: str, details: str = "") -> Finding:
        return Finding(
            rule_name=rule_name,
            check_id=self.CHECK_ID,
            check_name=self.CHECK_NAME,
            severity=self.SEVERITY,
            description=self.DESCRIPTION,
            recommendation=self.RECOMMENDATION,
            details=details,
        )

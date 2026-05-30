from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

SEVERITY_COLOR = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#d97706",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
}


@dataclass
class Finding:
    rule_name: str
    check_id: str
    check_name: str
    severity: Severity
    description: str
    recommendation: str
    details: str = ""


@dataclass
class SecurityRule:
    name: str
    from_zones: List[str] = field(default_factory=list)
    to_zones: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    destinations: List[str] = field(default_factory=list)
    applications: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    action: str = "allow"
    disabled: bool = False
    log_start: bool = False
    log_end: bool = True
    log_forwarding: str = ""
    description: str = ""
    tags: List[str] = field(default_factory=list)
    profile_group: str = ""
    profile_av: str = ""
    profile_spyware: str = ""
    profile_vulnerability: str = ""
    profile_url: str = ""
    profile_wildfire: str = ""
    negate_source: bool = False
    negate_destination: bool = False
    rule_type: str = "universal"
    vsys: str = "vsys1"


@dataclass
class NatRule:
    name: str
    from_zones: List[str] = field(default_factory=list)
    to_zones: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    destinations: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    disabled: bool = False
    description: str = ""
    vsys: str = "vsys1"


@dataclass
class Zone:
    name: str
    zone_type: str = ""
    log_setting: str = ""
    enable_userid: bool = False


@dataclass
class ParsedConfig:
    security_rules: List[SecurityRule] = field(default_factory=list)
    nat_rules: List[NatRule] = field(default_factory=list)
    zones: List[Zone] = field(default_factory=list)
    vsys: str = "vsys1"
    device_name: str = ""


@dataclass
class CheckResult:
    check_id: str
    check_name: str
    category: str
    severity: Severity
    findings: List[Finding] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return len(self.findings) == 0

    @property
    def finding_count(self) -> int:
        return len(self.findings)


@dataclass
class AnalysisReport:
    device_name: str
    vsys: str
    rule_count: int
    check_results: List[CheckResult] = field(default_factory=list)
    timestamp: str = ""

    @property
    def all_findings(self) -> List[Finding]:
        findings = []
        for r in self.check_results:
            findings.extend(r.findings)
        return findings

    @property
    def score(self) -> int:
        """Score de qualité sur 100 (100 = parfait)."""
        if not self.check_results:
            return 100
        max_penalty = sum(
            SEVERITY_WEIGHT[r.severity] * max(self.rule_count, 1)
            for r in self.check_results
        )
        if max_penalty == 0:
            return 100
        actual_penalty = sum(
            SEVERITY_WEIGHT[f.severity] for f in self.all_findings
        )
        score = max(0, 100 - int((actual_penalty / max_penalty) * 100))
        return score

    @property
    def findings_by_severity(self) -> dict:
        result = {s: [] for s in Severity}
        for f in self.all_findings:
            result[f.severity].append(f)
        return result

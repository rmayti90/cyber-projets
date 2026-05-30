"""
Contrôles sur l'association des profils de sécurité aux règles allow.
Référence : Palo Alto BPA 'Security Profile' section.
"""
from __future__ import annotations

from typing import List

from ..models import Finding, ParsedConfig, SecurityRule, Severity
from .base import BaseCheck

# Noms de profils "par défaut" génériques que Palo Alto crée automatiquement.
# Ils ne sont pas durcis — l'état de l'art exige des profils stricts personnalisés.
DEFAULT_PROFILE_NAMES = {
    "default", "strict",  # "strict" est pré-défini par PA mais rarement adapté
}


def _is_allow(rule: SecurityRule) -> bool:
    return rule.action == "allow" and not rule.disabled


def _has_any_profile(rule: SecurityRule) -> bool:
    return bool(
        rule.profile_group
        or rule.profile_av
        or rule.profile_spyware
        or rule.profile_vulnerability
        or rule.profile_url
        or rule.profile_wildfire
    )


def _is_internal_only(rule: SecurityRule) -> bool:
    """Heuristique : règle entre zones internes uniquement."""
    external_zones = {"untrust", "external", "internet", "wan", "dmz"}
    zones = set(z.lower() for z in rule.from_zones + rule.to_zones)
    return not zones.intersection(external_zones)


# ---------------------------------------------------------------------------
# SP-001 : Règle allow sans aucun profil de sécurité
# ---------------------------------------------------------------------------
class CheckNoSecurityProfile(BaseCheck):
    CHECK_ID = "SP-001"
    CHECK_NAME = "Règle allow sans profil de sécurité"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.CRITICAL
    DESCRIPTION = (
        "Une règle allow sans profil de sécurité (antivirus, anti-spyware, "
        "vulnerability protection, etc.) n'effectue aucune inspection du contenu. "
        "C'est une faille majeure pour un NGFW."
    )
    RECOMMENDATION = (
        "Associer un groupe de profils de sécurité (security profile group) "
        "à toutes les règles allow. Utiliser au minimum : Antivirus, "
        "Anti-Spyware, Vulnerability Protection."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if _is_allow(rule) and not _has_any_profile(rule):
                findings.append(self._finding(
                    rule.name,
                    f"Apps : {rule.applications} | Services : {rule.services}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SP-002 : Profil group "default" (non durci)
# ---------------------------------------------------------------------------
class CheckDefaultProfileGroup(BaseCheck):
    CHECK_ID = "SP-002"
    CHECK_NAME = "Profil group 'default' non durci utilisé"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Le profil group 'default' de PAN-OS est une configuration minimale "
        "qui n'effectue pas une inspection complète. Il n'est pas conforme "
        "aux recommandations BPA de Palo Alto."
    )
    RECOMMENDATION = (
        "Créer des profils group personnalisés avec des actions 'block' ou "
        "'reset-both' et des signatures activées. Référencer les profils "
        "BPA 'Strict' de Palo Alto comme point de départ."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if _is_allow(rule) and rule.profile_group.lower() in DEFAULT_PROFILE_NAMES:
                findings.append(self._finding(
                    rule.name,
                    f"Profil group utilisé : '{rule.profile_group}'"
                ))
        return findings


# ---------------------------------------------------------------------------
# SP-003 : Pas de profil antivirus
# ---------------------------------------------------------------------------
class CheckMissingAntivirusProfile(BaseCheck):
    CHECK_ID = "SP-003"
    CHECK_NAME = "Profil antivirus manquant sur règle allow"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "L'absence de profil antivirus permet le passage de malwares connus "
        "dans les fichiers transférés (HTTP, FTP, SMTP, etc.)."
    )
    RECOMMENDATION = (
        "Appliquer un profil antivirus avec action 'reset-both' sur les "
        "menaces 'medium', 'high' et 'critical' à toutes les règles allow "
        "concernant du trafic avec transfert de fichiers."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            if rule.profile_group:  # un group couvre potentiellement AV
                continue
            if not rule.profile_av:
                findings.append(self._finding(rule.name))
        return findings


# ---------------------------------------------------------------------------
# SP-004 : Pas de profil anti-spyware
# ---------------------------------------------------------------------------
class CheckMissingSpywareProfile(BaseCheck):
    CHECK_ID = "SP-004"
    CHECK_NAME = "Profil anti-spyware manquant sur règle allow"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Sans profil anti-spyware, les communications C2 (command & control) "
        "et les beacons malveillants ne sont pas détectés."
    )
    RECOMMENDATION = (
        "Appliquer un profil anti-spyware avec DNS sinkholing activé et "
        "signature de type 'critical' en 'reset-both'."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            if rule.profile_group:
                continue
            if not rule.profile_spyware:
                findings.append(self._finding(rule.name))
        return findings


# ---------------------------------------------------------------------------
# SP-005 : Pas de profil vulnerability protection
# ---------------------------------------------------------------------------
class CheckMissingVulnerabilityProfile(BaseCheck):
    CHECK_ID = "SP-005"
    CHECK_NAME = "Profil Vulnerability Protection manquant sur règle allow"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Sans Vulnerability Protection, les exploits réseau (buffer overflow, "
        "injections, etc.) ne sont pas bloqués en transit."
    )
    RECOMMENDATION = (
        "Appliquer un profil VP avec actions 'block-ip' ou 'reset-both' sur "
        "les sévérités 'critical' et 'high'. Activer les signatures IPS."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            if rule.profile_group:
                continue
            if not rule.profile_vulnerability:
                findings.append(self._finding(rule.name))
        return findings


# ---------------------------------------------------------------------------
# SP-006 : Pas de profil URL Filtering sur règles web
# ---------------------------------------------------------------------------
class CheckMissingURLProfile(BaseCheck):
    CHECK_ID = "SP-006"
    CHECK_NAME = "Profil URL Filtering manquant sur règle autorisant le web"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Les règles qui autorisent ssl, web-browsing, ou des applications "
        "web sans URL Filtering permettent l'accès à des catégories "
        "malveillantes (phishing, malware, adult-content, etc.)."
    )
    RECOMMENDATION = (
        "Activer URL Filtering avec les catégories 'malware', 'phishing', "
        "'command-and-control' en 'block'. Adapter selon la politique de l'entreprise."
    )

    WEB_APPS = {"web-browsing", "ssl", "http", "https", "any"}

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            if rule.profile_group:
                continue
            has_web = any(a.lower() in self.WEB_APPS for a in rule.applications)
            if has_web and not rule.profile_url:
                findings.append(self._finding(
                    rule.name,
                    f"Apps web détectées : {rule.applications}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SP-007 : Pas de profil WildFire
# ---------------------------------------------------------------------------
class CheckMissingWildfireProfile(BaseCheck):
    CHECK_ID = "SP-007"
    CHECK_NAME = "Profil WildFire Analysis manquant sur règle allow"
    CATEGORY = "Security Profiles"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "WildFire analyse les fichiers inconnus dans le cloud pour détecter "
        "les menaces zero-day. Son absence laisse passer des malwares non signés."
    )
    RECOMMENDATION = (
        "Activer un profil WildFire avec direction 'both' et action 'block' "
        "sur les applications générant des transferts de fichiers."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            if rule.profile_group:
                continue
            if not rule.profile_wildfire:
                findings.append(self._finding(rule.name))
        return findings

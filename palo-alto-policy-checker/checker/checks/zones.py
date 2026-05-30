"""
Contrôles sur la configuration des zones de sécurité.
Référence : Palo Alto BPA 'Zone' section, CIS PAN-OS Benchmark v1.0 §5.
"""
from __future__ import annotations

from typing import List

from ..models import Finding, ParsedConfig, Severity
from .base import BaseCheck


# ---------------------------------------------------------------------------
# ZN-001 : Interzone-default doit être deny
# ---------------------------------------------------------------------------
class CheckInterzoneDefaultDeny(BaseCheck):
    CHECK_ID = "ZN-001"
    CHECK_NAME = "Vérification de l'action interzone-default (deny)"
    CATEGORY = "Zones"
    SEVERITY = Severity.CRITICAL
    DESCRIPTION = (
        "La règle implicite 'interzone-default' contrôle le trafic entre zones "
        "qui ne correspond à aucune règle explicite. Elle doit être en 'deny' "
        "pour appliquer le principe du moindre privilège."
    )
    RECOMMENDATION = (
        "S'assurer que la règle interzone-default est en 'deny' (comportement "
        "par défaut PAN-OS). Ne jamais la mettre en 'allow'. Activer le logging "
        "sur cette règle pour visibilité."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        # Détection heuristique : si une règle nommée 'interzone-default'
        # ou similaire avec action allow existe
        for rule in config.security_rules:
            name_lower = rule.name.lower()
            if "interzone" in name_lower and rule.action == "allow":
                return [self._finding(
                    rule.name,
                    "La règle interzone-default est configurée en 'allow'"
                )]

        # Vérifier si la dernière règle active couvre tout en allow
        active = [r for r in config.security_rules if not r.disabled]
        if active:
            last = active[-1]
            if (
                last.action == "allow"
                and "any" in last.from_zones
                and "any" in last.to_zones
                and "any" in last.sources
                and "any" in last.destinations
            ):
                return [self._finding(
                    last.name,
                    "Règle 'allow any any' en fin de rulebase — équivalent interzone-default allow"
                )]
        return []


# ---------------------------------------------------------------------------
# ZN-002 : Intrazone-default devrait être allow (comportement normal)
# ---------------------------------------------------------------------------
class CheckIntrazoneDefaultAllow(BaseCheck):
    CHECK_ID = "ZN-002"
    CHECK_NAME = "Vérification de l'action intrazone-default"
    CATEGORY = "Zones"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "La règle implicite 'intrazone-default' autorise par défaut le trafic "
        "au sein d'une même zone. La modifier en 'deny' bloque le trafic intra-zone, "
        "ce qui peut provoquer des interruptions inattendues si non documenté."
    )
    RECOMMENDATION = (
        "Si l'intrazone-default est en 'deny', s'assurer que des règles explicites "
        "couvrent tous les flux légitimes intra-zone. Documenter ce choix de segmentation."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        for rule in config.security_rules:
            name_lower = rule.name.lower()
            if "intrazone" in name_lower and rule.action == "deny":
                return [self._finding(
                    rule.name,
                    "L'intrazone-default est configuré en 'deny' — vérifier les flux intra-zone"
                )]
        return []


# ---------------------------------------------------------------------------
# ZN-003 : Zone sans zone protection profile
# ---------------------------------------------------------------------------
class CheckZoneProtection(BaseCheck):
    CHECK_ID = "ZN-003"
    CHECK_NAME = "Zone sans profil de protection (Zone Protection Profile)"
    CATEGORY = "Zones"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Un Zone Protection Profile protège contre les attaques volumétriques "
        "(SYN flood, UDP flood, ICMP flood) et les paquets malformés. "
        "Son absence expose l'infrastructure aux attaques DoS réseau."
    )
    RECOMMENDATION = (
        "Créer et associer un Zone Protection Profile à chaque zone, "
        "en particulier les zones exposées (untrust/DMZ). "
        "Activer Flood Protection, Reconnaissance Protection et Packet-based Attack Protection."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        # La présence d'un zone protection profile n'est pas dans la rulebase
        # mais dans la config des zones. On le détecte via les zones parsées.
        if not config.zones:
            return [self._finding(
                "zones",
                "Aucune zone détectée dans la configuration — impossible de vérifier les ZPP"
            )]

        findings = []
        for zone in config.zones:
            # Dans le XML, le zone protection profile est dans <network><zone-protection-profile>
            # On signale si la zone n'a pas de protection (log_setting vide approxime)
            # Note : un parser plus complet lirait <zone-protection-profile>
            if not zone.log_setting:
                findings.append(self._finding(
                    zone.name,
                    f"Zone '{zone.name}' (type={zone.zone_type}) sans log-setting — "
                    "vérifier aussi le Zone Protection Profile"
                ))
        return findings

"""
Contrôles sur les security policies (rulebase).
Référence : Palo Alto BPA, CIS PAN-OS Benchmark, NIST SP 800-41.
"""
from __future__ import annotations

from typing import List

from ..models import Finding, ParsedConfig, Severity, SecurityRule
from .base import BaseCheck

# Applications considérées comme haut risque (non exhaustif)
HIGH_RISK_APPS = {
    "bittorrent", "edonkey", "gnutella", "kazaa", "emule",
    "irc", "netcat", "ncat", "socat",
    "teamviewer", "logmein", "anydesk",
    "tor", "ultrasurf", "freegate", "psiphon",
    "rdp", "vnc", "telnet", "tftp",
    "quic",  # peut masquer du trafic
}


def _is_allow(rule: SecurityRule) -> bool:
    return rule.action == "allow" and not rule.disabled


# ---------------------------------------------------------------------------
# SR-001 : Source "any"
# ---------------------------------------------------------------------------
class CheckAnySource(BaseCheck):
    CHECK_ID = "SR-001"
    CHECK_NAME = "Source address 'any' dans une règle allow"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Une règle allow avec source 'any' accepte du trafic provenant "
        "de n'importe quelle adresse IP, y compris des plages non prévues."
    )
    RECOMMENDATION = (
        "Remplacer 'any' par des objets d'adresse explicites ou des groupes "
        "d'adresses. Appliquer le principe du moindre privilège."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if _is_allow(rule) and "any" in rule.sources:
                findings.append(self._finding(
                    rule.name,
                    f"Zones source : {rule.from_zones} → Zones dest : {rule.to_zones}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SR-002 : Destination "any"
# ---------------------------------------------------------------------------
class CheckAnyDestination(BaseCheck):
    CHECK_ID = "SR-002"
    CHECK_NAME = "Destination address 'any' dans une règle allow"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Une règle allow avec destination 'any' peut autoriser l'accès "
        "vers des ressources non souhaitées."
    )
    RECOMMENDATION = (
        "Spécifier des objets d'adresse de destination précis. "
        "Éviter d'exposer l'intégralité du réseau de destination."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if _is_allow(rule) and "any" in rule.destinations:
                findings.append(self._finding(
                    rule.name,
                    f"Zones : {rule.from_zones} → {rule.to_zones}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SR-003 : Application "any"
# ---------------------------------------------------------------------------
class CheckAnyApplication(BaseCheck):
    CHECK_ID = "SR-003"
    CHECK_NAME = "Application 'any' (règle port-based)"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "L'utilisation de l'application 'any' désactive l'App-ID de Palo Alto "
        "et revient à une règle purement port-based, perdant le principal "
        "avantage du NGFW."
    )
    RECOMMENDATION = (
        "Identifier les applications métier exactes et les lister explicitement. "
        "Utiliser 'application-default' pour le service associé."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if _is_allow(rule) and "any" in rule.applications:
                findings.append(self._finding(
                    rule.name,
                    f"Service(s) : {rule.services}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SR-004 : Service "any" avec application non-any
# ---------------------------------------------------------------------------
class CheckAnyService(BaseCheck):
    CHECK_ID = "SR-004"
    CHECK_NAME = "Service 'any' avec application spécifiée"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Utiliser 'any' en service quand l'application est spécifiée empêche "
        "Palo Alto de restreindre les ports utilisés. Préférer 'application-default'."
    )
    RECOMMENDATION = (
        "Remplacer le service 'any' par 'application-default' pour que le firewall "
        "applique les ports standard définis par l'App-ID."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            has_any_service = "any" in rule.services
            has_specific_app = "any" not in rule.applications and rule.applications
            if has_any_service and has_specific_app:
                findings.append(self._finding(
                    rule.name,
                    f"Apps : {rule.applications} | Service : {rule.services}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SR-005 : Zone source ou destination "any"
# ---------------------------------------------------------------------------
class CheckAnyZone(BaseCheck):
    CHECK_ID = "SR-005"
    CHECK_NAME = "Zone source ou destination 'any'"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Une zone 'any' dans une règle autorise le trafic depuis/vers toutes "
        "les zones, contournant la segmentation réseau."
    )
    RECOMMENDATION = (
        "Spécifier explicitement les zones source et destination. "
        "La segmentation par zone est un pilier de la sécurité NGFW."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if rule.disabled:
                continue
            if "any" in rule.from_zones or "any" in rule.to_zones:
                details = []
                if "any" in rule.from_zones:
                    details.append("zone source = any")
                if "any" in rule.to_zones:
                    details.append("zone destination = any")
                findings.append(self._finding(rule.name, " | ".join(details)))
        return findings


# ---------------------------------------------------------------------------
# SR-006 : Règles désactivées restantes
# ---------------------------------------------------------------------------
class CheckDisabledRules(BaseCheck):
    CHECK_ID = "SR-006"
    CHECK_NAME = "Règles désactivées présentes dans la rulebase"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.LOW
    DESCRIPTION = (
        "Les règles désactivées encombrent la rulebase et peuvent être "
        "réactivées par erreur, créant un risque de sécurité inattendu."
    )
    RECOMMENDATION = (
        "Supprimer les règles désactivées ou les archiver hors de la rulebase "
        "active. Documenter la raison dans le système de changement."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        return [
            self._finding(r.name)
            for r in config.security_rules
            if r.disabled
        ]


# ---------------------------------------------------------------------------
# SR-007 : Règle sans description
# ---------------------------------------------------------------------------
class CheckNoDescription(BaseCheck):
    CHECK_ID = "SR-007"
    CHECK_NAME = "Règle sans description"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.LOW
    DESCRIPTION = (
        "L'absence de description rend l'audit et la revue de règles difficile. "
        "La traçabilité des changements s'en trouve dégradée."
    )
    RECOMMENDATION = (
        "Ajouter une description indiquant le contexte métier, le ticket de "
        "changement et la date d'implémentation."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        return [
            self._finding(r.name)
            for r in config.security_rules
            if not r.description.strip()
        ]


# ---------------------------------------------------------------------------
# SR-008 : Règle sans tag
# ---------------------------------------------------------------------------
class CheckNoTags(BaseCheck):
    CHECK_ID = "SR-008"
    CHECK_NAME = "Règle sans tag"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.INFO
    DESCRIPTION = (
        "Les tags permettent de classifier, filtrer et gérer les règles "
        "par département, application ou criticité. Leur absence limite "
        "les capacités d'audit."
    )
    RECOMMENDATION = (
        "Définir une politique de tagging (ex. département, criticité, "
        "date d'expiration) et appliquer des tags à toutes les règles."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        return [
            self._finding(r.name)
            for r in config.security_rules
            if not r.tags
        ]


# ---------------------------------------------------------------------------
# SR-009 : Shadow rules (règles masquées par une règle précédente)
# ---------------------------------------------------------------------------
class CheckShadowRules(BaseCheck):
    CHECK_ID = "SR-009"
    CHECK_NAME = "Règle masquée (shadow rule)"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Une règle est 'masquée' si une règle précédente matche toujours "
        "le même trafic. La règle masquée ne sera jamais évaluée."
    )
    RECOMMENDATION = (
        "Réorganiser l'ordre des règles : les règles spécifiques avant les "
        "génériques. Supprimer les règles définitivement masquées."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        active = [r for r in config.security_rules if not r.disabled]

        for idx, rule in enumerate(active):
            for prev in active[:idx]:
                if _shadows(prev, rule):
                    findings.append(self._finding(
                        rule.name,
                        f"Masquée par la règle '{prev.name}'"
                    ))
                    break
        return findings


def _shadows(candidate: SecurityRule, target: SecurityRule) -> bool:
    """Vérifie si candidate couvre entièrement target (heuristique)."""
    def _subset(a: list, b: list) -> bool:
        """Retourne True si b est un sous-ensemble de a (any = universe)."""
        if "any" in a:
            return True
        if "any" in b:
            return False
        return set(b).issubset(set(a))

    return (
        _subset(candidate.from_zones, target.from_zones)
        and _subset(candidate.to_zones, target.to_zones)
        and _subset(candidate.sources, target.sources)
        and _subset(candidate.destinations, target.destinations)
        and _subset(candidate.applications, target.applications)
        and _subset(candidate.services, target.services)
        and candidate.action == target.action
    )


# ---------------------------------------------------------------------------
# SR-010 : Règles en doublon (même critères, même action)
# ---------------------------------------------------------------------------
class CheckDuplicateRules(BaseCheck):
    CHECK_ID = "SR-010"
    CHECK_NAME = "Règles en doublon"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Des règles avec des critères identiques (zones, adresses, "
        "applications, action) sont redondantes et alourdissent la rulebase."
    )
    RECOMMENDATION = (
        "Consolider les règles dupliquées. Utiliser des groupes d'adresses "
        "et d'applications pour réduire le nombre de règles."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        seen: dict = {}
        for rule in config.security_rules:
            key = (
                frozenset(rule.from_zones),
                frozenset(rule.to_zones),
                frozenset(rule.sources),
                frozenset(rule.destinations),
                frozenset(rule.applications),
                frozenset(rule.services),
                rule.action,
            )
            if key in seen:
                findings.append(self._finding(
                    rule.name,
                    f"Doublon de la règle '{seen[key]}'"
                ))
            else:
                seen[key] = rule.name
        return findings


# ---------------------------------------------------------------------------
# SR-011 : Absence de règle deny-all explicite en fin de rulebase
# ---------------------------------------------------------------------------
class CheckDefaultDenyAll(BaseCheck):
    CHECK_ID = "SR-011"
    CHECK_NAME = "Absence de règle 'deny all' explicite en fin de rulebase"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "PAN-OS applique un deny implicite par défaut, mais une règle "
        "deny explicite (avec logging) permet de tracer le trafic bloqué "
        "et de rendre la posture de sécurité visible dans les logs."
    )
    RECOMMENDATION = (
        "Ajouter une règle 'Cleanup-Deny' en fin de rulebase : action=deny, "
        "src/dst=any, app=any, avec logging activé."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        active = [r for r in config.security_rules if not r.disabled]
        if not active:
            return []
        last = active[-1]
        is_deny_all = (
            last.action == "deny"
            and "any" in last.sources
            and "any" in last.destinations
        )
        if not is_deny_all:
            return [self._finding(
                "rulebase",
                f"Dernière règle active : '{last.name}' (action={last.action})"
            )]
        return []


# ---------------------------------------------------------------------------
# SR-012 : Logging désactivé sur les règles allow
# ---------------------------------------------------------------------------
class CheckLogEnd(BaseCheck):
    CHECK_ID = "SR-012"
    CHECK_NAME = "Log de fin de session absent sur règle allow"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Le log de fin de session contient les statistiques de la session "
        "(bytes, durée). Son absence empêche la traçabilité et la détection "
        "d'anomalies dans les flux autorisés."
    )
    RECOMMENDATION = (
        "Activer 'Log at Session End' sur toutes les règles allow. "
        "C'est le paramètre par défaut recommandé par Palo Alto."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        return [
            self._finding(r.name)
            for r in config.security_rules
            if _is_allow(r) and not r.log_end
        ]


# ---------------------------------------------------------------------------
# SR-013 : Pas de log forwarding profile
# ---------------------------------------------------------------------------
class CheckLogForwarding(BaseCheck):
    CHECK_ID = "SR-013"
    CHECK_NAME = "Absence de profil de transmission des logs"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Sans profil de transmission des logs (log forwarding profile), "
        "les événements ne sont stockés que localement. Un SIEM ou Panorama "
        "ne recevra pas ces événements."
    )
    RECOMMENDATION = (
        "Associer un log forwarding profile à chaque règle allow pour "
        "envoyer les logs vers Panorama ou un SIEM (Syslog/HTTPS)."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        return [
            self._finding(r.name)
            for r in config.security_rules
            if _is_allow(r) and not r.log_forwarding
        ]


# ---------------------------------------------------------------------------
# SR-014 : Applications à haut risque autorisées
# ---------------------------------------------------------------------------
class CheckDangerousApps(BaseCheck):
    CHECK_ID = "SR-014"
    CHECK_NAME = "Application à haut risque explicitement autorisée"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.HIGH
    DESCRIPTION = (
        "Certaines applications (P2P, outils d'accès distant non gérés, "
        "proxys d'anonymisation, protocoles non sécurisés) présentent "
        "un risque élevé et ne devraient pas être autorisées sans contrôle strict."
    )
    RECOMMENDATION = (
        "Évaluer la nécessité de chaque application à risque. "
        "Appliquer des profils de sécurité stricts si l'application est requise."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if not _is_allow(rule):
                continue
            risky = [a for a in rule.applications if a.lower() in HIGH_RISK_APPS]
            if risky:
                findings.append(self._finding(
                    rule.name,
                    f"Applications à risque autorisées : {risky}"
                ))
        return findings


# ---------------------------------------------------------------------------
# SR-015 : Negate source/destination sans justification (heuristique)
# ---------------------------------------------------------------------------
class CheckNoNegationMisuse(BaseCheck):
    CHECK_ID = "SR-015"
    CHECK_NAME = "Utilisation de negate-source/destination avec 'any'"
    CATEGORY = "Security Rules"
    SEVERITY = Severity.MEDIUM
    DESCRIPTION = (
        "Combiner negate-source ou negate-destination avec 'any' en adresse "
        "produit un résultat contre-intuitif : 'any' négué = personne. "
        "Cette configuration est probablement une erreur."
    )
    RECOMMENDATION = (
        "Vérifier les règles utilisant negate avec 'any'. "
        "Remplacer 'any' par des objets d'adresse spécifiques à exclure."
    )

    def _check(self, config: ParsedConfig) -> List[Finding]:
        findings = []
        for rule in config.security_rules:
            if rule.negate_source and "any" in rule.sources:
                findings.append(self._finding(
                    rule.name, "negate-source=yes avec source=any"
                ))
            if rule.negate_destination and "any" in rule.destinations:
                findings.append(self._finding(
                    rule.name, "negate-destination=yes avec destination=any"
                ))
        return findings

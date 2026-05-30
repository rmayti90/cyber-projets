from .security_rules import (
    CheckAnySource,
    CheckAnyDestination,
    CheckAnyApplication,
    CheckAnyZone,
    CheckDisabledRules,
    CheckNoDescription,
    CheckNoTags,
    CheckShadowRules,
    CheckDuplicateRules,
    CheckDefaultDenyAll,
    CheckLogEnd,
    CheckLogForwarding,
    CheckDangerousApps,
    CheckAnyService,
    CheckNoNegationMisuse,
)
from .security_profiles import (
    CheckNoSecurityProfile,
    CheckDefaultProfileGroup,
    CheckMissingAntivirusProfile,
    CheckMissingSpywareProfile,
    CheckMissingVulnerabilityProfile,
    CheckMissingURLProfile,
    CheckMissingWildfireProfile,
)
from .zones import (
    CheckInterzoneDefaultDeny,
    CheckIntrazoneDefaultAllow,
    CheckZoneProtection,
)

ALL_CHECKS = [
    # Security rules
    CheckAnySource,
    CheckAnyDestination,
    CheckAnyApplication,
    CheckAnyService,
    CheckAnyZone,
    CheckDisabledRules,
    CheckNoDescription,
    CheckNoTags,
    CheckShadowRules,
    CheckDuplicateRules,
    CheckDefaultDenyAll,
    CheckLogEnd,
    CheckLogForwarding,
    CheckDangerousApps,
    CheckNoNegationMisuse,
    # Security profiles
    CheckNoSecurityProfile,
    CheckDefaultProfileGroup,
    CheckMissingAntivirusProfile,
    CheckMissingSpywareProfile,
    CheckMissingVulnerabilityProfile,
    CheckMissingURLProfile,
    CheckMissingWildfireProfile,
    # Zones
    CheckInterzoneDefaultDeny,
    CheckIntrazoneDefaultAllow,
    CheckZoneProtection,
]

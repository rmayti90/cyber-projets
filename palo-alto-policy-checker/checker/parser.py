"""
Parses PAN-OS XML configuration (full config export ou running config).
Supporte les formats :
  - config complète  (/config)
  - rulebase uniquement (/config/devices/entry/vsys/entry/rulebase)
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import List, Optional

from .models import ParsedConfig, SecurityRule, NatRule, Zone


def _members(element: Optional[ET.Element]) -> List[str]:
    if element is None:
        return []
    return [m.text.strip() for m in element.findall("member") if m.text]


def _text(element: Optional[ET.Element], path: str, default: str = "") -> str:
    if element is None:
        return default
    node = element.find(path)
    if node is not None and node.text:
        return node.text.strip()
    return default


def _bool_flag(element: Optional[ET.Element], path: str, default: bool = False) -> bool:
    val = _text(element, path, "yes" if default else "no").lower()
    return val == "yes"


def _parse_security_rule(entry: ET.Element, vsys: str = "vsys1") -> SecurityRule:
    name = entry.get("name", "unnamed")

    profile_setting = entry.find("profile-setting")
    profile_group = ""
    profile_av = profile_spyware = profile_vuln = profile_url = profile_wf = ""

    if profile_setting is not None:
        group_el = profile_setting.find("group")
        profiles_el = profile_setting.find("profiles")
        if group_el is not None:
            group_members = _members(group_el)
            profile_group = group_members[0] if group_members else ""
        elif profiles_el is not None:
            av_members = _members(profiles_el.find("virus"))
            profile_av = av_members[0] if av_members else ""
            spy_members = _members(profiles_el.find("spyware"))
            profile_spyware = spy_members[0] if spy_members else ""
            vuln_members = _members(profiles_el.find("vulnerability"))
            profile_vuln = vuln_members[0] if vuln_members else ""
            url_members = _members(profiles_el.find("url-filtering"))
            profile_url = url_members[0] if url_members else ""
            wf_members = _members(profiles_el.find("wildfire-analysis"))
            profile_wf = wf_members[0] if wf_members else ""

    return SecurityRule(
        name=name,
        vsys=vsys,
        from_zones=_members(entry.find("from")),
        to_zones=_members(entry.find("to")),
        sources=_members(entry.find("source")),
        destinations=_members(entry.find("destination")),
        applications=_members(entry.find("application")),
        services=_members(entry.find("service")),
        action=_text(entry, "action", "allow"),
        disabled=_bool_flag(entry, "disabled"),
        log_start=_bool_flag(entry, "log-start"),
        log_end=_bool_flag(entry, "log-end", default=True),
        log_forwarding=_text(entry, "log-setting"),
        description=_text(entry, "description"),
        tags=_members(entry.find("tag")),
        profile_group=profile_group,
        profile_av=profile_av,
        profile_spyware=profile_spyware,
        profile_vulnerability=profile_vuln,
        profile_url=profile_url,
        profile_wildfire=profile_wf,
        negate_source=_bool_flag(entry, "negate-source"),
        negate_destination=_bool_flag(entry, "negate-destination"),
        rule_type=_text(entry, "rule-type", "universal"),
    )


def _parse_nat_rule(entry: ET.Element, vsys: str = "vsys1") -> NatRule:
    return NatRule(
        name=entry.get("name", "unnamed"),
        vsys=vsys,
        from_zones=_members(entry.find("from")),
        to_zones=_members(entry.find("to")),
        sources=_members(entry.find("source")),
        destinations=_members(entry.find("destination")),
        services=[_text(entry, "service", "any")],
        disabled=_bool_flag(entry, "disabled"),
        description=_text(entry, "description"),
    )


def _parse_zone(entry: ET.Element) -> Zone:
    name = entry.get("name", "unnamed")
    zone_type = ""
    for zt in ("layer3", "layer2", "virtual-wire", "tap", "tunnel", "external"):
        if entry.find(zt) is not None:
            zone_type = zt
            break
    return Zone(
        name=name,
        zone_type=zone_type,
        log_setting=_text(entry, "log-setting"),
        enable_userid=_bool_flag(entry, "enable-user-identification"),
    )


class ConfigParser:
    def __init__(self, xml_content: str):
        self._xml = xml_content

    def parse(self) -> ParsedConfig:
        try:
            root = ET.fromstring(self._xml)
        except ET.ParseError as exc:
            raise ValueError(f"XML invalide : {exc}") from exc

        # Détermination du point d'entrée selon la racine du document
        if root.tag == "response":
            # Réponse API — le config est dans <result>
            result = root.find("result")
            root = result if result is not None else root

        config = ParsedConfig()
        self._find_vsys_entries(root, config)

        if not config.security_rules and not config.nat_rules:
            # Essai direct sur le nœud courant (rulebase exporté seul)
            self._parse_rulebase(root, config)

        return config

    def _find_vsys_entries(self, root: ET.Element, config: ParsedConfig) -> None:
        # Parcours standard : /config/devices/entry/vsys/entry
        for device in root.iter("devices"):
            for dev_entry in device.findall("entry"):
                config.device_name = dev_entry.get("name", "")
                vsys_node = dev_entry.find("vsys")
                if vsys_node is None:
                    continue
                for vsys_entry in vsys_node.findall("entry"):
                    vsys_name = vsys_entry.get("name", "vsys1")
                    config.vsys = vsys_name
                    rulebase = vsys_entry.find("rulebase")
                    if rulebase is not None:
                        self._parse_rulebase(rulebase, config, vsys_name)
                    zone_node = vsys_entry.find("zone")
                    if zone_node is not None:
                        for ze in zone_node.findall("entry"):
                            config.zones.append(_parse_zone(ze))
            break  # on ne traite que le premier <devices>

    def _parse_rulebase(self, rulebase: ET.Element, config: ParsedConfig,
                        vsys: str = "vsys1") -> None:
        sec = rulebase.find("security")
        if sec is not None:
            rules_node = sec.find("rules")
            if rules_node is not None:
                for entry in rules_node.findall("entry"):
                    config.security_rules.append(
                        _parse_security_rule(entry, vsys)
                    )

        nat = rulebase.find("nat")
        if nat is not None:
            rules_node = nat.find("rules")
            if rules_node is not None:
                for entry in rules_node.findall("entry"):
                    config.nat_rules.append(_parse_nat_rule(entry, vsys))

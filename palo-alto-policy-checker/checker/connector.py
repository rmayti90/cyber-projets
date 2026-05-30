"""
Connexion à un firewall Palo Alto via l'API XML PAN-OS.
"""
from __future__ import annotations

import urllib.request
import urllib.parse
import urllib.error
import ssl
import xml.etree.ElementTree as ET
from typing import Optional


class PAConnectorError(Exception):
    pass


class PAConnector:
    """Client léger pour l'API XML PAN-OS (sans dépendances tierces)."""

    TIMEOUT = 30

    def __init__(
        self,
        host: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        verify_ssl: bool = True,
        port: int = 443,
    ):
        self.base_url = f"https://{host}:{port}/api/"
        self.verify_ssl = verify_ssl
        self._api_key: Optional[str] = api_key

        if not api_key:
            if not username or not password:
                raise PAConnectorError(
                    "Fournir soit --api-key, soit --username et --password."
                )
            self._api_key = self._authenticate(username, password)

    # ------------------------------------------------------------------
    # Authentification
    # ------------------------------------------------------------------

    def _ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _get(self, params: dict) -> ET.Element:
        url = self.base_url + "?" + urllib.parse.urlencode(params)
        try:
            req = urllib.request.urlopen(
                url, context=self._ssl_context(), timeout=self.TIMEOUT
            )
            body = req.read()
        except urllib.error.URLError as exc:
            raise PAConnectorError(f"Erreur réseau : {exc}") from exc

        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise PAConnectorError(f"Réponse XML invalide : {exc}") from exc

        status = root.get("status", "")
        if status != "success":
            msg_node = root.find(".//msg")
            msg = msg_node.text if msg_node is not None and msg_node.text else "Erreur inconnue"
            raise PAConnectorError(f"API error [{status}] : {msg}")

        return root

    def _authenticate(self, username: str, password: str) -> str:
        root = self._get(
            {"type": "keygen", "user": username, "password": password}
        )
        key_node = root.find(".//key")
        if key_node is None or not key_node.text:
            raise PAConnectorError("Authentification échouée : clé API non reçue.")
        return key_node.text.strip()

    # ------------------------------------------------------------------
    # Récupération de la configuration
    # ------------------------------------------------------------------

    def get_config(self, xpath: str = "/config") -> str:
        """Retourne le XML de la config au format string."""
        root = self._get(
            {
                "type": "config",
                "action": "get",
                "xpath": xpath,
                "key": self._api_key,
            }
        )
        result = root.find("result")
        if result is None:
            raise PAConnectorError("Réponse API sans nœud <result>.")
        return ET.tostring(result, encoding="unicode")

    def get_system_info(self) -> dict:
        root = self._get({"type": "op", "cmd": "<show><system><info></info></system></show>",
                          "key": self._api_key})
        info = {}
        for node in root.iter():
            if node.text and node.text.strip():
                info[node.tag] = node.text.strip()
        return info

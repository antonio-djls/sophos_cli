"""Cliente da API XML do Sophos Firewall.

Envia o envelope <Request> por POST para
``https://<host>:<porta>/webconsole/APIController`` no campo de
formulário ``reqxml``, como faz o SDK oficial da Sophos.
"""

from __future__ import annotations

import shlex
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree as ET

import requests
import urllib3

from . import xml_builder as xb
from .config import Settings
from .exceptions import APIError, AuthenticationError, ConnectionFailure


class APIResponse:
    """Resposta do firewall, com acesso ao XML cru e aos <Status>."""

    def __init__(self, text: str):
        self.text = text
        try:
            self.root: Optional[ET.Element] = ET.fromstring(text)
        except ET.ParseError:
            self.root = None

    @property
    def statuses(self) -> List[xb.EntityStatus]:
        if self.root is None:
            return []
        return xb.extract_statuses(self.root)

    @property
    def ok(self) -> bool:
        """True quando nenhuma entidade retornou código de erro (>= 400)."""
        return not any(status.is_error for status in self.statuses)

    def raise_for_status(self) -> "APIResponse":
        for status in self.statuses:
            if status.is_error:
                raise APIError(status.entity, status.code, status.message)
        return self

    def pretty(self) -> str:
        return xb.pretty(self.text)


class SophosFirewallClient:
    """Cliente autenticado da API XML.

    Pode ser criado direto com os parâmetros ou a partir de um
    :class:`~sophosfw.config.Settings` via :meth:`from_settings`.
    """

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 4444,
        verify_ssl: bool = False,
        ca_cert: Optional[str] = None,
        api_version: str = xb.DEFAULT_API_VERSION,
        timeout: int = 30,
        password_encrypted: bool = False,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.ca_cert = ca_cert
        self.api_version = api_version
        self.timeout = timeout
        self.password_encrypted = password_encrypted
        if not verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @classmethod
    def from_settings(cls, settings: Settings) -> "SophosFirewallClient":
        settings.require_connection()
        return cls(
            host=settings.host,
            port=settings.port,
            username=settings.username,
            password=settings.password or "",
            verify_ssl=settings.verify_ssl,
            ca_cert=settings.ca_cert,
            api_version=settings.api_version,
            timeout=settings.timeout,
            password_encrypted=settings.password_encrypted,
        )

    @property
    def url(self) -> str:
        return f"https://{self.host}:{self.port}/webconsole/APIController"

    # ------------------------------------------------------------------
    # Montagem do request
    # ------------------------------------------------------------------

    def build_request_xml(self, block: ET.Element) -> str:
        """Envolve um bloco Get/Set/Remove no envelope com <Login>."""
        request = xb.build_request(
            username=self.username,
            password=self.password,
            block=block,
            api_version=self.api_version,
            password_encrypted=self.password_encrypted,
        )
        return xb.to_string(request)

    def curl_command(self, block: ET.Element) -> str:
        """Comando curl equivalente, para auditoria ou uso manual."""
        return self.curl_command_xml(self.build_request_xml(block))

    def curl_command_xml(self, request_xml: str) -> str:
        """Comando curl equivalente para um envelope <Request> já montado."""
        parts = ["curl"]
        if not self.verify_ssl:
            parts.append("-k")
        elif self.ca_cert:
            parts.extend(["--cacert", shlex.quote(self.ca_cert)])
        parts.extend(
            [
                "-X",
                "POST",
                shlex.quote(self.url),
                "--data-urlencode",
                shlex.quote(f"reqxml={request_xml}"),
            ]
        )
        return " ".join(parts)

    # ------------------------------------------------------------------
    # Envio
    # ------------------------------------------------------------------

    def submit_xml(self, request_xml: str) -> APIResponse:
        """Envia um envelope <Request> completo (já com <Login>)."""
        verify: Any = self.ca_cert if (self.verify_ssl and self.ca_cert) else self.verify_ssl
        try:
            response = requests.post(
                self.url,
                data={"reqxml": request_xml},
                verify=verify,
                timeout=self.timeout,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise ConnectionFailure(f"Falha ao conectar em {self.url}: {exc}") from exc

        api_response = APIResponse(response.text)
        if api_response.root is not None and xb.login_failed(api_response.root):
            raise AuthenticationError(
                f"O firewall {self.host} rejeitou as credenciais do usuário "
                f"{self.username!r} (verifique também se o IP de origem está "
                "liberado em Backup & firmware > API)."
            )
        return api_response

    def send(self, block: ET.Element) -> APIResponse:
        """Envia um bloco Get/Set/Remove, cuidando do envelope e do login."""
        return self.submit_xml(self.build_request_xml(block))

    # ------------------------------------------------------------------
    # Operações genéricas
    # ------------------------------------------------------------------

    def get_tag(self, entity: str) -> APIResponse:
        """Lista todos os registros de uma entidade (ex.: "IPHost")."""
        return self.send(xb.build_get(entity))

    def get_tag_with_filter(
        self, entity: str, key: str, value: str, criteria: str = "="
    ) -> APIResponse:
        """Lista registros filtrando por um campo (criteria: =, != ou like)."""
        return self.send(xb.build_get(entity, key, value, criteria))

    def set_tag(
        self, entity: str, fields: Dict[str, Any], operation: str = "add"
    ) -> APIResponse:
        """Cria (add) ou atualiza (update) uma entidade a partir de um dict."""
        return self.send(xb.build_set(entity, fields, operation))

    def remove_tag(self, entity: str, name: str) -> APIResponse:
        """Remove uma entidade pelo Name."""
        return self.send(xb.build_remove(entity, name))

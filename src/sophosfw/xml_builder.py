"""Montagem e interpretação do XML da API do Sophos Firewall.

Todo request enviado ao firewall é um envelope:

    <Request APIVersion="2200.1">
      <Login>
        <Username>admin</Username>
        <Password>senha</Password>
      </Login>
      <Get|Set|Remove> ... </Get|Set|Remove>
    </Request>
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree as ET

DEFAULT_API_VERSION = "2200.1"

# Critérios aceitos pelo <Filter> da operação Get.
FILTER_CRITERIA = ("=", "!=", "like")


def append_fields(parent: ET.Element, fields: Dict[str, Any]) -> None:
    """Converte um dict (possivelmente aninhado) em subelementos XML.

    Listas geram elementos repetidos com a mesma tag; dicts geram
    subárvores; demais valores viram texto.
    """
    for key, value in fields.items():
        if isinstance(value, list):
            for item in value:
                child = ET.SubElement(parent, key)
                if isinstance(item, dict):
                    append_fields(child, item)
                elif item is not None:
                    child.text = str(item)
        elif isinstance(value, dict):
            child = ET.SubElement(parent, key)
            append_fields(child, value)
        else:
            child = ET.SubElement(parent, key)
            if value is not None:
                child.text = str(value)


def build_get(
    entity: str,
    filter_key: Optional[str] = None,
    filter_value: Optional[str] = None,
    criteria: str = "=",
) -> ET.Element:
    """Monta um bloco <Get> para a entidade, com filtro opcional."""
    if criteria not in FILTER_CRITERIA:
        raise ValueError(f"Critério inválido {criteria!r}; use um de {FILTER_CRITERIA}")
    get = ET.Element("Get")
    ent = ET.SubElement(get, entity)
    if filter_key is not None and filter_value is not None:
        flt = ET.SubElement(ent, "Filter")
        key = ET.SubElement(flt, "key", {"name": filter_key, "criteria": criteria})
        key.text = filter_value
    return get


def build_set(entity: str, fields: Dict[str, Any], operation: str = "add") -> ET.Element:
    """Monta um bloco <Set operation="add|update"> com os campos da entidade."""
    if operation not in ("add", "update"):
        raise ValueError(f"Operação inválida {operation!r}; use 'add' ou 'update'")
    set_el = ET.Element("Set", {"operation": operation})
    ent = ET.SubElement(set_el, entity)
    append_fields(ent, fields)
    return set_el


def build_remove(entity: str, name: str) -> ET.Element:
    """Monta um bloco <Remove> que apaga a entidade pelo Name."""
    remove = ET.Element("Remove")
    ent = ET.SubElement(remove, entity)
    ET.SubElement(ent, "Name").text = name
    return remove


def build_request(
    username: str,
    password: str,
    block: ET.Element,
    api_version: str = DEFAULT_API_VERSION,
    password_encrypted: bool = False,
) -> ET.Element:
    """Envolve o bloco de operação no envelope <Request> com <Login>.

    ``password_encrypted=True`` marca a senha com passwordform="encrypt"
    (senha criptografada obtida do próprio firewall).
    """
    request = ET.Element("Request", {"APIVersion": api_version})
    login = ET.SubElement(request, "Login")
    ET.SubElement(login, "Username").text = username
    pwd = ET.SubElement(login, "Password")
    if password_encrypted:
        pwd.set("passwordform", "encrypt")
    pwd.text = password
    request.append(copy.deepcopy(block))
    return request


def to_string(element: ET.Element) -> str:
    return ET.tostring(element, encoding="unicode")


def pretty(xml_text: str) -> str:
    """Reindenta um XML para leitura; devolve o original se não parsear."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return xml_text
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode")


@dataclass
class EntityStatus:
    """Um <Status> retornado pelo firewall para uma entidade."""

    entity: str
    code: Optional[int]
    message: str

    @property
    def is_error(self) -> bool:
        return self.code is not None and self.code >= 400


def login_failed(root: ET.Element) -> bool:
    """Verifica se a resposta indica falha de autenticação no <Login>."""
    login = root.find("Login")
    if login is None:
        return False
    status = (login.findtext("status") or "").strip()
    return "Authentication Failure" in status


def extract_statuses(root: ET.Element) -> List[EntityStatus]:
    """Coleta os elementos <Status> das entidades da resposta."""
    statuses = []
    for child in root:
        if child.tag == "Login":
            continue
        status = child.find("Status")
        if status is None:
            continue
        code = status.get("code")
        statuses.append(
            EntityStatus(
                entity=child.tag,
                code=int(code) if code and code.isdigit() else None,
                message=(status.text or "").strip(),
            )
        )
    return statuses

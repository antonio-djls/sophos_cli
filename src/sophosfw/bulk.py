"""Carga em massa de objetos a partir de CSV ou YAML.

CSV (colunas reconhecidas — as demais viram erro):
    name,ip,network,mask,start_ip,end_ip,ip_list,ip_family,groups
    Server1,10.0.0.5,,,,,,,
    LAN-Filial,,192.168.10.0,255.255.255.0,,,,,
    Faixa,,,,10.0.0.10,10.0.0.20,,,
    Lista,,,,,,"10.0.0.1;10.0.0.2",,
``ip_list`` e ``groups`` aceitam vários valores separados por ";".

YAML: lista de mapeamentos com as mesmas chaves (ip_list/groups como listas):
    - name: Server1
      ip: 10.0.0.5
    - name: LAN-Filial
      network: 192.168.10.0
      mask: 255.255.255.0
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

from .entities import network
from .exceptions import ConfigurationError

IPHOST_COLUMNS = {
    "name", "ip", "network", "mask", "start_ip", "end_ip",
    "ip_list", "ip_family", "groups",
}


def _row_to_iphost(row: Dict[str, Any], where: str) -> Tuple[str, Dict[str, Any]]:
    """Converte uma linha (CSV ou YAML) em (nome, campos do IPHost)."""
    unknown = set(row) - IPHOST_COLUMNS
    if unknown:
        raise ConfigurationError(
            f"{where}: colunas/chaves desconhecidas: {', '.join(sorted(unknown))} "
            f"(reconhecidas: {', '.join(sorted(IPHOST_COLUMNS))})"
        )
    name = str(row.get("name") or "").strip()
    if not name:
        raise ConfigurationError(f"{where}: campo 'name' é obrigatório")

    def clean(key: str) -> Any:
        value = row.get(key)
        if value is None:
            return None
        value = str(value).strip()
        return value or None

    def as_list(key: str) -> Any:
        value = row.get(key)
        if value is None or value == "":
            return None
        if isinstance(value, list):
            return [str(v).strip() for v in value if str(v).strip()]
        return [part.strip() for part in str(value).split(";") if part.strip()]

    try:
        fields = network.iphost(
            name=name,
            ip=clean("ip"),
            network=clean("network"),
            mask=clean("mask"),
            start_ip=clean("start_ip"),
            end_ip=clean("end_ip"),
            ip_list=as_list("ip_list"),
            ip_family=clean("ip_family") or "IPv4",
            host_groups=as_list("groups"),
        )
    except ValueError as exc:
        raise ConfigurationError(f"{where} ({name}): {exc}")
    return name, fields


def load_iphosts(path: Path) -> List[Tuple[str, Dict[str, Any]]]:
    """Lê um arquivo .csv/.yaml/.yml e devolve [(nome, campos IPHost), ...]."""
    if not path.is_file():
        raise ConfigurationError(f"Arquivo não encontrado: {path}")
    suffix = path.suffix.lower()
    if suffix == ".csv":
        rows = _read_csv(path)
    elif suffix in (".yaml", ".yml"):
        rows = _read_yaml(path)
    else:
        raise ConfigurationError(
            f"Extensão {suffix!r} não suportada: use .csv, .yaml ou .yml"
        )
    if not rows:
        raise ConfigurationError(f"{path}: nenhum registro encontrado")

    items = []
    seen = set()
    for lineno, row in rows:
        name, fields = _row_to_iphost(row, f"{path.name}:{lineno}")
        if name.lower() in seen:
            raise ConfigurationError(f"{path.name}:{lineno}: nome repetido {name!r}")
        seen.add(name.lower())
        items.append((name, fields))
    return items


def _read_csv(path: Path) -> List[Tuple[int, Dict[str, Any]]]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            return []
        header = [h.strip().lower() for h in reader.fieldnames]
        rows = []
        for i, raw in enumerate(reader, start=2):  # linha 1 é o cabeçalho
            row = {header[j]: value for j, value in enumerate(raw.values())}
            if any((v or "").strip() for v in row.values()):
                rows.append((i, row))
        return rows


def _read_yaml(path: Path) -> List[Tuple[int, Dict[str, Any]]]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if isinstance(data, dict) and "hosts" in data:
        data = data["hosts"]
    if not isinstance(data, list):
        raise ConfigurationError(
            f"{path}: esperado uma lista de objetos (ou mapeamento com chave 'hosts')"
        )
    rows = []
    for i, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            raise ConfigurationError(f"{path}: item {i} deve ser um mapeamento")
        rows.append((i, item))
    return rows

"""Inventário de firewalls: catálogo JSON com grupos hierárquicos.

Formato (veja inventory.example.json):

    {
      "defaults": { "port": 4444, "username": "apiadmin",
                    "password": "env:SOPHOS_PASSWORD" },
      "groups": {
        "Regiao Norte": {
          "firewalls": [ { "name": "FW-Manaus", "host": "10.1.0.1" } ],
          "groups": { "Amazonas-Interior": { "firewalls": [...] } }
        }
      }
    }

Qualquer chave de conexão (port, username, password, verify_ssl, ca_cert,
api_version, timeout, password_encrypted) pode aparecer no "defaults", no
grupo (vale para todos os descendentes) ou no próprio firewall — o nível
mais específico vence. ``password: "env:VAR"`` lê de variável de ambiente.

Seleção de alvos (``--target``):
  - "all"            → todos os firewalls
  - nome de grupo    → firewalls do grupo e de todos os subgrupos
  - nome do firewall → aquele firewall
  - host/IP          → aquele firewall
A comparação ignora maiúsculas/minúsculas e acentos não são normalizados.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import Settings, _resolve_password
from .exceptions import ConfigurationError

INVENTORY_PATH_ENV = "SOPHOSFW_INVENTORY"

DEFAULT_INVENTORY_PATHS = (
    Path("inventory.json"),
    Path.home() / ".config" / "sophosfw" / "inventory.json",
)

# chaves de conexão herdáveis (defaults -> grupo -> firewall)
SETTING_KEYS = (
    "port",
    "username",
    "password",
    "password_encrypted",
    "verify_ssl",
    "ca_cert",
    "api_version",
    "timeout",
)


@dataclass
class FirewallEntry:
    """Um firewall do inventário, com as opções já herdadas/mescladas."""

    name: str
    host: str
    group_path: Tuple[str, ...] = ()
    options: Dict[str, Any] = field(default_factory=dict)

    @property
    def group_label(self) -> str:
        return " / ".join(self.group_path) if self.group_path else "-"

    def to_settings(self, overrides: Optional[Dict[str, Any]] = None) -> Settings:
        """Converte em Settings; ``overrides`` (ex.: flags da CLI) vencem."""
        merged: Dict[str, Any] = {"host": self.host, **self.options}
        for key, value in (overrides or {}).items():
            if value is not None and key != "host":
                merged[key] = value
        if "password" in merged:
            merged["password"] = _resolve_password(merged["password"])
        if "port" in merged:
            merged["port"] = int(merged["port"])
        if "timeout" in merged:
            merged["timeout"] = int(merged["timeout"])
        return Settings(**merged)


def find_inventory_file(explicit: Optional[str] = None) -> Optional[Path]:
    """Localiza o inventário: caminho explícito > $SOPHOSFW_INVENTORY > padrões."""
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigurationError(f"Inventário não encontrado: {path}")
        return path
    env_path = os.environ.get(INVENTORY_PATH_ENV)
    if env_path:
        path = Path(env_path).expanduser()
        if not path.is_file():
            raise ConfigurationError(
                f"Inventário apontado por {INVENTORY_PATH_ENV} não existe: {path}"
            )
        return path
    for candidate in DEFAULT_INVENTORY_PATHS:
        if candidate.is_file():
            return candidate
    return None


class Inventory:
    """Catálogo de firewalls carregado do JSON hierárquico."""

    def __init__(self, firewalls: List[FirewallEntry]):
        self.firewalls = firewalls

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Inventory":
        found = find_inventory_file(path)
        if found is None:
            raise ConfigurationError(
                "Nenhum inventário encontrado (crie ./inventory.json ou "
                "~/.config/sophosfw/inventory.json, ou passe --inventory)."
            )
        try:
            data = json.loads(found.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"JSON inválido em {found}: {exc}")
        if not isinstance(data, dict):
            raise ConfigurationError(f"Inventário {found} deve ser um objeto JSON")

        defaults = data.get("defaults", {})
        if not isinstance(defaults, dict):
            raise ConfigurationError('"defaults" do inventário deve ser um objeto')

        firewalls: List[FirewallEntry] = []
        cls._walk_group(data, defaults, (), firewalls, found)
        if not firewalls:
            raise ConfigurationError(f"Inventário {found} não tem nenhum firewall")

        seen: Dict[str, str] = {}
        for fw in firewalls:
            key = fw.name.lower()
            if key in seen:
                raise ConfigurationError(
                    f"Nome de firewall duplicado no inventário: {fw.name!r}"
                )
            seen[key] = fw.host
        return cls(firewalls)

    @classmethod
    def _walk_group(
        cls,
        node: Dict[str, Any],
        inherited: Dict[str, Any],
        path: Tuple[str, ...],
        out: List[FirewallEntry],
        source: Path,
    ) -> None:
        overrides = {k: node[k] for k in SETTING_KEYS if k in node}
        merged = {**inherited, **overrides}

        for fw in node.get("firewalls", []):
            if not isinstance(fw, dict) or "host" not in fw:
                raise ConfigurationError(
                    f'Entrada de firewall inválida em {source} (grupo {"/".join(path) or "raiz"}): '
                    'cada item precisa de pelo menos {"host": ...}'
                )
            fw_overrides = {k: fw[k] for k in SETTING_KEYS if k in fw}
            unknown = set(fw) - set(SETTING_KEYS) - {"name", "host"}
            if unknown:
                raise ConfigurationError(
                    f"Chaves desconhecidas no firewall {fw.get('name', fw['host'])!r}: "
                    + ", ".join(sorted(unknown))
                )
            out.append(
                FirewallEntry(
                    name=str(fw.get("name", fw["host"])),
                    host=str(fw["host"]),
                    group_path=path,
                    options={**merged, **fw_overrides},
                )
            )

        groups = node.get("groups", {})
        if not isinstance(groups, dict):
            raise ConfigurationError(f'"groups" deve ser um objeto (em {source})')
        for group_name, child in groups.items():
            if not isinstance(child, dict):
                raise ConfigurationError(
                    f"Grupo {group_name!r} deve ser um objeto (em {source})"
                )
            cls._walk_group(child, merged, path + (group_name,), out, source)

    # ------------------------------------------------------------------
    # Seleção de alvos
    # ------------------------------------------------------------------

    def resolve(self, targets: List[str]) -> List[FirewallEntry]:
        """Resolve os seletores --target em uma lista de firewalls (sem repetir)."""
        selected: List[FirewallEntry] = []
        seen_names = set()

        def add(fw: FirewallEntry) -> None:
            if fw.name.lower() not in seen_names:
                seen_names.add(fw.name.lower())
                selected.append(fw)

        for target in targets:
            wanted = target.strip().lower()
            if wanted == "all":
                for fw in self.firewalls:
                    add(fw)
                continue
            matches = [
                fw
                for fw in self.firewalls
                if wanted in (g.lower() for g in fw.group_path)
                or wanted == fw.name.lower()
                or wanted == fw.host.lower()
            ]
            if not matches:
                known_groups = sorted(
                    {g for fw in self.firewalls for g in fw.group_path}
                )
                raise ConfigurationError(
                    f"Alvo {target!r} não corresponde a nenhum grupo, nome ou host "
                    f"do inventário. Grupos: {', '.join(known_groups) or '(nenhum)'}"
                )
            for fw in matches:
                add(fw)
        return selected

"""Resolução de configuração e credenciais.

Ordem de precedência (maior vence):
  1. Argumentos explícitos (CLI ou chamada direta)
  2. Variáveis de ambiente (SOPHOSFW_*)
  3. Arquivo de configuração YAML (perfis)
  4. Padrões (porta 4444, verify_ssl desligado etc.)

A senha nunca é obrigatória aqui: a CLI pergunta via getpass se faltar.
No YAML, ``password: env:MINHA_VAR`` lê a senha de uma variável de ambiente.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from .exceptions import ConfigurationError
from .xml_builder import DEFAULT_API_VERSION

ENV_PREFIX = "SOPHOSFW"

# campo do Settings -> variável de ambiente
ENV_VARS = {
    "host": f"{ENV_PREFIX}_HOST",
    "port": f"{ENV_PREFIX}_PORT",
    "username": f"{ENV_PREFIX}_USERNAME",
    "password": f"{ENV_PREFIX}_PASSWORD",
    "verify_ssl": f"{ENV_PREFIX}_VERIFY_SSL",
    "ca_cert": f"{ENV_PREFIX}_CA_CERT",
    "api_version": f"{ENV_PREFIX}_API_VERSION",
    "timeout": f"{ENV_PREFIX}_TIMEOUT",
}

CONFIG_PATH_ENV = f"{ENV_PREFIX}_CONFIG"
PROFILE_ENV = f"{ENV_PREFIX}_PROFILE"

DEFAULT_CONFIG_PATHS = (
    Path("sophosfw.yaml"),
    Path.home() / ".config" / "sophosfw" / "config.yaml",
)


@dataclass
class Settings:
    host: Optional[str] = None
    port: int = 4444
    username: Optional[str] = None
    password: Optional[str] = None
    password_encrypted: bool = False
    verify_ssl: bool = False
    ca_cert: Optional[str] = None
    api_version: str = DEFAULT_API_VERSION
    timeout: int = 30

    def require_connection(self) -> None:
        """Garante que host e usuário estão definidos antes de conectar."""
        missing = [name for name in ("host", "username") if not getattr(self, name)]
        if missing:
            raise ConfigurationError(
                "Configuração incompleta: defina "
                + ", ".join(missing)
                + " (via argumento, variável SOPHOSFW_* ou arquivo de config)."
            )


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on", "sim")


def find_config_file(explicit: Optional[str] = None) -> Optional[Path]:
    """Localiza o arquivo YAML: caminho explícito > $SOPHOSFW_CONFIG > padrões."""
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ConfigurationError(f"Arquivo de configuração não encontrado: {path}")
        return path
    env_path = os.environ.get(CONFIG_PATH_ENV)
    if env_path:
        path = Path(env_path).expanduser()
        if not path.is_file():
            raise ConfigurationError(
                f"Arquivo apontado por {CONFIG_PATH_ENV} não existe: {path}"
            )
        return path
    for candidate in DEFAULT_CONFIG_PATHS:
        if candidate.is_file():
            return candidate
    return None


def load_profile(path: Path, profile: str) -> Dict[str, Any]:
    """Lê um perfil (chave de topo) do arquivo YAML."""
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ConfigurationError(f"Formato inválido em {path}: esperado mapeamento YAML")
    if profile not in data:
        available = ", ".join(sorted(data)) or "(nenhum)"
        raise ConfigurationError(
            f"Perfil {profile!r} não existe em {path}. Perfis disponíveis: {available}"
        )
    section = data[profile]
    if not isinstance(section, dict):
        raise ConfigurationError(f"Perfil {profile!r} em {path} deve ser um mapeamento")
    return section


def _resolve_password(value: Any) -> Optional[str]:
    """Suporta indireção ``env:NOME_DA_VARIAVEL`` para não gravar senha em disco."""
    if value is None:
        return None
    text = str(value)
    if text.startswith("env:"):
        var = text[4:]
        return os.environ.get(var)
    return text


def load_settings(
    config_path: Optional[str] = None,
    profile: Optional[str] = None,
    **overrides: Any,
) -> Settings:
    """Monta o Settings final aplicando a ordem de precedência documentada."""
    merged: Dict[str, Any] = {}

    path = find_config_file(config_path)
    if path is not None:
        chosen = profile or os.environ.get(PROFILE_ENV) or "default"
        merged.update(load_profile(path, chosen))
    elif profile:
        raise ConfigurationError(
            f"Perfil {profile!r} pedido, mas nenhum arquivo de configuração foi encontrado."
        )

    for field, var in ENV_VARS.items():
        if var in os.environ:
            merged[field] = os.environ[var]

    for field, value in overrides.items():
        if value is not None:
            merged[field] = value

    known = {f for f in Settings.__dataclass_fields__}
    unknown = set(merged) - known
    if unknown:
        raise ConfigurationError(
            "Opções desconhecidas na configuração: " + ", ".join(sorted(unknown))
        )

    if "password" in merged:
        merged["password"] = _resolve_password(merged["password"])
    if "port" in merged:
        merged["port"] = int(merged["port"])
    if "timeout" in merged:
        merged["timeout"] = int(merged["timeout"])
    for flag in ("verify_ssl", "password_encrypted"):
        if flag in merged:
            merged[flag] = _to_bool(merged[flag])

    return Settings(**merged)

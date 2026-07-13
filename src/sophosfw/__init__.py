"""sophosfw — biblioteca e CLI para a API XML do Sophos Firewall (SFOS 21/22)."""

from .client import APIResponse, SophosFirewallClient
from .config import Settings, load_settings
from .exceptions import (
    APIError,
    AuthenticationError,
    ConfigurationError,
    ConnectionFailure,
    SophosFirewallError,
)

__version__ = "0.1.0"

__all__ = [
    "APIResponse",
    "SophosFirewallClient",
    "Settings",
    "load_settings",
    "APIError",
    "AuthenticationError",
    "ConfigurationError",
    "ConnectionFailure",
    "SophosFirewallError",
]

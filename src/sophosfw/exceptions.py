"""Exceções da biblioteca sophosfw."""


class SophosFirewallError(Exception):
    """Erro base de qualquer falha da biblioteca."""


class ConfigurationError(SophosFirewallError):
    """Configuração ausente ou inválida (host, credenciais etc.)."""


class ConnectionFailure(SophosFirewallError):
    """Falha de rede/TLS ao alcançar o firewall."""


class AuthenticationError(SophosFirewallError):
    """O firewall rejeitou as credenciais do bloco <Login>."""


class APIError(SophosFirewallError):
    """O firewall retornou um <Status> de erro para alguma entidade.

    Attributes:
        entity: tag da entidade que falhou (ex.: "IPHost").
        code: código de status retornado pelo firewall (ex.: 502).
        message: texto do elemento <Status>.
    """

    def __init__(self, entity: str, code: int, message: str):
        self.entity = entity
        self.code = code
        self.message = message
        super().__init__(f"{entity}: [{code}] {message}")

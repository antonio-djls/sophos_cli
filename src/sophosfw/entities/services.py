"""Payloads de serviços (Services) e grupos de serviços (ServiceGroup)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

SERVICE_ENTITY = "Services"
SERVICEGROUP_ENTITY = "ServiceGroup"

# (protocolo, porta_destino, porta_origem) — porta_origem padrão "1:65535"
PortDetail = Tuple[str, str, Optional[str]]


def service(
    name: str,
    details: List[PortDetail],
    service_type: str = "TCPorUDP",
) -> Dict[str, Any]:
    """Monta um serviço TCP/UDP.

    ``details`` é uma lista de tuplas (protocolo, porta_destino,
    porta_origem opcional). Ex.: [("TCP", "443", None), ("UDP", "53", None)].
    Faixas usam ':' — ex.: "8080:8090".
    """
    if not details:
        raise ValueError("Informe ao menos um detalhe (protocolo, porta)")
    service_details = []
    for protocol, dst_port, src_port in details:
        proto = protocol.upper()
        if proto not in ("TCP", "UDP"):
            raise ValueError(f"Protocolo inválido {protocol!r}; use TCP ou UDP")
        service_details.append(
            {
                "SourcePort": src_port or "1:65535",
                "DestinationPort": dst_port,
                "Protocol": proto,
            }
        )
    return {
        "Name": name,
        "Type": service_type,
        "ServiceDetails": {"ServiceDetail": service_details},
    }


def service_group(
    name: str,
    services: List[str],
    description: Optional[str] = None,
) -> Dict[str, Any]:
    """Monta um ServiceGroup com os serviços membros (pelos nomes).

    Atenção: no Set com operation="update" a lista enviada SUBSTITUI a
    lista atual de membros — inclua todos os que devem permanecer.
    """
    fields: Dict[str, Any] = {
        "Name": name,
        "ServiceList": {"Service": list(services)},
    }
    if description:
        fields["Description"] = description
    return fields

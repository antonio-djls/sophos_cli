"""Payloads de roteamento: rotas SD-WAN (SDWANPolicyRoute).

Estrutura conforme a documentação da API do SFOS 22.0
(CONFIGURE > Routing > "Add SD-WAN route / Update SD-WAN route").
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

SDWAN_ROUTE_ENTITY = "SDWANPolicyRoute"

IP_FAMILIES = ("IPv4", "IPv6")


def sdwan_route(
    name: str,
    gateway: Optional[str] = None,
    backup_gateway: Optional[str] = None,
    profile: Optional[str] = None,
    source_networks: Optional[List[str]] = None,
    destination_networks: Optional[List[str]] = None,
    services: Optional[List[str]] = None,
    users: Optional[List[str]] = None,
    application_objects: Optional[List[str]] = None,
    description: Optional[str] = None,
    ip_family: str = "IPv4",
    interface: Optional[str] = None,
    dscp_marking: Optional[str] = None,
    healthcheck: Optional[bool] = None,
) -> Dict[str, Any]:
    """Monta uma rota SD-WAN. Escolha UMA forma de seleção de link:

    - ``gateway`` (e opcionalmente ``backup_gateway``): gateways diretos
      (LinkSelection SelectGateways). Use "WANLinkLoadBalance" para
      balancear entre os gateways ativos.
    - ``profile``: nome de um perfil SD-WAN já existente
      (LinkSelection SelectSDWANProfile).

    ``source_networks``/``destination_networks`` recebem NOMES de objetos
    IP Host, ``services`` nomes de serviços e ``users`` usuários/grupos —
    a API referencia objetos existentes no firewall.
    """
    if ip_family not in IP_FAMILIES:
        raise ValueError(f"ip_family inválido {ip_family!r}; use um de {IP_FAMILIES}")
    if gateway and profile:
        raise ValueError("Use gateway OU profile, não os dois")
    if not gateway and not profile:
        raise ValueError("Informe gateway (SelectGateways) ou profile (SelectSDWANProfile)")
    if backup_gateway and not gateway:
        raise ValueError("backup_gateway só faz sentido junto com gateway")

    fields: Dict[str, Any] = {"Name": name}
    if description:
        fields["Description"] = description
    fields["IPFamily"] = ip_family
    if source_networks:
        fields["SourceNetworks"] = {"Network": list(source_networks)}
    if services:
        fields["Services"] = {"Service": list(services)}
    if destination_networks:
        fields["DestinationNetworks"] = {"Network": list(destination_networks)}
    if application_objects:
        fields["ApplicationObjects"] = {"ApplicationObject": list(application_objects)}
    if users:
        fields["Users"] = {"User": list(users)}
    if profile:
        fields["LinkSelection"] = "SelectSDWANProfile"
        fields["SDWANProfileName"] = profile
    else:
        fields["LinkSelection"] = "SelectGateways"
        fields["Gateway"] = gateway
        if backup_gateway:
            fields["BackupGateway"] = backup_gateway
    if healthcheck is not None:
        fields["Healthcheck"] = "ON" if healthcheck else "OFF"
    if interface:
        fields["Interface"] = interface
    if dscp_marking:
        fields["DSCPMarking"] = dscp_marking
    return fields

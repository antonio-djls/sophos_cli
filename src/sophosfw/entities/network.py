"""Payloads de objetos de rede: IPHost, FQDNHost, MACHost e IPHostGroup.

Cada função devolve o dict de campos pronto para
``client.set_tag(entity, fields)``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

IPHOST_ENTITY = "IPHost"
FQDNHOST_ENTITY = "FQDNHost"
MACHOST_ENTITY = "MACHost"
IPHOSTGROUP_ENTITY = "IPHostGroup"


def iphost(
    name: str,
    ip: Optional[str] = None,
    network: Optional[str] = None,
    mask: Optional[str] = None,
    start_ip: Optional[str] = None,
    end_ip: Optional[str] = None,
    ip_list: Optional[List[str]] = None,
    ip_family: str = "IPv4",
    host_groups: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Monta um IPHost. Escolha UMA forma:

    - ``ip``: host único (HostType IP)
    - ``network`` + ``mask``: rede (HostType Network)
    - ``start_ip`` + ``end_ip``: faixa (HostType IPRange)
    - ``ip_list``: lista de IPs (HostType IPList)
    """
    fields: Dict[str, Any] = {"Name": name, "IPFamily": ip_family}

    if ip:
        fields["HostType"] = "IP"
        fields["IPAddress"] = ip
    elif network and mask:
        fields["HostType"] = "Network"
        fields["IPAddress"] = network
        fields["Subnet"] = mask
    elif start_ip and end_ip:
        fields["HostType"] = "IPRange"
        fields["StartIPAddress"] = start_ip
        fields["EndIPAddress"] = end_ip
    elif ip_list:
        fields["HostType"] = "IPList"
        fields["ListOfIPAddresses"] = ",".join(ip_list)
    else:
        raise ValueError(
            "Informe ip, network+mask, start_ip+end_ip ou ip_list para o IPHost"
        )

    if host_groups:
        fields["HostGroupList"] = {"HostGroup": list(host_groups)}
    return fields


def fqdn_host(name: str, fqdn: str) -> Dict[str, Any]:
    """Monta um FQDNHost (curingas como *.example.com são aceitos)."""
    return {"Name": name, "FQDN": fqdn}


def mac_host(
    name: str,
    mac: Optional[str] = None,
    mac_list: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Monta um MACHost com um MAC único ou uma lista de MACs."""
    if mac and mac_list:
        raise ValueError("Use mac OU mac_list, não os dois")
    if mac:
        return {"Name": name, "Type": "MACAddress", "MACAddress": mac}
    if mac_list:
        return {
            "Name": name,
            "Type": "MACLIST",
            "MACLIST": {"MACAddress": list(mac_list)},
        }
    raise ValueError("Informe mac ou mac_list para o MACHost")


def iphost_group(
    name: str,
    hosts: List[str],
    description: Optional[str] = None,
    ip_family: str = "IPv4",
) -> Dict[str, Any]:
    """Monta um IPHostGroup com os IPHosts membros (pelos nomes).

    Atenção: no Set com operation="update" a lista enviada SUBSTITUI a
    lista atual de membros — inclua todos os que devem permanecer.
    """
    fields: Dict[str, Any] = {
        "Name": name,
        "IPFamily": ip_family,
        "HostList": {"Host": list(hosts)},
    }
    if description:
        fields["Description"] = description
    return fields

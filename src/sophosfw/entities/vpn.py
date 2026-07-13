"""Payloads de VPN IPsec: perfis (VPNProfile) e conexões (VPNIPSecConnection).

Estruturas conforme a documentação da API do SFOS 22.0
(CONFIGURE > VPN > "Add VPN Policy" e "Add IPSEC Connection").
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

VPNPROFILE_ENTITY = "VPNProfile"
IPSEC_CONNECTION_ENTITY = "VPNIPSecConnection"

ENCRYPTION_ALGORITHMS = (
    "DES", "3DES", "AES128", "AES192", "AES256",
    "TwoFish", "BlowFish", "Serpent",
    "AES128GCM16", "AES192GCM16", "AES256GCM16",
)
AUTH_ALGORITHMS = ("MD5", "SHA1", "SHA2_256", "SHA2_384", "SHA2_512")
DH_GROUPS = (
    "1(DH768)", "2(DH1024)", "5(DH1536)", "14(DH2048)", "15(DH3072)",
    "16(DH4096)", "17(DH6144)", "18(DH8192)", "19(ecp256)", "20(ecp384)",
    "21(ecp521)", "25(ecp192)", "26(ecp224)", "27(ecp224bp)", "28(ecp256bp)",
    "29(ecp384bp)", "30(ecp512bp)", "31(curve25519)",
)
CONNECTION_TYPES = ("RemoteAccess", "SiteToSite", "HostToHost", "TunnelInterface")
ID_TYPES = ("DNS", "IP Address", "Email", "DER ASN1 DN (X.509)")

# ações aceitas dentro de <VPNIPSecConnection> além de <Configuration>
IPSEC_ACTIONS = {
    "activate": "Active",
    "deactivate": "DeActive",
    "connect": "Connection",
    "disconnect": "DisConnection",
}


def _algorithm_pairs(
    encryptions: List[str], auths: List[str], where: str
) -> Dict[str, Any]:
    """Monta EncryptionAlgorithm1..3/AuthenticationAlgorithm1..3 pareados."""
    if not encryptions or not auths:
        raise ValueError(f"Informe ao menos um algoritmo de criptografia e um de autenticação ({where})")
    if len(encryptions) > 3 or len(auths) > 3:
        raise ValueError(f"A API aceita no máximo 3 combinações de algoritmos ({where})")
    if len(encryptions) != len(auths):
        raise ValueError(
            f"Quantidade de algoritmos de criptografia ({len(encryptions)}) e "
            f"autenticação ({len(auths)}) deve ser igual ({where})"
        )
    fields: Dict[str, Any] = {}
    for i, (enc, auth) in enumerate(zip(encryptions, auths), start=1):
        if enc not in ENCRYPTION_ALGORITHMS:
            raise ValueError(f"Criptografia inválida {enc!r}; use uma de {ENCRYPTION_ALGORITHMS}")
        if auth not in AUTH_ALGORITHMS:
            raise ValueError(f"Autenticação inválida {auth!r}; use uma de {AUTH_ALGORITHMS}")
        fields[f"EncryptionAlgorithm{i}"] = enc
        fields[f"AuthenticationAlgorithm{i}"] = auth
    return fields


def vpn_profile(
    name: str,
    p1_encryption: List[str],
    p1_auth: List[str],
    dh_groups: List[str],
    p2_encryption: List[str],
    p2_auth: List[str],
    description: Optional[str] = None,
    auth_mode: str = "MainMode",
    p1_keylife: int = 3600,
    p2_keylife: int = 3600,
    pfs_group: str = "SameAsPhase1",
    rekey: bool = True,
    dpd: bool = True,
    dpd_action: str = "ReInitiate",
) -> Dict[str, Any]:
    """Monta um perfil IPsec (VPNProfile) com chaveamento automático (IKE)."""
    if auth_mode not in ("MainMode", "AggressiveMode"):
        raise ValueError("auth_mode deve ser MainMode ou AggressiveMode")
    for group in dh_groups:
        if group not in DH_GROUPS:
            raise ValueError(f"Grupo DH inválido {group!r}; use um de {DH_GROUPS}")
    if dpd_action not in ("Disconnect", "Hold", "ReInitiate"):
        raise ValueError("dpd_action deve ser Disconnect, Hold ou ReInitiate")

    phase1: Dict[str, Any] = {}
    phase1.update(_algorithm_pairs(p1_encryption, p1_auth, "fase 1"))
    phase1["SupportedDHGroups"] = {"DHGroup": list(dh_groups)}
    phase1["KeyLife"] = p1_keylife
    phase1["ReKeyMargin"] = 120
    phase1["RandomizeRe-KeyingMarginBy"] = 0
    phase1["DeadPeerDetection"] = "Enable" if dpd else "Disable"
    if dpd:
        phase1["CheckPeerAfterEvery"] = 30
        phase1["WaitForResponseUpto"] = 120
        phase1["ActionWhenPeerUnreachable"] = dpd_action

    phase2: Dict[str, Any] = {}
    phase2.update(_algorithm_pairs(p2_encryption, p2_auth, "fase 2"))
    phase2["PFSGroup"] = pfs_group
    phase2["KeyLife"] = p2_keylife

    fields: Dict[str, Any] = {"Name": name}
    if description:
        fields["Description"] = description
    fields["KeyingMethod"] = "Automatic"
    fields["AllowReKeying"] = "Enable" if rekey else "Disable"
    fields["KeyNegotiationTries"] = 3
    fields["AuthenticationMode"] = auth_mode
    fields["PassDataInCompressedFormat"] = "Enable"
    fields["Phase1"] = phase1
    fields["Phase2"] = phase2
    return fields


def ipsec_connection(
    name: str,
    remote_host: str,
    preshared_key: str,
    local_wan_port: str,
    policy: str = "DefaultBranchOffice",
    connection_type: str = "SiteToSite",
    local_subnets: Optional[List[str]] = None,
    remote_networks: Optional[List[str]] = None,
    description: Optional[str] = None,
    local_id_type: Optional[str] = None,
    local_id: Optional[str] = None,
    remote_id_type: Optional[str] = None,
    remote_id: Optional[str] = None,
    nat_traversal: bool = False,
    action_on_restart: str = "RespondOnly",
    activate_on_save: bool = True,
    ip_family: str = "IPv4",
) -> Dict[str, Any]:
    """Monta uma conexão IPsec autenticada por chave pré-compartilhada.

    ``local_subnets`` e ``remote_networks`` recebem NOMES de objetos IP Host
    (tipo Network) já existentes no firewall — a API referencia objetos, não
    CIDRs soltos.
    """
    if connection_type not in CONNECTION_TYPES:
        raise ValueError(f"connection_type inválido; use um de {CONNECTION_TYPES}")
    if action_on_restart not in ("Disable", "RespondOnly", "Initiate"):
        raise ValueError("action_on_restart deve ser Disable, RespondOnly ou Initiate")
    for id_type in (local_id_type, remote_id_type):
        if id_type is not None and id_type not in ID_TYPES:
            raise ValueError(f"Tipo de ID inválido {id_type!r}; use um de {ID_TYPES}")
    if connection_type == "SiteToSite" and not (local_subnets and remote_networks):
        raise ValueError(
            "SiteToSite exige local_subnets e remote_networks (nomes de objetos de rede)"
        )

    config: Dict[str, Any] = {"Name": name}
    if description:
        config["Description"] = description
    config["ConnectionType"] = connection_type
    config["Policy"] = policy
    config["ActionOnVPNRestart"] = action_on_restart
    config["AuthenticationType"] = "PresharedKey"
    config["PresharedKey"] = preshared_key
    config["SubnetFamily"] = ip_family
    config["EndpointFamily"] = ip_family
    config["AliasLocalWANPort"] = local_wan_port
    config["RemoteHost"] = remote_host
    if local_subnets:
        config["LocalSubnet"] = list(local_subnets)
    if local_id_type:
        config["LocalIDType"] = local_id_type
        config["LocalID"] = local_id or ""
    config["AllowNATTraversal"] = "Enable" if nat_traversal else "Disable"
    if remote_networks:
        config["RemoteNetwork"] = {"Network": list(remote_networks)}
    if remote_id_type:
        config["RemoteIDType"] = remote_id_type
        config["RemoteID"] = remote_id or ""
    config["UserAuthenticationMode"] = "Disable"
    config["Status"] = "Active" if activate_on_save else "Deactive"
    return {"Configuration": config}


def ipsec_action(action: str, name: str) -> Dict[str, Any]:
    """Monta uma ação de túnel: activate, deactivate, connect ou disconnect."""
    if action not in IPSEC_ACTIONS:
        raise ValueError(f"Ação inválida {action!r}; use uma de {tuple(IPSEC_ACTIONS)}")
    return {IPSEC_ACTIONS[action]: {"Name": name}}

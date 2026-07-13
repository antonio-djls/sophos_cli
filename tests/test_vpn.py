import pytest

from sophosfw import xml_builder as xb
from sophosfw.entities import vpn


def test_vpn_profile_structure():
    fields = vpn.vpn_profile(
        name="Filial-Policy",
        p1_encryption=["AES256"],
        p1_auth=["SHA2_256"],
        dh_groups=["14(DH2048)", "16(DH4096)"],
        p2_encryption=["AES256"],
        p2_auth=["SHA2_256"],
    )
    assert fields["KeyingMethod"] == "Automatic"
    phase1 = fields["Phase1"]
    assert phase1["EncryptionAlgorithm1"] == "AES256"
    assert phase1["AuthenticationAlgorithm1"] == "SHA2_256"
    assert phase1["SupportedDHGroups"] == {"DHGroup": ["14(DH2048)", "16(DH4096)"]}
    assert phase1["DeadPeerDetection"] == "Enable"
    assert phase1["ActionWhenPeerUnreachable"] == "ReInitiate"
    phase2 = fields["Phase2"]
    assert phase2["PFSGroup"] == "SameAsPhase1"
    assert phase2["KeyLife"] == 3600

    # o XML final tem os wrappers Phase1/Phase2 conforme a doc
    block = xb.build_set(vpn.VPNPROFILE_ENTITY, fields)
    assert block.find("VPNProfile/Phase1/EncryptionAlgorithm1") is not None
    assert block.find("VPNProfile/Phase2/PFSGroup") is not None


def test_vpn_profile_multiple_pairs_and_no_dpd():
    fields = vpn.vpn_profile(
        name="P",
        p1_encryption=["AES256", "AES128"],
        p1_auth=["SHA2_256", "SHA1"],
        dh_groups=["14(DH2048)"],
        p2_encryption=["AES128"],
        p2_auth=["SHA1"],
        dpd=False,
    )
    assert fields["Phase1"]["EncryptionAlgorithm2"] == "AES128"
    assert fields["Phase1"]["DeadPeerDetection"] == "Disable"
    assert "CheckPeerAfterEvery" not in fields["Phase1"]


def test_vpn_profile_validation():
    base = dict(
        name="P",
        p1_encryption=["AES256"],
        p1_auth=["SHA2_256"],
        dh_groups=["14(DH2048)"],
        p2_encryption=["AES256"],
        p2_auth=["SHA2_256"],
    )
    with pytest.raises(ValueError):
        vpn.vpn_profile(**{**base, "p1_encryption": ["ROT13"]})
    with pytest.raises(ValueError):
        vpn.vpn_profile(**{**base, "dh_groups": ["99(DH?)"]})
    with pytest.raises(ValueError):
        vpn.vpn_profile(**{**base, "p1_encryption": ["AES256", "AES128"]})  # pares desiguais
    with pytest.raises(ValueError):
        vpn.vpn_profile(**{**base, "auth_mode": "TurboMode"})


def test_ipsec_connection_site_to_site():
    fields = vpn.ipsec_connection(
        name="Matriz-Filial01",
        remote_host="200.1.2.3",
        preshared_key="chave-super-secreta",
        local_wan_port="PortB",
        local_subnets=["LAN_Matriz"],
        remote_networks=["Rede_Filial01"],
    )
    config = fields["Configuration"]
    assert config["ConnectionType"] == "SiteToSite"
    assert config["AuthenticationType"] == "PresharedKey"
    assert config["LocalSubnet"] == ["LAN_Matriz"]
    assert config["RemoteNetwork"] == {"Network": ["Rede_Filial01"]}
    assert config["Status"] == "Active"

    block = xb.build_set(vpn.IPSEC_CONNECTION_ENTITY, fields)
    assert block.find("VPNIPSecConnection/Configuration/Name").text == "Matriz-Filial01"
    assert block.find("VPNIPSecConnection/Configuration/RemoteNetwork/Network").text == "Rede_Filial01"


def test_ipsec_connection_validation():
    with pytest.raises(ValueError, match="SiteToSite"):
        vpn.ipsec_connection(
            name="X", remote_host="1.2.3.4", preshared_key="k" * 8, local_wan_port="PortB"
        )
    with pytest.raises(ValueError, match="connection_type"):
        vpn.ipsec_connection(
            name="X",
            remote_host="1.2.3.4",
            preshared_key="k" * 8,
            local_wan_port="PortB",
            connection_type="Mesh",
        )


def test_ipsec_action():
    assert vpn.ipsec_action("activate", "T1") == {"Active": {"Name": "T1"}}
    assert vpn.ipsec_action("disconnect", "T1") == {"DisConnection": {"Name": "T1"}}
    with pytest.raises(ValueError):
        vpn.ipsec_action("explode", "T1")

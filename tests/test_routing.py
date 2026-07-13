import pytest

from sophosfw import xml_builder as xb
from sophosfw.entities import routing


def test_sdwan_route_by_gateway():
    fields = routing.sdwan_route(
        name="Filial-Internet",
        gateway="GW-Fibra",
        backup_gateway="GW-4G",
        source_networks=["LAN_Filial"],
        destination_networks=["Any_IPv4"],
        services=["HTTPS"],
        description="desc",
    )
    assert fields["LinkSelection"] == "SelectGateways"
    assert fields["Gateway"] == "GW-Fibra"
    assert fields["BackupGateway"] == "GW-4G"
    assert fields["IPFamily"] == "IPv4"
    assert fields["SourceNetworks"] == {"Network": ["LAN_Filial"]}
    assert fields["DestinationNetworks"] == {"Network": ["Any_IPv4"]}
    assert fields["Services"] == {"Service": ["HTTPS"]}
    assert "SDWANProfileName" not in fields

    # o XML final tem os wrappers de lista conforme a doc
    block = xb.build_set(routing.SDWAN_ROUTE_ENTITY, fields)
    assert block.find("SDWANPolicyRoute/SourceNetworks/Network").text == "LAN_Filial"
    assert block.find("SDWANPolicyRoute/Gateway").text == "GW-Fibra"


def test_sdwan_route_by_profile():
    fields = routing.sdwan_route(name="VoIP", profile="Perfil-VoIP", healthcheck=True)
    assert fields["LinkSelection"] == "SelectSDWANProfile"
    assert fields["SDWANProfileName"] == "Perfil-VoIP"
    assert fields["Healthcheck"] == "ON"
    assert "Gateway" not in fields


def test_sdwan_route_load_balance_and_extras():
    fields = routing.sdwan_route(
        name="LB",
        gateway="WANLinkLoadBalance",
        users=["grupo-ti"],
        application_objects=["Zoom"],
        interface="PortA",
        dscp_marking="46",
        healthcheck=False,
    )
    assert fields["Gateway"] == "WANLinkLoadBalance"
    assert fields["Users"] == {"User": ["grupo-ti"]}
    assert fields["ApplicationObjects"] == {"ApplicationObject": ["Zoom"]}
    assert fields["Interface"] == "PortA"
    assert fields["DSCPMarking"] == "46"
    assert fields["Healthcheck"] == "OFF"


def test_sdwan_route_validation():
    with pytest.raises(ValueError, match="gateway OU profile"):
        routing.sdwan_route(name="X", gateway="GW", profile="P")
    with pytest.raises(ValueError, match="SelectGateways"):
        routing.sdwan_route(name="X")
    with pytest.raises(ValueError, match="backup_gateway"):
        routing.sdwan_route(name="X", profile="P", backup_gateway="GW")
    with pytest.raises(ValueError, match="ip_family"):
        routing.sdwan_route(name="X", gateway="GW", ip_family="IPvX")

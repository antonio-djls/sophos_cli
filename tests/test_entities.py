import pytest

from sophosfw.entities import network, services


def test_iphost_single_ip():
    fields = network.iphost("Server1", ip="10.0.0.5")
    assert fields == {
        "Name": "Server1",
        "IPFamily": "IPv4",
        "HostType": "IP",
        "IPAddress": "10.0.0.5",
    }


def test_iphost_network():
    fields = network.iphost("LAN", network="192.168.1.0", mask="255.255.255.0")
    assert fields["HostType"] == "Network"
    assert fields["IPAddress"] == "192.168.1.0"
    assert fields["Subnet"] == "255.255.255.0"


def test_iphost_range():
    fields = network.iphost("DHCP", start_ip="10.0.0.10", end_ip="10.0.0.20")
    assert fields["HostType"] == "IPRange"
    assert fields["StartIPAddress"] == "10.0.0.10"
    assert fields["EndIPAddress"] == "10.0.0.20"


def test_iphost_list_and_groups():
    fields = network.iphost(
        "Lista", ip_list=["10.0.0.1", "10.0.0.2"], host_groups=["Grp1"]
    )
    assert fields["HostType"] == "IPList"
    assert fields["ListOfIPAddresses"] == "10.0.0.1,10.0.0.2"
    assert fields["HostGroupList"] == {"HostGroup": ["Grp1"]}


def test_iphost_requires_one_form():
    with pytest.raises(ValueError):
        network.iphost("Vazio")


def test_fqdn_host():
    assert network.fqdn_host("Site", "*.example.com") == {
        "Name": "Site",
        "FQDN": "*.example.com",
    }


def test_mac_host_single_and_list():
    single = network.mac_host("PC1", mac="00:16:76:49:33:CE")
    assert single["Type"] == "MACAddress"
    multi = network.mac_host("PCs", mac_list=["00:16:76:49:33:CE", "00:16:76:49:33:CF"])
    assert multi["Type"] == "MACLIST"
    assert multi["MACLIST"]["MACAddress"] == ["00:16:76:49:33:CE", "00:16:76:49:33:CF"]
    with pytest.raises(ValueError):
        network.mac_host("X")
    with pytest.raises(ValueError):
        network.mac_host("X", mac="a", mac_list=["b"])


def test_iphost_group():
    fields = network.iphost_group("Grp1", ["A", "B"], description="desc")
    assert fields["HostList"] == {"Host": ["A", "B"]}
    assert fields["Description"] == "desc"


def test_service_defaults_source_port():
    fields = services.service("HTTPS", [("tcp", "443", None)])
    detail = fields["ServiceDetails"]["ServiceDetail"][0]
    assert detail == {
        "SourcePort": "1:65535",
        "DestinationPort": "443",
        "Protocol": "TCP",
    }


def test_service_multiple_details_and_validation():
    fields = services.service("DNS", [("TCP", "53", None), ("UDP", "53", None)])
    assert len(fields["ServiceDetails"]["ServiceDetail"]) == 2
    with pytest.raises(ValueError):
        services.service("Ruim", [("ICMP", "1", None)])
    with pytest.raises(ValueError):
        services.service("Vazio", [])


def test_service_group():
    fields = services.service_group("Web", ["HTTP", "HTTPS"])
    assert fields["ServiceList"] == {"Service": ["HTTP", "HTTPS"]}

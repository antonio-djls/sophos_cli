import pytest

from sophosfw import bulk
from sophosfw.exceptions import ConfigurationError


def test_load_csv(tmp_path):
    path = tmp_path / "hosts.csv"
    path.write_text(
        "name,ip,network,mask,start_ip,end_ip,ip_list,ip_family,groups\n"
        "Server1,10.0.0.5,,,,,,,\n"
        "LAN,,192.168.1.0,255.255.255.0,,,,,\n"
        "Lista,,,,,,8.8.8.8;1.1.1.1,,Grp1;Grp2\n",
        encoding="utf-8",
    )
    items = bulk.load_iphosts(path)
    assert [name for name, _ in items] == ["Server1", "LAN", "Lista"]
    assert items[0][1]["HostType"] == "IP"
    assert items[1][1]["Subnet"] == "255.255.255.0"
    assert items[2][1]["ListOfIPAddresses"] == "8.8.8.8,1.1.1.1"
    assert items[2][1]["HostGroupList"] == {"HostGroup": ["Grp1", "Grp2"]}


def test_load_yaml_list_and_hosts_key(tmp_path):
    plain = tmp_path / "hosts.yaml"
    plain.write_text(
        "- name: Server1\n  ip: 10.0.0.5\n- name: Faixa\n  start_ip: 10.0.0.10\n  end_ip: 10.0.0.20\n",
        encoding="utf-8",
    )
    items = bulk.load_iphosts(plain)
    assert items[1][1]["HostType"] == "IPRange"

    wrapped = tmp_path / "wrapped.yml"
    wrapped.write_text("hosts:\n  - name: S1\n    ip: 1.1.1.1\n", encoding="utf-8")
    assert bulk.load_iphosts(wrapped)[0][0] == "S1"


def test_invalid_rows(tmp_path):
    missing_name = tmp_path / "a.csv"
    missing_name.write_text("name,ip\n,10.0.0.5\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="name"):
        bulk.load_iphosts(missing_name)

    unknown_column = tmp_path / "b.csv"
    unknown_column.write_text("name,endereco\nS1,10.0.0.5\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="endereco"):
        bulk.load_iphosts(unknown_column)

    duplicated = tmp_path / "c.csv"
    duplicated.write_text("name,ip\nS1,1.1.1.1\ns1,2.2.2.2\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="repetido"):
        bulk.load_iphosts(duplicated)

    incomplete = tmp_path / "d.csv"
    incomplete.write_text("name,network\nS1,192.168.1.0\n", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="S1"):
        bulk.load_iphosts(incomplete)


def test_unsupported_extension(tmp_path):
    path = tmp_path / "hosts.txt"
    path.write_text("x", encoding="utf-8")
    with pytest.raises(ConfigurationError, match="txt"):
        bulk.load_iphosts(path)

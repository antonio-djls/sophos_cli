import json

import pytest

from sophosfw.exceptions import ConfigurationError
from sophosfw.inventory import Inventory

SAMPLE = {
    "defaults": {"port": 4444, "username": "apiadmin", "password": "env:PW"},
    "groups": {
        "Regiao Norte": {
            "firewalls": [
                {"name": "FW-Manaus", "host": "10.1.0.1"},
                {"name": "FW-Belem", "host": "10.2.0.1"},
            ],
            "groups": {
                "Amazonas-Interior": {
                    "firewalls": [
                        {"name": "FW-Parintins", "host": "10.1.5.1", "username": "admin2"}
                    ]
                }
            },
        },
        "Regiao Sul": {
            "username": "apiadmin-sul",
            "firewalls": [{"name": "FW-POA", "host": "10.9.0.1"}],
        },
    },
}


@pytest.fixture
def inventory(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(SAMPLE), encoding="utf-8")
    return Inventory.load(str(path))


def test_load_walks_nested_groups(inventory):
    names = [fw.name for fw in inventory.firewalls]
    assert names == ["FW-Manaus", "FW-Belem", "FW-Parintins", "FW-POA"]
    parintins = inventory.firewalls[2]
    assert parintins.group_path == ("Regiao Norte", "Amazonas-Interior")


def test_defaults_and_overrides(inventory):
    manaus, _, parintins, poa = inventory.firewalls
    assert manaus.options["username"] == "apiadmin"       # defaults
    assert parintins.options["username"] == "admin2"      # override do firewall
    assert poa.options["username"] == "apiadmin-sul"      # override do grupo
    assert poa.options["port"] == 4444                    # herdado dos defaults


def test_resolve_by_group_includes_descendants(inventory):
    hosts = [fw.host for fw in inventory.resolve(["regiao norte"])]
    assert hosts == ["10.1.0.1", "10.2.0.1", "10.1.5.1"]


def test_resolve_by_name_host_and_all(inventory):
    assert [fw.name for fw in inventory.resolve(["fw-poa"])] == ["FW-POA"]
    assert [fw.name for fw in inventory.resolve(["10.1.0.1"])] == ["FW-Manaus"]
    assert len(inventory.resolve(["all"])) == 4
    # sem duplicar quando os seletores se sobrepõem
    assert len(inventory.resolve(["Regiao Norte", "FW-Manaus"])) == 3


def test_resolve_unknown_target(inventory):
    with pytest.raises(ConfigurationError, match="Regiao Norte"):
        inventory.resolve(["Nordeste"])


def test_to_settings_resolves_env_password(inventory, monkeypatch):
    monkeypatch.setenv("PW", "s3cr3t")
    settings = inventory.firewalls[0].to_settings()
    assert settings.host == "10.1.0.1"
    assert settings.password == "s3cr3t"
    # override da CLI vence, mas host permanece o do inventário
    settings = inventory.firewalls[0].to_settings({"username": "cli", "host": "x"})
    assert settings.username == "cli"
    assert settings.host == "10.1.0.1"


def test_duplicate_name_rejected(tmp_path):
    bad = {
        "groups": {
            "A": {"firewalls": [{"name": "FW1", "host": "1.1.1.1"}]},
            "B": {"firewalls": [{"name": "fw1", "host": "2.2.2.2"}]},
        }
    }
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="duplicado"):
        Inventory.load(str(path))


def test_firewall_without_host_rejected(tmp_path):
    bad = {"groups": {"A": {"firewalls": [{"name": "FW1"}]}}}
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    with pytest.raises(ConfigurationError, match="host"):
        Inventory.load(str(path))

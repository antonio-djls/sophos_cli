from xml.etree import ElementTree as ET

import pytest

from sophosfw import xml_builder as xb


def test_build_request_envelope():
    block = xb.build_get("IPHost")
    request = xb.build_request("admin", "secret", block, api_version="2200.1")
    assert request.tag == "Request"
    assert request.get("APIVersion") == "2200.1"
    login = request.find("Login")
    assert login.findtext("Username") == "admin"
    assert login.findtext("Password") == "secret"
    assert login.find("Password").get("passwordform") is None
    assert request.find("Get/IPHost") is not None


def test_build_request_encrypted_password():
    block = xb.build_get("IPHost")
    request = xb.build_request("admin", "AES...", block, password_encrypted=True)
    assert request.find("Login/Password").get("passwordform") == "encrypt"


def test_build_get_with_filter():
    block = xb.build_get("IPHost", "Name", "Server1", "like")
    key = block.find("IPHost/Filter/key")
    assert key.get("name") == "Name"
    assert key.get("criteria") == "like"
    assert key.text == "Server1"


def test_build_get_rejects_bad_criteria():
    with pytest.raises(ValueError):
        xb.build_get("IPHost", "Name", "x", ">")


def test_build_set_nested_fields_and_lists():
    fields = {
        "Name": "Grp1",
        "HostList": {"Host": ["A", "B"]},
    }
    block = xb.build_set("IPHostGroup", fields, "update")
    assert block.get("operation") == "update"
    hosts = block.findall("IPHostGroup/HostList/Host")
    assert [h.text for h in hosts] == ["A", "B"]


def test_build_set_rejects_bad_operation():
    with pytest.raises(ValueError):
        xb.build_set("IPHost", {"Name": "x"}, "delete")


def test_build_remove():
    block = xb.build_remove("IPHost", "Server1")
    assert block.find("IPHost/Name").text == "Server1"


def test_login_failed_detection():
    root = ET.fromstring(
        '<Response APIVersion="2200.1"><Login><status>Authentication Failure</status></Login></Response>'
    )
    assert xb.login_failed(root)
    ok = ET.fromstring(
        '<Response APIVersion="2200.1"><Login><status>Authentication Successful</status></Login></Response>'
    )
    assert not xb.login_failed(ok)


def test_extract_statuses():
    root = ET.fromstring(
        """
        <Response APIVersion="2200.1">
          <Login><status>Authentication Successful</status></Login>
          <IPHost transactionid="">
            <Status code="200">Configuration applied successfully.</Status>
          </IPHost>
          <Services transactionid="">
            <Status code="502">Operation failed.</Status>
          </Services>
        </Response>
        """
    )
    statuses = xb.extract_statuses(root)
    assert len(statuses) == 2
    assert statuses[0].code == 200 and not statuses[0].is_error
    assert statuses[1].code == 502 and statuses[1].is_error

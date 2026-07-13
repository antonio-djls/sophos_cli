from urllib.parse import parse_qs

import pytest

from sophosfw import xml_builder as xb
from sophosfw.client import APIResponse, SophosFirewallClient
from sophosfw.exceptions import APIError, AuthenticationError

AUTH_OK = '<Login><status>Authentication Successful</status></Login>'


class FakeHTTPResponse:
    def __init__(self, text, status_code=200):
        self.text = text
        self.status_code = status_code

    def raise_for_status(self):
        pass


@pytest.fixture
def client():
    return SophosFirewallClient(host="fw.local", username="admin", password="secret")


def capture_post(monkeypatch, reply_xml):
    calls = {}

    def fake_post(url, data=None, verify=None, timeout=None):
        calls["url"] = url
        calls["data"] = data
        calls["verify"] = verify
        return FakeHTTPResponse(reply_xml)

    monkeypatch.setattr("sophosfw.client.requests.post", fake_post)
    return calls


def test_url(client):
    assert client.url == "https://fw.local:4444/webconsole/APIController"


def test_send_posts_reqxml_with_login(client, monkeypatch):
    reply = f'<Response APIVersion="2200.1">{AUTH_OK}<IPHost></IPHost></Response>'
    calls = capture_post(monkeypatch, reply)
    response = client.get_tag("IPHost")
    assert calls["url"] == client.url
    assert calls["verify"] is False
    sent = calls["data"]["reqxml"]
    assert "<Username>admin</Username>" in sent
    assert "<Password>secret</Password>" in sent
    assert "<Get><IPHost /></Get>" in sent
    assert response.ok


def test_auth_failure_raises(client, monkeypatch):
    reply = '<Response APIVersion="2200.1"><Login><status>Authentication Failure</status></Login></Response>'
    capture_post(monkeypatch, reply)
    with pytest.raises(AuthenticationError):
        client.get_tag("IPHost")


def test_api_error_status(client, monkeypatch):
    reply = (
        f'<Response APIVersion="2200.1">{AUTH_OK}'
        '<IPHost transactionid=""><Status code="502">Operation failed.</Status></IPHost>'
        "</Response>"
    )
    capture_post(monkeypatch, reply)
    response = client.set_tag("IPHost", {"Name": "x"})
    assert not response.ok
    with pytest.raises(APIError) as excinfo:
        response.raise_for_status()
    assert excinfo.value.code == 502


def test_curl_command_contains_urlencoded_request(client):
    block = xb.build_get("IPHost")
    cmd = client.curl_command(block)
    assert cmd.startswith("curl -k -X POST")
    assert "webconsole/APIController" in cmd
    assert "reqxml=" in cmd


def test_api_response_statuses_without_code():
    text = (
        f'<Response APIVersion="2200.1">{AUTH_OK}'
        '<IPHost transactionid=""><Status>No. of records Zero.</Status></IPHost>'
        "</Response>"
    )
    response = APIResponse(text)
    assert response.ok
    assert response.statuses[0].code is None

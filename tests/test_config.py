import pytest

from sophosfw.config import Settings, load_settings
from sophosfw.exceptions import ConfigurationError


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """Isola dos SOPHOSFW_* reais e de um sophosfw.yaml no diretório atual."""
    for var in list(__import__("os").environ):
        if var.startswith("SOPHOSFW_"):
            monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)


def write_config(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_defaults():
    settings = load_settings()
    assert settings.port == 4444
    assert settings.verify_ssl is False
    assert settings.api_version == "2200.1"


def test_config_file_profile(tmp_path):
    path = write_config(
        tmp_path,
        """
default:
  host: 192.168.1.1
  username: admin
lab:
  host: 10.0.0.1
  port: 4445
  username: apiuser
  verify_ssl: true
""",
    )
    default = load_settings(config_path=path)
    assert default.host == "192.168.1.1"
    lab = load_settings(config_path=path, profile="lab")
    assert lab.host == "10.0.0.1"
    assert lab.port == 4445
    assert lab.verify_ssl is True


def test_missing_profile_raises(tmp_path):
    path = write_config(tmp_path, "default:\n  host: 1.2.3.4\n")
    with pytest.raises(ConfigurationError, match="lab"):
        load_settings(config_path=path, profile="lab")


def test_env_overrides_file_and_args_override_env(tmp_path, monkeypatch):
    path = write_config(tmp_path, "default:\n  host: 1.1.1.1\n  username: fileuser\n")
    monkeypatch.setenv("SOPHOSFW_HOST", "2.2.2.2")
    settings = load_settings(config_path=path)
    assert settings.host == "2.2.2.2"
    assert settings.username == "fileuser"
    settings = load_settings(config_path=path, host="3.3.3.3")
    assert settings.host == "3.3.3.3"


def test_password_env_indirection(tmp_path, monkeypatch):
    path = write_config(
        tmp_path, "default:\n  host: 1.1.1.1\n  password: env:MY_SECRET\n"
    )
    monkeypatch.setenv("MY_SECRET", "s3cr3t")
    assert load_settings(config_path=path).password == "s3cr3t"


def test_unknown_option_raises(tmp_path):
    path = write_config(tmp_path, "default:\n  hosst: 1.1.1.1\n")
    with pytest.raises(ConfigurationError, match="hosst"):
        load_settings(config_path=path)


def test_require_connection():
    with pytest.raises(ConfigurationError):
        Settings(host=None, username="admin").require_connection()
    Settings(host="1.1.1.1", username="admin").require_connection()

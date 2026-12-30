"""A reload applies the same checks to the file as a start."""

from __future__ import annotations

import pytest
import yaml

from acmeeh.config.acmeeh_config import _SCHEMA_PATH, AcmeehConfig

VALID = {
    "server": {"external_url": "https://acme.example.com"},
    "database": {"database": "acmeeh", "user": "acmeeh"},
    "ca": {"internal": {"root_cert_path": "/tmp/root.pem", "root_key_path": "/tmp/root.key"}},
}


@pytest.fixture()
def config(tmp_path, fresh_config):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(VALID))
    config = AcmeehConfig(config_file=path, schema_file=_SCHEMA_PATH)
    return config, path


@pytest.mark.parametrize(
    "change",
    [
        {"logging": {"level": "LOUD"}},
        {"server": {"external_url": "http://acme.example.com"}},
        {"unknown_section": {}},
    ],
)
def test_an_invalid_file_is_refused(config, change):
    config, path = config
    path.write_text(yaml.safe_dump({**VALID, **change}))
    before = config.settings
    with pytest.raises(Exception, match=r"(?i)valid"):
        config.reload_settings()
    assert config.settings is before


def test_a_valid_file_is_read_again(config):
    config, path = config
    path.write_text(yaml.safe_dump({**VALID, "logging": {"level": "DEBUG"}}))
    assert config.reload_settings().logging.level == "DEBUG"
    assert config.settings.logging.level != "DEBUG"

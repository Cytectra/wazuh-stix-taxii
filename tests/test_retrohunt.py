"""Unit tests for the Wazuh 5 retro-hunt adapter (offline)."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from wazuh_stix_taxii import retrohunt


def test_get_path_supports_nested_dicts_and_lists():
    event = {
        "source": {"ip": "198.51.100.23"},
        "host": {"ip": ["10.0.0.1", "10.0.0.2"]},
        "dns": {"question": {"name": "evil.example"}},
    }
    assert retrohunt._get_path(event, "source.ip") == ["198.51.100.23"]
    assert retrohunt._get_path(event, "host.ip") == ["10.0.0.1", "10.0.0.2"]
    assert retrohunt._get_path(event, "dns.question.name") == ["evil.example"]
    assert retrohunt._get_path(event, "missing.path") == []


def test_indicator_fields_for_supported_types():
    assert retrohunt._indicator_fields("ipv4-addr", "203.0.113.9", {}) == {
        "type": "ipv4-addr", "name": "203.0.113.9", "ip": "203.0.113.9",
    }
    url = retrohunt._indicator_fields("url", "https://evil.example/a", {})
    assert url["url"] == {"full": "https://evil.example/a"}
    email = retrohunt._indicator_fields("email-addr", "bad@example.com", {})
    assert email["email"] == {"address": "bad@example.com"}
    digest = retrohunt._indicator_fields(
        "file", "a" * 64, {"field": "file.hash.sha256"})
    assert digest["file"] == {"hash": {"sha256": "a" * 64}}


def test_finding_document_is_wcs_shaped():
    event = {
        "@timestamp": "2026-12-04T15:05:00Z",
        "agent": {"id": "001", "name": "demo-agent"},
        "source": {"ip": "198.51.100.23"},
    }
    indicator = retrohunt._indicator_fields("ipv4-addr", "198.51.100.23", {})
    document = retrohunt._finding_document(
        event, indicator, {"field": "source.ip"}, "Mock TAXII", None,
        {"id": "100790"},
    )
    assert document["event"]["dataset"] == "stix_taxii"
    assert document["event"]["kind"] == "alert"
    assert document["threat"]["feed"]["name"] == "Mock TAXII"
    assert document["threat"]["indicator"]["ip"] == "198.51.100.23"
    assert document["threat"]["enrichments"]["matched"]["field"] == "source.ip"
    assert document["agent"]["name"] == "demo-agent"
    assert document["wazuh"]["integration"]["name"] == "stix-taxii"


def test_run_rejects_disabled_wazuh5_mode():
    with pytest.raises(ValueError, match="wazuh5.enabled"):
        retrohunt.run({"wazuh5": {"enabled": False}})

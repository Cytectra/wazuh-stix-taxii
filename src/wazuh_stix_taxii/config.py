"""Configuration loading and validation for the Wazuh STIX/TAXII integration.

The configuration format is plain JSON so that the sync service and the
integratord script can run with the Wazuh framework Python without any
third-party dependency (no PyYAML, no requests).

See ``docs/DESIGN.md`` section 4 for the contract.
"""

from __future__ import annotations

import copy
import json
import os
import re
from typing import Any, Dict, List


class ConfigError(ValueError):
    """Raised when the configuration file is missing, unreadable or invalid."""


DEFAULT_CONFIG: Dict[str, Any] = {
    "taxii": {
        "server_url": "",
        "api_root": None,
        "collections": [],
        "feed_name": None,
        "auth": {"type": "none", "username": "", "password": "", "token": ""},
        "verify_ssl": True,
        "ca_bundle": None,
        "timeout": 60,
        "page_limit": 1000,
        "max_pages": 200,
        "initial_added_after": None,
        "proxy": None,
        "retry": {"attempts": 3, "backoff": 2.0},
    },
    "indicator": {
        "min_confidence": 0,
        "types": [
            "ipv4-addr",
            "ipv6-addr",
            "domain-name",
            "url",
            "file",
            "email-addr",
            "x509-certificate",
        ],
        "ioc_expiration_days": 90,
        "cidr_expand_max": 1024,
        "strict_validation": True,
    },
    "output": {
        "lists_dir": "lists",
        "list_prefix": "stix",
        "cdb": {"enabled": True},
        "reload_command": None,
        "analysisd_socket": None,
        "indexer": {
            # Enabled by default: a fresh install should show the Threat
            # Intelligence dashboard page as soon as indexer credentials are
            # filled in.  The sync job treats indexer failures as partial
            # (exit 5) and still writes the CDB lists, so enabling it cannot
            # break native detection.
            "enabled": True,
            "url": "https://127.0.0.1:9200",
            "username": "admin",
            "password": "",
            "verify_ssl": False,
            "index_prefix": "wazuh-stix-taxii-indicators",
            "batch_size": 2000,
            "retention_days": 30,
        },
    },
    "store": {"path": "state/ti.db", "keep_raw": False},
    # Wazuh 5 removed integratord and CDB lists.  In Wazuh 5 mode the scheduled
    # job writes native WCS findings after matching events against the local
    # indicator store (retro-hunt).  Wazuh 4.x keeps using CDB + integratord.
    "wazuh5": {
        "enabled": False,
        "events_indices": ["wazuh-events-v5-*"],
        "findings_index": "wazuh-findings-v5-system-activity",
        "lookback_hours": 24,
        "batch_size": 500,
        "max_events": 5000,
        "rule_id": "100790",
        "rule_name": "STIX/TAXII IOC match",
        "rule_level": "high",
    },
    "logging": {"level": "INFO", "file": None},
}

#: Observable types the parser/store understand.  ``file`` covers file hashes,
#: ``x509-certificate`` indicators are mapped to hashes as well.
OBSERVABLE_TYPES: List[str] = [
    "ipv4-addr",
    "ipv6-addr",
    "domain-name",
    "url",
    "file",
    "email-addr",
    "x509-certificate",
]

_AUTH_TYPES = ("none", "basic", "bearer")
_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge ``override`` into a copy of ``base``."""
    merged = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if (
            key in merged
            and isinstance(merged[key], dict)
            and isinstance(value, dict)
        ):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _require_type(value: Any, expected: type, dotted_key: str) -> None:
    # bool is a subclass of int: reject it explicitly for int fields.
    if expected is int and isinstance(value, bool):
        raise ConfigError(f"{dotted_key} must be an integer, got boolean")
    if not isinstance(value, expected):
        raise ConfigError(
            f"{dotted_key} must be {expected.__name__}, got {type(value).__name__}"
        )



def _validate_wazuh5(config: Dict[str, Any]) -> None:
    section = config.get("wazuh5") or {}
    if not isinstance(section, dict):
        raise ConfigError("wazuh5 must be an object")
    enabled = section.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("wazuh5.enabled must be a boolean")
    if not enabled:
        return
    indices = section.get("events_indices")
    if not isinstance(indices, list) or not indices or not all(isinstance(i, str) and i.strip() for i in indices):
        raise ConfigError("wazuh5.events_indices must be a non-empty list of index patterns")
    findings = section.get("findings_index")
    if not isinstance(findings, str) or not findings.strip():
        raise ConfigError("wazuh5.findings_index must be a non-empty index/data-stream name")
    for key, minimum in (("lookback_hours", 1), ("batch_size", 1), ("max_events", 1)):
        value = section.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ConfigError("wazuh5.%s must be an integer >= %d" % (key, minimum))
    for key in ("rule_id", "rule_name", "rule_level"):
        value = section.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ConfigError("wazuh5.%s must be a non-empty string" % key)


def validate_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a merged config dict, raising :class:`ConfigError` on error.

    Returns the same dict for convenience.  Validation is intentionally strict:
    a broken config must never fail silently in production, and the same
    function is used by ``--validate`` in the CLI.
    """
    taxii = config.get("taxii")
    _require_type(taxii, dict, "taxii")
    server_url = taxii.get("server_url")
    _require_type(server_url, str, "taxii.server_url")
    if not server_url.strip():
        raise ConfigError("taxii.server_url is required (TAXII discovery URL or API root)")
    if not (server_url.startswith("http://") or server_url.startswith("https://")):
        raise ConfigError("taxii.server_url must start with http:// or https://")

    api_root = taxii.get("api_root")
    if api_root is not None:
        _require_type(api_root, str, "taxii.api_root")
        if api_root and not (
            api_root.startswith("http://") or api_root.startswith("https://")
        ):
            raise ConfigError("taxii.api_root must be an absolute http(s) URL or null")

    feed_name = taxii.get("feed_name")
    if feed_name is not None:
        _require_type(feed_name, str, "taxii.feed_name")
        if not feed_name.strip():
            raise ConfigError("taxii.feed_name must be a non-empty string or null")
        if len(feed_name.strip()) > 120:
            raise ConfigError("taxii.feed_name must be at most 120 characters")

    collections = taxii.get("collections")
    _require_type(collections, list, "taxii.collections")
    for index, collection in enumerate(collections):
        if not isinstance(collection, str) or not collection.strip():
            raise ConfigError(f"taxii.collections[{index}] must be a non-empty string")

    auth = taxii.get("auth")
    _require_type(auth, dict, "taxii.auth")
    auth_type = auth.get("type", "none")
    if auth_type not in _AUTH_TYPES:
        raise ConfigError(
            f"taxii.auth.type must be one of {', '.join(_AUTH_TYPES)}; got {auth_type!r}"
        )
    if auth_type == "basic":
        for field in ("username", "password"):
            _require_type(auth.get(field), str, f"taxii.auth.{field}")
            if not auth.get(field):
                raise ConfigError(f"taxii.auth.{field} is required for basic auth")
    elif auth_type == "bearer":
        _require_type(auth.get("token"), str, "taxii.auth.token")
        if not auth.get("token"):
            raise ConfigError("taxii.auth.token is required for bearer auth")

    _require_type(taxii.get("verify_ssl"), bool, "taxii.verify_ssl")
    if taxii.get("ca_bundle") is not None:
        _require_type(taxii.get("ca_bundle"), str, "taxii.ca_bundle")
    for field in ("timeout", "page_limit", "max_pages"):
        _require_type(taxii.get(field), int, f"taxii.{field}")
    if taxii["timeout"] <= 0:
        raise ConfigError("taxii.timeout must be > 0")
    if not 1 <= taxii["page_limit"] <= 10000:
        raise ConfigError("taxii.page_limit must be between 1 and 10000")
    if taxii["max_pages"] <= 0:
        raise ConfigError("taxii.max_pages must be > 0")
    if taxii.get("initial_added_after") is not None:
        _require_type(taxii.get("initial_added_after"), str, "taxii.initial_added_after")
    if taxii.get("proxy") is not None:
        _require_type(taxii.get("proxy"), str, "taxii.proxy")

    retry = taxii.get("retry")
    _require_type(retry, dict, "taxii.retry")
    _require_type(retry.get("attempts"), int, "taxii.retry.attempts")
    _require_type(retry.get("backoff"), (int, float), "taxii.retry.backoff")
    if retry["attempts"] < 1:
        raise ConfigError("taxii.retry.attempts must be >= 1")
    if retry["backoff"] < 0:
        raise ConfigError("taxii.retry.backoff must be >= 0")

    indicator = config.get("indicator")
    _require_type(indicator, dict, "indicator")
    _require_type(indicator.get("min_confidence"), int, "indicator.min_confidence")
    if not 0 <= indicator["min_confidence"] <= 100:
        raise ConfigError("indicator.min_confidence must be between 0 and 100")
    types = indicator.get("types")
    _require_type(types, list, "indicator.types")
    for obs_type in types:
        if obs_type not in OBSERVABLE_TYPES:
            raise ConfigError(
                "indicator.types contains unsupported type {!r}; allowed: {}".format(
                    obs_type, ", ".join(OBSERVABLE_TYPES)
                )
            )
    _require_type(
        indicator.get("ioc_expiration_days"), int, "indicator.ioc_expiration_days"
    )
    if indicator["ioc_expiration_days"] < 0:
        raise ConfigError("indicator.ioc_expiration_days must be >= 0 (0 disables)")
    _require_type(
        indicator.get("cidr_expand_max"), int, "indicator.cidr_expand_max"
    )
    if indicator["cidr_expand_max"] < 1:
        raise ConfigError("indicator.cidr_expand_max must be >= 1")
    _require_type(
        indicator.get("strict_validation"), bool, "indicator.strict_validation"
    )

    output = config.get("output")
    _require_type(output, dict, "output")
    _require_type(output.get("lists_dir"), str, "output.lists_dir")
    if not output["lists_dir"].strip():
        raise ConfigError("output.lists_dir is required")
    cdb_config = output.get("cdb") or {}
    if not isinstance(cdb_config, dict):
        raise ConfigError("output.cdb must be an object")
    _require_type(cdb_config.get("enabled", True), bool, "output.cdb.enabled")
    _require_type(output.get("list_prefix"), str, "output.list_prefix")
    if not output["list_prefix"] or not output["list_prefix"].replace("-", "").isalnum():
        raise ConfigError(
            "output.list_prefix must be alphanumeric with optional dashes"
        )
    indexer = output.get("indexer")
    _require_type(indexer, dict, "output.indexer")
    _require_type(indexer.get("enabled"), bool, "output.indexer.enabled")
    if indexer["enabled"]:
        _require_type(indexer.get("url"), str, "output.indexer.url")
        if not (
            indexer["url"].startswith("http://")
            or indexer["url"].startswith("https://")
        ):
            raise ConfigError("output.indexer.url must start with http:// or https://")
        for field in ("username", "password"):
            _require_type(indexer.get(field), str, f"output.indexer.{field}")
        _require_type(indexer.get("verify_ssl"), bool, "output.indexer.verify_ssl")
        _require_type(indexer.get("index_prefix"), str, "output.indexer.index_prefix")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", indexer["index_prefix"] or ""):
            raise ConfigError(
                "output.indexer.index_prefix must be lowercase alphanumeric with dashes"
            )
        _require_type(indexer.get("batch_size"), int, "output.indexer.batch_size")
        if not 1 <= indexer["batch_size"] <= 10000:
            raise ConfigError("output.indexer.batch_size must be between 1 and 10000")
        _require_type(indexer.get("retention_days"), int, "output.indexer.retention_days")
        if indexer["retention_days"] < 0:
            raise ConfigError("output.indexer.retention_days must be >= 0")

    analysisd_socket = output.get("analysisd_socket")
    if analysisd_socket is not None:
        _require_type(analysisd_socket, str, "output.analysisd_socket")
        if not analysisd_socket.strip():
            raise ConfigError("output.analysisd_socket must be a path or null")

    reload_command = output.get("reload_command")
    if reload_command is not None:
        _require_type(reload_command, list, "output.reload_command")
        if not reload_command or not all(
            isinstance(part, str) for part in reload_command
        ):
            raise ConfigError(
                "output.reload_command must be a non-empty list of strings or null"
            )

    store = config.get("store")
    _require_type(store, dict, "store")
    _require_type(store.get("path"), str, "store.path")
    if not store["path"].strip():
        raise ConfigError("store.path is required")
    _require_type(store.get("keep_raw"), bool, "store.keep_raw")

    logging_cfg = config.get("logging")
    _require_type(logging_cfg, dict, "logging")
    level = str(logging_cfg.get("level", "INFO")).upper()
    if level not in _LOG_LEVELS:
        raise ConfigError(f"logging.level must be one of {', '.join(_LOG_LEVELS)}")
    logging_cfg["level"] = level
    if logging_cfg.get("file") is not None:
        _require_type(logging_cfg.get("file"), str, "logging.file")

    return config


def _resolve_path(value: str, base_dir: str) -> str:
    """Resolve a possibly relative path against the config file directory."""
    expanded = os.path.expanduser(value)
    if os.path.isabs(expanded):
        return os.path.normpath(expanded)
    return os.path.normpath(os.path.join(base_dir, expanded))


def load_config(path: str) -> Dict[str, Any]:
    """Load, merge with defaults, validate and normalize a JSON config file.

    Relative paths (``store.path``, ``output.lists_dir``, ``logging.file`` and
    ``taxii.ca_bundle``) are resolved against the config file's directory so
    that the installed layout ``/var/ossec/etc/wazuh-stix-taxii/config.json``
    works with relative paths.  Two private keys are added: ``_config_path``
    and ``_config_dir``.
    """
    if not path:
        raise ConfigError("configuration path is empty")
    absolute = os.path.abspath(os.path.expanduser(path))
    try:
        with open(absolute, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except FileNotFoundError:
        raise ConfigError(f"configuration file not found: {absolute}")
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {absolute}: {exc}")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {absolute}: line {exc.lineno}: {exc.msg}")
    if not isinstance(raw, dict):
        raise ConfigError(f"configuration root must be a JSON object: {absolute}")

    config = _deep_merge(DEFAULT_CONFIG, raw)
    validate_config(config)

    base_dir = os.path.dirname(absolute)
    config["_config_path"] = absolute
    config["_config_dir"] = base_dir
    config["store"]["path"] = _resolve_path(config["store"]["path"], base_dir)
    config["output"]["lists_dir"] = _resolve_path(
        config["output"]["lists_dir"], base_dir
    )
    if config["logging"].get("file"):
        config["logging"]["file"] = _resolve_path(
            config["logging"]["file"], base_dir
        )
    if config["taxii"].get("ca_bundle"):
        config["taxii"]["ca_bundle"] = _resolve_path(
            config["taxii"]["ca_bundle"], base_dir
        )
    api_root = config["taxii"].get("api_root")
    if api_root and not api_root.endswith("/"):
        config["taxii"]["api_root"] = api_root + "/"
    return config


def config_from_text(text: str, base_dir: str = ".") -> Dict[str, Any]:
    """Test helper: build a validated config from a JSON string."""
    config = _deep_merge(DEFAULT_CONFIG, json.loads(text))
    validate_config(config)
    config["_config_dir"] = os.path.abspath(base_dir)
    config["_config_path"] = os.path.join(config["_config_dir"], "<memory>.json")
    if not os.path.isabs(config["store"]["path"]):
        config["store"]["path"] = _resolve_path(config["store"]["path"], base_dir)
    if not os.path.isabs(config["output"]["lists_dir"]):
        config["output"]["lists_dir"] = _resolve_path(
            config["output"]["lists_dir"], base_dir
        )
    _validate_wazuh5(config)

    return config

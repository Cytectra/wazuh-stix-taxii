#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Idempotently add/remove the Wazuh STIX/TAXII blocks in ``ossec.conf``.

Used by ``integration/install.sh`` and ``integration/uninstall.sh`` so that the
deployment never depends on fragile ``sed`` surgery.  The tool only touches its
own marker lines, keeps every other line of the file (including comments and
formatting), and validates that the result is still well-formed XML before
replacing the file.

Blocks managed (two locations, both required):

1. ``<integration>`` -- a top-level child of ``<ossec_config>``.
2. ``<list>...</list>`` entries -- children of the existing ``<ruleset>``
   section (a second ``<ruleset>`` section is not accepted by the Wazuh
   configuration parser).

Install and uninstall are byte-symmetric: running ``--action uninstall`` after
``--action install`` restores the original file exactly.

The stock ``ossec.conf`` shipped with ``wazuh/wazuh-manager:4.14.11`` contains
**two top-level ``<ossec_config>`` sections** (the second one commonly only has
``<localfile>`` entries), and Wazuh's configuration parser reads all of them.
The file is therefore an XML *fragment* from ElementTree's point of view; all
validation here wraps the candidate bytes in a synthetic root element instead of
calling ``ET.fromstring()`` directly.  The ``<integration>`` block is inserted
before the **last** ``</ossec_config>`` and the CDB ``<list>`` registrations
before the **first** ``</ruleset>`` (any top-level section is parsed).

Usage::

    configure_ossec.py --ossec-conf /var/ossec/etc/ossec.conf --action install
    configure_ossec.py --ossec-conf /var/ossec/etc/ossec.conf --action uninstall
    configure_ossec.py ... --action install --dry-run
    configure_ossec.py ... --action check   # exit 0 when both blocks present

Python 3.8+, standard library only.
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET

INTEGRATION_BEGIN = "BEGIN WAZUH-STIX-TAXII INTEGRATION (managed by integration/install.sh)"
INTEGRATION_END = "END WAZUH-STIX-TAXII INTEGRATION"
LISTS_BEGIN = "BEGIN WAZUH-STIX-TAXII LISTS (managed by integration/install.sh)"
LISTS_END = "END WAZUH-STIX-TAXII LISTS"
RULESET_BEGIN = "BEGIN WAZUH-STIX-TAXII RULESET (created by install.sh)"
RULESET_END = "END WAZUH-STIX-TAXII RULESET"

DEFAULT_CONFIG_PATH = "/var/ossec/etc/wazuh-stix-taxii/config.json"
DEFAULT_INTEGRATION_NAME = "custom-stix-taxii.py"
LIST_NAMES = ("stix-ip", "stix-domain", "stix-url", "stix-hash", "stix-email")

RETURN_OK = 0
RETURN_ERROR = 2


# ---------------------------------------------------------------------------
# line helpers
# ---------------------------------------------------------------------------


def _is_marker(line: str, marker: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("<!--") and stripped.endswith("-->") and marker in stripped


def _remove_marker_block(lines, begin: str, end: str):
    """Return ``lines`` without the marker block ``begin`` .. ``end``."""
    result = []
    skipping = False
    for line in lines:
        if not skipping and _is_marker(line, begin):
            skipping = True
            continue
        if skipping:
            if _is_marker(line, end):
                skipping = False
            continue
        result.append(line)
    if skipping:
        raise ValueError("unterminated managed block: {}".format(begin))
    return result


def _last_line_index(lines, predicate):
    for index in range(len(lines) - 1, -1, -1):
        if predicate(lines[index]):
            return index
    return -1


def _first_line_index(lines, predicate):
    for index, line in enumerate(lines):
        if predicate(line):
            return index
    return -1


def _parse_fragment(text: str) -> ET.Element:
    """Parse an ossec.conf *fragment* (one or more top-level sections).

    The stock manager configuration contains more than one ``<ossec_config>``
    element, which is valid for Wazuh but not a single-rooted XML document.
    Wrapping it in a synthetic root keeps ElementTree validation strict while
    accepting the real file.  Raises ``ValueError`` with a clear message.
    """
    candidate = text.lstrip("\ufeff \t\r\n")
    if candidate.startswith("<?xml"):
        declaration_end = candidate.find("?>")
        if declaration_end != -1:
            candidate = candidate[declaration_end + 2 :]
    wrapped = "<wazuh-stix-taxii-config-root>" + candidate
    wrapped += "</wazuh-stix-taxii-config-root>"
    try:
        return ET.fromstring(wrapped)
    except ET.ParseError as exc:
        raise ValueError("ossec.conf is not well-formed XML: {}".format(exc))


# ---------------------------------------------------------------------------
# block builders
# ---------------------------------------------------------------------------


def _integration_lines(config_path: str, integration_name: str, indent: str = "  "):
    options = (
        '{"config_path": "' + config_path + '", "mode": "inject", '
        '"min_confidence": 0, "max_inject": 50, "webhook_timeout": 10, '
        '"dry_run": false}'
    )
    return [
        indent + "<!-- " + INTEGRATION_BEGIN + " -->",
        indent + "<integration>",
        indent + "  <name>" + integration_name + "</name>",
        indent + "  <level>3</level>",
        indent + "  <alert_format>json</alert_format>",
        indent + "  <timeout>10</timeout>",
        indent + "  <retries>3</retries>",
        indent + "  <options>" + options + "</options>",
        indent + "</integration>",
        indent + "<!-- " + INTEGRATION_END + " -->",
    ]


def _list_lines(indent: str = "    "):
    return [
        indent + "<!-- " + LISTS_BEGIN + " -->",
    ] + [
        indent + "<list>etc/lists/" + name + "</list>" for name in LIST_NAMES
    ] + [
        indent + "<!-- " + LISTS_END + " -->",
    ]


# ---------------------------------------------------------------------------
# install / uninstall
# ---------------------------------------------------------------------------


def install(text: str, config_path: str, integration_name: str) -> str:
    """Return ``text`` with the STIX/TAXII blocks added/replaced."""
    lines = text.split("\n")
    # Remove any previous managed blocks first (idempotency).
    lines = _remove_marker_block(lines, RULESET_BEGIN, RULESET_END)
    lines = _remove_marker_block(lines, INTEGRATION_BEGIN, INTEGRATION_END)
    lines = _remove_marker_block(lines, LISTS_BEGIN, LISTS_END)

    ruleset_close = _first_line_index(
        lines, lambda line: line.strip().startswith("</ruleset")
    )
    root_close = _last_line_index(
        lines, lambda line: line.strip().startswith("</ossec_config")
    )
    if root_close == -1:
        raise ValueError("ossec.conf does not contain </ossec_config>")

    if ruleset_close != -1:
        # Add the list registrations at the end of the existing <ruleset>.
        lines[ruleset_close:ruleset_close] = _list_lines("    ")
    else:
        # Unusual manager config without a <ruleset> section: create one (and
        # mark it so uninstall removes the whole section again).
        created = (
            ["  <!-- " + RULESET_BEGIN + " -->", "  <ruleset>"]
            + _list_lines("    ")
            + ["  </ruleset>", "  <!-- " + RULESET_END + " -->"]
        )
        lines[root_close:root_close] = created

    root_close = _last_line_index(
        lines, lambda line: line.strip().startswith("</ossec_config")
    )
    lines[root_close:root_close] = _integration_lines(
        config_path, integration_name, "  "
    )
    updated = "\n".join(lines)
    validate(updated)
    return updated


def uninstall(text: str) -> str:
    """Return ``text`` with all managed blocks removed (original layout)."""
    lines = text.split("\n")
    lines = _remove_marker_block(lines, RULESET_BEGIN, RULESET_END)
    lines = _remove_marker_block(lines, INTEGRATION_BEGIN, INTEGRATION_END)
    lines = _remove_marker_block(lines, LISTS_BEGIN, LISTS_END)
    updated = "\n".join(lines)
    _parse_fragment(updated)  # must stay well-formed XML
    return updated


def _is_installed(text: str) -> bool:
    return (
        "<!-- " + INTEGRATION_BEGIN + " -->" in text
        and "<!-- " + LISTS_BEGIN + " -->" in text
    )


def validate(text: str) -> None:
    """Raise ValueError unless the edited file is well-formed and plausible."""
    root = _parse_fragment(text)
    sections = root.findall("ossec_config")
    if not sections:
        raise ValueError("ossec.conf does not contain an <ossec_config> section")
    names = [
        item.findtext("name")
        for section in sections
        for item in section.findall("integration")
        if item.findtext("name")
    ]
    matching = [name for name in names if name == DEFAULT_INTEGRATION_NAME]
    if not matching:
        raise ValueError(
            "the resulting ossec.conf does not contain the custom-stix-taxii "
            "<integration> block"
        )
    if len(matching) > 1:
        raise ValueError(
            "ossec.conf contains {} <integration> blocks named {}; remove the "
            "hand-made duplicate(s) first (integratord would run the script more "
            "than once per alert)".format(len(matching), DEFAULT_INTEGRATION_NAME)
        )
    registered = [
        item.text
        for section in sections
        for item in section.findall("./ruleset/list")
        if item.text
    ]
    missing = [name for name in LIST_NAMES if "etc/lists/" + name not in registered]
    if missing:
        raise ValueError(
            "the resulting ossec.conf does not register CDB list(s): "
            + ", ".join(missing)
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Add/remove the Wazuh STIX/TAXII ossec.conf blocks."
    )
    parser.add_argument("--ossec-conf", default="/var/ossec/etc/ossec.conf")
    parser.add_argument(
        "--action", choices=("install", "uninstall", "check"), default="install"
    )
    parser.add_argument("--config-path", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--integration-name", default=DEFAULT_INTEGRATION_NAME)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    try:
        with open(args.ossec_conf, "r", encoding="utf-8") as handle:
            original = handle.read()
    except OSError as exc:
        sys.stderr.write("error: cannot read {}: {}\n".format(args.ossec_conf, exc))
        return RETURN_ERROR

    if args.action == "check":
        if _is_installed(original):
            print("installed: {} contains the STIX/TAXII blocks".format(args.ossec_conf))
            return RETURN_OK
        print("missing: {} does not contain the STIX/TAXII blocks".format(args.ossec_conf))
        return RETURN_ERROR

    try:
        if args.action == "install":
            updated = install(original, args.config_path, args.integration_name)
        else:
            updated = uninstall(original)
    except ValueError as exc:
        sys.stderr.write("error: {}\n".format(exc))
        return RETURN_ERROR

    if updated == original:
        print("unchanged: {} already in the requested state".format(args.ossec_conf))
        return RETURN_OK
    if args.dry_run:
        print(
            "dry-run: would {} STIX/TAXII blocks in {} "
            "({} bytes -> {} bytes)".format(
                args.action, args.ossec_conf, len(original), len(updated)
            )
        )
        return RETURN_OK
    try:
        with open(args.ossec_conf, "w", encoding="utf-8") as handle:
            handle.write(updated)
    except OSError as exc:
        sys.stderr.write("error: cannot write {}: {}\n".format(args.ossec_conf, exc))
        return RETURN_ERROR
    print("{}: STIX/TAXII blocks in {}".format(args.action, args.ossec_conf))
    return RETURN_OK


if __name__ == "__main__":
    sys.exit(main())

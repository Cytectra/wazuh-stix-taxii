"""CDB list deployment for Wazuh's native rule matching.

Wazuh CDB lists are plain text files in ``/var/ossec/etc/lists`` with one
``key:value`` entry per line, registered under ``<ruleset><list>`` in
``ossec.conf``.  The manager compiles/loads them when the analysis engine
starts, so the sync service writes the files atomically and then optionally
runs a reload command (``/var/ossec/bin/wazuh-control restart`` in the
generated configuration).

Scale: :func:`write_lists_streaming` writes each list incrementally from a
generator (bounded memory) and renames it atomically.  :func:`render_lists` is
the small-data/test helper and keeps the previous sorted, all-five-lists
behaviour.

IP semantics follow the Wazuh CDB documentation: a key such as ``192.168.:``
represents a /16 network, ``10.1.1.1:`` a single address.  IPv4 networks with
prefix lengths other than /8, /16, /24, /32 are expanded to individual address
keys up to ``cidr_expand_max`` addresses per network; larger networks are
skipped (they remain matchable through the SQLite enrichment path) and counted.
IPv6 CIDR networks are not expanded (Wazuh CDB address matching is IPv4
oriented); exact IPv6 addresses are written as plain keys.
"""

from __future__ import annotations

import json
import ipaddress
import logging
import os
import re
import socket
import struct
import subprocess
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

LOGGER = logging.getLogger("wazuh_stix_taxii.cdb")

#: Observable type -> CDB list suffix.
_LIST_SUFFIX = {
    "ipv4-addr": "ip",
    "ipv6-addr": "ip",
    "domain-name": "domain",
    "url": "url",
    "file": "hash",
    "email-addr": "email",
}

#: Suffixes always rendered (empty content when there is no data) so the files
#: referenced from ``<ruleset><list>`` always exist after the first sync.
LIST_SUFFIXES: Tuple[str, ...] = ("ip", "domain", "url", "hash", "email")

_UNSAFE_VALUE_RE = re.compile(r"[\s:]+")
_NEWLINE_RE = re.compile(r"[\r\n]+")


def list_names(prefix: str) -> Dict[str, str]:
    """Return ``suffix -> list name`` for a configured prefix."""
    return {suffix: f"{prefix}-{suffix}" for suffix in LIST_SUFFIXES}


def _sanitize_value(value: str) -> str:
    cleaned = _UNSAFE_VALUE_RE.sub("_", str(value or "")).strip("_")
    cleaned = _NEWLINE_RE.sub("_", cleaned)
    return cleaned[:64] or "unknown"


def _escape_key(key: str) -> str:
    key = _NEWLINE_RE.sub("", str(key))
    if ":" in key:
        return '"' + key.replace('"', "") + '"'
    return key


def _ip_key(value: str) -> Optional[str]:
    """Convert a normalised IP/CIDR value to a Wazuh CDB address key."""
    try:
        if "/" not in value:
            return str(ipaddress.ip_address(value))
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if network.version == 4:
        prefix = network.prefixlen
        if prefix == 32:
            return str(network.network_address)
        if prefix in (8, 16, 24):
            octets = str(network.network_address).split(".")
            return ".".join(octets[: prefix // 8]) + "."
        return None
    if network.prefixlen == 128:
        return str(network.network_address)
    return None


def _expand_ip_network(value: str, max_addresses: int) -> Optional[List[str]]:
    """Expand an IPv4 network not representable as a CDB dot-prefix key."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if network.version != 4:
        return None
    if network.num_addresses > max_addresses:
        return None
    return [str(address) for address in network]


def _keys_for_observable(
    obs_type: str, value: str, cidr_expand_max: int
) -> Tuple[List[str], str]:
    """Return ``(keys, status)`` where status is ``ok``/``expanded``/``skipped``."""
    if obs_type not in ("ipv4-addr", "ipv6-addr"):
        return [value], "ok"
    key = _ip_key(value)
    if key is not None:
        return [key], "ok"
    expanded = _expand_ip_network(value, cidr_expand_max)
    if expanded:
        return expanded, "expanded"
    return [], "skipped"


def _iter_entries(
    observables: Iterable[Tuple[str, str, str]],
    prefix: str,
    cidr_expand_max: int,
) -> Iterator[Tuple[str, str, str, str]]:
    """Yield ``(suffix, escaped_key, feed_value, status)`` for each list entry."""
    for obs_type, obs_value, feed in observables:
        suffix = _LIST_SUFFIX.get(obs_type)
        if suffix is None:
            continue
        keys, status = _keys_for_observable(obs_type, obs_value, cidr_expand_max)
        feed_value = _sanitize_value(feed)
        for key in keys:
            yield suffix, _escape_key(key), feed_value, status


def render_lists(
    observables: Iterable[Tuple[str, str, str]],
    prefix: str = "stix",
    cidr_expand_max: int = 1024,
) -> Dict[str, str]:
    """Render observables into CDB list contents (in-memory, for tests/small data).

    Returns a mapping of list name (e.g. ``stix-ip``) to file content.  All
    five standard lists are present; lists without data are empty strings.
    """
    names = list_names(prefix)
    entries: Dict[str, Dict[str, str]] = {suffix: {} for suffix in LIST_SUFFIXES}
    for suffix, key, feed_value, _status in _iter_entries(
        observables, prefix, cidr_expand_max
    ):
        entries[suffix].setdefault(key, feed_value)
    rendered: Dict[str, str] = {}
    for suffix in LIST_SUFFIXES:
        table = entries[suffix]
        lines = [f"{key}:{table[key]}" for key in sorted(table)]
        rendered[names[suffix]] = ("\n".join(lines) + "\n") if lines else ""
    return rendered


def _temp_path(target: str) -> str:
    directory = os.path.dirname(target)
    name = os.path.basename(target)
    return os.path.join(directory, f".{name}.tmp-{os.getpid()}")


def write_lists_streaming(
    lists_dir: str,
    observables: Iterable[Tuple[str, str, str]],
    prefix: str = "stix",
    cidr_expand_max: int = 1024,
    max_keys_per_list: Optional[int] = None,
) -> Dict[str, Dict[str, Any]]:
    """Write CDB lists from a streaming generator, atomically, one list at a time.

    Returns per-list stats::

        {"stix-ip": {"path": ..., "keys": 123, "bytes": 4096,
                     "expanded": 2, "skipped_cidr": 1, "truncated": False}, ...}

    Memory usage is bounded by the per-list ``seen`` sets (unique keys), not by
    the number of indicators; the generator itself is streamed from SQLite.
    """
    if not lists_dir:
        raise ValueError("lists_dir is empty")
    os.makedirs(lists_dir, exist_ok=True)
    names = list_names(prefix)
    handles: Dict[str, Any] = {}
    seen: Dict[str, set] = {suffix: set() for suffix in LIST_SUFFIXES}
    stats: Dict[str, Dict[str, Any]] = {
        suffix: {
            "path": os.path.join(lists_dir, names[suffix]),
            "keys": 0,
            "bytes": 0,
            "expanded": 0,
            "skipped_cidr": 0,
            "truncated": False,
            "feed_values": set(),
        }
        for suffix in LIST_SUFFIXES
    }
    opened = False
    try:
        for suffix, key, feed_value, status in _iter_entries(
            observables, prefix, cidr_expand_max
        ):
            if not opened:
                _open_all(lists_dir, names, handles)
                opened = True
            info = stats[suffix]
            if info["truncated"]:
                continue
            if max_keys_per_list is not None and info["keys"] >= max_keys_per_list:
                info["truncated"] = True
                LOGGER.error(
                    "CDB list %s hit max_keys_per_list=%d; remaining keys skipped",
                    names[suffix],
                    max_keys_per_list,
                )
                continue
            if key in seen[suffix]:
                continue
            seen[suffix].add(key)
            line = f"{key}:{feed_value}\n"
            handle = handles[suffix]
            handle.write(line)
            info["keys"] += 1
            info["bytes"] += len(line.encode("utf-8"))
            info["feed_values"].add(feed_value)
            if status == "expanded":
                info["expanded"] += 1
            elif status == "skipped":
                info["skipped_cidr"] += 1
        if not opened:
            _open_all(lists_dir, names, handles)
            opened = True
        for suffix in LIST_SUFFIXES:
            handle = handles[suffix]
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(_temp_path(stats[suffix]["path"]), stats[suffix]["path"])
            stats[suffix]["feed_values"] = sorted(stats[suffix]["feed_values"])
        return stats
    except OSError as exc:
        for handle in handles.values():
            try:
                handle.close()
            except OSError:
                pass
        for suffix in LIST_SUFFIXES:
            temp = _temp_path(stats[suffix]["path"])
            if os.path.exists(temp):
                try:
                    os.unlink(temp)
                except OSError:
                    pass
        raise OSError(f"cannot write CDB lists in {lists_dir}: {exc}") from exc


def _open_all(lists_dir: str, names: Dict[str, str], handles: Dict[str, Any]) -> None:
    for suffix in LIST_SUFFIXES:
        target = os.path.join(lists_dir, names[suffix])
        temp = _temp_path(target)
        handles[suffix] = open(temp, "w", encoding="utf-8", newline="\n")


def write_lists(lists_dir: str, rendered: Dict[str, str]) -> List[str]:
    """Atomically write pre-rendered CDB list contents (tests/small data)."""
    if not lists_dir:
        raise ValueError("lists_dir is empty")
    os.makedirs(lists_dir, exist_ok=True)
    written: List[str] = []
    for name in sorted(rendered):
        content = rendered[name]
        target = os.path.join(lists_dir, name)
        temp = _temp_path(target)
        try:
            with open(temp, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
            written.append(target)
        except OSError as exc:
            try:
                if os.path.exists(temp):
                    os.unlink(temp)
            except OSError:  # pragma: no cover - defensive cleanup
                pass
            raise OSError(f"cannot write CDB list {target}: {exc}") from exc
    return written


#: Default analysisd control socket in Wazuh 4.x.
DEFAULT_ANALYSISD_SOCKET = "/var/ossec/queue/sockets/analysis"


def reload_analysisd(
    socket_path: str = DEFAULT_ANALYSISD_SOCKET, timeout: int = 30
) -> Dict[str, Any]:
    """Hot-reload rules, decoders and CDB lists through wazuh-analysisd.

    Wazuh 4.14's ``wazuh-control reload`` is actually a full manager restart
    (``restart_service`` in ``wazuh-server.sh``), but analysisd exposes a
    ``reload-ruleset`` control command on ``/var/ossec/queue/sockets/analysis``
    that rebuilds changed CDB lists and atomically swaps the ruleset in ~1 s.
    Protocol (verified against v4.14.11): 4-byte little-endian length prefix
    followed by a JSON payload ``{"command": "reload-ruleset"}``.
    """
    if not socket_path or not os.path.exists(socket_path):
        return {
            "status": "error",
            "command": ["analysisd-reload", str(socket_path)],
            "returncode": None,
            "output": f"analysisd socket not found: {socket_path}",
        }
    payload = json.dumps({"command": "reload-ruleset"}).encode("utf-8")
    message = struct.pack("<I", len(payload)) + payload
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(str(socket_path))
            client.sendall(message)
            try:
                response = client.recv(4096).decode("utf-8", "replace")
            except socket.timeout:
                response = ""
        return {
            "status": "ok",
            "command": ["analysisd-reload", str(socket_path)],
            "returncode": 0,
            "output": response.strip() or "reload-ruleset sent",
        }
    except OSError as exc:
        return {
            "status": "error",
            "command": ["analysisd-reload", str(socket_path)],
            "returncode": None,
            "output": f"cannot reload analysisd: {exc}",
        }


def reload_manager(
    reload_command: Optional[Sequence[str]],
    timeout: int = 120,
    analysisd_socket: Optional[str] = None,
) -> Dict[str, Any]:
    """Reload the manager after CDB lists changed.

    Preference order:

    1. ``analysisd_socket`` (hot reload via ``reload-ruleset``; no manager
       restart, ~1 s);
    2. ``reload_command`` (e.g. ``wazuh-control restart``; full restart).

    Returns ``{"status": "skipped"|"ok"|"error", "command": [...], "returncode":
    int|None, "output": str}``.  Never raises: the caller decides whether a
    failed reload is fatal.
    """
    if analysisd_socket:
        result = reload_analysisd(analysisd_socket, timeout=min(timeout, 60))
        if result["status"] == "ok" or not reload_command:
            return result
        LOGGER.warning(
            "analysisd hot reload failed (%s); falling back to reload_command",
            result["output"],
        )
    command = list(reload_command) if reload_command else []
    if not command:
        return {
            "status": "skipped",
            "command": [],
            "returncode": None,
            "output": "no analysisd_socket or reload_command configured",
        }
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
        )
        output = completed.stdout.decode("utf-8", "replace").strip()[-2000:]
        status = "ok" if completed.returncode == 0 else "error"
        if status == "error":
            LOGGER.error(
                "Manager reload command failed (rc=%s): %s", completed.returncode, output
            )
        return {
            "status": status,
            "command": command,
            "returncode": completed.returncode,
            "output": output,
        }
    except FileNotFoundError:
        return {
            "status": "error",
            "command": command,
            "returncode": None,
            "output": f"reload command not found: {command[0]}",
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "command": command,
            "returncode": None,
            "output": f"reload command timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "status": "error",
            "command": command,
            "returncode": None,
            "output": f"cannot execute reload command: {exc}",
        }

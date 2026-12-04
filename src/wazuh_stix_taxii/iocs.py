"""Extract threat-intelligence observables (IOCs) from Wazuh alerts.

The integratord custom script (:mod:`wazuh_stix_taxii.integration`) uses this
module to turn a Wazuh alert into a list of ``(obs_type, value)`` observables
that can be looked up in the local STIX/TAXII indicator store
(``store.lookup_observables``).  The observable type vocabulary is exactly the
one used by :mod:`wazuh_stix_taxii.stix` (see ``docs/DESIGN.md`` section 5):

====================  ==========================================================
observable type       Wazuh alert fields (examples)
====================  ==========================================================
``ipv4-addr``         ``srcip``, ``dstip``, ``data.srcip``, ``data.dstip``,
                      ``data.win.eventdata.sourceIp``,
                      ``data.win.eventdata.destinationIp``
``ipv6-addr``         same fields, when the value is an IPv6 address
``domain-name``       ``hostname``, ``data.hostname``, ``data.dns.question.name``,
                      ``data.win.eventdata.queryName``
``url``               ``url``, ``data.url``
``file``              a **hash digest only**: ``syscheck.{md5,sha1,sha256,sha512}_after``,
                      ``data.win.eventdata.hashes`` (Sysmon ``SHA256=..,MD5=..``),
                      ``data.file_hash``, ``data.hash``, ``data.{md5,sha1,sha256,sha512}``
``email-addr``        only through ``extra_fields`` (Wazuh has no stable core
                      e-mail alert field)
====================  ==========================================================

Deliberate design decisions
---------------------------

* **Only exact IOC fields are extracted.**  Free-form strings (``commandLine``,
  ``image``/``parentImage`` paths, ``syscheck.path``, ...) are *not* parsed for
  embedded IPs/URLs/hashes.  Scraping arbitrary process command lines produces
  false positives (documentation IPs, timestamps, file names) and would make
  the integration non-deterministic.  File paths are also not an observable
  type in the supported STIX subset: only hash digests map to ``file``.
* **Normalization is shared with the store** via
  :func:`wazuh_stix_taxii.stix.normalize_value`, so values extracted here compare
  byte-for-byte with values written by the sync job (lowercase domains/URLs/
  hashes, canonical IPv4/IPv6).
* **Never raises** for malformed alerts: invalid/empty fields are skipped.  The
  integratord script must exit 0 even for a bizarre alert.
* **Deterministic output order**: sorted by ``(type_rank, value)`` where the
  type order is ``ipv4-addr, ipv6-addr, domain-name, url, file, email-addr``.
  Deduplicated: the same value found in several fields appears only once.

``extra_fields``
----------------

An optional list of dotted paths into the alert JSON (e.g.
``["data.custom.src_ip", "data.aws.source_ip_address"]``).  The observable type
is inferred from the value shape (IP -> ``ipv4-addr``/``ipv6-addr``, absolute
URL -> ``url``, hex digest of 32/40/64/128 chars -> ``file``, ``user@host`` ->
``email-addr``, otherwise dotted host -> ``domain-name``).  Values that do not
look like an observable (file paths, arbitrary text) are ignored.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .stix import normalize_value

#: Observable type strings, identical to the ones used by stix.py / store.py.
OBS_IPV4 = "ipv4-addr"
OBS_IPV6 = "ipv6-addr"
OBS_DOMAIN = "domain-name"
OBS_URL = "url"
OBS_FILE = "file"
OBS_EMAIL = "email-addr"

#: Canonical output ordering (mirrors ``stix._OBSERVABLE_TYPE_ORDER``).
_TYPE_ORDER: Dict[str, int] = {
    OBS_IPV4: 0,
    OBS_IPV6: 1,
    OBS_DOMAIN: 2,
    OBS_URL: 3,
    OBS_FILE: 4,
    OBS_EMAIL: 5,
}

# ---------------------------------------------------------------------------
# Alert field tables
# ---------------------------------------------------------------------------

#: Alert paths whose value is an IP address (IPv4 or IPv6).
_IP_FIELDS: Tuple[str, ...] = (
    "srcip",
    "dstip",
    "data.srcip",
    "data.dstip",
    # Common aliases from cloud/EDR decoders (AWS, Azure, Cisco, ...).
    "data.src_ip",
    "data.dst_ip",
    "data.source_ip",
    "data.destination_ip",
    "data.win.eventdata.sourceIp",
    "data.win.eventdata.destinationIp",
)

#: Alert paths whose value is a domain name / DNS query name.
_DOMAIN_FIELDS: Tuple[str, ...] = (
    "hostname",
    "data.hostname",
    "data.domain",
    "data.fqdn",
    "data.dns.question.name",
    "data.win.eventdata.queryName",
    "data.win.eventdata.destinationHostname",
    "data.win.eventdata.sourceHostname",
)

#: Alert paths whose value is an absolute URL.
_URL_FIELDS: Tuple[str, ...] = (
    "url",
    "data.url",
)

#: Alert paths whose value is a single hash digest.
_HASH_FIELDS: Tuple[str, ...] = (
    "syscheck.md5_after",
    "syscheck.sha1_after",
    "syscheck.sha256_after",
    "syscheck.sha512_after",
    "data.file_hash",
    "data.hash",
    "data.md5",
    "data.sha1",
    "data.sha256",
    "data.sha512",
)

#: Sysmon stores hashes as a single ``ALG=digest,ALG=digest`` string.
_SYSMON_HASHES_FIELD = "data.win.eventdata.hashes"

#: Hash algorithm labels accepted in the Sysmon ``hashes`` field.  ``IMPHASH``
#: (and other non-file digests) is deliberately excluded: an import hash is not
#: a STIX file hash and mapping it to ``file`` would create false matches.
_SYSMON_HASH_ALGORITHMS: Dict[str, str] = {
    "md5": "md5",
    "sha1": "sha1",
    "sha-1": "sha1",
    "sha256": "sha256",
    "sha-256": "sha256",
    "sha512": "sha512",
    "sha-512": "sha512",
}

#: Hex digest length -> algorithm, used to validate Sysmon ``hashes`` pairs.
_HEX_LENGTH_TO_ALGORITHM: Dict[int, str] = {
    32: "md5",
    40: "sha1",
    64: "sha256",
    128: "sha512",
}

_URL_INFER_RE = re.compile(r"^(?:https?|ftps?)://", re.IGNORECASE)
_EMAIL_INFER_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DOMAIN_INFER_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def extract_alert_iocs(
    alert: Dict[str, Any], extra_fields: Optional[Sequence[str]] = None
) -> List[Tuple[str, str]]:
    """Return the de-duplicated observables of a Wazuh alert.

    :param alert: decoded Wazuh alert (the JSON object integratord writes to
        the ``*.alert`` temp file).
    :param extra_fields: optional dotted paths into the alert that should also
        be inspected; the observable type is inferred from the value shape.
    :returns: list of ``(obs_type, value)`` tuples, normalized and sorted by
        ``(type_rank, value)``.  Empty list for an alert without observable
        fields; never raises.

    Examples::

        >>> extract_alert_iocs(
        ...     {"srcip": "10.0.0.5",
        ...      "syscheck": {"sha256_after": "A" * 64}}
        ... )
        [('ipv4-addr', '10.0.0.5'), ('file', 'aaaa...')]
    """
    if not isinstance(alert, dict):
        return []

    found: Dict[Tuple[str, str], None] = {}

    def add(obs_type: str, value: Any) -> None:
        normalized = _normalize(obs_type, value)
        if normalized:
            found[(obs_type, normalized)] = None

    for path in _IP_FIELDS:
        _extract_ip_observable(_dig(alert, path), add)
    for path in _DOMAIN_FIELDS:
        add(OBS_DOMAIN, _dig(alert, path))
    for path in _URL_FIELDS:
        add(OBS_URL, _dig(alert, path))
    for path in _HASH_FIELDS:
        add(OBS_FILE, _dig(alert, path))

    _extract_sysmon_hashes(_dig(alert, _SYSMON_HASHES_FIELD), add)

    if extra_fields:
        for path in extra_fields:
            _extract_extra_field(_dig(alert, path), add)

    return sorted(
        found,
        key=lambda item: (_TYPE_ORDER.get(item[0], 99), item[1]),
    )


def normalize_observable(obs_type: str, value: Any) -> Optional[str]:
    """Normalize a single observable value; ``None`` when invalid/unsupported.

    This is a thin, exception-free wrapper around
    :func:`wazuh_stix_taxii.stix.normalize_value` used by the extraction code
    and available to callers that build observables from other sources.
    """
    return _normalize(obs_type, value)


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _dig(alert: Any, dotted_path: str) -> Any:
    """Return the value at ``dotted_path`` in a nested dict, or ``None``."""
    current = alert
    for key in dotted_path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(key)
        if current is None:
            return None
    return current


def _as_text(value: Any) -> Optional[str]:
    """Coerce an alert field value to a stripped string, or ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip()
    elif isinstance(value, (int, float)):
        text = str(value).strip()
    else:
        return None
    return text or None


def _normalize(obs_type: str, value: Any) -> Optional[str]:
    """Normalize ``value`` as ``obs_type``; return ``None`` when invalid."""
    text = _as_text(value)
    if not text:
        return None
    try:
        return normalize_value(obs_type, text)
    except (ValueError, TypeError):
        return None


def _extract_ip_observable(value: Any, add) -> None:
    """Extract an IPv4/IPv6 observable, tolerating ``ip:port`` forms.

    Wazuh core decoders emit bare addresses, but some cloud/EDR decoders keep
    the port (``data.srcip: "1.2.3.4:4567"``); a trailing port is stripped for
    IPv4 only (never guess with unbracketed IPv6).
    """
    text = _as_text(value)
    if not text:
        return
    candidate = text
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = None
    if address is not None:
        add(OBS_IPV4 if address.version == 4 else OBS_IPV6, candidate)
        return
    # IPv4 "a.b.c.d:port" / "a.b.c.d:port/path" style (AWS CloudTrail etc.).
    host, sep, port = candidate.rpartition(":")
    if sep and port and port.isdigit() and ":" not in host:
        try:
            if ipaddress.ip_address(host).version == 4:
                add(OBS_IPV4, host)
        except ValueError:
            return


def _extract_sysmon_hashes(value: Any, add) -> None:
    """Extract every file hash from a Sysmon ``ALG=digest,ALG=digest`` field."""
    pairs: List[Tuple[str, str]] = []
    if isinstance(value, dict):
        pairs = [(str(key), str(digest)) for key, digest in value.items()]
    elif isinstance(value, str):
        for part in value.split(","):
            if "=" not in part:
                continue
            algorithm, _, digest = part.partition("=")
            pairs.append((algorithm.strip(), digest.strip()))
    elif isinstance(value, (list, tuple)):
        for part in value:
            if isinstance(part, str) and "=" in part:
                algorithm, _, digest = part.partition("=")
                pairs.append((algorithm.strip(), digest.strip()))
    # Any other type (None, int, nested object) is silently ignored.

    for algorithm, digest in pairs:
        expected = _SYSMON_HASH_ALGORITHMS.get(algorithm.lower().replace(" ", ""))
        if expected is None:
            # Includes IMPHASH and unknown algorithms: not a STIX file hash.
            continue
        normalized = _normalize(OBS_FILE, digest)
        if not normalized:
            continue
        actual = _HEX_LENGTH_TO_ALGORITHM.get(len(normalized))
        if actual is not None and actual != expected:
            # Defensive: a SHA256= label with an MD5-length digest is malformed.
            continue
        add(OBS_FILE, normalized)


def _extract_extra_field(value: Any, add) -> None:
    """Infer the observable type of an ``extra_fields`` value and extract it."""
    text = _as_text(value)
    if not text:
        return

    # IP address (canonical) -- check before URL/domain heuristics.
    if _is_ip(text):
        _extract_ip_observable(text, add)
        return

    if _URL_INFER_RE.match(text):
        add(OBS_URL, text)
        return

    if _HEX_RE.fullmatch(text) and len(text) in _HEX_LENGTH_TO_ALGORITHM:
        add(OBS_FILE, text)
        return

    if _EMAIL_INFER_RE.match(text):
        add(OBS_EMAIL, text)
        return

    if _DOMAIN_INFER_RE.match(text):
        add(OBS_DOMAIN, text)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


__all__ = ["extract_alert_iocs", "normalize_observable"] + [
    "OBS_IPV4",
    "OBS_IPV6",
    "OBS_DOMAIN",
    "OBS_URL",
    "OBS_FILE",
    "OBS_EMAIL",
]

"""Minimal TAXII 2.1 client (stdlib only).

Implements the subset of the OASIS TAXII 2.1 specification needed to pull STIX
2.1 objects from a TAXII server:

* discovery (``GET /taxii2/`` -> ``api_roots``),
* collections (``GET <api-root>/collections/``),
* objects (``GET <api-root>/collections/<id>/objects/``) with ``added_after``
  and ``limit`` parameters and ``more``/``next`` pagination,
* HTTP Basic and Bearer authentication, custom CA bundle / TLS verification
  switch, optional proxy,
* retries with exponential backoff on 429 / 5xx / network errors.

The client raises :class:`TaxiiError` with an actionable message instead of
leaking ``urllib`` exceptions, so the sync CLI can report per-collection errors
and continue with the remaining collections.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Tuple

LOGGER = logging.getLogger("wazuh_stix_taxii.taxii")

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
STIX_MEDIA_TYPE = "application/stix+json;version=2.1"
#: Send both: discovery/collections endpoints expect TAXII, the objects
#: endpoint expects STIX (OASIS TAXII 2.1 §4.2). Some servers accept only one of
#: them for a given endpoint, so advertising both is the interoperable form.
ACCEPT_HEADER = STIX_MEDIA_TYPE + ", " + TAXII_MEDIA_TYPE
USER_AGENT = "wazuh-stix-taxii/0.1 (+https://github.com/)"

#: HTTP status codes that are worth retrying.
_RETRYABLE_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})


class TaxiiError(RuntimeError):
    """Raised for TAXII protocol / transport errors."""


class TaxiiClient:
    """TAXII 2.1 client configured from the ``taxii`` config section."""

    def __init__(self, config: Dict[str, Any]):
        section = config.get("taxii") or {}
        self.server_url = str(section.get("server_url") or "").strip()
        if not self.server_url:
            raise TaxiiError("taxii.server_url is empty")
        self.configured_api_root = section.get("api_root")
        self.collections_filter = [
            str(item) for item in (section.get("collections") or [])
        ]
        auth = section.get("auth") or {}
        self._auth_type = str(auth.get("type") or "none").lower()
        self._username = str(auth.get("username") or "")
        self._password = str(auth.get("password") or "")
        self._token = str(auth.get("token") or "")
        self.verify_ssl = bool(section.get("verify_ssl", True))
        self.ca_bundle = section.get("ca_bundle")
        self.timeout = int(section.get("timeout", 60))
        self.page_limit = int(section.get("page_limit", 1000))
        self.max_pages = int(section.get("max_pages", 200))
        self.proxy = section.get("proxy")
        retry = section.get("retry") or {}
        self.retry_attempts = max(1, int(retry.get("attempts", 3)))
        self.retry_backoff = max(0.0, float(retry.get("backoff", 2.0)))

        self.api_roots: List[str] = []
        self._collection_roots: Dict[str, str] = {}
        self._opener = self._build_opener()
        self.requests = 0
        self.pages = 0
        self.objects_seen = 0
        #: Value of the most recent ``X-Taxii-Date-Added-Last`` response header
        #: (TAXII 2.1 4.2.2.1) -- the preferred incremental cursor.
        self.last_added_header: Optional[str] = None
        self.last_response_headers: Dict[str, str] = {}

    # ------------------------------------------------------------------ setup
    def _build_opener(self) -> urllib.request.OpenerDirector:
        handlers: List[Any] = []
        if self.verify_ssl:
            context = ssl.create_default_context(cafile=self.ca_bundle or None)
        else:
            LOGGER.warning("TLS certificate verification is disabled for TAXII server")
            context = ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=context))
        if self.proxy:
            handlers.append(
                urllib.request.ProxyHandler(
                    {"http": self.proxy, "https": self.proxy}
                )
            )
        return urllib.request.build_opener(*handlers)

    def _auth_headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": ACCEPT_HEADER,
            "User-Agent": USER_AGENT,
        }
        if self._auth_type == "basic":
            token = base64.b64encode(
                f"{self._username}:{self._password}".encode("utf-8")
            ).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        elif self._auth_type == "bearer":
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    # ------------------------------------------------------------------ http
    @staticmethod
    def _join(base: str, path: str) -> str:
        if not base.endswith("/"):
            base += "/"
        return base + path.lstrip("/")

    def _request(
        self, url: str, params: Optional[Dict[str, Any]] = None
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """GET ``url`` and return ``(json_payload, headers)``.

        Retries retryable HTTP errors / network errors with exponential backoff,
        honouring ``Retry-After`` on 429.
        """
        if params:
            separator = "&" if urllib.parse.urlsplit(url).query else "?"
            url = url + separator + urllib.parse.urlencode(params)

        last_error: Optional[str] = None
        for attempt in range(1, self.retry_attempts + 1):
            self.requests += 1
            request = urllib.request.Request(url, headers=self._auth_headers())
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    raw = response.read()
                    headers = {
                        key.lower(): value for key, value in response.headers.items()
                    }
                    content_type = headers.get("content-type", "")
                    if "json" not in content_type.lower():
                        LOGGER.debug(
                            "TAXII response is not JSON content-type: %r (url=%s)",
                            content_type,
                            _redact(url),
                        )
                    try:
                        payload = json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise TaxiiError(
                            f"TAXII server returned invalid JSON for {_redact(url)}: {exc}"
                        )
                    if not isinstance(payload, dict):
                        raise TaxiiError(
                            f"TAXII server returned a non-object JSON payload for {_redact(url)}"
                        )
                    self.last_response_headers = headers
                    header_added = headers.get("x-taxii-date-added-last")
                    if header_added:
                        self.last_added_header = header_added.strip()
                    return payload, headers
            except urllib.error.HTTPError as exc:
                body = _read_http_error_body(exc)
                status = exc.code
                last_error = f"HTTP {status} for {_redact(url)}: {body}"
                if status in (401, 403):
                    raise TaxiiError(
                        f"TAXII authentication/authorisation failed (HTTP {status}). "
                        f"Check taxii.auth in the config. {body}"
                    ) from None
                if status == 404:
                    raise TaxiiError(
                        f"TAXII endpoint not found (HTTP 404): {_redact(url)}. "
                        "Check taxii.server_url / taxii.api_root; the server URL must "
                        "be the TAXII discovery URL (ends with /taxii2/) or an API root."
                    ) from None
                if status == 416:
                    raise TaxiiError(
                        f"TAXII range not satisfiable (HTTP 416): {_redact(url)}. "
                        "The added_after cursor may be invalid for this server."
                    ) from None
                if status == 400:
                    raise TaxiiError(
                        f"TAXII bad request (HTTP 400): {_redact(url)}: {body}"
                    ) from None
                if status not in _RETRYABLE_STATUS or attempt >= self.retry_attempts:
                    raise TaxiiError(
                        f"TAXII request failed after {attempt} attempt(s): {last_error}"
                    ) from None
                delay = self.retry_backoff ** (attempt - 1)
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                if retry_after:
                    try:
                        delay = max(delay, float(retry_after))
                    except ValueError:
                        pass
                LOGGER.warning(
                    "TAXII request failed (%s), retrying in %.1fs (attempt %d/%d)",
                    status,
                    delay,
                    attempt + 1,
                    self.retry_attempts,
                )
                time.sleep(min(delay, 60.0))
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                last_error = f"network error for {_redact(url)}: {reason}"
                if attempt >= self.retry_attempts:
                    raise TaxiiError(
                        f"TAXII request failed after {attempt} attempt(s): {last_error}"
                    ) from None
                delay = self.retry_backoff ** (attempt - 1)
                LOGGER.warning(
                    "TAXII network error (%s), retrying in %.1fs (attempt %d/%d)",
                    reason,
                    delay,
                    attempt + 1,
                    self.retry_attempts,
                )
                time.sleep(min(delay, 60.0))
        raise TaxiiError(last_error or "TAXII request failed")

    # ------------------------------------------------------------- discovery
    def discover(self) -> List[str]:
        """Return the TAXII API roots advertised by the server.

        ``taxii.server_url`` may be either the discovery endpoint (usually
        ``.../taxii2/``) or an API root.  Some TAXII servers do not implement
        discovery; in that case the configured URL is treated as an API root.
        """
        if self.configured_api_root:
            root = str(self.configured_api_root)
            if not root.endswith("/"):
                root += "/"
            self.api_roots = [root]
            LOGGER.debug("Using configured TAXII API root: %s", root)
            return list(self.api_roots)

        payload, _headers = self._request(self.server_url)
        roots = payload.get("api_roots")
        if isinstance(roots, list) and roots:
            self.api_roots = [self._normalise_root(str(root)) for root in roots]
            LOGGER.debug("TAXII discovery API roots: %s", self.api_roots)
            return list(self.api_roots)
        if "collections" in payload:
            # The URL is already an API root (servers may answer discovery and
            # collections on the same endpoint, or the user pointed at a root).
            root = self.server_url if self.server_url.endswith("/") else self.server_url + "/"
            self.api_roots = [root]
            LOGGER.debug("TAXII server_url is an API root: %s", root)
            return list(self.api_roots)
        raise TaxiiError(
            "TAXII discovery response has no 'api_roots' and no 'collections' key; "
            "check taxii.server_url (expected the TAXII discovery endpoint, e.g. "
            "https://host/taxii2/)"
        )

    def _normalise_root(self, root: str) -> str:
        parsed = urllib.parse.urlsplit(root)
        if parsed.scheme and parsed.netloc:
            return root if root.endswith("/") else root + "/"
        base = urllib.parse.urlsplit(self.server_url)
        absolute = urllib.parse.urlunsplit((base.scheme, base.netloc, root, "", ""))
        return absolute if absolute.endswith("/") else absolute + "/"

    # ------------------------------------------------------------ collections
    def list_collections(self) -> List[Dict[str, Any]]:
        """Return readable collections across the discovered API roots.

        Each item is the raw TAXII collection object (``id``, ``title``,
        ``description``, ``can_read``, ...).  The API root that owns the
        collection is remembered internally for :meth:`iter_pages`.
        """
        if not self.api_roots:
            self.discover()
        collections: List[Dict[str, Any]] = []
        errors: List[str] = []
        for root in self.api_roots:
            try:
                payload, _headers = self._request(self._join(root, "collections/"))
            except TaxiiError as exc:
                errors.append(f"{_redact(root)}: {exc}")
                continue
            items = payload.get("collections")
            if not isinstance(items, list):
                errors.append(f"{_redact(root)}: no 'collections' key in response")
                continue
            for item in items:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                if item.get("can_read") is False:
                    continue
                collection_id = str(item["id"])
                if self.collections_filter and collection_id not in self.collections_filter:
                    continue
                if collection_id not in self._collection_roots:
                    self._collection_roots[collection_id] = root
                    collections.append(item)
        if not collections:
            details = "; ".join(errors) if errors else "no readable collections found"
            raise TaxiiError(
                "No readable TAXII collections found. "
                + (details if errors else "")
            )
        return collections

    def root_for_collection(self, collection_id: str) -> str:
        """Return the API root URL that owns ``collection_id``."""
        if collection_id in self._collection_roots:
            return self._collection_roots[collection_id]
        if self.configured_api_root:
            return self._normalise_root(str(self.configured_api_root))
        # Fall back to the first root; discovery will be run by the caller.
        if not self.api_roots:
            self.discover()
        return self.api_roots[0]

    # ----------------------------------------------------------------- objects
    def _objects_url(self, collection_id: str) -> str:
        root = self.root_for_collection(collection_id)
        return self._join(
            root, "collections/{}/objects/".format(urllib.parse.quote(collection_id, safe=""))
        )

    def iter_pages(
        self, collection_id: str, added_after: Optional[str] = None
    ) -> Iterator[List[Dict[str, Any]]]:
        """Yield pages (lists of STIX objects) for a collection.

        Pagination follows TAXII 2.1 section 5.4: the server returns
        ``more: true`` plus an **opaque** ``next`` value which the client sends
        back as the ``next`` query parameter on the same objects endpoint,
        together with the original query options (``added_after``/``limit``).
        """
        self.last_added_header = None
        url = self._objects_url(collection_id)
        base_params: Dict[str, Any] = {"limit": self.page_limit}
        if added_after:
            base_params["added_after"] = added_after
        params: Optional[Dict[str, Any]] = dict(base_params)
        page_count = 0
        seen_next_values: set = set()
        while True:
            payload, _headers = self._request(url, params=params)
            objects = payload.get("objects")
            if objects is None:
                objects = []
            if not isinstance(objects, list):
                raise TaxiiError(
                    f"TAXII objects response for collection {collection_id} has a "
                    "non-list 'objects' field"
                )
            page_count += 1
            self.pages += 1
            self.objects_seen += len(objects)
            yield [obj for obj in objects if isinstance(obj, dict)]

            more = bool(payload.get("more", False))
            next_value = payload.get("next")
            if not more:
                return
            if not next_value:
                # TAXII 2.1 section 3.5: when ``more`` is true and ``next`` is
                # empty the client may continue by sending ``added_after`` with
                # the value of the X-Taxii-Date-Added-Last response header.
                fallback = self.last_added_header
                if not _is_iso_timestamp(fallback):
                    return
                if fallback == base_params.get("added_after"):
                    return
                base_params = {"limit": self.page_limit, "added_after": str(fallback)}
                params = dict(base_params)
                continue
            if page_count >= self.max_pages:
                raise TaxiiError(
                    f"TAXII pagination limit reached ({self.max_pages} pages) for "
                    f"collection {collection_id}; increase taxii.max_pages or lower "
                    "taxii.page_limit"
                )
            token = str(next_value)
            if token in seen_next_values:
                raise TaxiiError(
                    f"TAXII pagination loop detected for collection {collection_id}"
                )
            seen_next_values.add(token)
            params = dict(base_params)
            params["next"] = token

    def iter_objects(
        self, collection_id: str, added_after: Optional[str] = None
    ) -> Iterator[Dict[str, Any]]:
        """Yield individual STIX objects for a collection (flattened pages)."""
        for page in self.iter_pages(collection_id, added_after=added_after):
            for stix_object in page:
                yield stix_object

    def fetch_collection(self, collection_id: str, added_after: Optional[str] = None) -> List[Dict[str, Any]]:
        """Convenience helper: return every object of a collection as a list."""
        return list(self.iter_objects(collection_id, added_after=added_after))


def _is_iso_timestamp(value: Optional[str]) -> bool:
    if not value or not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _read_http_error_body(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read()
    except Exception:  # pragma: no cover - defensive
        return ""
    try:
        text = raw.decode("utf-8", "replace").strip()
    except Exception:  # pragma: no cover - defensive
        return ""
    return text[:500]


_CREDENTIAL_RE = re.compile(r"(token|api[_-]?key|password)=([^&\s]+)", re.IGNORECASE)


def _redact(url: str) -> str:
    """Redact credentials that might appear in a URL query string."""
    return _CREDENTIAL_RE.sub(lambda match: f"{match.group(1)}=***", url)

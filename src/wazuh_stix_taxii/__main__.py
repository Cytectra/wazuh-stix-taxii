"""Allow ``python3 -m wazuh_stix_taxii`` as a shortcut for the sync CLI."""

from .sync import main

if __name__ == "__main__":  # pragma: no cover - module entry point
    raise SystemExit(main())

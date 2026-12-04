#!/var/ossec/framework/python/bin/python3
# -*- coding: utf-8 -*-
"""Thin launcher executed by ``wazuh-integratord`` for the STIX/TAXII integration.

wazuh-integratord (v4.14.11) only accepts integration names starting with
``custom-`` and executes ``/var/ossec/integrations/<name>``.  This launcher adds
the deployed Python package to ``sys.path`` and calls the real entry point
:func:`wazuh_stix_taxii.integration.main` with the exact integratord argv
(``argv[1]`` = alert JSON temp file, ``argv[2]`` = api_key, ``argv[3]`` =
hook_url, ``argv[4]`` = ``debug`` or empty, ``argv[5]`` = options temp file,
``argv[6]`` = timeout, ``argv[7]`` = retries).

Deployment layout (created by ``integration/install.sh``)::

    /var/ossec/wazuh-stix-taxii/              -> Python package root (this repo's src/)
    /var/ossec/integrations/custom-stix-taxii.py  -> this file
    /var/ossec/etc/wazuh-stix-taxii/config.json   -> config
    /var/log/wazuh-stix-taxii/integrations.log    -> JSON-lines integration log

Keep this file dependency-free (standard library only) and Python 3.8+
compatible: it runs with the Wazuh framework Python.
"""

import os
import sys

#: Package root installed by integration/install.sh.
DEFAULT_PACKAGE_ROOT = "/var/ossec/wazuh-stix-taxii"
#: Fallback log for import/deployment errors (integratord hides stdout/stderr
#: unless manager debug is enabled, so persist the error).
DEFAULT_LOG_FILE = "/var/log/wazuh-stix-taxii/integrations.log"


def _log_error(message):
    """Best-effort JSON line to the integration log; never raises."""
    try:
        import json
        from datetime import datetime, timezone

        line = json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "event": "integration_run",
                "status": "error",
                "stage": "launcher",
                "error": message,
                "code": 3,
            },
            separators=(",", ":"),
        )
        path = os.environ.get("WSTX_LOG_FILE") or DEFAULT_LOG_FILE
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, mode=0o750, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except Exception:  # noqa: BLE001 - launcher must never crash integratord
        pass


def _main():
    package_root = os.environ.get("WSTX_PACKAGE_ROOT") or DEFAULT_PACKAGE_ROOT
    if package_root and package_root not in sys.path:
        sys.path.insert(0, package_root)
    try:
        from wazuh_stix_taxii.integration import main as integration_main
    except Exception as exc:  # noqa: BLE001 - report deployment problems
        message = "cannot import wazuh_stix_taxii from {}: {!r}".format(package_root, exc)
        _log_error(message)
        sys.stderr.write("custom-stix-taxii: {}\n".format(message))
        return 3
    return integration_main(sys.argv)


if __name__ == "__main__":
    sys.exit(_main())

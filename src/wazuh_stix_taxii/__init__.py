"""wazuh-stix-taxii: STIX 2.1 / TAXII 2.1 threat-intelligence integration for Wazuh.

The package has two entry points:

* :mod:`wazuh_stix_taxii.sync` -- scheduled job that pulls TAXII collections and
  writes Wazuh CDB lists (native rule matching), executed with the Wazuh
  framework Python or any Python 3.8+ interpreter.
* :mod:`wazuh_stix_taxii.integration` -- ``wazuh-integratord`` custom script that
  enriches alerts with local indicator matches and re-injects them into Wazuh.

It uses only the Python standard library so that it can be deployed on a Wazuh
manager without installing third-party packages.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]

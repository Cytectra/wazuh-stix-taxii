# Security policy

## Supported versions

| Component | Supported | Notes |
|---|---|---|
| Wazuh 4.14.x + this integration | ✅ Security support | Primary production target |
| Wazuh 5.0.0-rc2 + this integration | ⚠️ Preview | Wazuh 5 is a release candidate; not production-certified |

## Reporting a vulnerability

Report vulnerabilities privately to the maintainer of your fork/deployment.
Do not open a public issue containing credentials, tokens, feed URLs with
embedded secrets, or production log excerpts.

Include:

- affected component (`install.sh`, sync, retro-hunt, plugin, dashboard)
- Wazuh version
- reproduction steps
- impact and any suggested fix

## Security model and hardening checklist

- Keep `config.json` at `640 root:wazuh` (Wazuh 4) or
  `640 root:wazuh-manager` (Wazuh 5).
- Never commit `config.json`, SQLite state, logs, or feed credentials.
- Run the Wazuh 5 sync timer as the `wazuh-manager` user, not root.
- Keep the Wazuh 5 settings backend on a private network; do not expose it to
  the public internet. The dashboard plugin requires an authenticated dashboard
  session but the backend must still be restricted at the network layer.
- Use a dedicated, least-privilege Wazuh indexer account for writing indicator
  documents and findings.
- Keep `taxii.verify_ssl=true`; use `wazuh5.findings_index` without changing
  the Wazuh-managed data stream mappings.
- Rotate TAXII and indexer credentials after sharing logs/screenshots.

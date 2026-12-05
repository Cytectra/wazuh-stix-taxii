"""Smoke tests for the repository's production assets (offline)."""

import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "src"))

from wazuh_stix_taxii.config import load_config


def test_wazuh5_example_config_is_valid_and_enabled():
    config = load_config(os.path.join(ROOT, "config", "wazuh5.example.json"))
    assert config["wazuh5"]["enabled"] is True
    assert config["wazuh5"]["findings_index"] == "wazuh-findings-v5-system-activity"


def test_wazuh4_example_config_is_valid_and_does_not_enable_wazuh5():
    config = load_config(os.path.join(ROOT, "config", "config.example.json"))
    assert config.get("wazuh5", {}).get("enabled") is False


def test_wazuh5_plugin_manifest_and_entrypoints():
    plugin = os.path.join(ROOT, "wazuh5-plugin")
    manifest = json.load(open(os.path.join(plugin, "opensearch_dashboards.json")))
    assert manifest["id"] == "wazuhStixTaxii"
    assert manifest["ui"] is True and manifest["server"] is True
    html = open(os.path.join(plugin, "server", "settings_app.html")).read()
    for marker in ('id="feed-modal"', 'id="delete-modal"',
                   "__stixThemeSync", "data-theme", "STIX/TAXII Feeds"):
        assert marker in html
    public = open(os.path.join(plugin, "target", "public",
                               "wazuhStixTaxii.plugin.js")).read()
    assert "__osdBundles__.define('plugin/wazuhStixTaxii/public'" in public
    assert "setAppTitle" in public


def test_shell_entrypoints_are_syntactically_valid():
    scripts = [
        "install.sh", "uninstall.sh", "verify.sh",
        "integration/install.sh", "integration/install-wazuh5.sh",
        "integration/uninstall-wazuh5.sh",
        "dashboard/import_dashboards.sh", "dashboard/import_wazuh5_dashboards.sh",
        "wazuh5-plugin/install.sh", "wazuh5-plugin/uninstall.sh",
    ]
    for script in scripts:
        result = subprocess.run(
            ["bash", "-n", os.path.join(ROOT, script)],
            capture_output=True, text=True,
        )
        assert result.returncode == 0, f"{script}: {result.stderr}"


def test_wazuh4_installer_dry_run(tmp_path):
    fake = tmp_path / "wazuh"
    (fake / "etc").mkdir(parents=True)
    (fake / "etc" / "ossec.conf").write_text(
        "<ossec_config><ruleset></ruleset></ossec_config>\n", encoding="utf-8")
    env = dict(os.environ, WAZUH_HOME=str(fake))
    result = subprocess.run(
        ["bash", os.path.join(ROOT, "install.sh"), "--dry-run", "--no-systemd",
         "--no-configure"],
        cwd=ROOT, env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_wazuh4_cdb_scale_switch_is_valid():
    config = load_config(os.path.join(ROOT, "config", "config.example.json"))
    assert config["output"]["cdb"]["enabled"] is True

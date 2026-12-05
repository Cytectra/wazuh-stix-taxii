# Multi-node upgrade

This is the operational runbook for upgrading the integration across a
multi-node Wazuh deployment without corrupting state or double-running sync.

It covers the **rolling upgrade of the integration**. Zero-downtime upgrade of
the `wazuh_cti` settings backend is a separate application change: the backend
currently stores state in SQLite and must run as one active instance.

## Scope

| Component | Multi-node upgrade |
|---|---|
| Wazuh 4 manager nodes | Rolling, one node at a time |
| Wazuh 5 manager nodes | No package change; upgrade singleton job/dashboards |
| Wazuh Indexer cluster | Follow the upstream Wazuh/OpenSearch upgrade procedure |
| Wazuh Dashboard nodes | Rolling, stateless |
| Sync / retro-hunt | Pause, upgrade singleton, resume |
| `wazuh_cti` settings backend | Active/passive only until PostgreSQL state exists |

## Before starting

```bash
# 1. Version and checksum of the release
sha256sum wazuh-stix-taxii-<version>.tar.gz

# 2. Back up the integration state on every manager
sudo tar czf /root/wazuh-stix-taxii-<version>-backup.tgz \
  /var/ossec/etc/wazuh-stix-taxii \
  /var/ossec/etc/lists/stix-* \
  /var/ossec/wazuh-stix-taxii 2>/dev/null || true

# 3. Confirm the Wazuh cluster is healthy
sudo /var/ossec/bin/cluster_control -l
sudo /var/ossec/bin/cluster_control -i

# 4. Pause the singleton sync timer/job
sudo systemctl stop wazuh-stix-taxii-sync.timer
# Kubernetes:
kubectl patch cronjob wazuh-stix-taxii-sync -p '{"spec":{"suspend":true}}'
```

Do not upgrade while a sync is running. Wait for the timer unit to become
inactive:

```bash
systemctl is-active wazuh-stix-taxii-sync.service   # should be inactive
```

## Wazuh 4 rolling upgrade

Upgrade **workers first**, then the master.

For each worker node, one at a time:

```bash
# copy the release to the node
scp wazuh-stix-taxii-<version>.tar.gz root@worker-01:/tmp/

# on the node: preserve existing config and state
sudo mkdir -p /opt/wazuh-stix-taxii-<version>
sudo tar xzf /tmp/wazuh-stix-taxii-<version>.tar.gz \
  -C /opt/wazuh-stix-taxii-<version>

# install package/rules only; do not start a per-node timer
sudo /opt/wazuh-stix-taxii-<version>/install.sh --no-systemd

# verify local configuration
sudo /var/ossec/bin/wazuh-analysisd -t
```

After each node:

```bash
sudo /var/ossec/bin/cluster_control -i
```

When all workers are healthy, upgrade the master and the singleton timer node.
Only the singleton node should own the timer.

After all nodes are on the same version:

```bash
# on the singleton sync node: run one full sync and publish lists
sudo systemctl start wazuh-stix-taxii-sync.service

# distribute the five lists to every manager
for host in worker-01 worker-02 master-01; do
  rsync -a --delete /var/ossec/etc/lists/stix-* "$host":/var/ossec/etc/lists/
done
```

Reload analysisd on every manager after the list copy. Then resume the timer:

```bash
sudo systemctl start wazuh-stix-taxii-sync.timer
```

If the release changes the SQLite schema, the upgrade must be backward
compatible for one release. Take a backup first and test the new version on one
worker before the whole cluster.

## Wazuh 5 multi-node upgrade

Managers do not run the integration package in Wazuh 5 mode. Upgrade the
**singleton sync/retro-hunt job** and the **dashboards**, not every manager.

```bash
# Kubernetes
kubectl patch cronjob wazuh-stix-taxii-sync -p '{"spec":{"suspend":true}}'
kubectl set image cronjob/wazuh-stix-taxii-sync \
  sync=registry.example/wazuh-stix-taxii:<version>
kubectl patch cronjob wazuh-stix-taxii-sync -p '{"spec":{"suspend":false}}'

# Dashboard plugin: one dashboard node at a time
sudo ./wazuh5-plugin/install.sh /usr/share/wazuh-dashboard
sudo systemctl restart wazuh-dashboard
```

Run one manual sync after the upgrade and confirm findings. Keep
`concurrencyPolicy: Forbid` for the CronJob.

## `wazuh_cti` backend upgrade

SQLite cannot be safely shared between active backend replicas. Use one of:

### Active/passive

1. Upgrade the passive node first.
2. Verify `/api/health`.
3. Stop the active node.
4. Move the VIP/load-balancer target to the upgraded passive node.
5. Upgrade the old active node.

There is a short write gap. Acceptable only if the settings UI may be briefly
unavailable.

### Zero-downtime (requires PostgreSQL)

The backend state layer must move from SQLite to PostgreSQL and use a database
advisory lock for the scheduler. Until that change is implemented, do not run
two active `wazuh_cti` instances against separate SQLite files and call it HA.

## Rollback

```bash
# restore package/config/state backup on the affected node
sudo tar xzf /root/wazuh-stix-taxii-<old-version>-backup.tgz -C /

# Wazuh 4: restart the manager after rule/list rollback
sudo /var/ossec/bin/wazuh-control restart

# Wazuh 5: re-point the singleton job to the previous image
kubectl set image cronjob/wazuh-stix-taxii-sync \
  sync=registry.example/wazuh-stix-taxii:<previous-version>
```

Then restart the singleton timer/job and run one full sync.

## Acceptance checks

- [ ] all manager nodes report the same integration version
- [ ] one sync leader only
- [ ] CDB lists identical on all Wazuh 4 managers
- [ ] analysisd reload succeeded on every manager
- [ ] Wazuh 5 findings continue without duplicate storms
- [ ] dashboards load on every dashboard node
- [ ] backend health is green
- [ ] rollback artifact exists and was tested

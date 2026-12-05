# Multi-node deployment

The current repository is **single-node** for sync, detection state, and the
Wazuh 5 settings backend. Wazuh Indexer and Wazuh Dashboard can already run as
clusters; the missing pieces are the control plane and shared state.

This document describes the supported way to make the integration multi-node
without pretending the current code is already HA.

## Target architecture

```text
                         TAXII 2.1
                             |
                    +--------v---------+
                    | Singleton job    |
                    | sync + retrohunt |
                    +--------+---------+
                             |
              +--------------+--------------+
              |                             |
      +-------v-------+             +-------v-------+
      | Wazuh manager |     ...     | Wazuh manager |
      | node 1        |             | node N        |
      +-------+-------+             +-------+-------+
              |                             |
              +--------------+--------------+
                             |
                    +--------v---------+
                    | Wazuh Indexer    |
                    | cluster          |
                    +--------+---------+
                             |
                    +--------v---------+
                    | Dashboard(s)     |
                    | stateless        |
                    +------------------+
```

## 1. Make sync and retro-hunt singleton

Never run the sync or Wazuh 5 retro-hunt timer on every manager node.

### Kubernetes CronJob

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: wazuh-stix-taxii-sync
spec:
  schedule: "*/15 * * * *"
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 2
      activeDeadlineSeconds: 1800
      template:
        spec:
          restartPolicy: OnFailure
          containers:
            - name: sync
              image: your-registry/wazuh-stix-taxii:1.1.0
              command: ["/bin/sh", "-c"]
              args:
                - >-
                  python -m wazuh_stix_taxii.sync --config /etc/wazuh-stix-taxii/config.json
                  && python -m wazuh_stix_taxii.retrohunt --config /etc/wazuh-stix-taxii/config.json
              volumeMounts:
                - name: config
                  mountPath: /etc/wazuh-stix-taxii
                  readOnly: true
          volumes:
            - name: config
              secret:
                secretName: wazuh-stix-taxii-config
```

For a non-Kubernetes deployment use a single systemd timer node:

```bash
# one node only
systemctl enable --now wazuh-stix-taxii-sync.timer
```

Use `flock` in the service if the timer can ever run twice:

```ini
ExecStart=/usr/bin/flock -n /run/wazuh-stix-taxii.lock \
  /usr/bin/python3 -m wazuh_stix_taxii.sync --config /etc/wazuh-stix-taxii/config.json
```

### Wazuh 5 retro-hunt idempotency

Wazuh 5 findings use deterministic `_id` values and `op_type=create`.
Concurrent retro-hunt jobs will not create duplicate findings for the same
event/indicator pair, but they still waste scan and indexer work. The singleton
job is the correct fix; deterministic IDs are only a safety net.

## 2. Share state for the settings backend

The Wazuh 5 settings plugin proxies to the external `wazuh_cti` backend. That
backend currently uses a local SQLite state database. SQLite is not a safe HA
database, especially not on NFS.

Choose one:

### Option A - one active backend (fastest)

- Run one `wazuh_cti` instance.
- Put it behind a private load balancer.
- Use an active/passive pair with a shared VIP if downtime matters.
- Keep SQLite on local disk of the active node.
- Point the plugin's `WAZUH_STIX_TAXII_BACKEND` at the VIP.

This is simple but still has a failover window. The scheduler must not run in
the passive node.

### Option B - shared PostgreSQL (true HA)

Change the `wazuh_cti` state layer from SQLite to PostgreSQL, then:

- run two or more backend replicas
- use a database advisory lock for the scheduler
- use a Kubernetes Deployment + Service
- make feed CRUD transactional in PostgreSQL
- keep the plugin pointed at the Service

This requires application work; SQLite file copying or NFS is not a substitute.

## 3. Wazuh 4 CDB distribution

Wazuh 4 native detection uses CDB lists on every manager node. With multiple
managers:

1. Run the sync only on the singleton sync node.
2. Publish the five CDB lists to every manager:
   ```bash
   rsync -a --delete \
     /var/ossec/etc/lists/stix-* \
     wazuh-node-01:/var/ossec/etc/lists/
   ```
   Repeat for each manager, or use Ansible/object storage.
3. Reload analysisd on each manager:
   ```bash
   python3 - <<'PY'
   import json, socket
   p = "/var/ossec/queue/sockets/analysis"
   payload = json.dumps({"command": "reload-ruleset"}).encode()
   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
   s.connect(p)
   s.sendall(len(payload).to_bytes(4, "little") + payload)
   print(s.recv(4096).decode())
   PY
   ```
4. Install `custom-stix-taxii.py` and its `<integration>` block on **every**
   manager.
5. Register the five `<list>` entries in every manager's `<ruleset>`.
6. For large stores, use event-driven-only mode:
   ```json
   {"output": {"cdb": {"enabled": false}}}
   ```
   and replicate the read-only SQLite store to each manager. Never write the
   store from more than one node.

The SQLite file used by integratord is read-only. A safe replication pattern is:

```text
sync node: write store and CDB
          |
          +--> rsync SQLite snapshot + lists to each manager
          |
manager:  integratord opens store read-only
```

Do not put the live writable SQLite database on NFS.

## 4. Indexer and dashboards

Already clusterable:

- point every manager and the sync job at the Wazuh Indexer cluster endpoint
- run multiple stateless Wazuh Dashboards behind a load balancer
- import the saved objects once; the dashboards read the shared indexer

## 5. Health, locks, and failover

Minimum production controls:

- one distributed sync lock (`flock`, PostgreSQL advisory lock, or Kubernetes
  CronJob `concurrencyPolicy: Forbid`)
- a readiness check before starting the timer
- alert if the last successful sync is older than two intervals
- alert if findings stop arriving
- test failover with the sync node down
- test one manager node down while CDB and integratord remain healthy

## 6. Upgrading the multi-node deployment

See [UPGRADE-MULTI-NODE.md](UPGRADE-MULTI-NODE.md) for the rolling upgrade
runbook: pause the singleton, workers first, master last, distribute lists,
resume, and roll back if a node fails its checks.

## 7. What still needs code work

| Item | Status |
|---|---|
| Singleton sync/retro-hunt | Operational change, no core code required |
| Wazuh 4 CDB replication | Operational change |
| Read-only SQLite replica per manager | Operational change |
| Wazuh 5 settings backend PostgreSQL | **Application change required** |
| Active/standby UI backend with scheduler lock | **Application change required** |
| Automated multi-node tests | Not implemented |
| HA manifests | Not included yet |

Until the PostgreSQL state layer and scheduler lock exist, the honest
multi-node capability is:

> **Multi-node detection and dashboards: yes, with singleton sync and CDB/state distribution. Multi-node settings backend: not yet built-in.**

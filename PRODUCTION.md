# Production readiness

## Supported production target

**Wazuh 4.14.x** with the native CDB + analysisd rules + integratord path is the
production target of this repository.

## Wazuh 5 status

Wazuh 5 is a **compatibility preview** in this repository. It has been tested
only against `5.0.0-rc2` (no stable Wazuh 5 image was available at test time).
The Wazuh 5 path currently uses a scheduled retro-hunt that writes WCS findings;
it does not use Wazuh 5 native content management (KVDB/decoders/rules/detectors)
and does not provide inline integratord enrichment.

Do not describe this repository as production-certified for Wazuh 5 until all of
the following are true:

- [ ] Wazuh 5 GA is available and tested by this repository's CI/lab.
- [ ] A native Wazuh 5 content-management adapter exists (KVDB, root decoder,
      child decoders, rules, promotion, and detector creation).
- [ ] The Wazuh 5 settings UI backend is packaged and self-contained, or the
      external `wazuh_soc` backend is versioned and tested as a dependency.
- [ ] The Wazuh 5 dashboard plugin is built with the official OSD plugin
      pipeline and validated against the supported Wazuh 5 dashboard version.
- [ ] The sync timer runs as a non-root dedicated user with sandboxing.
- [ ] Authentication/authorization between dashboard plugin and backend is
      reviewed, including secret storage and network exposure.
- [ ] A security review and upgrade/rollback test have been completed.

## Completed production hardening

- Wazuh 5 timer runs as `wazuh-manager`, not root.
- systemd hardening: `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
  `ProtectHome`, `CapabilityBoundingSet=`, address-family restriction.
- Wazuh 5 state and lists moved to `/var/lib/wazuh-stix-taxii`; config remains
  `640 root:wazuh-manager`.
- CI runs Python unit tests, shell syntax checks, and Node syntax checks.
- `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md` are included.
- No credentials or private keys are present in the repository.

## Recommended rollout

1. Deploy and validate Wazuh 4.14.x production path.
2. Use Wazuh 5 mode only in a lab/preview environment.
3. Re-test after each Wazuh 5 release candidate/GA.
4. Promote Wazuh 5 only after the checklist above is complete.

<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

## [Unreleased]

## [1.2.0] - 2027-01-01

### Added
- **Scenario `07-sbom-diff-and-optin-oci-v11` (Wave 4.2 Ground-Truth):** Added 7th offline Ground-Truth scenario exercising `@sinfallas/mcp-dockerhub-rest v1.3.0` (`REQ-031..REQ-033`) over real loopback HTTP:
  - Verifies default empty `DOCKERHUB_OCI_EXTRA_REGISTRIES` blocks `registry: 'ghcr.io'` fail-closed (`SSRF_BLOCKED`).
  - Verifies malicious `WWW-Authenticate: Bearer realm="https://evil.attacker.example/token"` aborts fail-closed (`SSRF_BLOCKED`).
  - Verifies opt-in GHCR Bearer token challenge/caching and anonymous Zot OCI 1.1 Referrers Tag Schema (`sha256-<hex>`) fallback.
  - Verifies real MCP `InMemoryTransport` `hub_diff_sbom_attestations` DSSE CycloneDX + SPDX SBOM diffing (`added_packages`, `removed_packages`, `changed_packages`, `signers`) and fail-closed `> 2 MiB` attestation blob `SSRF_BLOCKED` enforcement.

### Changed
- Aligned Scenarios `01` & `02` (`20` `sre-ro` read-only tools including `hub_diff_sbom_attestations`), `test/harness.test.mjs`, `test/test_spawn-sandbox.bats`, `architecture/mcp-dockerhub-lab.calm.json`, `README.md`, and `llms.txt` to `v1.2.0` (`7/7` offline scenarios targeting `@sinfallas/mcp-dockerhub-rest v1.3.0`).

## [1.1.0] - 2026-12-31

### Added
- QA-11X v3 Enterprise Thin-Repo governance hydration (`.qa-11x.json` v3, `AGENTS.md` Thin-Repo Connector, `ROADMAP.md`, `docs/adr/0001-record-architecture-decisions.md`, `.github/CODEOWNERS`, `docker-compose.qa.yml`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml`, and `scripts/{qa,verificar-secretos,auditar-infra,limpieza,actualizar-grafos-graphify}.sh`).
- Real-world BATS behavioral test suite (`test/test__sandbox-path-guard.bats`, `test/test_spawn-sandbox.bats`, `test/test_clean-sandbox.bats`, `test/test_run-lab.bats`, `test/test_scripts.bats` — 23 assertions) and Node.js harness unit suite (`test/harness.test.mjs` — 4 assertions) run inside serialized non-root read-only offline Docker.
- Runtime `scenarios/` Zero-Footprint SHA-256 integrity verification before and after every lab execution.
- Upstream `@sinfallas/mcp-dockerhub-rest` `v1.1.0`–`v1.2.0` Ground-Truth verification coverage (`sre-ro` MCP tool annotations, deterministic `HUB-SEC-001..016` non-`SKIPPED` & positive drift `FAIL`, SARIF `baseline_file` forwarding, DNS-resolved SSRF blocking, `REQ-027` HTTP JSON-RPC batch `400` + `DOCKERHUB_DATA_DIR` `FILE_PERMISSION_ERROR` escape & positive `mutToken` `0600` SARIF export, `REQ-028` IPv6/IPv4-mapped/NAT64/TEST-NET SSRF & cross-origin `307` `Authorization`/`Cookie` stripping, `REQ-029` cross-process portable Safe Mode + `0600` anti-replay journal, and OciClient `401`/`429`/`503` circuit-breaker resilience).

### Fixed
- Fixed 3 `UNREFERENCED_CONTROL` FINOS CALM 1.2 violations in `architecture/mcp-dockerhub-lab.calm.json`.
- Hardened `harness/fake-hub-oci/server.mjs`: explicit allowlist for known OCI tags/digests returning `404 MANIFEST_UNKNOWN` for all unknown references, `/v2/repositories/acme/webapp/webhooks` route, and URL-decoded OCI config blob route.
- Hardened `harness/run-lab.sh`: `LC_ALL=C` byte accounting, pre-sandbox `with_lab_lock` fail-closed `flock` serialization across `sandbox`/`scenario`/`all`/`clean` with full parent-symlink & directory lock-path validation, non-quiet `--log-dir` validation + `0700` enforcement, `--dest` rejection on `sandbox`, strict `0`/`1`/`2` exit-code normalization, host `EUID=0` rejection, broken `.env*` symlink rejection, RFC 8259 control-char escaping, and mathematically bounded PASS (`<= 2048` B) & FAIL (`<= 8192` B) JSON envelopes.
- Hardened `docker-compose.qa.yml` (`init: true`, `read_only: true`, scoped `tmpfs`), `scripts/qa.sh` (`flock` serialization + `QA_MAX_CONCURRENT_CONTAINERS=1`), `scripts/verificar-secretos.sh` (removed `MCP_DOCKERHUB_SKIP_TRIVY`, recursive git globs, symlink rejection, fail-closed `stat`, hardened read-only offline Trivy container), `scripts/auditar-infra.sh` (`--scanners misconfig` + hardened Trivy container), `scripts/actualizar-grafos-graphify.sh`, `scripts/limpieza.sh` (unsafe root guard + recursive cleanup), `harness/{spawn,clean}-sandbox.sh` (`cd -P`, `umask 077`), `Makefile` (separated `clean` and `qa-clean`), `lefthook.yml`, `AGENTS.md`, and `llms.txt`.
- Parsed and enforced every `scenarios/*/expected-findings.json` manifest assertion ID at runtime in `harness/verify-lab.mjs`; strengthened Scenarios 01, 02, 04, and 06 with real MCP tool annotations, positive drift & `HUB-SEC` status assertions, DNS-resolver SSRF checks, and positive HTTP `mutToken` SARIF export verification.

## [1.0.0] - 2026-12-24

### Added
- Initial `QA-LAB-11X-STD` Ground-Truth Lab for `@sinfallas/mcp-dockerhub-rest` `v1.0.0`.
- Rule Zero non-root offline harness (`--network none`, `--read-only`, `--cap-drop=ALL`, `:ro` upstream mount, `.env*` `/dev/null` masking, Dual-UX `--json <= 2 KB`).
- Local loopback Docker Hub API v2 + OCI Registry v2 chaos simulator (`harness/fake-hub-oci/server.mjs`) and `6` trimodal/adversarial scenarios (`01`..`06`).
- FINOS CALM 1.2 architecture model (`architecture/mcp-dockerhub-lab.calm.json`).

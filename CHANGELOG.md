<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

## [Unreleased]

### Added
- QA-11X v3 Enterprise Thin-Repo governance hydration (`.qa-11x.json` v3, `AGENTS.md` Thin-Repo Connector, `ROADMAP.md`, `docs/adr/0001-record-architecture-decisions.md`, `.github/CODEOWNERS`, `docker-compose.qa.yml`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml`, and `scripts/{qa,verificar-secretos,auditar-infra,limpieza,actualizar-grafos-graphify}.sh`).
- Real-world BATS behavioral test suite (`test/test__sandbox-path-guard.bats`, `test/test_spawn-sandbox.bats`, `test/test_clean-sandbox.bats`, `test/test_run-lab.bats`, `test/test_scripts.bats` — 19 assertions) run inside non-root offline Docker.
- Runtime `scenarios/` Zero-Footprint SHA-256 integrity verification before and after every lab execution.
- Upstream `@sinfallas/mcp-dockerhub-rest` `v1.1.0` Ground-Truth verification coverage (`REQ-027` HTTP JSON-RPC batch `400`, `DOCKERHUB_DATA_DIR` confinement & RO `403` on local SARIF write; `REQ-028` IPv6/IPv4-mapped/NAT64/TEST-NET SSRF & cross-origin `307` `Authorization`/`Cookie` stripping; `REQ-029` cross-process portable Safe Mode + `0600` anti-replay journal; OciClient `401`/`429`/`503` circuit-breaker resilience; `HUB-SEC-016` verified baseline drift).

### Fixed
- Fixed 3 `UNREFERENCED_CONTROL` FINOS CALM 1.2 violations in `architecture/mcp-dockerhub-lab.calm.json`.
- Fixed simulator webhooks route (`/v2/repositories/acme/webapp/webhooks`) and URL-decoded OCI config blob route so `HUB-SEC-007` and OCI `config.labels` evaluate deterministically instead of silently skipping.
- Hardened `harness/run-lab.sh`: host `EUID=0` rejection, strict allowlist validation of `CMD` before log file creation (blocking path traversal), safe `--log-dir` outside-repo & anti-symlink checks, `flock` lockfile serialization for `QA_MAX_CONCURRENT_CONTAINERS=1`, `umask 077` `0600` log creation, broken `.env*` symlink rejection, RFC 8259 control-char escaping, and byte-bounded FAIL JSON (`<= 8192` bytes).
- Parsed and enforced every `scenarios/*/expected-findings.json` manifest assertion ID at runtime in `harness/verify-lab.mjs`; eliminated nonexistent `require_n_minus_1` argument, added non-SemVer `prev-release` tag for genuine `D2_PROTECTED_N_MINUS_1` coverage, and verified end-to-end HTTP `hub_search_public` `SEC-17` sanitization and NDJSON audit parsing.

## [1.0.0] - 2026-12-24

### Added
- Initial `QA-LAB-11X-STD` Ground-Truth Lab for `@sinfallas/mcp-dockerhub-rest` `v1.0.0`.
- Rule Zero non-root offline harness (`--network none`, `--read-only`, `--cap-drop=ALL`, `:ro` upstream mount, `.env*` `/dev/null` masking, Dual-UX `--json <= 2 KB`).
- Local loopback Docker Hub API v2 + OCI Registry v2 chaos simulator (`harness/fake-hub-oci/server.mjs`) and `6` trimodal/adversarial scenarios (`01`..`06`).
- FINOS CALM 1.2 architecture model (`architecture/mcp-dockerhub-lab.calm.json`).

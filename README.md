<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `mcp-dockerhub-lab`

Independent **Zero-Footprint Ground-Truth Laboratory** (`QA-LAB-11X-STD`, QA-11X v3 Enterprise) for [`@sinfallas/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest) (`v1.3.0+`).

Exercises the real compiled `/upstream/dist/*` (`../mcp-dockerhub-rest` mounted strictly `:ro` with `.env*` permission/symlink checks and `/dev/null` masking) inside a `flock`-serialized, offline (`--network none`), non-root, read-only Docker container (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--cap-drop=ALL`, pinned `@sha256:` image) against **7 manifest-enforced trimodal and adversarial scenarios**:

1. `01-virgin-tty-fileguard-offline` — Interactive TTY anti-hang (`QA-CLI-TTY-01`), cleartext secret flag exit `6`, real CLI exit `6` on insecure `0644`/symlink inventory, `DOCKERHUB_OFFLINE=true` (`0` egress), and default `sre-ro` (`20` tools verified over `InMemoryTransport` with `readOnlyHint=true`, `destructiveHint=false`).
2. `02-nominal-sre-ro-oci-sarif` — Real MCP SDK `InMemoryTransport` (`20` tools, `4` resources, `4` prompts), OCI Registry v2 multi-arch index/config labels/referrers/`RateLimit-*`, `hub_verify_ops11x_digest` (`rollback_digest`, `required_platforms`, synthetic-digest `404` negative check), deterministic `HUB-SEC-001..016` (non-`SKIPPED` `001..015`, exact `PASS`/`WARN`/`FAIL` expectations, positive baseline drift `FAIL` + tampered baseline fail-closed), and `0600` SARIF 2.1.0 (with `baseline_file` forwarding) + portable basename `.sha256` with `0` secret leaks.
3. `03-safe-mode-prune-d1-d8` — `D1` protected repo block, explicit `D2`/`D3` `skipped_protected` proofs (`latest`, SemVer, non-SemVer `N-1`, immutable), `D8` shared digest warning (`0` false reclaim), HMAC tamper/TTL/anti-replay rejection, and `REQ-029` cross-process portable Safe Mode + `0600` anti-replay journal execution.
4. `04-adversarial-d5-d6-d7-ssrf-retired` — `D5` repo-delete gate, `D6` token/org write gates, non-overridable `D7` self-token revocation lock, real `createWebhook` SSRF/IPv6/IPv4-mapped/NAT64/TEST-NET & DNS-resolved private IP blocks, `REQ-028` cross-origin `307` `Authorization`/`Cookie` stripping, and `HubClient.get()` local `RETIRED_ENDPOINT_FORBIDDEN` (`0` egress) on Dec-2023 Image Management routes.
5. `05-degraded-ratelimit-circuit-plan` — Verified `429 Retry-After` bounded backoff (`>= 1000ms`), virtual-clock concurrent JWT expiry single-flight refresh + `401` retry, Hub & OCI `401`/`429`/3x `503` circuit-breaker open fast-fail, and Personal-account `PLAN_FEATURE_UNAVAILABLE` degradation on audit logs.
6. `06-streamable-http-rbac-sec17-audit` — Hardened Stateless Streamable HTTP (`401`/`403`/`415`/`413`, `REQ-027` JSON-RPC batch `400`, `0600` RBAC YAML scope checks, RO `403` on local SARIF write, `DOCKERHUB_DATA_DIR` `FILE_PERMISSION_ERROR` escape rejection + positive `mutToken` `0600` SARIF export, 6 OWASP OSHP headers, `/healthz`, `/metrics`), end-to-end HTTP `hub_search_public` `SEC-17` prompt injection sanitization, and parsed `SEC-06` `0600` NDJSON audit redaction.
7. `07-sbom-diff-and-optin-oci-v11` — Wave 4.2 (`REQ-031..REQ-033`) verification: default-empty `DOCKERHUB_OCI_EXTRA_REGISTRIES` fail-closed `SSRF_BLOCKED`, malicious `WWW-Authenticate` Bearer realm `SSRF_BLOCKED`, opt-in GHCR Bearer token challenge/caching + Zot OCI 1.1 Referrers Tag Schema (`sha256-<hex>`) fallback, real MCP `InMemoryTransport` `hub_diff_sbom_attestations` DSSE CycloneDX/SPDX diffing, and `> 2 MiB` attestation blob `SSRF_BLOCKED` cap.

## Usage

```bash
# Ensure ../mcp-dockerhub-rest/dist/ is compiled first
(cd ../mcp-dockerhub-rest && ./scripts/qa.sh build)

# Run QA-11X harness lint, 23 BATS + 4 Node unit tests, and offline Trivy scans
./scripts/qa.sh all

# Run all 7 Ground-Truth scenarios (Dual-UX minified JSON <= 2 KB PASS / <= 8 KB FAIL, 0 ANSI)
./harness/run-lab.sh --json all

# Run a single scenario or purge the disposable sandbox
./harness/run-lab.sh --json scenario 03-safe-mode-prune-d1-d8
./harness/run-lab.sh --json clean
```

<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `mcp-dockerhub-lab`

Independent **Zero-Footprint Ground-Truth Laboratory** (`QA-LAB-11X-STD`) for [`@sinfallas/mcp-dockerhub-rest`](https://github.com/tecno-consultores/mcp-dockerhub-rest).

Exercises the real compiled `/upstream/dist/*` (`../mcp-dockerhub-rest` mounted strictly `:ro` with `.env*` masked via `/dev/null`) inside an offline (`--network none`), non-root, read-only Docker container (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--cap-drop=ALL`, pinned `@sha256:` image) against **6 trimodal and adversarial scenarios**:

1. `01-virgin-tty-fileguard-offline` — Interactive TTY anti-hang (`QA-CLI-TTY-01`), cleartext secret flag exit `6`, insecure `0644`/symlink inventory rejection, `DOCKERHUB_OFFLINE=true` (`0` egress), and default `sre-ro` (`19` read-only tools).
2. `02-nominal-sre-ro-oci-sarif` — Real MCP SDK `InMemoryTransport` (`19` tools, `4` resources, `4` prompts), OCI Registry v2 multi-arch index/labels/referrers/`RateLimit-*`, `hub_verify_ops11x_digest` (`N-1` + non-synthetic digest), `HUB-SEC-001..016`, and `0600` SARIF 2.1.0 + `.sha256` with `0` secret leaks.
3. `03-safe-mode-prune-d1-d8` — `D1` protected repo block, `D2`/`D3` exclusion of `latest`/SemVer/`N-1`/immutable tags, `D8` shared digest warning (`0` false reclaim), HMAC tamper/TTL/anti-replay rejection, and verified live deletion of eligible tags only.
4. `04-adversarial-d5-d6-d7-ssrf-retired` — `D5` repo-delete gate, `D6` token/org write gates, non-overridable `D7` self-token revocation lock, SSRF private/IMDS/non-HTTPS webhook blocks, and local `RETIRED_ENDPOINT_FORBIDDEN` (`0` egress) on Dec-2023 Image Management routes.
5. `05-degraded-ratelimit-circuit-plan` — `429 Retry-After` bounded backoff, concurrent JWT expiry single-flight (`1` token refresh) + `401` retry, 3x `503` circuit-breaker open fast-fail, and Personal-account `PLAN_FEATURE_UNAVAILABLE` degradation on audit logs.
6. `06-streamable-http-rbac-sec17-audit` — Hardened Stateless Streamable HTTP (`401`/`403`/`415`/`413`, `0600` RBAC YAML scope checks, 6 OWASP OSHP headers, `/healthz`, `/metrics`), `SEC-17` prompt injection sanitization, and `SEC-06` `0600` NDJSON audit redaction.

## Usage

```bash
# Ensure ../mcp-dockerhub-rest/dist/ is compiled first
(cd ../mcp-dockerhub-rest && ./scripts/qa.sh build)

# Run all 6 scenarios (Dual-UX minified JSON <= 2 KB, 0 ANSI)
./harness/run-lab.sh --json all

# Run a single scenario or purge the disposable sandbox
./harness/run-lab.sh --json scenario 03-safe-mode-prune-d1-d8
./harness/run-lab.sh --json clean
```

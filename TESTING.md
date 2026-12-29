<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing — `mcp-dockerhub-lab`

All linters, BATS behavioral suites, Node harness unit tests, Trivy offline scans, and Ground-Truth lab scenarios execute strictly inside serialized offline non-root Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none`, `--read-only`, `--cap-drop=ALL`, pinned `@sha256:` digests).

## Commands

```bash
# 1. Full QA-11X gate (ShellCheck, Node syntax check, 23 BATS + 4 Node unit tests, Trivy secret & IaC scans)
./scripts/qa.sh all

# 2. All 6 Ground-Truth scenarios against compiled ../mcp-dockerhub-rest/dist/ (:ro) + clean
./scripts/qa.sh lab
# Or directly:
./harness/run-lab.sh --json all
./harness/run-lab.sh --json clean

# 3. Individual QA stages (also available via Makefile targets qa-lint, qa-unit, qa-security, qa-all)
./scripts/qa.sh lint
./scripts/qa.sh unit
./scripts/qa.sh security
```

## Verification Guarantees

- **Zero-Footprint SHA-256:** `harness/run-lab.sh` computes and asserts identical SHA-256 checksums across `scenarios/` before and after every `scenario`/`all` run; both `mcp-dockerhub-lab` and `../mcp-dockerhub-rest` retain zero tracked diffs after `clean`.
- **Manifest-Driven Assertions:** `harness/verify-lab.mjs` parses each `scenarios/*/expected-findings.json` manifest and fails closed if any declared assertion ID is not verified at runtime.
- **BATS Behavioral Proof (`test/*.bats`):** 23 real-world assertions cover `_sandbox-path-guard.sh`, `spawn-sandbox.sh`, `clean-sandbox.sh`, `run-lab.sh` (Dual-UX `<= 2 KB` PASS / `<= 8 KB` FAIL JSON, `-q` mode, `0` ANSI, pre-sandbox `flock` contention, `SEC-01`, Rule Zero `docker run` flags, exit-code normalization, Zero-Footprint SHA-256 tamper detection, non-quiet `--log-dir`, `--dest` block), and `scripts/*.sh` (recursive/symlink/git-tracked secret checks, Trivy Rule Zero flags, `limpieza.sh`).
- **Node Harness Unit Proof (`test/harness.test.mjs`):** 4 unit tests verify `loadAndValidateManifest`, `parseCliSelection`, `SCENARIOS` parity, and `LabHubOciSimulator` (`404 MANIFEST_UNKNOWN`, `400` malformed URI encoding, `410` retired routes).

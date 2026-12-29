<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0001. Record Architecture Decisions and QA-11X Governance

- **Date:** 2026-12-29
- **Status:** Accepted

## Context
`mcp-dockerhub-lab` (`v1.1.0`, stack: `bash-scripts` + offline Node.js Ground-Truth verifier) adopts Standard QA-11X v3 at tier `enterprise` while preserving its strict Zero-Footprint Ground-Truth Lab role (`QA-LAB-11X-STD`) against sibling `../mcp-dockerhub-rest`.

## Decision
1. Record significant architectural decisions as ADRs under `docs/adr/` and maintain the FINOS CALM 1.2 model in `architecture/mcp-dockerhub-lab.calm.json`.
2. Execute 100% of linters (`shellcheck`, `node --check`), BATS behavioral suites, Trivy offline scans, and Ground-Truth lab verifications strictly inside serialized non-root offline Docker containers (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--network none`, `--cap-drop=ALL`, pinned `@sha256:` digests).
3. Enforce Zero-Footprint SHA-256 verification on `scenarios/` and byte-bounded Dual-UX JSON output (`<= 2 KB` PASS, `<= 8 KB` FAIL, `0` ANSI).

## Consequences
- Persistent, auditable architectural and security governance across all harness scripts, simulator routes, and verification scenarios.
- Zero host toolchain pollution and zero mutations to upstream `../mcp-dockerhub-rest`.

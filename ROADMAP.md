<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Living Roadmap — `mcp-dockerhub-lab`

> **Pattern A Policy (Living Roadmap):** track only active and planned milestones here. Completed deliveries are recorded in [`CHANGELOG.md`](CHANGELOG.md). Currently all `v1.2.0` Ground-Truth Lab milestones are delivered; no unstarted milestones are scheduled.

## Active & Planned Milestones

| Milestone | Scope | Priority | Status | Progress |
| :--- | :--- | :--- | :--- | :--- |
| *(none)* | All 6 trimodal/adversarial scenarios, BATS + Node unit suites, and QA-11X v3 Enterprise governance gates are delivered. | — | — | — |

## Integration Contracts

- **Upstream Target (`../mcp-dockerhub-rest`):** Mounted strictly read-only (`:ro`) with compiled `dist/` verified offline; any upstream `.env*` files are verified `<= 0600` (including symlink check) and masked via `/dev/null`.
- **QA-LAB-11X-STD Dual-UX:** `./harness/run-lab.sh [--json|-q] <all|scenario <name>|sandbox|clean|help>` guarantees minified RFC 8259 JSON (`<= 2 KB` PASS, `<= 8 KB` FAIL), `0` ANSI escape sequences, exit codes `0`/`1`/`2`, pre-sandbox `flock` serialization, and unchanged `scenarios/` SHA-256 checksums.

## Out of Scope / Non-Goals

- Never mutate `../mcp-dockerhub-rest` or tracked files under `scenarios/` during lab runs.
- Never mount `/var/run/docker.sock`, run as root (`EUID=0`), or open outbound network egress (`--network none`).
- Never store real credentials, tokens, or `.env` files in this repository (`FAKE_TEST_ONLY_*` placeholders only).

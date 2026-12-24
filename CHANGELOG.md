<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

## [Unreleased]

## [1.0.0] - 2026-12-24

### Added
- Initial `QA-LAB-11X-STD` Ground-Truth Lab for `@sinfallas/mcp-dockerhub-rest` `v1.0.0`.
- Rule Zero non-root offline harness (`--network none`, `--read-only`, `--cap-drop=ALL`, `:ro` upstream mount, `.env*` `/dev/null` masking, Dual-UX `--json <= 2 KB`).
- Local loopback Docker Hub API v2 + OCI Registry v2 chaos simulator (`harness/fake-hub-oci/server.mjs`) and `6` trimodal/adversarial scenarios (`01`..`06`).
- FINOS CALM 1.2 architecture model (`architecture/mcp-dockerhub-lab.calm.json`).

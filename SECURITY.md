<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Security Policy — `mcp-dockerhub-lab`

- Strictly offline (`--network none`), non-root, read-only rootfs, `--cap-drop=ALL`, zero `/var/run/docker.sock` mounts.
- Upstream `../mcp-dockerhub-rest` is mounted `:ro` and any `.env*` files are verified `<= 0600` and masked via `/dev/null`.
- All tokens and credentials inside `harness/` and `scenarios/` are synthetic `FAKE_TEST_ONLY_*` placeholders (`SEC-06`).

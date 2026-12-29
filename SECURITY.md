<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Security Policy — `mcp-dockerhub-lab`

- Strictly offline (`--network none`), non-root (host `EUID=0` refused), read-only rootfs, `--cap-drop=ALL`, `flock`-serialized (`QA_MAX_CONCURRENT_CONTAINERS=1`), zero `/var/run/docker.sock` mounts.
- Upstream `../mcp-dockerhub-rest` is mounted `:ro`; any `.env*` files are verified `<= 0600`, symlinks are refused fail-closed (`SEC-01`), and regular `.env*` files are masked via `/dev/null`.
- All tokens and credentials inside `harness/`, `scenarios/`, and `test/` are synthetic `FAKE_TEST_ONLY_*` placeholders (`SEC-06`), verified by `./scripts/verificar-secretos.sh` and `./scripts/auditar-infra.sh --offline`.

# AGENTS.md — `mcp-dockerhub-lab` (QA-11X Ground-Truth Lab)

- **Role:** Independent Zero-Footprint Ground-Truth laboratory for sibling repo `../mcp-dockerhub-rest`.
- **Rule Zero:** Strictly 1 non-root Docker container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`), pinned `@sha256:` digest, `:ro` upstream mount, `--network none`, `--read-only`, `--cap-drop=ALL`, zero `/var/run/docker.sock` mounts.
- **Immutability:** Never modify `scenarios/` fixtures during runs; always copy into disposable `/tmp/mcp-dockerhub-lab-sandbox` via `./harness/spawn-sandbox.sh`.
- **Dual-UX:** `./harness/run-lab.sh [--json|-q] <all|scenario <name>|sandbox|clean|help>` (`<=2KB` PASS JSON, `<=8KB` FAIL JSON, `0` ANSI, exit `0`/`1`/`2`).
- **Secret Hygiene (`SEC-06`):** Only `FAKE_TEST_ONLY_*` synthetic markers; never mount real `.env*` secrets (fail closed if upstream `.env*` > `0600` and mask via `/dev/null`).

---

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `mcp-dockerhub-lab` enforces **Enterprise QA-11X** (stacks: `bash-scripts`, tier: `enterprise`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in the user's prompt language; write commits, code, and docs strictly in **English**.
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: enterprise | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; tier confirmed `enterprise`; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/audits in non-root ephemeral Docker (`./scripts/qa.sh` / `make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none --read-only --cap-drop=ALL` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve BATS (`test/*.bats`), Node harness unit tests (`test/harness.test.mjs`), and Ground-Truth scenarios (`6/6`); (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

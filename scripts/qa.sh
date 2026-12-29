#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root ephemeral Docker QA runner for mcp-dockerhub-lab (single source of truth for Makefile, hooks & CI).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_LAB_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

run_bash_qa() {
  QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f "${REPO_ROOT}/docker-compose.qa.yml" \
    run --rm -T bash-qa "$@"
}

run_node_qa() {
  QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f "${REPO_ROOT}/docker-compose.qa.yml" \
    run --rm -T node-qa "$@"
}

CMD="${1:-all}"
if [ "$#" -gt 1 ]; then
  echo "ERROR: Unknown argument: $2" >&2
  exit 2
fi

case "${CMD}" in
  lint)
    run_bash_qa sh -c 'shellcheck -S warning -x -P harness harness/*.sh scripts/*.sh'
    run_node_qa sh -c 'node --check harness/fake-hub-oci/server.mjs && node --check harness/verify-lab.mjs'
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    ;;
  unit)
    run_bash_qa bats test/
    ;;
  security)
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    bash "${REPO_ROOT}/scripts/auditar-infra.sh" --offline
    ;;
  lab)
    "${REPO_ROOT}/harness/run-lab.sh" --json all
    "${REPO_ROOT}/harness/run-lab.sh" --json clean
    ;;
  all)
    run_bash_qa sh -c 'shellcheck -S warning -x -P harness harness/*.sh scripts/*.sh'
    run_node_qa sh -c 'node --check harness/fake-hub-oci/server.mjs && node --check harness/verify-lab.mjs'
    run_bash_qa bats test/
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    bash "${REPO_ROOT}/scripts/auditar-infra.sh" --offline
    ;;
  -h | --help)
    echo "Usage: ./scripts/qa.sh [lint|unit|security|lab|all]"
    exit 0
    ;;
  *)
    echo "ERROR: Unknown target '${CMD}'" >&2
    exit 2
    ;;
esac

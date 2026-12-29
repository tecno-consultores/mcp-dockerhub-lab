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

QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"
if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
  echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1 (got '${QA_MAX_CONCURRENT_CONTAINERS}')." >&2
  exit 2
fi

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_LAB_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"
QA_LOCK_FILE="${MCP_DOCKERHUB_LAB_QA_LOCK_FILE:-/tmp/mcp-dockerhub-lab-qa.lock}"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

validate_qa_lock_file() {
  local raw="$1"
  local canon_tmp
  canon_tmp="$(cd -P /tmp && pwd)"
  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" != /tmp/* && "${raw}" != "${canon_tmp}/"* ]]; then
    echo "ERROR: Refusing unsafe QA lock file path: '${raw}'" >&2
    exit 2
  fi
  local probe="${raw}"
  while [ "${probe}" != "/" ]; do
    if [ -L "${probe}" ]; then
      echo "ERROR: Refusing symlink in QA lock file path: '${probe}'" >&2
      exit 2
    fi
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ -d "${raw}" ]; then
    echo "ERROR: QA lock file path cannot be a directory: '${raw}'" >&2
    exit 2
  fi
}

with_qa_lock() {
  validate_qa_lock_file "${QA_LOCK_FILE}"
  if ! command -v flock >/dev/null 2>&1; then
    echo "ERROR: Rule Zero requires 'flock' for serialized container execution." >&2
    exit 2
  fi
  (
    umask 077
    exec 9>"${QA_LOCK_FILE}"
    chmod 0600 "${QA_LOCK_FILE}" 2>/dev/null || true
    if ! flock -n 9; then
      echo "ERROR: Concurrent lab QA Docker execution blocked (QA_MAX_CONCURRENT_CONTAINERS=1; lock held: ${QA_LOCK_FILE})." >&2
      exit 2
    fi
    "$@"
  )
}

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

run_cmd() {
  case "$1" in
    lint)
      run_bash_qa sh -c 'shellcheck -S warning -x -P harness harness/*.sh scripts/*.sh'
      run_node_qa sh -c 'node --check harness/fake-hub-oci/server.mjs && node --check harness/verify-lab.mjs && node --check test/harness.test.mjs'
      bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
      ;;
    unit)
      run_bash_qa bats test/
      run_node_qa node --test test/harness.test.mjs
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
      run_node_qa sh -c 'node --check harness/fake-hub-oci/server.mjs && node --check harness/verify-lab.mjs && node --check test/harness.test.mjs'
      run_bash_qa bats test/
      run_node_qa node --test test/harness.test.mjs
      bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
      bash "${REPO_ROOT}/scripts/auditar-infra.sh" --offline
      ;;
  esac
}

case "${CMD}" in
  -h | --help)
    echo "Usage: ./scripts/qa.sh [lint|unit|security|lab|all]"
    exit 0
    ;;
  lint | unit | security | lab | all)
    with_qa_lock run_cmd "${CMD}"
    ;;
  *)
    echo "ERROR: Unknown target '${CMD}'" >&2
    exit 2
    ;;
esac

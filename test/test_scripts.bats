#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral tests for scripts/*.sh QA-11X helper scripts

setup() {
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/.." && pwd)"
  TMP_WORK="$(mktemp -d "/tmp/bats-scripts-$$.XXXXXX")"
}

teardown() {
  rm -rf -- "${TMP_WORK}"
}

@test "all QA scripts support --help (exit 0) and reject unknown flags (exit 2)" {
  local s
  for s in qa.sh verificar-secretos.sh auditar-infra.sh limpieza.sh actualizar-grafos-graphify.sh; do
    run "${LAB_ROOT}/scripts/${s}" --help
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"Usage:"* ]]

    run "${LAB_ROOT}/scripts/${s}" --unknown-flag
    [ "${status}" -eq 2 ]
  done
}

@test "verificar-secretos.sh rejects insecure 0644 .env file and passes clean fixture" {
  mkdir -p "${TMP_WORK}/repo"
  run env MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" MCP_DOCKERHUB_SKIP_TRIVY=true \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 0 ]

  printf 'FAKE_TEST_ONLY_TOKEN=abc\n' > "${TMP_WORK}/repo/.env"
  chmod 0644 "${TMP_WORK}/repo/.env"
  run env MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" MCP_DOCKERHUB_SKIP_TRIVY=true \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"0600"* ]]

  chmod 0600 "${TMP_WORK}/repo/.env"
  run env MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" MCP_DOCKERHUB_SKIP_TRIVY=true \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 0 ]
}

@test "limpieza.sh removes L1 caches while preserving reports/ by default" {
  mkdir -p "${TMP_WORK}/repo/.sandbox" "${TMP_WORK}/repo/reports"
  printf 'tmp\n' > "${TMP_WORK}/repo/a.tmp"
  printf 'keep\n' > "${TMP_WORK}/repo/reports/keep.json"

  run env MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" "${LAB_ROOT}/scripts/limpieza.sh"
  [ "${status}" -eq 0 ]
  [ ! -e "${TMP_WORK}/repo/.sandbox" ]
  [ ! -e "${TMP_WORK}/repo/a.tmp" ]
  [ -f "${TMP_WORK}/repo/reports/keep.json" ]
}

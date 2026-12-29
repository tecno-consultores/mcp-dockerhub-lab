#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral tests for harness/clean-sandbox.sh

setup() {
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/.." && pwd)"
  TMP_WORK="$(mktemp -d "/tmp/bats-clean-$$.XXXXXX")"
  DEST="${TMP_WORK}/sandbox"
}

teardown() {
  chmod -R u+rwX "${TMP_WORK}" 2>/dev/null || true
  rm -rf -- "${TMP_WORK}"
}

@test "cleans populated sandbox and is idempotent when already clean" {
  mkdir -p "${DEST}/nested"
  printf 'fixture\n' > "${DEST}/nested/file.txt"

  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Cleaned sandbox:"* ]]
  [ ! -e "${DEST}" ]

  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Sandbox already clean:"* ]]
}

@test "refuses unsafe --dest paths and symlinks without deleting target" {
  mkdir -p "${TMP_WORK}/keep-me"
  printf 'keep\n' > "${TMP_WORK}/keep-me/sentinel.txt"
  ln -s "${TMP_WORK}/keep-me" "${TMP_WORK}/sym-dest"

  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${TMP_WORK}/sym-dest"
  [ "${status}" -ne 0 ]
  [ -f "${TMP_WORK}/keep-me/sentinel.txt" ]

  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "/tmp"
  [ "${status}" -ne 0 ]

  run "${LAB_ROOT}/harness/clean-sandbox.sh" --dest "${LAB_ROOT}"
  [ "${status}" -ne 0 ]

  run "${LAB_ROOT}/harness/clean-sandbox.sh" --bad-flag
  [ "${status}" -eq 2 ]
}

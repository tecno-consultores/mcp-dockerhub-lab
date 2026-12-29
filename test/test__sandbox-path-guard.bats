#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral tests for harness/_sandbox-path-guard.sh

setup() {
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/.." && pwd)"
  TMP_WORK="$(mktemp -d "/tmp/bats-guard-$$.XXXXXX")"
  # shellcheck source=../harness/_sandbox-path-guard.sh
  source "${LAB_ROOT}/harness/_sandbox-path-guard.sh"
}

teardown() {
  rm -rf -- "${TMP_WORK}"
}

@test "accepts valid disposable path under /tmp" {
  OUT=""
  resolve_and_validate_sandbox_dest "${TMP_WORK}/sandbox-ok" "${LAB_ROOT}" OUT "sandbox"
  [ "${OUT}" = "$(cd -P /tmp && pwd)/$(basename "${TMP_WORK}")/sandbox-ok" ]
}

@test "accepts valid path under LAB_ROOT/.sandbox" {
  OUT=""
  resolve_and_validate_sandbox_dest "${LAB_ROOT}/.sandbox/run-1" "${LAB_ROOT}" OUT "sandbox"
  [[ "${OUT}" == "${LAB_ROOT}/.sandbox/run-1" ]]
}

@test "rejects relative, traversal, root, /tmp, HOME, and LAB_ROOT paths" {
  local bad
  for bad in "" "relative/path" "/tmp/../etc/passwd" "/tmp/./foo" "/tmp/foo/." "/" "/tmp" "${HOME}" "${LAB_ROOT}" "/var/tmp/nope"; do
    run bash -c 'source "$1/harness/_sandbox-path-guard.sh"; OUT=""; resolve_and_validate_sandbox_dest "$2" "$1" OUT "sandbox"' _ "${LAB_ROOT}" "${bad}"
    [ "${status}" -ne 0 ]
  done
}

@test "rejects symlink segments and symlink ancestors" {
  mkdir -p "${TMP_WORK}/real-target"
  ln -s "${TMP_WORK}/real-target" "${TMP_WORK}/sym-dir"
  run bash -c 'source "$1/harness/_sandbox-path-guard.sh"; OUT=""; resolve_and_validate_sandbox_dest "$2" "$1" OUT "sandbox"' _ "${LAB_ROOT}" "${TMP_WORK}/sym-dir"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"symlink"* ]]

  run bash -c 'source "$1/harness/_sandbox-path-guard.sh"; OUT=""; resolve_and_validate_sandbox_dest "$2" "$1" OUT "sandbox"' _ "${LAB_ROOT}" "${TMP_WORK}/sym-dir/child"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"symlink"* ]]
}

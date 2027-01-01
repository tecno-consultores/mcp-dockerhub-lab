#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral tests for harness/spawn-sandbox.sh

setup() {
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/.." && pwd)"
  TMP_WORK="$(mktemp -d "/tmp/bats-spawn-$$.XXXXXX")"
  DEST="${TMP_WORK}/sandbox"
}

teardown() {
  rm -rf -- "${TMP_WORK}"
}

@test "spawns all 7 scenarios and preserves immutable scenarios/ SHA-256" {
  pre_sha="$(cd -P "${LAB_ROOT}/scenarios" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | awk '{print $1}')"
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Spawned 7 scenarios"* ]]
  [ -f "${DEST}/01-virgin-tty-fileguard-offline/expected-findings.json" ]
  [ -f "${DEST}/06-streamable-http-rbac-sec17-audit/expected-findings.json" ]
  [ -f "${DEST}/07-sbom-diff-and-optin-oci-v11/expected-findings.json" ]
  post_sha="$(cd -P "${LAB_ROOT}/scenarios" && find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | awk '{print $1}')"
  [ "${pre_sha}" = "${post_sha}" ]
}

@test "spawns a single requested scenario only" {
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${DEST}" --scenario 03-safe-mode-prune-d1-d8
  [ "${status}" -eq 0 ]
  [ -f "${DEST}/03-safe-mode-prune-d1-d8/expected-findings.json" ]
  [ ! -e "${DEST}/01-virgin-tty-fileguard-offline" ]
}

@test "rejects traversal scenario names, missing scenarios, unsafe --dest, and unknown flags" {
  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${DEST}" --scenario "../etc"
  [ "${status}" -eq 2 ]

  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${DEST}" --scenario "a/b"
  [ "${status}" -eq 2 ]

  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "${DEST}" --scenario "99-does-not-exist"
  [ "${status}" -eq 1 ]

  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --dest "/tmp"
  [ "${status}" -ne 0 ]

  run "${LAB_ROOT}/harness/spawn-sandbox.sh" --unknown-flag
  [ "${status}" -eq 2 ]
}

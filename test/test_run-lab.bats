#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral tests for harness/run-lab.sh (Dual-UX JSON, Rule Zero, SEC-01, flock, path traversal)

setup() {
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/.." && pwd)"
  TMP_WORK="$(mktemp -d "/tmp/bats-runlab-$$.XXXXXX")"
  TEST_SANDBOX="${TMP_WORK}/sandbox"
  TEST_UPSTREAM="${TMP_WORK}/fake-upstream"
  TEST_LOCK="${TMP_WORK}/lab.lock"
  mkdir -p "${TEST_UPSTREAM}/dist"
  printf '// stub\n' > "${TEST_UPSTREAM}/dist/index.js"
}

teardown() {
  rm -rf -- "${TMP_WORK}"
}

assert_valid_json_no_ansi() {
  local payload="$1"
  local max_bytes="$2"
  local byte_len
  byte_len="$(printf '%s' "${payload}" | wc -c | tr -d ' ')"
  [ "${byte_len}" -le "${max_bytes}" ]
  ! printf '%s' "${payload}" | grep -q $'\x1b'
  printf '%s' "${payload}" | jq -e . >/dev/null
}

@test "--json help returns valid <=2KB JSON with 0 ANSI and exit 0" {
  run "${LAB_ROOT}/harness/run-lab.sh" --json help
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ "$(printf '%s' "${output}" | jq -r '.ok')" = "true" ]
  [ "$(printf '%s' "${output}" | jq -r '.command')" = "help" ]
}

@test "rejects path-traversal and slash CMD before creating any log file" {
  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json "../../evil"
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ "$(printf '%s' "${output}" | jq -r '.exit_code')" = "2" ]
  [ ! -e "${TEST_SANDBOX}" ]

  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json "a/b"
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ ! -e "${TEST_SANDBOX}" ]
}

@test "rejects invalid --tail and unsafe --log-dir (inside repo, /tmp, symlink)" {
  run "${LAB_ROOT}/harness/run-lab.sh" --json --tail abc help
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048

  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${LAB_ROOT}/bad-logs" sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ ! -e "${LAB_ROOT}/bad-logs" ]

  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "/tmp" sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048

  mkdir -p "${TMP_WORK}/real-log"
  ln -s "${TMP_WORK}/real-log" "${TMP_WORK}/sym-log"
  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${TMP_WORK}/sym-log" sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048
}

@test "enforces Rule Zero QA_MAX_CONCURRENT_CONTAINERS=1, @sha256 pin, and SEC-01 .env mode & symlink" {
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" QA_MAX_CONCURRENT_CONTAINERS=2 \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192

  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" QA_NODE_IMAGE="node:26" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192

  printf 'FAKE_TEST_ONLY_ENV=1\n' > "${TEST_UPSTREAM}/.env"
  chmod 0644 "${TEST_UPSTREAM}/.env"
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"SEC-01"* ]]

  rm -f "${TEST_UPSTREAM}/.env"
  ln -s "/nonexistent/broken-secret" "${TEST_UPSTREAM}/.env.broken"
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"symlink"* ]]
}

@test "flock serialization blocks concurrent verifier invocation with exit 2" {
  exec 8>"${TEST_LOCK}"
  flock -x 8
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  flock -u 8
  exec 8>&-
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"Concurrent lab container execution blocked"* ]]
}

@test "sandbox and clean Dual-UX --json round-trip creates 0600 logs and cleans up" {
  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json sandbox
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ "$(printf '%s' "${output}" | jq -r '.ok')" = "true" ]
  local log_path
  log_path="$(printf '%s' "${output}" | jq -r '.log_path')"
  [ -f "${log_path}" ]
  [ "$(stat -c '%a' "${log_path}")" = "600" ]

  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ ! -e "${TEST_SANDBOX}" ]
}

@test "FAIL JSON stays strictly <=8192 bytes and strips control chars & ANSI on huge failure output" {
  # Trigger a guaranteed multi-line huge error with control chars + ANSI by pointing to a fake docker shim in PATH
  mkdir -p "${TMP_WORK}/bin"
  cat > "${TMP_WORK}/bin/docker" <<'SHIM'
#!/usr/bin/env bash
for i in $(seq 1 60); do
  printf '\x1b[31mERR-%03d\x1b[0m \x07 %0300d\n' "$i" "$i"
done >&2
exit 1
SHIM
  chmod +x "${TMP_WORK}/bin/docker"

  run env PATH="${TMP_WORK}/bin:${PATH}" SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json --tail 60 all
  [ "${status}" -eq 1 ]
  assert_valid_json_no_ansi "${output}" 8192
  [ "$(printf '%s' "${output}" | jq -r '.ok')" = "false" ]
  [ "$(printf '%s' "${output}" | jq -r '.exit_code')" = "1" ]
}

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
  byte_len="$(printf '%s' "${payload}" | LC_ALL=C wc -c | tr -d ' ')"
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

@test "rejects invalid --tail, unsafe --log-dir (quiet & non-quiet), and sandbox --dest override" {
  run "${LAB_ROOT}/harness/run-lab.sh" --json --tail abc help
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048

  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${LAB_ROOT}/bad-logs" sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ ! -e "${LAB_ROOT}/bad-logs" ]

  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --log-dir "/tmp" help
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Refusing unsafe --log-dir"* ]]

  mkdir -p "${TMP_WORK}/real-log"
  ln -s "${TMP_WORK}/real-log" "${TMP_WORK}/sym-log"
  run env SANDBOX_DIR="${TEST_SANDBOX}" "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${TMP_WORK}/sym-log" sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 2048

  # Existing 0755 --log-dir is tightened to 0700 in quiet/json mode
  mkdir -p "${TMP_WORK}/custom-logs"
  chmod 0755 "${TMP_WORK}/custom-logs"
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json --log-dir "${TMP_WORK}/custom-logs" sandbox
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ "$(stat -c '%a' "${TMP_WORK}/custom-logs")" = "700" ]

  # --dest override on sandbox command is rejected
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json sandbox --dest "${TMP_WORK}/other-sandbox"
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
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

@test "flock serialization blocks concurrent all/clean BEFORE mutating active sandbox" {
  mkdir -p "${TEST_SANDBOX}/01-virgin-tty-fileguard-offline"
  printf 'active-container-state\n' > "${TEST_SANDBOX}/01-virgin-tty-fileguard-offline/active.sentinel"

  exec 8>"${TEST_LOCK}"
  flock -x 8
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"Concurrent lab container execution blocked"* ]]
  [ -f "${TEST_SANDBOX}/01-virgin-tty-fileguard-offline/active.sentinel" ]

  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json clean
  flock -u 8
  exec 8>&-
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [ -f "${TEST_SANDBOX}/01-virgin-tty-fileguard-offline/active.sentinel" ]
}

@test "validate_lock_file rejects parent symlink and directory paths" {
  mkdir -p "${TMP_WORK}/real-lock-dir" "${TMP_WORK}/lock-is-dir"
  ln -s "${TMP_WORK}/real-lock-dir" "${TMP_WORK}/sym-lock-dir"

  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TMP_WORK}/sym-lock-dir/lab.lock" \
    "${LAB_ROOT}/harness/run-lab.sh" --json sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"symlink"* ]]

  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TMP_WORK}/lock-is-dir" \
    "${LAB_ROOT}/harness/run-lab.sh" --json sandbox
  [ "${status}" -eq 2 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"directory"* ]]
}

@test "docker run passes Rule Zero flags, :ro mounts, /dev/null .env mask, and normalizes exit 125 to 1" {
  printf 'FAKE_TEST_ONLY_ENV=1\n' > "${TEST_UPSTREAM}/.env"
  chmod 0600 "${TEST_UPSTREAM}/.env"

  mkdir -p "${TMP_WORK}/bin"
  cat > "${TMP_WORK}/bin/docker" <<SHIM
#!/usr/bin/env bash
printf '%s\n' "\$@" > "${TMP_WORK}/docker-args.txt"
echo "LAB_SUMMARY: mcp-dockerhub-lab 6/6 scenarios passed"
exit 0
SHIM
  chmod +x "${TMP_WORK}/bin/docker"

  run env PATH="${TMP_WORK}/bin:${PATH}" SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  grep -qx -- '--rm' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--restart=no' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--init' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--read-only' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--cap-drop=ALL' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--security-opt=no-new-privileges:true' "${TMP_WORK}/docker-args.txt"
  grep -qx -- 'none' "${TMP_WORK}/docker-args.txt"
  grep -qx -- "/dev/null:/upstream/.env:ro" "${TMP_WORK}/docker-args.txt"
  grep -q -- ":ro$" "${TMP_WORK}/docker-args.txt"

  # Docker engine error 125 is normalized to strict contract exit code 1
  cat > "${TMP_WORK}/bin/docker" <<'SHIM'
#!/usr/bin/env bash
echo "docker daemon error" >&2
exit 125
SHIM
  chmod +x "${TMP_WORK}/bin/docker"

  run env PATH="${TMP_WORK}/bin:${PATH}" SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${LAB_ROOT}/harness/run-lab.sh" --json all
  [ "${status}" -eq 1 ]
  assert_valid_json_no_ansi "${output}" 8192
  [ "$(printf '%s' "${output}" | jq -r '.exit_code')" = "1" ]
}

@test "Zero-Footprint SHA-256 detects scenarios/ mutation and fails with exit 1" {
  local mini_lab="${TMP_WORK}/mini-lab"
  mkdir -p "${mini_lab}/harness" "${mini_lab}/scenarios"
  cp -a "${LAB_ROOT}/harness/." "${mini_lab}/harness/"
  cp -a "${LAB_ROOT}/scenarios/01-virgin-tty-fileguard-offline" "${mini_lab}/scenarios/"

  mkdir -p "${TMP_WORK}/bin"
  cat > "${TMP_WORK}/bin/docker" <<SHIM
#!/usr/bin/env bash
printf 'mutated\n' >> "${mini_lab}/scenarios/01-virgin-tty-fileguard-offline/expected-findings.json"
exit 0
SHIM
  chmod +x "${TMP_WORK}/bin/docker"

  run env PATH="${TMP_WORK}/bin:${PATH}" SANDBOX_DIR="${TEST_SANDBOX}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" LAB_LOCK_FILE="${TEST_LOCK}" \
    "${mini_lab}/harness/run-lab.sh" --json scenario 01-virgin-tty-fileguard-offline
  [ "${status}" -eq 1 ]
  assert_valid_json_no_ansi "${output}" 8192
  [[ "${output}" == *"ZERO-FOOTPRINT"* ]]
}

@test "sandbox and clean Dual-UX --json and -q modes create 0600 logs and clean up" {
  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TEST_LOCK}" "${LAB_ROOT}/harness/run-lab.sh" -q sandbox
  [ "${status}" -eq 0 ]
  [[ "${output}" == PASS\ sandbox* ]]

  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TEST_LOCK}" "${LAB_ROOT}/harness/run-lab.sh" --json sandbox
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ "$(printf '%s' "${output}" | jq -r '.ok')" = "true" ]
  local log_path
  log_path="$(printf '%s' "${output}" | jq -r '.log_path')"
  [ -f "${log_path}" ]
  [ "$(stat -c '%a' "${log_path}")" = "600" ]

  run env SANDBOX_DIR="${TEST_SANDBOX}" LAB_LOCK_FILE="${TEST_LOCK}" "${LAB_ROOT}/harness/run-lab.sh" --json clean
  [ "${status}" -eq 0 ]
  assert_valid_json_no_ansi "${output}" 2048
  [ ! -e "${TEST_SANDBOX}" ]
}

@test "FAIL JSON stays strictly <=8192 bytes and strips control chars & ANSI on huge failure output" {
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

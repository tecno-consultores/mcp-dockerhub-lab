#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Real-world behavioral tests for scripts/*.sh QA-11X helper scripts

setup() {
  LAB_ROOT="$(cd -P "${BATS_TEST_DIRNAME}/.." && pwd)"
  TMP_WORK="$(mktemp -d "/tmp/bats-scripts-$$.XXXXXX")"
  mkdir -p "${TMP_WORK}/bin"
  cat > "${TMP_WORK}/bin/docker" <<SHIM
#!/usr/bin/env bash
printf '%s\n' "\$@" > "${TMP_WORK}/docker-args.txt"
exit 0
SHIM
  chmod +x "${TMP_WORK}/bin/docker"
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

@test "verificar-secretos.sh enforces 0600, rejects symlinks, rejects git-tracked secrets, and runs Trivy Rule Zero" {
  mkdir -p "${TMP_WORK}/repo/sub"
  run env PATH="${TMP_WORK}/bin:${PATH}" MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 0 ]
  grep -qx -- '--read-only' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--cap-drop=ALL' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--init' "${TMP_WORK}/docker-args.txt"
  grep -qx -- 'none' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '/tmp/trivy-cache' "${TMP_WORK}/docker-args.txt"

  # Insecure 0644 nested .env.local rejected
  printf 'FAKE_TEST_ONLY_TOKEN=abc\n' > "${TMP_WORK}/repo/sub/.env.local"
  chmod 0644 "${TMP_WORK}/repo/sub/.env.local"
  run env PATH="${TMP_WORK}/bin:${PATH}" MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"0600"* ]]

  chmod 0600 "${TMP_WORK}/repo/sub/.env.local"
  run env PATH="${TMP_WORK}/bin:${PATH}" MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 0 ]

  # Symlink secret file rejected fail-closed
  ln -s "${TMP_WORK}/repo/sub/.env.local" "${TMP_WORK}/repo/.env.symlink"
  run env PATH="${TMP_WORK}/bin:${PATH}" MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"symlink"* ]]
  rm -f "${TMP_WORK}/repo/.env.symlink"

  # Git-tracked secret file rejected
  git -C "${TMP_WORK}/repo" init -q
  git -C "${TMP_WORK}/repo" config user.email "test@example.invalid"
  git -C "${TMP_WORK}/repo" config user.name "Lab Test"
  git -C "${TMP_WORK}/repo" add -f sub/.env.local
  run env PATH="${TMP_WORK}/bin:${PATH}" MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" \
    "${LAB_ROOT}/scripts/verificar-secretos.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"tracked in git"* ]]
}

@test "auditar-infra.sh runs Trivy misconfig scanner inside hardened read-only offline container" {
  mkdir -p "${TMP_WORK}/repo"
  run env PATH="${TMP_WORK}/bin:${PATH}" MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" \
    "${LAB_ROOT}/scripts/auditar-infra.sh" --offline
  [ "${status}" -eq 0 ]
  grep -qx -- 'misconfig' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--read-only' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '--cap-drop=ALL' "${TMP_WORK}/docker-args.txt"
  grep -qx -- 'none' "${TMP_WORK}/docker-args.txt"
  grep -qx -- '/tmp/trivy-cache' "${TMP_WORK}/docker-args.txt"
}

@test "limpieza.sh cleans L1 caches recursively, honors --include-reports, and rejects unsafe root" {
  mkdir -p "${TMP_WORK}/repo/.sandbox" "${TMP_WORK}/repo/reports" "${TMP_WORK}/repo/sub" "${TMP_WORK}/repo/.agents/tmp"
  printf 'tmp\n' > "${TMP_WORK}/repo/a.tmp"
  printf 'nested\n' > "${TMP_WORK}/repo/sub/b.bak"
  printf 'scratch\n' > "${TMP_WORK}/repo/.agents/tmp/s.txt"
  printf 'keep\n' > "${TMP_WORK}/repo/reports/keep.json"

  run env MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" "${LAB_ROOT}/scripts/limpieza.sh"
  [ "${status}" -eq 0 ]
  [ ! -e "${TMP_WORK}/repo/.sandbox" ]
  [ ! -e "${TMP_WORK}/repo/a.tmp" ]
  [ ! -e "${TMP_WORK}/repo/sub/b.bak" ]
  [ ! -e "${TMP_WORK}/repo/.agents/tmp" ]
  [ -f "${TMP_WORK}/repo/reports/keep.json" ]

  run env MCP_DOCKERHUB_LAB_ROOT="${TMP_WORK}/repo" "${LAB_ROOT}/scripts/limpieza.sh" --include-reports
  [ "${status}" -eq 0 ]
  [ ! -e "${TMP_WORK}/repo/reports" ]

  run env MCP_DOCKERHUB_LAB_ROOT="/tmp" "${LAB_ROOT}/scripts/limpieza.sh"
  [ "${status}" -eq 2 ]
}

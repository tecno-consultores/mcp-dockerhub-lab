#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Zero-dependency Rule Zero Ground-Truth Lab runner (1:1 parity with QA-LAB-11X-STD Dual-UX & Rule Zero).
export LC_ALL=C
set -euo pipefail

SECONDS=0
SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd -P "${SCRIPT_DIR}/.." && pwd)"
LAB_NAME="mcp-dockerhub-lab"
TARGET_REL="../mcp-dockerhub-rest"

UPSTREAM_DIR="${LAB_UPSTREAM_DIR:-${LAB_ROOT}/${TARGET_REL}}"
SANDBOX_DIR="${SANDBOX_DIR:-/tmp/${LAB_NAME}-sandbox}"
LAB_LOCK_FILE="${LAB_LOCK_FILE:-/tmp/${LAB_NAME}.lock}"
QA_NODE_IMAGE="${QA_NODE_IMAGE:-sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77}"
QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"

QUIET_MODE=0
JSON_MODE=0
TAIL_LINES=40
CUSTOM_LOG_DIR=""

# shellcheck source=_sandbox-path-guard.sh
source "${SCRIPT_DIR}/_sandbox-path-guard.sh"

UPSTREAM_ABS="$(cd -P "${UPSTREAM_DIR}" 2>/dev/null && pwd || printf '%s' "${UPSTREAM_DIR}")"
SANDBOX_ABS=""
DOCKER_UID="$(id -u)"
DOCKER_GID="$(id -g)"

usage() {
  cat <<EOF
Usage: ./harness/run-lab.sh [global-options] <command> [options] [--json]

Global options (QA-AI-TOKEN-ECON-01):
  -q, --quiet            Pass-Quiet / Fail-Verbose mode
  --json                 Minified JSON on stdout (<=2KB PASS, <=8KB FAIL, 0 ANSI)
  --tail <N>             Trailing lines shown on failure (default: 40)
  --log-dir <dir>        Custom log directory outside repo root (mode 0700)

Commands:
  sandbox [--scenario <name>]   Copy immutable scenarios into disposable sandbox
  scenario <name>               Run a single scenario in ephemeral non-root Docker (:ro upstream)
  all                           Run all 6 Ground-Truth scenarios sequentially
  clean                         Safely purge disposable sandbox
  help                          Show this help message

Exit codes: 0=PASS | 1=FAIL | 2=CLI/Rule-Zero error
EOF
}

json_escape() {
  local s="$1"
  s="$(printf '%s' "${s}" | LC_ALL=C tr -d '\000-\010\013\014\016-\037\177')"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}"
}

strip_ansi() {
  sed -E $'s/\x1b\\[[0-9;?]*[ -/]*[@-~]//g; s/\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)//g'
}

normalize_exit_code() {
  case "$1" in
    0|1|2) printf '%s' "$1" ;;
    *) printf '1' ;;
  esac
}

emit_error_json() {
  local rc="$1" cmd="$2" msg="$3"
  local esc_cmd esc_msg
  rc="$(normalize_exit_code "${rc}")"
  esc_cmd="$(json_escape "$(printf '%s' "${cmd}" | head -c 64)")"
  esc_msg="$(json_escape "$(printf '%s' "${msg}" | strip_ansi | tr '\n' ' ' | head -c 400)")"
  printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s"}\n' \
    "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_msg}"
}

fail_early() {
  local rc="$1" cmd="$2" msg="$3"
  rc="$(normalize_exit_code "${rc}")"
  if [ "${JSON_MODE}" -eq 1 ]; then
    emit_error_json "${rc}" "${cmd}" "${msg}"
  else
    echo "ERROR: ${msg}" >&2
  fi
  exit "${rc}"
}

validate_log_dir() {
  local raw="$1"
  local out_var="$2"
  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR: Refusing unsafe --log-dir: '${raw}'" >&2
    return 2
  fi
  local norm="${raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done

  local canon_tmp canon_lab canon_up
  canon_tmp="$(cd -P /tmp && pwd)"
  canon_lab="$(cd -P "${LAB_ROOT}" && pwd)"
  canon_up="$(cd -P "${UPSTREAM_ABS}" 2>/dev/null && pwd || printf '%s' "${UPSTREAM_ABS}")"

  if [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ] || [ "${norm}" = "${LAB_ROOT}" ] || [ "${norm}" = "${canon_lab}" ]; then
    echo "ERROR: Refusing unsafe --log-dir: '${raw}'" >&2
    return 2
  fi
  if [[ "${norm}" == "${LAB_ROOT}/"* ]] || [[ "${norm}" == "${canon_lab}/"* ]] || [ "${norm}" = "${canon_up}" ] || [[ "${norm}" == "${canon_up}/"* ]]; then
    echo "ERROR: --log-dir must reside outside repository roots: '${norm}'" >&2
    return 2
  fi

  local probe="${norm}"
  while [ "${probe}" != "/" ]; do
    if [ -L "${probe}" ]; then
      echo "ERROR: Refusing symlink in --log-dir: '${probe}'" >&2
      return 2
    fi
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ -e "${norm}" ] && [ ! -d "${norm}" ]; then
    echo "ERROR: --log-dir exists and is not a directory: '${norm}'" >&2
    return 2
  fi
  printf -v "${out_var}" '%s' "${norm}"
}

validate_lock_file() {
  local raw="$1"
  local out_var="$2"
  local canon_tmp
  canon_tmp="$(cd -P /tmp && pwd)"
  if [ -z "${raw}" ] || [[ "${raw}" == *$'\n'* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR: Refusing unsafe LAB_LOCK_FILE (must reside under /tmp/): '${raw}'" >&2
    return 2
  fi
  local norm="${raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done
  if [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [[ "${norm}" != /tmp/* && "${norm}" != "${canon_tmp}/"* ]]; then
    echo "ERROR: Refusing unsafe LAB_LOCK_FILE (must reside under /tmp/): '${raw}'" >&2
    return 2
  fi
  local probe="${norm}"
  while [ "${probe}" != "/" ]; do
    if [ -L "${probe}" ]; then
      echo "ERROR: Refusing symlink in LAB_LOCK_FILE path: '${probe}'" >&2
      return 2
    fi
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ -d "${norm}" ]; then
    echo "ERROR: LAB_LOCK_FILE cannot be a directory: '${norm}'" >&2
    return 2
  fi
  if [ -e "${norm}" ] && [ ! -f "${norm}" ]; then
    echo "ERROR: LAB_LOCK_FILE must be a regular file: '${norm}'" >&2
    return 2
  fi
  printf -v "${out_var}" '%s' "${norm}"
}

with_lab_lock() {
  local lock_norm=""
  validate_lock_file "${LAB_LOCK_FILE}" lock_norm || return 2
  if ! command -v flock >/dev/null 2>&1; then
    echo "ERROR: Rule Zero requires 'flock' for QA_MAX_CONCURRENT_CONTAINERS=1 serialization." >&2
    return 2
  fi
  (umask 077 && mkdir -p "$(dirname "${lock_norm}")") || return 2
  (
    umask 077
    exec 9>"${lock_norm}"
    chmod 0600 "${lock_norm}" 2>/dev/null || true
    if ! flock -n 9; then
      echo "ERROR: Concurrent lab container execution blocked (QA_MAX_CONCURRENT_CONTAINERS=1; lock held: ${lock_norm})." >&2
      exit 2
    fi
    "$@"
  )
}

compute_scenarios_sha256() {
  local scenarios_dir="${LAB_ROOT}/scenarios"
  if [ ! -d "${scenarios_dir}" ]; then
    echo "ERROR: Missing scenarios directory: ${scenarios_dir}" >&2
    return 1
  fi
  (
    cd -P "${scenarios_dir}"
    LC_ALL=C find . -type f | LC_ALL=C sort | while IFS= read -r rel; do
      sha256sum "${rel}"
    done | sha256sum | awk '{print $1}'
  )
}

assert_rule_zero() {
  if [ "${EUID}" -eq 0 ] && [ ! -f /.dockerenv ]; then
    echo "ERROR: Rule Zero forbids running mcp-dockerhub-lab as host root (EUID=0)." >&2
    return 2
  fi
  if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
    echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1 (got '${QA_MAX_CONCURRENT_CONTAINERS}')." >&2
    return 2
  fi
  if ! [[ "${QA_NODE_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    echo "ERROR: Container image must be pinned by @sha256:<64-hex> digest (got '${QA_NODE_IMAGE}')." >&2
    return 2
  fi
  if [ ! -d "${UPSTREAM_ABS}" ]; then
    echo "ERROR: Upstream sibling repo not found: ${UPSTREAM_ABS}" >&2
    return 2
  fi
  if [ ! -f "${UPSTREAM_ABS}/dist/index.js" ]; then
    echo "ERROR: Upstream compiled dist/index.js missing in ${UPSTREAM_ABS}. Run './scripts/qa.sh build' there first." >&2
    return 1
  fi
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -e "${envf}" ] || [ -L "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example|*.sample|*.template) continue ;;
    esac
    if [ -L "${envf}" ]; then
      echo "ERROR [SEC-01]: Upstream secret symlink refused: '${envf}'." >&2
      return 2
    fi
    local mode
    mode="$(stat -c '%a' "${envf}" 2>/dev/null || echo '777')"
    case "${mode}" in
      600|400) ;;
      *)
        echo "ERROR [SEC-01]: Upstream secret file '${envf}' has insecure mode ${mode} (expected <=0600)." >&2
        return 2
        ;;
    esac
  done
}

resolve_sandbox() {
  if [ -z "${SANDBOX_ABS}" ]; then
    resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" || return 2
  fi
}

run_verifier() {
  assert_rule_zero || return $?
  resolve_sandbox || return $?
  (umask 077 && mkdir -p "${SANDBOX_ABS}")

  local -a env_masks=()
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -e "${envf}" ] || [ -L "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example|*.sample|*.template) continue ;;
    esac
    env_masks+=(-v "/dev/null:/upstream/$(basename "${envf}"):ro")
  done

  local pre_sha post_sha docker_rc=0
  pre_sha="$(compute_scenarios_sha256)" || return $?

  docker run --rm --restart=no --init --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m \
    --cpus="${QA_CPU_LIMIT:-2.0}" \
    --memory="${QA_MEM_LIMIT:-2g}" \
    --pids-limit="${QA_PIDS_LIMIT:-256}" \
    --security-opt=no-new-privileges:true \
    --cap-drop=ALL \
    -u "${DOCKER_UID}:${DOCKER_GID}" \
    -e HOME=/tmp \
    -e NO_COLOR=1 \
    -e TERM=dumb \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e LAB_UPSTREAM_DIR=/upstream \
    -e LAB_SANDBOX_DIR=/sandbox \
    -e LAB_ROOT_DIR=/lab \
    -v "${UPSTREAM_ABS}:/upstream:ro" \
    -v "${LAB_ROOT}:/lab:ro" \
    -v "${SANDBOX_ABS}:/sandbox:rw" \
    ${env_masks[@]+"${env_masks[@]}"} \
    -w /lab \
    "${QA_NODE_IMAGE}" \
    node /lab/harness/verify-lab.mjs "$@" || docker_rc=$?

  post_sha="$(compute_scenarios_sha256)" || return $?
  if [ "${pre_sha}" != "${post_sha}" ]; then
    echo "ERROR [ZERO-FOOTPRINT]: scenarios/ SHA-256 mutated during run (${pre_sha} != ${post_sha})." >&2
    return 1
  fi
  return "$(normalize_exit_code "${docker_rc}")"
}

run_scenario_locked() {
  local scenario_name="$1"
  "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${scenario_name}" || return $?
  run_verifier --scenario "${scenario_name}"
}

run_all_locked() {
  "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" || return $?
  run_verifier --all
}

POSITIONAL=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -q|--quiet) QUIET_MODE=1; shift ;;
    --json) JSON_MODE=1; QUIET_MODE=1; shift ;;
    --tail)
      [ "$#" -ge 2 ] || fail_early 2 "cli" "--tail requires value"
      TAIL_LINES="$2"; shift 2 ;;
    --log-dir)
      [ "$#" -ge 2 ] || fail_early 2 "cli" "--log-dir requires value"
      CUSTOM_LOG_DIR="$2"; shift 2 ;;
    *) POSITIONAL+=("$1"); shift ;;
  esac
done

if ! [[ "${TAIL_LINES}" =~ ^[1-9][0-9]*$ ]] || [ "${TAIL_LINES}" -gt 500 ]; then
  fail_early 2 "cli" "--tail must be a positive integer between 1 and 500 (got '${TAIL_LINES}')"
fi

CMD="${POSITIONAL[0]:-help}"
CMD_ARGS=("${POSITIONAL[@]:1}")

case "${CMD}" in
  help|-h|--help|sandbox|scenario|all|clean) ;;
  *)
    fail_early 2 "cli" "Unknown command '${CMD}'."
    ;;
esac

if [ "${EUID}" -eq 0 ] && [ ! -f /.dockerenv ]; then
  fail_early 2 "${CMD}" "Rule Zero forbids running mcp-dockerhub-lab as host root (EUID=0)."
fi

VALID_LOG_DIR=""
if [ -n "${CUSTOM_LOG_DIR}" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    validate_log_dir "${CUSTOM_LOG_DIR}" VALID_LOG_DIR 2>/dev/null || fail_early 2 "${CMD}" "Invalid --log-dir: ${CUSTOM_LOG_DIR}"
  else
    validate_log_dir "${CUSTOM_LOG_DIR}" VALID_LOG_DIR || fail_early 2 "${CMD}" "Invalid --log-dir: ${CUSTOM_LOG_DIR}"
  fi
fi

dispatch() {
  case "${CMD}" in
    help|-h|--help)
      usage
      ;;
    sandbox)
      if [ "${#CMD_ARGS[@]}" -eq 0 ]; then
        :
      elif [ "${#CMD_ARGS[@]}" -eq 2 ] && [ "${CMD_ARGS[0]}" = "--scenario" ] && [ -n "${CMD_ARGS[1]}" ]; then
        :
      else
        echo "ERROR: sandbox accepts only optional '--scenario <name>' (override destination with SANDBOX_DIR)" >&2
        return 2
      fi
      resolve_sandbox || return $?
      with_lab_lock "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" "${CMD_ARGS[@]+"${CMD_ARGS[@]}"}"
      ;;
    scenario)
      [ "${#CMD_ARGS[@]}" -eq 1 ] || { echo "ERROR: scenario requires exactly 1 scenario name" >&2; return 2; }
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      with_lab_lock run_scenario_locked "${CMD_ARGS[0]}"
      ;;
    all)
      [ "${#CMD_ARGS[@]}" -eq 0 ] || { echo "ERROR: all accepts no extra arguments" >&2; return 2; }
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      with_lab_lock run_all_locked
      ;;
    clean)
      [ "${#CMD_ARGS[@]}" -eq 0 ] || { echo "ERROR: clean accepts no extra arguments" >&2; return 2; }
      resolve_sandbox || return $?
      with_lab_lock "${SCRIPT_DIR}/clean-sandbox.sh" --dest "${SANDBOX_ABS}"
      ;;
  esac
}

if [ "${CMD}" = "help" ] || [ "${CMD}" = "-h" ] || [ "${CMD}" = "--help" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"help","exit_code":0,"commands":["sandbox","scenario","all","clean","help"]}\n' "${LAB_NAME}"
    exit 0
  fi
  usage
  exit 0
fi

if [ "${QUIET_MODE}" -eq 0 ]; then
  NON_QUIET_RC=0
  dispatch || NON_QUIET_RC=$?
  exit "$(normalize_exit_code "${NON_QUIET_RC}")"
fi

TEMP_LOG_DIR=""
cleanup_temp_log_dir() {
  if [ -n "${TEMP_LOG_DIR}" ] && [ -d "${TEMP_LOG_DIR}" ]; then
    rm -rf -- "${TEMP_LOG_DIR}"
  fi
}
trap cleanup_temp_log_dir EXIT INT TERM

if [ -n "${VALID_LOG_DIR}" ]; then
  (umask 077 && mkdir -p "${VALID_LOG_DIR}") || fail_early 2 "${CMD}" "Cannot create --log-dir: ${VALID_LOG_DIR}"
  chmod 0700 "${VALID_LOG_DIR}" 2>/dev/null || fail_early 2 "${CMD}" "Cannot enforce mode 0700 on --log-dir: ${VALID_LOG_DIR}"
  if [ "$(stat -c '%a' "${VALID_LOG_DIR}" 2>/dev/null || echo '777')" != "700" ]; then
    fail_early 2 "${CMD}" "Refusing --log-dir without mode 0700: ${VALID_LOG_DIR}"
  fi
  LOG_DIR="${VALID_LOG_DIR}"
elif [ "${CMD}" = "clean" ]; then
  TEMP_LOG_DIR="$(umask 077 && mktemp -d "/tmp/${LAB_NAME}-clean.XXXXXX")"
  LOG_DIR="${TEMP_LOG_DIR}"
else
  if [ "${JSON_MODE}" -eq 1 ]; then
    resolve_sandbox 2>/dev/null || fail_early 2 "${CMD}" "Invalid sandbox path"
  else
    resolve_sandbox || fail_early 2 "${CMD}" "Invalid sandbox path"
  fi
  (umask 077 && mkdir -p "${SANDBOX_ABS}/.logs")
  LOG_DIR="${SANDBOX_ABS}/.logs"
fi

LOG_FILE="${LOG_DIR}/${CMD}-$(date -u +'%Y%m%dT%H%M%SZ')-$$.log"
set +e
(
  umask 077
  set -euo pipefail
  NO_COLOR=1 TERM=dumb COMPOSE_ANSI=never dispatch
) >"${LOG_FILE}" 2>&1
RUN_RC=$?
set -e
chmod 0600 "${LOG_FILE}" 2>/dev/null || true
RUN_RC="$(normalize_exit_code "${RUN_RC}")"

if [ "${RUN_RC}" -eq 0 ]; then
  RAW_SUMMARY="$(grep -E 'LAB_SUMMARY:|Cleaned sandbox|Sandbox already clean|Spawned ' "${LOG_FILE}" | tail -n 1 | strip_ansi || true)"
  [ -n "${RAW_SUMMARY}" ] || RAW_SUMMARY="${CMD} completed successfully"
  if [ -n "${TEMP_LOG_DIR}" ]; then
    rm -rf -- "${TEMP_LOG_DIR}"
    TEMP_LOG_DIR=""
    LOG_FILE=""
  fi
  if [ "${JSON_MODE}" -eq 1 ]; then
    ESC_CMD="$(json_escape "${CMD}")"
    ESC_SUM="$(json_escape "$(printf '%s' "${RAW_SUMMARY}" | head -c 240)")"
    if [ -n "${LOG_FILE}" ]; then
      ESC_LOG="$(json_escape "${LOG_FILE}")"
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s","log_path":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}" "${ESC_LOG}")"
    else
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}")"
    fi
    MAX_PASS_BYTES=2046
    if [ "${#PAYLOAD}" -gt "${MAX_PASS_BYTES}" ]; then
      ESC_SUM="$(json_escape "$(printf '%s' "${RAW_SUMMARY}" | head -c 120)")"
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}")"
    fi
    printf '%s\n' "${PAYLOAD}"
  else
    printf 'PASS %-16s (%ds) %s\n' "${CMD}" "${SECONDS}" "${RAW_SUMMARY}"
  fi
  exit 0
fi

RAW_TAIL="$(tail -n "${TAIL_LINES}" "${LOG_FILE}" | strip_ansi | tail -c 6000)"
if [ "${JSON_MODE}" -eq 1 ]; then
  ESC_CMD="$(json_escape "${CMD}")"
  ESC_LOG="$(json_escape "${LOG_FILE}")"
  ESC_TAIL="$(json_escape "${RAW_TAIL}")"
  PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","log_path":"%s","tail":"%s"}' \
    "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_LOG}" "${ESC_TAIL}")"
  MAX_FAIL_BYTES=8190
  if [ "${#PAYLOAD}" -gt "${MAX_FAIL_BYTES}" ]; then
    BUDGET=5000
    while [ "${BUDGET}" -ge 256 ]; do
      TRIM_TAIL="$(printf '%s' "${RAW_TAIL}" | tail -c "${BUDGET}")"
      ESC_TAIL="$(json_escape "${TRIM_TAIL}")"
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","log_path":"%s","tail":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_LOG}" "${ESC_TAIL}")"
      [ "${#PAYLOAD}" -le "${MAX_FAIL_BYTES}" ] && break
      BUDGET=$((BUDGET / 2))
    done
    if [ "${#PAYLOAD}" -gt "${MAX_FAIL_BYTES}" ]; then
      ESC_LOG="$(json_escape "$(printf '%s' "${LOG_FILE}" | head -c 256)")"
      PAYLOAD="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","log_path":"%s","tail":""}' \
        "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_LOG}")"
    fi
  fi
  printf '%s\n' "${PAYLOAD}"
else
  printf 'FAIL %-16s (exit=%d, duration=%ds, log=%s)\n%s\n' "${CMD}" "${RUN_RC}" "${SECONDS}" "${LOG_FILE}" "${RAW_TAIL}" >&2
fi
exit "${RUN_RC}"

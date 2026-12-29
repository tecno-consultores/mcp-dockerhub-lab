#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Enterprise secret hygiene gate for mcp-dockerhub-lab (Rule Zero offline scanner).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

if [ "$#" -gt 1 ]; then
  echo "ERROR: Unknown flag: $2" >&2
  exit 2
fi

case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/verificar-secretos.sh [--help]"
    echo "Scans tracked lab files for accidental plaintext credentials or private keys."
    exit 0
    ;;
  *)
    echo "ERROR: Unknown flag: $1" >&2
    exit 2
    ;;
esac

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_LAB_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"
TRIVY_IMAGE="aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

if command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  while IFS= read -r secret_candidate; do
    [ -z "${secret_candidate}" ] && continue
    case "${secret_candidate}" in
      .env.example | */.env.example | *.example | *.sample | *.template | test/*) continue ;;
      *)
        echo "ERROR: Local secret file '${secret_candidate}' is tracked in git!" >&2
        exit 1
        ;;
    esac
  done < <(git -C "${REPO_ROOT}" ls-files '.env*' '**/.env*' 'accounts.yaml' 'accounts.yml' 'accounts.json' 'rbac.yaml' 'rbac.yml' 'rbac.json' '*.pem' '*.key')
fi

while IFS= read -r -d '' local_secret; do
  base_name="$(basename "${local_secret}")"
  case "${base_name}" in
    *.example | *.template | *.sample) continue ;;
  esac
  mode_oct="$(stat -c '%a' "${local_secret}" 2>/dev/null || stat -f '%Lp' "${local_secret}" 2>/dev/null || echo "")"
  if [ -n "${mode_oct}" ] && [ $((8#${mode_oct} & 8#077)) -ne 0 ]; then
    echo "ERROR: Local secret file '${local_secret}' has unsafe permissions ${mode_oct}; chmod 0600 required (SEC-01)." >&2
    exit 1
  fi
done < <(find "${REPO_ROOT}" -maxdepth 3 \
  \( -name '.env' -o -name '.env.*' -o -name 'accounts.yaml' -o -name 'accounts.yml' -o -name 'accounts.json' -o -name 'rbac.yaml' -o -name 'rbac.yml' -o -name 'rbac.json' \) \
  -type f -not -path '*/.git/*' -not -path '*/.agents/*' -not -path '*/test/*' -print0 2>/dev/null)

if [ "${MCP_DOCKERHUB_SKIP_TRIVY:-false}" = "true" ]; then
  echo "PASS [QA-11X] Local git/permission secret checks clean (Trivy skipped by test override)."
  exit 0
fi

docker run --rm --restart=no --network none \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app:ro" -w /app \
  "${TRIVY_IMAGE}" fs --scanners secret --severity HIGH,CRITICAL --exit-code 1 \
  --skip-files .env,.env.local \
  --skip-dirs .git,.sandbox,.agents/.cache,.agents/artifacts,reports,coverage_report \
  /app

echo "PASS [QA-11X] Secret scan clean (0 HIGH/CRITICAL findings)."

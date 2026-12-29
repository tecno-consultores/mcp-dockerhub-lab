#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Enterprise IaC + Secret audit for mcp-dockerhub-lab (Trivy non-root Docker).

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
  "" | --offline) ;;
  -h | --help)
    echo "Usage: ./scripts/auditar-infra.sh [--offline]"
    echo "Runs offline Trivy IaC misconfig & secret scan in non-root Docker."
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

docker run --rm --restart=no --network none \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -v "${REPO_ROOT}:/app:ro" -w /app \
  "${TRIVY_IMAGE}" fs --scanners misconfig,secret --severity HIGH,CRITICAL --exit-code 1 \
  --skip-dirs .git,.sandbox,.agents/.cache,.agents/artifacts,reports,coverage_report \
  /app

echo "PASS [QA-11X] Trivy IaC & secret audit PASSED (0 HIGH/CRITICAL)."

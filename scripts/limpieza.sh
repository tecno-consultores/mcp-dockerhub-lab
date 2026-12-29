#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# QA-11X Level-1 workspace cache cleanup for mcp-dockerhub-lab (preserves reports/ and convergence artifacts).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

INCLUDE_REPORTS=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --include-reports)
      INCLUDE_REPORTS=true
      shift
      ;;
    -h | --help)
      echo "Usage: ./scripts/limpieza.sh [--include-reports]"
      echo "Default (L1): removes temporary *.tmp/*.bak/.sandbox caches while preserving reports/."
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_DOCKERHUB_LAB_ROOT:-$(cd -P "${SCRIPT_DIR}/.." && pwd)}"

rm -rf -- "${REPO_ROOT}/.sandbox" "${REPO_ROOT}"/*.tmp "${REPO_ROOT}"/*.bak
if [ "${INCLUDE_REPORTS}" = true ]; then
  rm -rf -- "${REPO_ROOT}/coverage_report" "${REPO_ROOT}/reports"
fi

echo "PASS [QA-11X] Lab workspace Level-1 caches cleaned."

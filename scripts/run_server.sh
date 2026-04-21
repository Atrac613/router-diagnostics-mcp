#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_DIR="${ROUTER_DIAGNOSTICS_MCP_VENV_DIR:-.venv}"
PYTHON_BIN="${PROJECT_ROOT}/${VENV_DIR}/bin/python"

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "Python executable not found: ${PYTHON_BIN}" >&2
  echo "Create the virtualenv first or set ROUTER_DIAGNOSTICS_MCP_VENV_DIR." >&2
  exit 1
fi

: "${ROUTER_DIAGNOSTICS_MCP_TRANSPORT:=http}"

exec "${PYTHON_BIN}" -m router_diagnostics_mcp --transport "${ROUTER_DIAGNOSTICS_MCP_TRANSPORT}" "$@"

#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/deploy_remote.sh --host user@example.com --target-dir /opt/router-diagnostics-mcp [options]

Options:
  --host HOST                  Remote SSH target in ssh-compatible form.
  --target-dir DIR             Remote deployment directory.
  --target TARGET              Backward-compatible alias for --host.
  --app-dir DIR                Backward-compatible alias for --target-dir.
  --ssh-port PORT              SSH port. Default: 22
  --service NAME               systemd service name. Default: router-diagnostics-mcp
  --service-name NAME          Alias for --service.
  --env-file PATH              Local env file to upload to the remote EnvironmentFile path.
  --remote-python BIN          Remote Python interpreter. Default: python3
  --python-bin PATH            Alias for --remote-python.
  --venv-dir DIR               Remote virtualenv directory relative to target-dir. Default: .venv
  --transport VALUE            stdio|http|both. Default: both
  --syslog-udp-host HOST       Syslog UDP bind host. Default: 0.0.0.0
  --syslog-timestamp-timezone ZONE
                               Override the IANA timezone from --env-file. Fallback: UTC
  --http-host HOST             HTTP bind host. Default: 127.0.0.1
  --http-port PORT             HTTP bind port. Default: 8765
  --syslog-udp-port PORT       Syslog UDP port. Default: 5514
  --default-lookback MINUTES   Default lookback minutes. Default: 30
  --db-path PATH               SQLite path on the remote host. Default: <target-dir>/shared/data/router_diagnostics.db
  --raw-archive-path PATH      Raw syslog archive path on the remote host. Default: <target-dir>/shared/data/raw_syslog.jsonl
  --enable-http-mcp BOOL       true|false. Default: true
  --no-service                 Deploy files but do not install/restart the systemd service.
  --dry-run                    Print actions without mutating the remote host.
  --skip-tests                 Skip local unit tests before deploy.
  --help                       Show this help.
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST=""
TARGET_DIR=""
SSH_PORT="22"
SERVICE_NAME="router-diagnostics-mcp"
ENV_FILE=""
REMOTE_PYTHON="python3"
VENV_DIR=".venv"
TRANSPORT="both"
SYSLOG_UDP_HOST="0.0.0.0"
SYSLOG_TIMESTAMP_TIMEZONE=""
HTTP_HOST="127.0.0.1"
HTTP_PORT="8765"
SYSLOG_UDP_PORT="5514"
DEFAULT_LOOKBACK_MINUTES="30"
DB_PATH=""
RAW_ARCHIVE_PATH=""
ENABLE_HTTP_MCP="true"
NO_SERVICE="false"
DRY_RUN="false"
SKIP_TESTS="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="${2:-}"
      shift 2
      ;;
    --target-dir)
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --target)
      HOST="${2:-}"
      shift 2
      ;;
    --app-dir)
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --ssh-port)
      SSH_PORT="${2:-}"
      shift 2
      ;;
    --service|--service-name)
      SERVICE_NAME="${2:-}"
      shift 2
      ;;
    --env-file)
      ENV_FILE="${2:-}"
      shift 2
      ;;
    --remote-python|--python-bin)
      REMOTE_PYTHON="${2:-}"
      shift 2
      ;;
    --venv-dir)
      VENV_DIR="${2:-}"
      shift 2
      ;;
    --transport)
      TRANSPORT="${2:-}"
      shift 2
      ;;
    --syslog-udp-host)
      SYSLOG_UDP_HOST="${2:-}"
      shift 2
      ;;
    --syslog-timestamp-timezone)
      SYSLOG_TIMESTAMP_TIMEZONE="${2:-}"
      shift 2
      ;;
    --http-host)
      HTTP_HOST="${2:-}"
      shift 2
      ;;
    --http-port)
      HTTP_PORT="${2:-}"
      shift 2
      ;;
    --syslog-udp-port)
      SYSLOG_UDP_PORT="${2:-}"
      shift 2
      ;;
    --default-lookback)
      DEFAULT_LOOKBACK_MINUTES="${2:-}"
      shift 2
      ;;
    --db-path)
      DB_PATH="${2:-}"
      shift 2
      ;;
    --raw-archive-path)
      RAW_ARCHIVE_PATH="${2:-}"
      shift 2
      ;;
    --enable-http-mcp)
      ENABLE_HTTP_MCP="${2:-}"
      shift 2
      ;;
    --no-service)
      NO_SERVICE="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --skip-tests)
      SKIP_TESTS="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${HOST}" || -z "${TARGET_DIR}" ]]; then
  usage >&2
  exit 1
fi

if [[ -n "${ENV_FILE}" && ! -f "${ENV_FILE}" ]]; then
  echo "env file not found: ${ENV_FILE}" >&2
  exit 1
fi

for required_cmd in ssh rsync; do
  if ! command -v "${required_cmd}" >/dev/null 2>&1; then
    echo "Missing required local command: ${required_cmd}" >&2
    exit 1
  fi
done

if [[ "${SKIP_TESTS}" != "true" && "${DRY_RUN}" != "true" ]]; then
  (cd "${PROJECT_ROOT}" && env PYTHONPATH=src python3 -m unittest discover -s tests -v)
fi

SSH_CMD=(ssh -p "${SSH_PORT}")
RSYNC_SSH_CMD="ssh -p ${SSH_PORT}"

REMOTE_HOME="$("${SSH_CMD[@]}" "${HOST}" 'printf %s "$HOME"')"
REMOTE_LOGIN_USER="$("${SSH_CMD[@]}" "${HOST}" 'id -un')"
REMOTE_LOGIN_GROUP="$("${SSH_CMD[@]}" "${HOST}" 'id -gn')"

if [[ -z "${REMOTE_HOME}" || -z "${REMOTE_LOGIN_USER}" || -z "${REMOTE_LOGIN_GROUP}" ]]; then
  echo "Failed to inspect remote account details for ${HOST}" >&2
  exit 1
fi

if [[ "${REMOTE_LOGIN_USER}" == "root" ]]; then
  echo "root SSH login is not allowed for deploy; use a non-root account such as ubuntu or a dedicated router-diagnostics-mcp user" >&2
  exit 1
fi

if [[ "${TARGET_DIR}" == "~" ]]; then
  TARGET_DIR="${REMOTE_HOME}"
elif [[ "${TARGET_DIR}" == ~/* ]]; then
  TARGET_DIR="${REMOTE_HOME}${TARGET_DIR#"~"}"
fi

if [[ -z "${DB_PATH}" ]]; then
  DB_PATH="${TARGET_DIR}/shared/data/router_diagnostics.db"
elif [[ "${DB_PATH}" == "~" ]]; then
  DB_PATH="${REMOTE_HOME}"
elif [[ "${DB_PATH}" == ~/* ]]; then
  DB_PATH="${REMOTE_HOME}${DB_PATH#"~"}"
fi

if [[ -z "${RAW_ARCHIVE_PATH}" ]]; then
  RAW_ARCHIVE_PATH="${TARGET_DIR}/shared/data/raw_syslog.jsonl"
elif [[ "${RAW_ARCHIVE_PATH}" == "~" ]]; then
  RAW_ARCHIVE_PATH="${REMOTE_HOME}"
elif [[ "${RAW_ARCHIVE_PATH}" == ~/* ]]; then
  RAW_ARCHIVE_PATH="${REMOTE_HOME}${RAW_ARCHIVE_PATH#"~"}"
fi

REMOTE_ENV_DIR="/etc/${SERVICE_NAME}"
REMOTE_ENV_PATH="${REMOTE_ENV_DIR}/${SERVICE_NAME}.env"

render_env() {
  local destination="$1"
  if [[ -n "${ENV_FILE}" ]]; then
    cp "${ENV_FILE}" "${destination}"
  else
    cp "${PROJECT_ROOT}/deploy/systemd/router-diagnostics-mcp.env.example" "${destination}"
  fi
  python3 - "${destination}" "${TRANSPORT}" "${SYSLOG_UDP_HOST}" "${SYSLOG_UDP_PORT}" "${SYSLOG_TIMESTAMP_TIMEZONE}" "${DB_PATH}" "${RAW_ARCHIVE_PATH}" "${DEFAULT_LOOKBACK_MINUTES}" "${ENABLE_HTTP_MCP}" "${HTTP_HOST}" "${HTTP_PORT}" <<'PY'
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
replacements = {
    "ROUTER_DIAGNOSTICS_MCP_TRANSPORT": sys.argv[2],
    "SYSLOG_UDP_HOST": sys.argv[3],
    "SYSLOG_UDP_PORT": sys.argv[4],
    "DB_PATH": sys.argv[6],
    "RAW_SYSLOG_ARCHIVE_PATH": sys.argv[7],
    "DEFAULT_LOOKBACK_MINUTES": sys.argv[8],
    "ENABLE_HTTP_MCP": sys.argv[9],
    "MCP_HTTP_HOST": sys.argv[10],
    "MCP_HTTP_PORT": sys.argv[11],
}
if sys.argv[5] or not re.search(r"^[ \t]*SYSLOG_TIMESTAMP_TIMEZONE[ \t]*=", text, re.MULTILINE):
    replacements["SYSLOG_TIMESTAMP_TIMEZONE"] = sys.argv[5] or "UTC"
for key, value in replacements.items():
    pattern = re.compile(rf"^[ \t]*{re.escape(key)}[ \t]*=.*$", re.MULTILINE)
    line = f"{key}={value}"
    if pattern.search(text):
        text = pattern.sub(line, text)
    else:
        text += ("\n" if not text.endswith("\n") else "") + line + "\n"
path.write_text(text, encoding="utf-8")
PY
}

TEMP_ENV="$(mktemp)"
trap 'rm -f "${TEMP_ENV}"' EXIT
render_env "${TEMP_ENV}"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "Dry run summary"
  echo "  host: ${HOST}"
  echo "  target_dir: ${TARGET_DIR}"
  echo "  env_path: ${REMOTE_ENV_PATH}"
  echo "  remote_python: ${REMOTE_PYTHON}"
  echo "  venv_dir: ${VENV_DIR}"
  echo
  cat "${TEMP_ENV}"
  exit 0
fi

rsync \
  -az \
  --delete \
  --exclude '.git/' \
  --exclude '.venv/' \
  --exclude 'build/' \
  --exclude '*.egg-info/' \
  --exclude '.DS_Store' \
  --exclude '__pycache__/' \
  --exclude '.pytest_cache/' \
  --exclude '*.db' \
  --exclude '*.db-*' \
  --exclude '*.db-shm' \
  --exclude '*.db-wal' \
  --exclude '*.jsonl' \
  --exclude '*.jsonl.*' \
  --exclude "${SERVICE_NAME}.env" \
  -e "${RSYNC_SSH_CMD}" \
  "${PROJECT_ROOT}/" "${HOST}:${TARGET_DIR}/"

"${SSH_CMD[@]}" "${HOST}" \
  "mkdir -p '${TARGET_DIR}/shared/data' && \
   if [[ ! -x '${TARGET_DIR}/${VENV_DIR}/bin/python' ]]; then '${REMOTE_PYTHON}' -m venv '${TARGET_DIR}/${VENV_DIR}'; fi && \
   '${TARGET_DIR}/${VENV_DIR}/bin/python' -m pip install --upgrade pip && \
   '${TARGET_DIR}/${VENV_DIR}/bin/python' -m pip install '${TARGET_DIR}'"

if [[ "${NO_SERVICE}" == "true" ]]; then
  "${SSH_CMD[@]}" "${HOST}" \
    "tee '${TARGET_DIR}/${SERVICE_NAME}.env' >/dev/null && \
     chmod 0640 '${TARGET_DIR}/${SERVICE_NAME}.env'" < "${TEMP_ENV}"
  echo "Deployment completed without systemd install. Rendered env saved to ${TARGET_DIR}/${SERVICE_NAME}.env"
  exit 0
fi

"${SSH_CMD[@]}" "${HOST}" \
  "sudo -n install -d -m 0755 '${REMOTE_ENV_DIR}' && \
   sudo -n tee '${REMOTE_ENV_PATH}' >/dev/null && \
   sudo -n chown '${REMOTE_LOGIN_USER}:${REMOTE_LOGIN_GROUP}' '${REMOTE_ENV_PATH}' && \
   sudo -n chmod 0640 '${REMOTE_ENV_PATH}' && \
   cd '${TARGET_DIR}' && \
   ./scripts/install_systemd_service.sh \
     --service '${SERVICE_NAME}' \
     --target-dir '${TARGET_DIR}' \
     --venv-dir '${VENV_DIR}' \
     --env-file '${REMOTE_ENV_PATH}' \
     --description 'Router Diagnostics MCP Server'" < "${TEMP_ENV}"

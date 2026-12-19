#!/usr/bin/env bash
set -euo pipefail

# ZeroPhoenix v3.0 Standalone Dependency Provisioner
# Usage:
#   bash scripts/zpx_provision.sh              # install Brewfile + Python venv + live audit
#   bash scripts/zpx_provision.sh --check-only # audit only, no installs

export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BREWFILE="${ROOT_DIR}/Brewfile.zerophoenix"
VENV_DIR="${ROOT_DIR}/.venv"
REPORT_OUT="${ROOT_DIR}/catalog/live_readiness_report.json"

CHECK_ONLY="0"
if [[ "${1:-}" == "--check-only" ]]; then
  CHECK_ONLY="1"
fi

if [[ "${CHECK_ONLY}" == "0" ]]; then
  if ! command -v brew >/dev/null 2>&1; then
    echo "ERROR: Homebrew is not installed. Install from https://brew.sh first." >&2
    exit 1
  fi
  echo "==> Installing standalone CLI dependencies from ${BREWFILE}..."
  brew bundle --file="${BREWFILE}" --no-lock || true

  PYTHON_BIN="$(command -v python3.12 || command -v python3)"
  if [[ ! -d "${VENV_DIR}" ]]; then
    echo "==> Creating isolated Python venv at ${VENV_DIR}..."
    "${PYTHON_BIN}" -m venv "${VENV_DIR}"
  fi
  echo "==> Updating ZeroPhoenix Python venv packages..."
  "${VENV_DIR}/bin/pip" install --upgrade pip wheel setuptools
  "${VENV_DIR}/bin/pip" install \
    pymobiledevice3 \
    pyelftools \
    construct \
    cryptography \
    protobuf \
    yara-python \
    lief || true
fi

echo "==> Running live pack readiness verification..."
python3 "${ROOT_DIR}/scripts/zpx_verify.py" \
  --catalog-dir "${ROOT_DIR}/catalog" \
  --venv-bin "${VENV_DIR}/bin" \
  --bundle-bin "${ROOT_DIR}/ZeroPhoenix.app/Contents/MacOS" \
  --json-out "${REPORT_OUT}"

echo "==> Readiness report written to: ${REPORT_OUT}"

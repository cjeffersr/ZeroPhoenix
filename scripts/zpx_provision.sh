#!/usr/bin/env bash
set -euo pipefail

# ZeroPhoenix v3.0 Fast Standalone Dependency Provisioner (Skips already-installed tools)
export PATH="/opt/homebrew/bin:/opt/homebrew/opt/llvm/bin:/Library/Apple/usr/bin:/usr/local/bin:${PATH}"
export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_INSTALL_CLEANUP=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${ROOT_DIR}/.venv"
REPORT_OUT="${ROOT_DIR}/catalog/live_readiness_report.json"

CHECK_ONLY="0"
if [[ "${1:-}" == "--check-only" ]]; then
  CHECK_ONLY="1"
fi

# Pairs of "binary_to_check:brew_formula"
PACKAGES=(
  "apktool:apktool"
  "binwalk:binwalk"
  "gitleaks:gitleaks"
  "gpg:gnupg"
  "nmap:nmap"
  "protoc:protobuf"
  "scrcpy:scrcpy"
  "syft:syft"
  "yara:yara"
  "tshark:wireshark"
  "llvm-objdump:llvm"
)

if [[ "${CHECK_ONLY}" == "0" ]]; then
  if ! command -v brew >/dev/null 2>&1; then
    echo "ERROR: Homebrew is not installed." >&2
    exit 1
  fi

  for entry in "${PACKAGES[@]}"; do
    bin="${entry%%:*}"
    formula="${entry##*:}"
    if command -v "${bin}" >/dev/null 2>&1; then
      echo "  [OK] Already installed: ${bin}"
    else
      echo "==> Installing ${formula} (for ${bin})..."
      brew install "${formula}" || echo "  [WARN] Failed to install ${formula}; continuing..."
    fi
  done
fi

echo "==> Running live pack readiness verification..."
python3 "${ROOT_DIR}/scripts/zpx_verify.py" \
  --catalog-dir "${ROOT_DIR}/catalog" \
  --venv-bin "${VENV_DIR}/bin" \
  --bundle-bin "${ROOT_DIR}/ZeroPhoenix.app/Contents/MacOS" \
  --json-out "${REPORT_OUT}"

echo "==> Readiness report written to: ${REPORT_OUT}"

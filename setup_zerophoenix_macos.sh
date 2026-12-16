#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_FILE="${SCRIPT_DIR}/zerophoenix.cpp"
OUT_BIN="${SCRIPT_DIR}/zerophoenix"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Warning: This setup script targets macOS (Darwin)."
fi

if [[ ! -f "${SRC_FILE}" ]]; then
  echo "Error: zerophoenix.cpp not found in ${SCRIPT_DIR}" >&2
  exit 1
fi

if ! command -v brew >/dev/null 2>&1; then
  echo "Error: Homebrew is required. Install from https://brew.sh first." >&2
  exit 1
fi

echo "==> Installing ZeroPhoenix external toolchains via Homebrew..."
brew install libimobiledevice usbmuxd ollama
brew install --cask android-platform-tools ghidra temurin

echo "==> Compiling ZeroPhoenix (C++23, -O2, strict warnings)..."
clang++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O2 "${SRC_FILE}" -o "${OUT_BIN}"

echo "==> Running ZeroPhoenix self-tests..."
"${OUT_BIN}" --test

BREW_PREFIX="$(brew --prefix)"
GHIDRA_DIR=""
if [[ -d "${BREW_PREFIX}/Caskroom/ghidra" ]]; then
  LATEST_VER="$(ls -1 "${BREW_PREFIX}/Caskroom/ghidra" | sort -V | tail -n 1 || true)"
  if [[ -n "${LATEST_VER}" ]]; then
    GHIDRA_DIR="$(find "${BREW_PREFIX}/Caskroom/ghidra/${LATEST_VER}" -maxdepth 2 -type d -name "ghidra_*" | head -n 1 || true)"
  fi
fi

ZSHRC="${HOME}/.zshrc"
touch "${ZSHRC}"
if ! grep -q "# >>> ZeroPhoenix >>>" "${ZSHRC}"; then
  {
    echo ""
    echo "# >>> ZeroPhoenix >>>"
    if [[ -n "${GHIDRA_DIR}" ]]; then
      echo "export GHIDRA_HOME=\"${GHIDRA_DIR}\""
    fi
    echo "export ZPX_LLM_HOST=\"127.0.0.1\""
    echo "export ZPX_LLM_PORT=\"11434\""
    echo "export ZPX_LLM_MODEL=\"qwen2.5-coder:7b\""
    echo "# <<< ZeroPhoenix <<<"
  } >> "${ZSHRC}"
  echo "==> Added ZeroPhoenix environment variables to ${ZSHRC}"
fi

if [[ -n "${GHIDRA_DIR}" ]]; then
  export GHIDRA_HOME="${GHIDRA_DIR}"
fi
export ZPX_LLM_HOST="127.0.0.1"
export ZPX_LLM_PORT="11434"
export ZPX_LLM_MODEL="qwen2.5-coder:7b"

echo "==> Starting Ollama & pulling local coding model (qwen2.5-coder:7b)..."
if ! pgrep -x ollama >/dev/null 2>&1; then
  nohup ollama serve >/tmp/zerophoenix_ollama.log 2>&1 &
  sleep 2
fi
ollama pull qwen2.5-coder:7b

echo "==> Verifying ZeroPhoenix bridges..."
"${OUT_BIN}" --cmd usb.detect_tools
"${OUT_BIN}" --cmd ghidra.detect
"${OUT_BIN}" --cmd usb.scan_bus
"${OUT_BIN}" --cmd imobile.cmd list

echo ""
echo "ZeroPhoenix build complete: ${OUT_BIN}"
echo "Launch interactive REPL with: ${OUT_BIN}"

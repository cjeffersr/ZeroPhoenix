#!/usr/bin/env bash
set -euo pipefail

# ZeroPhoenix One-Command Arch Linux Installer
# Installs dependencies via pacman, compiles zerophoenix (C++23), installs CLI/TUI,
# catalogs, desktop entry, and non-root USB udev rules, and enables usbmuxd.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: install_arch.sh is intended to run on Arch Linux." >&2
  exit 1
fi

echo "==> Installing Arch Linux dependencies via pacman..."
sudo pacman -S --needed --noconfirm \
  base-devel gcc cmake \
  libimobiledevice usbmuxd android-tools \
  python python-pip python-rich \
  openssl usbutils lsof

echo "==> Compiling ZeroPhoenix C++23 engine..."
g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O2 \
  "${ROOT_DIR}/zerophoenix.cpp" -o "${ROOT_DIR}/zerophoenix" -lutil -lpthread

echo "==> Installing binaries and catalogs..."
sudo install -Dm755 "${ROOT_DIR}/zerophoenix" /usr/local/bin/zerophoenix
sudo install -Dm755 "${SCRIPT_DIR}/zerophoenix-arch.py" /usr/local/bin/zerophoenix-ui
sudo install -Dm755 "${ROOT_DIR}/devicectl_helper.sh" /usr/local/share/zerophoenix/devicectl_helper.sh
sudo install -Dm755 "${ROOT_DIR}/ios_misagent_helper.sh" /usr/local/share/zerophoenix/ios_misagent_helper.sh
sudo install -Dm644 "${ROOT_DIR}/resources/zpx_actions_catalog.json" /usr/local/share/zerophoenix/zpx_actions_catalog.json
sudo install -Dm644 "${ROOT_DIR}/resources/zpx_combos.json" /usr/local/share/zerophoenix/zpx_combos.json
sudo install -Dm644 "${SCRIPT_DIR}/zerophoenix.desktop" /usr/share/applications/zerophoenix.desktop

echo "==> Installing USB udev rules & enabling usbmuxd..."
sudo install -Dm644 "${SCRIPT_DIR}/99-zerophoenix-mobile.rules" /etc/udev/rules.d/99-zerophoenix-mobile.rules
sudo udevadm control --reload-rules
sudo udevadm trigger
sudo systemctl enable --now usbmuxd.service || true

echo "==> Running Arch Linux self-check..."
zerophoenix-ui --summary
zerophoenix-ui --self-check
printf 'pty sh echo ARCH_INSTALL_VERIFIED | tr a-z A-Z\nquit\n' | zerophoenix

echo ""
echo "ZeroPhoenix Arch Linux installed! Launch with: zerophoenix-ui"
echo "Optional iOS 17+ CoreDevice/RSD tunnel: python3 -m venv ~/.zpx-venv && ~/.zpx-venv/bin/pip install pymobiledevice3"

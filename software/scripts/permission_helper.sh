#!/usr/bin/env bash
set -euo pipefail

# ZeroPhoenix + iDeviceActivation Permission Helper (macOS)
# Audits and prepares macOS TCC privacy panes, quarantine/codesign status,
# usbmuxd/lockdown pairing (iOS), and ADB USB debugging authorization (Android).

ZERO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PATH="${ZERO_DIR}:/Users/grey/Desktop/Organized Desktop/Projects/OmniDiagSuite/OmniRescueCpp:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH}"
ZERO_APP="/Users/grey/Desktop/ZeroPhoenix.app"
ACT_APP="/Users/grey/Desktop/iDeviceActivation.app"

usage() {
  cat << 'EOF'
ZeroPhoenix Permission Helper

Usage:
  ./permission_helper.sh --check              Audit binaries, codesign, quarantine, usbmuxd, iOS pairing & ADB
  ./permission_helper.sh --fix-quarantine     Clear com.apple.quarantine & re-apply ad-hoc codesign on Desktop apps
  ./permission_helper.sh --trust-ios [UDID]   Validate or initiate iOS lockdown pairing (idevicepair)
  ./permission_helper.sh --trust-android      Start ADB server and check Android USB debugging authorization
  ./permission_helper.sh --open-privacy TYPE  Open macOS System Settings Privacy pane:
                                              fda | files | automation | devtools | all
EOF
}

check_bin() {
  local name="$1"
  local path
  path="$(command -v "${name}" 2>/dev/null || true)"
  if [[ -n "${path}" ]]; then
    echo "  [OK]   ${name} -> ${path}"
  else
    echo "  [MISS] ${name} not found in PATH"
  fi
}

check_app() {
  local app="$1"
  if [[ ! -d "${app}" ]]; then
    echo "  [MISS] ${app}"
    return
  fi
  local q
  q="$(xattr -p com.apple.quarantine "${app}" 2>/dev/null || true)"
  if codesign -vv "${app}" >/dev/null 2>&1; then
    if [[ -n "${q}" ]]; then
      echo "  [WARN] ${app} (signed, but com.apple.quarantine set)"
    else
      echo "  [OK]   ${app} (codesign valid, no quarantine)"
    fi
  else
    echo "  [FAIL] ${app} (codesign invalid or unsigned)"
  fi
}

cmd_check() {
  echo "=== 1. App Bundles & Signatures ==="
  check_app "${ZERO_APP}"
  check_app "${ACT_APP}"
  check_app "${ZERO_DIR}/ZeroPhoenix.app"

  echo ""
  echo "=== 2. Core & Mobile Toolchains ==="
  check_bin zerophoenix
  check_bin omnirescue
  check_bin idevice_id
  check_bin ideviceinfo
  check_bin idevicepair
  check_bin ideviceinstaller
  check_bin ideviceactivation
  check_bin adb
  check_bin fastboot

  echo ""
  echo "=== 3. Apple usbmuxd & iOS Device Trust ==="
  if [[ -S /var/run/usbmuxd ]]; then
    echo "  [OK]   /var/run/usbmuxd socket active"
  else
    echo "  [WARN] /var/run/usbmuxd socket not found"
  fi
  if command -v idevice_id >/dev/null 2>&1; then
    local udids
    udids="$(idevice_id -l 2>/dev/null || true)"
    if [[ -z "${udids}" ]]; then
      echo "  [INFO] No USB iOS devices currently attached"
    else
      while IFS= read -r u; do
        [[ -z "${u}" ]] && continue
        if idevicepair -u "${u}" validate >/dev/null 2>&1; then
          echo "  [OK]   iOS ${u}: paired & trusted"
        else
          echo "  [WARN] iOS ${u}: NOT paired (unlock device and run --trust-ios ${u})"
        fi
      done <<< "${udids}"
    fi
  fi

  echo ""
  echo "=== 4. Android ADB Authorization ==="
  if command -v adb >/dev/null 2>&1; then
    adb devices -l 2>&1 | sed 's/^/  /' || true
  fi
}

cmd_fix_quarantine() {
  for app in "${ZERO_APP}" "${ACT_APP}" "${ZERO_DIR}/ZeroPhoenix.app"; do
    if [[ -d "${app}" ]]; then
      echo "==> Clearing quarantine & re-signing ${app}..."
      xattr -dr com.apple.quarantine "${app}" 2>/dev/null || true
      codesign --force --deep --sign - "${app}"
    fi
  done
  echo "Done."
}

cmd_trust_ios() {
  local udid="${1:-}"
  if ! command -v idevicepair >/dev/null 2>&1; then
    echo "Error: idevicepair not found in PATH." >&2
    exit 1
  fi
  local args=()
  if [[ -n "${udid}" ]]; then
    args+=(-u "${udid}")
  fi
  if idevicepair "${args[@]}" validate >/dev/null 2>&1; then
    echo "[OK] Device is already paired and trusted."
  else
    echo "==> Requesting Trust This Computer on iOS device (unlock screen & tap Trust)..."
    idevicepair "${args[@]}" pair
  fi
}

cmd_trust_android() {
  if ! command -v adb >/dev/null 2>&1; then
    echo "Error: adb not found in PATH." >&2
    exit 1
  fi
  adb start-server
  echo "==> Attached Android devices:"
  adb devices -l
  echo ""
  echo "If a device shows 'unauthorized', unlock the Android screen and tap 'Allow USB debugging'."
}

cmd_open_privacy() {
  local kind="${1:-all}"
  case "${kind}" in
    fda)
      open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
      ;;
    files)
      open "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders"
      ;;
    automation)
      open "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation"
      ;;
    devtools)
      open "x-apple.systempreferences:com.apple.preference.security?Privacy_DevTools"
      ;;
    all)
      open "x-apple.systempreferences:com.apple.preference.security?Privacy"
      ;;
    *)
      echo "Unknown privacy pane: ${kind}" >&2
      exit 1
      ;;
  esac
}

case "${1:---check}" in
  --check) cmd_check ;;
  --fix-quarantine) cmd_fix_quarantine ;;
  --trust-ios) cmd_trust_ios "${2:-}" ;;
  --trust-android) cmd_trust_android ;;
  --open-privacy) cmd_open_privacy "${2:-all}" ;;
  -h|--help) usage ;;
  *) usage; exit 1 ;;
esac

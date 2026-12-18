#!/usr/bin/env bash
set -euo pipefail
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"

# ZeroPhoenix CoreDevice / xcrun devicectl Helper
# Auto-discovers Xcode devicectl even when xcode-select points to CommandLineTools,
# provides one-step Xcode / pymobiledevice3 setup, and falls back to ideviceinstaller when appropriate.

find_devicectl() {
  if xcrun --find devicectl >/dev/null 2>&1; then
    xcrun --find devicectl
    return 0
  fi
  local candidate
  for candidate in \
    /Applications/Xcode.app/Contents/Developer \
    /Applications/Xcode-beta.app/Contents/Developer \
    /Applications/Xcode*.app/Contents/Developer; do
    if [[ -x "${candidate}/usr/bin/devicectl" ]]; then
      export DEVELOPER_DIR="${candidate}"
      echo "${candidate}/usr/bin/devicectl"
      return 0
    fi
  done
  return 1
}

cmd_status() {
  echo "=== ZeroPhoenix xcrun devicectl & CoreDevice Status ==="
  echo "xcode-select -p  : $(xcode-select -p 2>/dev/null || echo 'unset')"
  if dc="$(find_devicectl)"; then
    echo "devicectl binary : ${dc}"
    echo "DEVELOPER_DIR    : ${DEVELOPER_DIR:-$(xcode-select -p 2>/dev/null || echo 'default')}"
    "${dc}" --version 2>&1 || true
  else
    echo "devicectl binary : NOT INSTALLED (requires full Xcode.app; CommandLineTools alone does not include devicectl)"
  fi
  echo ""
  echo "=== Installed iOS / CoreDevice Tools ==="
  for t in idevice_id ideviceinfo idevicepair ideviceinstaller ideviceprovision idevicedevmodectl pymobiledevice3 ios-deploy; do
    printf "  %-20s %s\n" "${t}:" "$(command -v "${t}" 2>/dev/null || echo 'not installed')"
  done
  echo ""
  echo "=== Connected iOS Devices ==="
  if dc="$(find_devicectl)"; then
    "${dc}" list devices 2>&1 || true
  else
    idevice_id -l 2>&1 || echo "(no iOS devices detected via usbmuxd)"
  fi
}

cmd_install_xcode() {
  echo "=== Installing Full Xcode (provides xcrun devicectl) ==="
  echo "Apple ships 'devicectl' exclusively inside Xcode.app (not in CommandLineTools)."
  echo "Opening Xcode in the Mac App Store..."
  open "macappstore://itunes.apple.com/app/id497799835" 2>/dev/null || \
    open "https://apps.apple.com/us/app/xcode/id497799835" 2>/dev/null || true
  echo ""
  echo "After Xcode finishes installing in /Applications/Xcode.app, run:"
  echo "  sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer"
  echo "  sudo xcodebuild -runFirstLaunch"
  echo "  xcrun devicectl list devices"
}

cmd_switch_xcode() {
  local target="/Applications/Xcode.app/Contents/Developer"
  if [[ ! -d "${target}" ]]; then
    local found=""
    for d in /Applications/Xcode*.app/Contents/Developer; do
      if [[ -d "${d}" ]]; then found="${d}"; break; fi
    done
    if [[ -z "${found}" ]]; then
      echo "ERROR: No /Applications/Xcode*.app found. Run: $0 --install-xcode" >&2
      exit 1
    fi
    target="${found}"
  fi
  echo "Switching active developer directory to: ${target}"
  sudo xcode-select --switch "${target}"
  sudo xcodebuild -runFirstLaunch
  xcrun devicectl --version
}

cmd_run() {
  if [[ $# -lt 1 ]]; then
    echo "Usage: $0 --run <devicectl subcommand & args...>" >&2
    exit 2
  fi
  local dc
  if ! dc="$(find_devicectl)"; then
    echo "ERROR: xcrun devicectl is not installed on this Mac (only CommandLineTools is present)." >&2
    echo "Next steps:" >&2
    echo "  1. Install Xcode from the Mac App Store: $0 --install-xcode" >&2
    echo "  2. Or install lightweight Python CoreDevice/RSD CLI: python3 -m pip install --user -U pymobiledevice3" >&2
    exit 127
  fi
  exec "${dc}" "$@"
}

cmd_install_app() {
  local device="${1:-}"
  local app_path="${2:-}"
  if [[ -z "${app_path}" ]]; then
    app_path="${device}"
    device=""
  fi
  if [[ -z "${app_path}" || ! -e "${app_path}" ]]; then
    echo "Usage: $0 --install-app [device_udid_or_name] </path/to/App.ipa_or_App.app>" >&2
    exit 2
  fi
  local dc
  if dc="$(find_devicectl)"; then
    if [[ -n "${device}" ]]; then
      exec "${dc}" device install app --device "${device}" "${app_path}"
    else
      local first_id
      first_id="$("${dc}" list devices --columns Identifier 2>/dev/null | awk 'NR>2 && NF>0 {print $1; exit}')"
      if [[ -z "${first_id}" ]]; then
        echo "ERROR: No CoreDevice target found. Connect & unlock an iOS device or pass explicit --device <UDID>." >&2
        exit 1
      fi
      exec "${dc}" device install app --device "${first_id}" "${app_path}"
    fi
  elif command -v ideviceinstaller >/dev/null 2>&1; then
    echo "NOTE: Xcode devicectl not installed; falling back to Homebrew ideviceinstaller..."
    if [[ -n "${device}" ]]; then
      exec ideviceinstaller -u "${device}" install "${app_path}"
    else
      exec ideviceinstaller install "${app_path}"
    fi
  else
    echo "ERROR: Neither Xcode devicectl nor ideviceinstaller is available." >&2
    exit 127
  fi
}

case "${1:---status}" in
  --status|-s)          cmd_status ;;
  --install-xcode)      cmd_install_xcode ;;
  --switch-xcode)       cmd_switch_xcode ;;
  --run)                shift; cmd_run "$@" ;;
  --install-app)        shift; cmd_install_app "$@" ;;
  --help|-h)
    echo "ZeroPhoenix devicectl_helper.sh"
    echo "  --status                              Show Xcode/devicectl & iOS toolchain status"
    echo "  --install-xcode                       Open Xcode in Mac App Store & print activation steps"
    echo "  --switch-xcode                        Run xcode-select --switch + xcodebuild -runFirstLaunch"
    echo "  --run <devicectl args...>             Run devicectl with auto-discovered DEVELOPER_DIR"
    echo "  --install-app [udid] <path.ipa|.app>  Install via devicectl (or fallback to ideviceinstaller)"
    ;;
  *)
    cmd_run "$@"
    ;;
esac

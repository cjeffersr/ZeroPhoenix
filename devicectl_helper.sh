#!/usr/bin/env bash
set -euo pipefail

# ZeroPhoenix CoreDevice / xcrun devicectl + pymobiledevice3 Unified Helper
# 1. Uses Apple Xcode's `devicectl` when installed (auto-discovering DEVELOPER_DIR).
# 2. Seamlessly routes to `pymobiledevice3` (iOS 17+ CoreDevice/RSD/usbmuxd) when Xcode is absent.
# 3. Falls back to Homebrew `libimobiledevice` (`ideviceinstaller`, `idevice_id`, `ideviceprovision`) if needed.

export PATH="/Users/grey/Desktop/ZeroPhoenix/.venv/bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"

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

find_pmd3() {
  command -v pymobiledevice3 2>/dev/null
}

cmd_status() {
  echo "=== ZeroPhoenix CoreDevice / devicectl / pymobiledevice3 Status ==="
  echo "xcode-select -p  : $(xcode-select -p 2>/dev/null || echo 'unset')"
  if dc="$(find_devicectl)"; then
    echo "devicectl binary : ${dc}"
    "${dc}" --version 2>&1 || true
  else
    echo "devicectl binary : not installed (using pymobiledevice3 CoreDevice backend)"
  fi
  if pmd="$(find_pmd3)"; then
    echo "pymobiledevice3  : ${pmd} (v$("${pmd}" version 2>/dev/null || echo 'installed'))"
  else
    echo "pymobiledevice3  : not installed"
  fi
  echo ""
  echo "=== Installed iOS / CoreDevice Tools ==="
  for t in pymobiledevice3 idevice_id ideviceinfo idevicepair ideviceinstaller ideviceprovision idevicedevmodectl; do
    printf "  %-20s %s\n" "${t}:" "$(command -v "${t}" 2>/dev/null || echo 'not installed')"
  done
  echo ""
  echo "=== Connected iOS Devices ==="
  if dc="$(find_devicectl)"; then
    "${dc}" list devices 2>&1 || true
  elif pmd="$(find_pmd3)"; then
    "${pmd}" usbmux list 2>&1 || true
  else
    idevice_id -l 2>&1 || echo "(no iOS devices detected via usbmuxd)"
  fi
}

cmd_install_xcode() {
  echo "Opening Xcode in the Mac App Store..."
  open "macappstore://itunes.apple.com/app/id497799835" 2>/dev/null || \
    open "https://apps.apple.com/us/app/xcode/id497799835" 2>/dev/null || true
  echo "After Xcode installs in /Applications/Xcode.app, activate with:"
  echo "  sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer && sudo xcodebuild -runFirstLaunch"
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
  sudo xcode-select --switch "${target}"
  sudo xcodebuild -runFirstLaunch
  xcrun devicectl --version
}

run_pmd3_translated() {
  local pmd
  if ! pmd="$(find_pmd3)"; then
    echo "ERROR: Neither Xcode devicectl nor pymobiledevice3 is available." >&2
    exit 127
  fi
  local args=("$@")
  local udid=""
  local positional=()
  local i=0
  while [[ $i -lt ${#args[@]} ]]; do
    if [[ "${args[$i]}" == "--device" && $((i + 1)) -lt ${#args[@]} ]]; then
      udid="${args[$((i + 1))]}"
      i=$((i + 2))
    else
      positional+=("${args[$i]}")
      i=$((i + 1))
    fi
  done

  local udid_flags=()
  if [[ -n "${udid}" ]]; then
    udid_flags=(--udid "${udid}")
  fi

  local key="${positional[0]:-} ${positional[1]:-} ${positional[2]:-}"
  case "${key}" in
    "list devices"*)
      exec "${pmd}" usbmux list ;;
    "device info details"*)
      exec "${pmd}" lockdown info "${udid_flags[@]}" ;;
    "device info apps"*)
      exec "${pmd}" apps list "${udid_flags[@]}" ;;
    "device info processes"*)
      exec "${pmd}" developer dvt proclist --tunnel "${udid}" ;;
    "device install app"*)
      local app_path="${positional[3]:-}"
      if [[ -z "${app_path}" ]]; then
        echo "Usage: $0 --install-app [udid] </path/to/App.ipa>" >&2; exit 2
      fi
      exec "${pmd}" apps install "${udid_flags[@]}" "${app_path}" ;;
    "device uninstall app"*)
      local bundle="${positional[3]:-}"
      if [[ -z "${bundle}" ]]; then
        echo "Usage: $0 --run device uninstall app --device <UDID> <bundle_id>" >&2; exit 2
      fi
      exec "${pmd}" apps uninstall "${udid_flags[@]}" "${bundle}" ;;
    "device process launch"*)
      local bundle="${positional[3]:-}"
      if [[ -z "${bundle}" ]]; then
        echo "Usage: $0 --run device process launch --device <UDID> <bundle_id>" >&2; exit 2
      fi
      exec "${pmd}" developer dvt launch --tunnel "${udid}" "${bundle}" ;;
    "device copy to"*)
      local src="${positional[3]:-}"
      local dst="${positional[4]:-/}"
      if [[ -z "${src}" ]]; then
        echo "Usage: $0 --run device copy to --device <UDID> <local_src> [remote_dst]" >&2; exit 2
      fi
      exec "${pmd}" afc push "${udid_flags[@]}" "${src}" "${dst}" ;;
    "device copy from"*)
      local src="${positional[3]:-}"
      local dst="${positional[4]:-.}"
      if [[ -z "${src}" ]]; then
        echo "Usage: $0 --run device copy from --device <UDID> <remote_src> [local_dst]" >&2; exit 2
      fi
      exec "${pmd}" afc pull "${udid_flags[@]}" "${src}" "${dst}" ;;
    "device reboot"*)
      exec "${pmd}" diagnostics restart "${udid_flags[@]}" ;;
    "manage pair"*)
      exec "${pmd}" lockdown pair "${udid_flags[@]}" ;;
    *)
      exec "${pmd}" "${args[@]}" ;;
  esac
}

cmd_run() {
  if [[ $# -lt 1 ]]; then
    echo "Usage: $0 --run <devicectl subcommand & args...>" >&2
    exit 2
  fi
  local dc
  if dc="$(find_devicectl)"; then
    exec "${dc}" "$@"
  fi
  run_pmd3_translated "$@"
}

cmd_pmd3() {
  local pmd
  if ! pmd="$(find_pmd3)"; then
    echo "ERROR: pymobiledevice3 not found in PATH or /Users/grey/Desktop/ZeroPhoenix/.venv/bin." >&2
    exit 127
  fi
  exec "${pmd}" "$@"
}

cmd_install_app() {
  local device="${1:-}"
  local app_path="${2:-}"
  if [[ -z "${app_path}" ]]; then
    app_path="${device}"
    device=""
  fi
  if [[ -z "${app_path}" || ! -e "${app_path}" ]]; then
    echo "Usage: $0 --install-app [device_udid] </path/to/App.ipa_or_App.app>" >&2
    exit 2
  fi
  local dc pmd
  if dc="$(find_devicectl)"; then
    if [[ -n "${device}" ]]; then
      exec "${dc}" device install app --device "${device}" "${app_path}"
    else
      local first_id
      first_id="$("${dc}" list devices --columns Identifier 2>/dev/null | awk 'NR>2 && NF>0 {print $1; exit}')"
      if [[ -z "${first_id}" ]]; then
        echo "ERROR: No CoreDevice target found." >&2
        exit 1
      fi
      exec "${dc}" device install app --device "${first_id}" "${app_path}"
    fi
  elif pmd="$(find_pmd3)"; then
    if [[ -n "${device}" ]]; then
      exec "${pmd}" apps install --udid "${device}" "${app_path}"
    else
      exec "${pmd}" apps install "${app_path}"
    fi
  elif command -v ideviceinstaller >/dev/null 2>&1; then
    if [[ -n "${device}" ]]; then
      exec ideviceinstaller -u "${device}" install "${app_path}"
    else
      exec ideviceinstaller install "${app_path}"
    fi
  else
    echo "ERROR: No iOS app installer backend available." >&2
    exit 127
  fi
}

case "${1:---status}" in
  --status|-s)          cmd_status ;;
  --install-xcode)      cmd_install_xcode ;;
  --switch-xcode)       cmd_switch_xcode ;;
  --run)                shift; cmd_run "$@" ;;
  --pmd3)               shift; cmd_pmd3 "$@" ;;
  --install-app)        shift; cmd_install_app "$@" ;;
  --help|-h)
    echo "ZeroPhoenix devicectl_helper.sh (Xcode devicectl + pymobiledevice3 CoreDevice)"
    echo "  --status                              Show devicectl, pymobiledevice3 & iOS toolchain status"
    echo "  --run <devicectl args...>             Run via Xcode devicectl or translated pymobiledevice3"
    echo "  --pmd3 <pymobiledevice3 args...>      Run pymobiledevice3 directly"
    echo "  --install-app [udid] <path.ipa|.app>  Install via devicectl -> pymobiledevice3 -> ideviceinstaller"
    echo "  --install-xcode                       Open Xcode in Mac App Store"
    echo "  --switch-xcode                        Switch active developer dir to Xcode.app"
    ;;
  *)
    cmd_run "$@"
    ;;
esac

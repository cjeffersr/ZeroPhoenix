#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="ZeroPhoenix"
APP_BUNDLE="${SCRIPT_DIR}/${APP_NAME}.app"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: ZeroPhoenix.app must be built on macOS with Xcode / Swift." >&2
  exit 1
fi

if [[ ! -f "${SCRIPT_DIR}/ZeroPhoenixGUI.swift" ]]; then
  echo "Error: ZeroPhoenixGUI.swift not found in ${SCRIPT_DIR}" >&2
  exit 1
fi

mkdir -p "${MACOS_DIR}"

cat > "${CONTENTS}/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>ZeroPhoenixGUI</string>
  <key>CFBundleIdentifier</key>
  <string>com.zerophoenix.gui</string>
  <key>CFBundleName</key>
  <string>ZeroPhoenix</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.2</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
  <key>NSAppleEventsUsageDescription</key>
  <string>ZeroPhoenix uses Apple Events to run commands and interactive REPL sessions in iTerm2 or Terminal.</string>
  <key>NSDesktopFolderUsageDescription</key>
  <string>ZeroPhoenix accesses your Desktop folder when analyzing workspaces or exporting artifacts.</string>
  <key>NSDownloadsFolderUsageDescription</key>
  <string>ZeroPhoenix accesses your Downloads folder to locate platform-tools and firmware packages.</string>
  <key>NSLocalNetworkUsageDescription</key>
  <string>ZeroPhoenix connects to local LLM servers and network-paired iOS devices.</string>
  <key>NSDocumentsFolderUsageDescription</key>
  <string>ZeroPhoenix accesses your Documents folder to read and export firmware, IPA, and provisioning files.</string>
  <key>NSRemovableVolumesUsageDescription</key>
  <string>ZeroPhoenix accesses removable USB drives and SD cards for firmware flashing and diagnostics.</string>
  <key>NSNetworkVolumesUsageDescription</key>
  <string>ZeroPhoenix accesses mounted network volumes when inspecting or backing up project workspaces.</string>
  <key>NSBluetoothAlwaysUsageDescription</key>
  <string>ZeroPhoenix inspects Bluetooth adapters and paired devices during RF and hardware diagnostics.</string>
</dict>
</plist>
PLIST

printf 'APPL????' > "${CONTENTS}/PkgInfo"

echo "==> Compiling ZeroPhoenixGUI.swift..."
swiftc -O -parse-as-library "${SCRIPT_DIR}/ZeroPhoenixGUI.swift" -o "${MACOS_DIR}/ZeroPhoenixGUI"

if [[ -x "${SCRIPT_DIR}/zerophoenix" ]]; then
  echo "==> Bundling zerophoenix into ${MACOS_DIR}/zerophoenix..."
  cp -f "${SCRIPT_DIR}/zerophoenix" "${MACOS_DIR}/zerophoenix"
  chmod +x "${MACOS_DIR}/zerophoenix"
fi

OMNI_BIN="/Users/grey/Desktop/Organized Desktop/Projects/OmniDiagSuite/OmniRescueCpp/omnirescue"
if [[ -x "${OMNI_BIN}" ]]; then
  echo "==> Bundling omnirescue into ${MACOS_DIR}/omnirescue..."
  cp -f "${OMNI_BIN}" "${MACOS_DIR}/omnirescue"
  chmod +x "${MACOS_DIR}/omnirescue"
fi

RESOURCES_DIR="${CONTENTS}/Resources"
mkdir -p "${RESOURCES_DIR}"
if [[ -f "${SCRIPT_DIR}/resources/zpx_actions_catalog.json" ]]; then
  echo "==> Bundling zpx_actions_catalog.json..."
  cp -f "${SCRIPT_DIR}/resources/zpx_actions_catalog.json" "${RESOURCES_DIR}/zpx_actions_catalog.json"
fi
if [[ -f "${SCRIPT_DIR}/resources/zpx_combos.json" ]]; then
  echo "==> Bundling zpx_combos.json..."
  cp -f "${SCRIPT_DIR}/resources/zpx_combos.json" "${RESOURCES_DIR}/zpx_combos.json"
fi

if [[ -f "${SCRIPT_DIR}/ios_misagent_helper.sh" ]]; then
  cp -f "${SCRIPT_DIR}/ios_misagent_helper.sh" "${RESOURCES_DIR}/ios_misagent_helper.sh"
  chmod +x "${RESOURCES_DIR}/ios_misagent_helper.sh"
fi
if [[ -f "${SCRIPT_DIR}/devicectl_helper.sh" ]]; then
  cp -f "${SCRIPT_DIR}/devicectl_helper.sh" "${RESOURCES_DIR}/devicectl_helper.sh"
  chmod +x "${RESOURCES_DIR}/devicectl_helper.sh"
fi
if [[ -f "${SCRIPT_DIR}/permission_helper.sh" ]]; then
  cp -f "${SCRIPT_DIR}/permission_helper.sh" "${RESOURCES_DIR}/permission_helper.sh"
  chmod +x "${RESOURCES_DIR}/permission_helper.sh"
fi

echo "==> Ad-hoc codesigning ${APP_BUNDLE}..."
codesign --force --deep --sign - "${APP_BUNDLE}"

DESKTOP_APP="/Users/grey/Desktop/${APP_NAME}.app"
if [[ -d "/Users/grey/Desktop" && "${APP_BUNDLE}" != "${DESKTOP_APP}" ]]; then
  echo "==> Installing standalone bundle to ${DESKTOP_APP}..."
  rm -rf "${DESKTOP_APP}"
  ditto "${APP_BUNDLE}" "${DESKTOP_APP}"
  codesign --force --deep --sign - "${DESKTOP_APP}"
fi

echo "==> Built ${APP_BUNDLE}"
echo "Standalone Desktop app: ${DESKTOP_APP}"
echo "Launch with: open \"${DESKTOP_APP}\""

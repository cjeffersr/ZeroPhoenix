#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="ZeroPhoenix"
APP_BUNDLE="${SCRIPT_DIR}/${APP_NAME}.app"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
ENTITLEMENTS="${SCRIPT_DIR}/ZeroPhoenix.entitlements"
EXPORT_DIR="${SCRIPT_DIR}/export"
ZIP_OUT="${EXPORT_DIR}/ZeroPhoenix-1.2-macOS-arm64.zip"

NOTARY_PROFILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --notarize)
      NOTARY_PROFILE="${2:-}"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: ZeroPhoenix.app must be built on macOS with Xcode / Swift." >&2
  exit 1
fi

if [[ ! -f "${SCRIPT_DIR}/ZeroPhoenixGUI.swift" ]]; then
  echo "Error: ZeroPhoenixGUI.swift not found in ${SCRIPT_DIR}" >&2
  exit 1
fi

detect_signing_identity() {
  if [[ -n "${ZPX_CODESIGN_IDENTITY:-}" ]]; then
    echo "${ZPX_CODESIGN_IDENTITY}"
    return 0
  fi
  local dev_id
  dev_id="$(security find-identity -v -p codesigning 2>/dev/null \
    | grep -m1 'Developer ID Application:' \
    | sed -E 's/.*"([^"]+)".*/\1/' || true)"
  if [[ -n "${dev_id}" ]]; then
    echo "${dev_id}"
    return 0
  fi
  local apple_dev
  apple_dev="$(security find-identity -v -p codesigning 2>/dev/null \
    | grep -m1 'Apple Development:' \
    | sed -E 's/.*"([^"]+)".*/\1/' || true)"
  if [[ -n "${apple_dev}" ]]; then
    echo "${apple_dev}"
    return 0
  fi
  echo "-"
}

SIGN_ID="$(detect_signing_identity)"
echo "==> Signing identity: ${SIGN_ID}"

mkdir -p "${MACOS_DIR}" "${EXPORT_DIR}"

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
  <string>3.0</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
  <key>NSAppleEventsUsageDescription</key>
  <string>ZeroPhoenix uses Apple Events to run commands, elevated admin actions, and interactive REPL sessions in iTerm2 or Terminal.</string>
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

SWIFT_SOURCES=("${SCRIPT_DIR}/ZeroPhoenixGUI.swift")
if [[ -f "${SCRIPT_DIR}/Sources/ZeroPhoenixOverhaul/ElevationAndPermissions.swift" ]]; then
  SWIFT_SOURCES+=("${SCRIPT_DIR}/Sources/ZeroPhoenixOverhaul/ElevationAndPermissions.swift")
fi

echo "==> Compiling Swift sources (${#SWIFT_SOURCES[@]} files)..."
swiftc -O -parse-as-library \
  -framework SwiftUI \
  -framework AppKit \
  -framework IOKit \
  -framework Security \
  -lsqlite3 \
  "${SWIFT_SOURCES[@]}" \
  -o "${MACOS_DIR}/ZeroPhoenixGUI"

# Rebuild zerophoenix automatically if missing or older than zerophoenix.cpp / core/include/*.hpp
NEED_CPP_REBUILD=0
if [[ ! -x "${SCRIPT_DIR}/zerophoenix" ]]; then
  NEED_CPP_REBUILD=1
elif [[ -f "${SCRIPT_DIR}/zerophoenix.cpp" && "${SCRIPT_DIR}/zerophoenix.cpp" -nt "${SCRIPT_DIR}/zerophoenix" ]]; then
  NEED_CPP_REBUILD=1
elif [[ -d "${SCRIPT_DIR}/core/include" ]] && find "${SCRIPT_DIR}/core/include" -type f -name '*.hpp' -newer "${SCRIPT_DIR}/zerophoenix" | grep -q .; then
  NEED_CPP_REBUILD=1
fi

if [[ "${NEED_CPP_REBUILD}" -eq 1 && -f "${SCRIPT_DIR}/zerophoenix.cpp" ]]; then
  echo "==> Recompiling zerophoenix.cpp (source/headers newer than binary)..."
  clang++ -std=c++23 -Wall -Wextra -O2 -pthread -I"${SCRIPT_DIR}/core/include" \
    "${SCRIPT_DIR}/zerophoenix.cpp" -lsqlite3 -o "${SCRIPT_DIR}/zerophoenix"
fi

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
if [[ -d "${SCRIPT_DIR}/catalog" ]]; then
  echo "==> Bundling v3.0 Wave 1 pack manifests (catalog/)..."
  rm -rf "${RESOURCES_DIR}/catalog"
  cp -R "${SCRIPT_DIR}/catalog" "${RESOURCES_DIR}/catalog"
fi

for helper in ios_misagent_helper.sh devicectl_helper.sh permission_helper.sh; do
  if [[ -f "${SCRIPT_DIR}/${helper}" ]]; then
    cp -f "${SCRIPT_DIR}/${helper}" "${RESOURCES_DIR}/${helper}"
    chmod +x "${RESOURCES_DIR}/${helper}"
  fi
done

echo "==> Cleaning stale signatures & extended attributes..."
rm -rf "${APP_BUNDLE}/Contents/_CodeSignature"
xattr -cr "${APP_BUNDLE}" 2>/dev/null || true

SIGN_FLAGS=(--force --sign "${SIGN_ID}")
if [[ "${SIGN_ID}" != "-" ]]; then
  SIGN_FLAGS+=(--options runtime --timestamp)
fi

for nested in "${MACOS_DIR}/omnirescue" "${MACOS_DIR}/zerophoenix"; do
  if [[ -f "${nested}" ]]; then
    echo "==> Codesigning nested binary $(basename "${nested}")..."
    codesign "${SIGN_FLAGS[@]}" "${nested}"
  fi
done

echo "==> Codesigning ${APP_BUNDLE}..."
if [[ "${SIGN_ID}" != "-" && -f "${ENTITLEMENTS}" ]]; then
  codesign "${SIGN_FLAGS[@]}" --entitlements "${ENTITLEMENTS}" "${APP_BUNDLE}"
else
  codesign "${SIGN_FLAGS[@]}" "${APP_BUNDLE}"
fi

echo "==> Verifying code signature..."
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
plutil -lint "${CONTENTS}/Info.plist"

if [[ -n "${NOTARY_PROFILE}" ]]; then
  if [[ "${SIGN_ID}" == "-" ]]; then
    echo "ERROR: Cannot notarize an ad-hoc signed bundle. Run in Terminal with your Keychain Developer ID Application cert." >&2
    exit 1
  fi
  echo "==> Submitting to Apple Notary Service (${NOTARY_PROFILE})..."
  ditto -c -k --sequesterRsrc --keepParent "${APP_BUNDLE}" "${ZIP_OUT}"
  xcrun notarytool submit "${ZIP_OUT}" --keychain-profile "${NOTARY_PROFILE}" --wait
  xcrun stapler staple "${APP_BUNDLE}"
  xcrun stapler validate "${APP_BUNDLE}"
fi

DESKTOP_APP="/Users/grey/Desktop/${APP_NAME}.app"
if [[ -d "/Users/grey/Desktop" && "${APP_BUNDLE}" != "${DESKTOP_APP}" ]]; then
  echo "==> Installing standalone bundle to ${DESKTOP_APP}..."
  rm -rf "${DESKTOP_APP}"
  ditto "${APP_BUNDLE}" "${DESKTOP_APP}"
fi

echo "==> Refreshing release archive ${ZIP_OUT}..."
ditto -c -k --sequesterRsrc --keepParent "${DESKTOP_APP}" "${ZIP_OUT}"

echo "==> Built ${APP_BUNDLE}"
echo "Standalone Desktop app: ${DESKTOP_APP}"
echo "Release zip: ${ZIP_OUT}"

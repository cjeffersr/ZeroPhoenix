#!/usr/bin/env bash
set -euo pipefail
export PATH="/Users/grey/Desktop/ZeroPhoenix/.venv/bin:/opt/homebrew/bin:/usr/local/bin:${PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"

PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
PROFILE="${1:-}"

echo "=== ZeroPhoenix iOS Misagent / Provisioning Helper ==="

# 1. Check connected iOS device & pairing
UDID="$(idevice_id -l 2>/dev/null | head -n 1 || true)"
if [[ -z "${UDID}" ]]; then
  echo "[FAIL] No iOS device detected over USB. Unlock the device, check the cable, and run 'idevicepair pair'."
  exit 1
fi
echo "[OK] Connected iOS UDID: ${UDID}"

IOS_VER="$(ideviceinfo -u "${UDID}" -k ProductVersion 2>/dev/null || echo 'unknown')"
IOS_MODEL="$(ideviceinfo -u "${UDID}" -k ProductType 2>/dev/null || echo 'unknown')"
echo "[INFO] Device: ${IOS_MODEL} (iOS ${IOS_VER})"

if ! idevicepair -u "${UDID}" validate >/dev/null 2>&1; then
  echo "[WARN] Pairing validation failed. Attempting 'idevicepair pair' (tap Trust on your iPhone)..."
  idevicepair -u "${UDID}" pair || true
fi

echo "--- Developer Mode Status ---"
idevicedevmodectl -u "${UDID}" list 2>&1 || true

# 2. If no profile path passed, run diagnostics + list existing profiles
if [[ -z "${PROFILE}" ]]; then
  echo "--- Installed Profiles via com.apple.misagent ---"
  ideviceprovision -u "${UDID}" list 2>&1 || {
    echo "[ERROR] com.apple.misagent failed. Common causes:"
    echo "  1. iPhone screen is locked or not trusted (unlock + tap Trust)."
    echo "  2. iOS 16+ Developer Mode is OFF (Settings > Privacy & Security > Developer Mode)."
    echo "  3. On iOS 17+, misagent writes may require Apple CoreDevice (Xcode 'xcrun devicectl') or pymobiledevice3 RSD tunnel."
    exit 2
  }
  exit 0
fi

# 3. Validate .mobileprovision file before calling misagent
if [[ ! -f "${PROFILE}" ]]; then
  echo "[FAIL] Profile file not found: ${PROFILE}"
  echo "Pick an existing .mobileprovision file before running Install."
  exit 1
fi

TMP_PLIST="/tmp/zpx_prov_inspect.plist"
if ! security cms -D -i "${PROFILE}" > "${TMP_PLIST}" 2>/dev/null; then
  echo "[FAIL] '${PROFILE}' is not a valid Apple CMS-signed .mobileprovision file."
  echo "com.apple.misagent rejects unsigned or corrupted provisioning profiles."
  rm -f "${TMP_PLIST}"
  exit 1
fi

echo "--- Profile Metadata ---"
/usr/libexec/PlistBuddy -c "Print :Name" "${TMP_PLIST}" 2>/dev/null | sed 's/^/  Name: /' || true
/usr/libexec/PlistBuddy -c "Print :TeamName" "${TMP_PLIST}" 2>/dev/null | sed 's/^/  Team: /' || true
/usr/libexec/PlistBuddy -c "Print :UUID" "${TMP_PLIST}" 2>/dev/null | sed 's/^/  UUID: /' || true
/usr/libexec/PlistBuddy -c "Print :ExpirationDate" "${TMP_PLIST}" 2>/dev/null | sed 's/^/  Expires: /' || true

# Check if UDID is listed in ProvisionedDevices (for Development/AdHoc profiles)
if /usr/libexec/PlistBuddy -c "Print :ProvisionedDevices" "${TMP_PLIST}" >/dev/null 2>&1; then
  if grep -q "${UDID}" "${TMP_PLIST}"; then
    echo "[OK] Connected UDID (${UDID}) is authorized inside ProvisionedDevices."
  else
    echo "[WARN] Connected UDID (${UDID}) is NOT listed in ProvisionedDevices!"
    echo "       com.apple.misagent will reject this profile with a write/install error unless this UDID is added to the profile."
  fi
fi
rm -f "${TMP_PLIST}"

# 4. Install via ideviceprovision (com.apple.misagent)
echo "--- Installing Profile via com.apple.misagent ---"
if ideviceprovision -u "${UDID}" install "${PROFILE}" 2>&1; then
  echo "[OK] Provisioning profile installed successfully!"
  exit 0
else
  RC=$?
  echo "[ERROR] ideviceprovision install failed (exit ${RC})."
  echo "Likely causes of 'misagent' write error on iOS ${IOS_VER}:"
  echo "  1. Profile expired, revoked, or missing this device's UDID (${UDID})."
  echo "  2. Device is locked or Developer Mode is OFF (Settings > Privacy & Security > Developer Mode)."
  echo "  3. iOS 17/18+ requires an RSD/CoreDevice tunnel (Xcode 'xcrun devicectl' or 'pymobiledevice3') for restricted misagent writes."
  exit "${RC}"
fi

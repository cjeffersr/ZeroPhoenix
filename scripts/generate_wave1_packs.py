#!/usr/bin/env python3
"""Generates ZeroPhoenix v3.0 Wave 1 Pack Manifests (4 Packs x 25 = 100 real subsystems, 300 real actions)
plus the 10-pack (250-module) registry directly into catalog/."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_ROOT = ROOT / "catalog"
PACKS_DIR = OUT_ROOT / "packs"
PACKS_DIR.mkdir(parents=True, exist_ok=True)


def sub(
    sid: str,
    name: str,
    summary: str,
    deps: list[str],
    smoke: str,
    actions: list[tuple[str, str, str, str, str, str]],
    privilege: str = "user",
    tcc: str = "none",
) -> dict:
    return {
        "id": sid,
        "name": name,
        "summary": summary,
        "privilege": privilege,
        "tcc": tcc,
        "dependencies": deps,
        "smoke_test": smoke,
        "actions": [
            {
                "id": f"{sid}_{aid}",
                "title": title,
                "summary": asum,
                "mode": mode,
                "privilege": apriv,
                "command": cmd,
            }
            for (aid, title, asum, mode, apriv, cmd) in actions
        ],
    }


IOS_SUBSYSTEMS = [
    sub("ios_coredevice_rsd", "CoreDevice & RSD Tunnels", "Inspect iOS 17+ CoreDevice targets and manage Remote Service Discovery tunnels.", ["pymobiledevice3", "xcrun"], "pymobiledevice3 version", [
        ("list_devicectl", "List CoreDevice Targets", "Enumerate paired iOS/iPadOS devices via devicectl.", "read", "user", "xcrun devicectl list devices"),
        ("list_usbmux", "List USB/Network Devices", "List connected iOS devices via pymobiledevice3 usbmux.", "read", "user", "pymobiledevice3 usbmux list"),
        ("start_tunneld", "Start RSD Tunnel Daemon", "Launch pymobiledevice3 remote tunneld for iOS 17+ DVT/RSD.", "write", "root_elevated", "pymobiledevice3 remote tunneld"),
    ], privilege="root_elevated"),
    sub("ios_lockdown_pairing", "Lockdown & Device Pairing", "Query lockdown properties, pair new devices, and manage trust records.", ["pymobiledevice3"], "pymobiledevice3 lockdown --help >/dev/null", [
        ("info", "Read Lockdown Info", "Dump complete lockdown device metadata as JSON.", "read", "user", "pymobiledevice3 lockdown info"),
        ("pair", "Pair Connected Device", "Initiate host-device trust pairing handshake.", "write", "user", "pymobiledevice3 lockdown pair"),
        ("unpair", "Unpair Connected Device", "Remove host pairing record from the connected iOS device.", "write", "user", "pymobiledevice3 lockdown unpair"),
    ]),
    sub("ios_dfu_recovery", "DFU & Recovery Mode Ops", "Detect DFU/Recovery devices and trigger recovery/reboot transitions.", ["pymobiledevice3", "ioreg"], "ioreg -p IOUSB -w0 >/dev/null", [
        ("detect_usb", "Detect Apple DFU/Recovery USB", "Inspect IOUSB registry for Apple DFU (0x1227) or Recovery (0x1281).", "read", "user", "ioreg -p IOUSB -l -w0 | grep -E 'Apple Mobile Device|idProduct|idVendor'"),
        ("enter_recovery", "Enter Recovery Mode", "Transition paired iOS device into Recovery Mode.", "write", "user", "pymobiledevice3 lockdown recovery"),
        ("restart_device", "Restart iOS Device", "Gracefully reboot connected iOS device via diagnostics.", "write", "user", "pymobiledevice3 diagnostics restart"),
    ]),
    sub("ios_ipsw_manifest", "IPSW & Firmware Manifests", "Inspect IPSW archives, BuildManifest.plist, and signing compatibility.", ["unzip", "plutil"], "which plutil", [
        ("list_ipsw", "List IPSW Contents", "List all firmware images and plists inside an IPSW archive.", "read", "user", "unzip -l \"${IPSW_PATH}\""),
        ("read_manifest", "Extract BuildManifest.plist", "Print product version and build identities from IPSW BuildManifest.", "read", "user", "unzip -p \"${IPSW_PATH}\" BuildManifest.plist | plutil -p - | head -n 120"),
        ("extract_ipsw", "Unpack IPSW to Directory", "Extract IPSW payload into a target inspection directory.", "write", "user", "unzip -o \"${IPSW_PATH}\" -d \"${OUT_DIR}\""),
    ]),
    sub("ios_provisioning_entitlements", "Provisioning & Entitlements", "Inspect .mobileprovision profiles, team certificates, and Mach-O entitlements.", ["security", "codesign", "plutil"], "which codesign", [
        ("decode_profile", "Decode .mobileprovision", "Verify CMS envelope and print embedded provisioning plist.", "read", "user", "security cms -D -i \"${PROFILE_PATH}\" | plutil -p -"),
        ("dump_entitlements", "Dump App Entitlements", "Extract XML entitlements from a signed iOS .app or binary.", "read", "user", "codesign -d --entitlements - --xml \"${APP_PATH}\""),
        ("install_profile", "Install Profile to Device", "Install a .mobileprovision or .mobileconfig onto connected iOS device.", "write", "user", "pymobiledevice3 profile install \"${PROFILE_PATH}\""),
    ]),
    sub("ios_crash_symbolicator", "Crash Reports & IPS Symbolicator", "Pull .ips/.crash reports from iOS and symbolicate addresses with atos.", ["pymobiledevice3", "atos"], "which atos", [
        ("ls_crashes", "List Device Crash Reports", "List stored crash and panic logs on connected iOS device.", "read", "user", "pymobiledevice3 crash ls"),
        ("pull_crashes", "Pull Crash Logs Locally", "Copy all crash and panic logs into a local triage folder.", "write", "user", "mkdir -p \"${OUT_DIR}\" && pymobiledevice3 crash pull \"${OUT_DIR}\""),
        ("clear_crashes", "Clear Device Crash Logs", "Remove old crash logs from the connected iOS device.", "write", "user", "pymobiledevice3 crash clear"),
    ]),
    sub("ios_backup_domains", "iOS Backup & Manifest.db", "Create, inspect, and extract local Finder/MobileSync backups.", ["pymobiledevice3", "sqlite3"], "sqlite3 --version", [
        ("backup_info", "Inspect Backup Info.plist", "Read device metadata and encryption status from backup folder.", "read", "user", "plutil -p \"${BACKUP_DIR}/Info.plist\" | head -n 80"),
        ("query_manifest", "Query Manifest.db Domains", "List top app domains and file counts inside Manifest.db.", "read", "user", "sqlite3 \"${BACKUP_DIR}/Manifest.db\" \"SELECT domain, COUNT(*) FROM Files GROUP BY domain ORDER BY 2 DESC LIMIT 40;\""),
        ("create_backup", "Create Full Local Backup", "Run a full pymobiledevice3 backup2 archive to local storage.", "write", "user", "mkdir -p \"${BACKUP_DIR}\" && pymobiledevice3 backup2 backup --full \"${BACKUP_DIR}\""),
    ]),
    sub("ios_sysdiagnose_power", "Sysdiagnose & Power Telemetry", "Read live battery/IORegistry telemetry and trigger full sysdiagnose captures.", ["pymobiledevice3"], "pymobiledevice3 diagnostics --help >/dev/null", [
        ("battery", "Read Battery Diagnostics", "Read raw battery cycle count, temperature, and voltage.", "read", "user", "pymobiledevice3 diagnostics battery single"),
        ("ioregistry", "Dump Device IORegistry", "Inspect hardware power/sensor tree from iOS IORegistry.", "read", "user", "pymobiledevice3 diagnostics ioregistry"),
        ("capture_sysdiag", "Capture Sysdiagnose Archive", "Trigger and pull a sysdiagnose archive from the device.", "write", "user", "pymobiledevice3 crash sysdiagnose \"${OUT_DIR}/sysdiagnose.tar.gz\""),
    ]),
    sub("ios_mdm_profiles", "MDM & Configuration Profiles", "List, inspect, install, and remove iOS configuration profiles.", ["pymobiledevice3", "plutil"], "pymobiledevice3 profile --help >/dev/null", [
        ("list_profiles", "List Installed Profiles", "Display all configuration and MDM profiles on the device.", "read", "user", "pymobiledevice3 profile list"),
        ("inspect_mc", "Inspect .mobileconfig File", "Print XML payload structure of a local .mobileconfig.", "read", "user", "plutil -p \"${PROFILE_PATH}\""),
        ("remove_profile", "Remove Profile by ID", "Uninstall a configuration profile by its PayloadIdentifier.", "write", "user", "pymobiledevice3 profile remove \"${PROFILE_ID}\""),
    ]),
    sub("ios_simulator_simctl", "iOS Simulator & Runtimes", "Manage Xcode Simulator devices, runtimes, push notifications, and boot state.", ["xcrun"], "xcrun simctl help >/dev/null", [
        ("list_sims", "List Simulators & Runtimes", "Show all installed iOS Simulator devices and runtimes.", "read", "user", "xcrun simctl list devices runtimes"),
        ("boot_sim", "Boot Simulator Device", "Boot a simulator by UDID and open Simulator.app.", "write", "user", "xcrun simctl boot \"${SIM_UDID}\" && open -a Simulator"),
        ("send_push", "Inject APNs Push Payload", "Deliver a local JSON push notification to a booted simulator app.", "write", "user", "xcrun simctl push booted \"${BUNDLE_ID}\" \"${PAYLOAD_JSON}\""),
    ]),
    sub("ios_apps_ipa", "iOS Apps & IPA Lifecycle", "List installed bundles, install IPAs, and uninstall apps via pymobiledevice3.", ["pymobiledevice3"], "pymobiledevice3 apps --help >/dev/null", [
        ("list_apps", "List Installed User Apps", "List installed user apps with bundle IDs and versions.", "read", "user", "pymobiledevice3 apps list --type User"),
        ("install_ipa", "Install Local IPA", "Install a signed .ipa package onto the connected iOS device.", "write", "user", "pymobiledevice3 apps install \"${IPA_PATH}\""),
        ("uninstall_app", "Uninstall App by Bundle ID", "Remove an installed app by bundle identifier.", "write", "user", "pymobiledevice3 apps uninstall \"${BUNDLE_ID}\""),
    ]),
    sub("ios_ipa_diff", "IPA Build & Symbol Diffing", "Compare two IPA bundles across files, Info.plist keys, and Mach-O symbols.", ["unzip", "diff", "nm"], "which nm", [
        ("diff_contents", "Diff Two IPA File Lists", "Compare file inventories between old and new IPA builds.", "read", "user", "diff -u <(unzip -Z1 \"${IPA_A}\" | sort) <(unzip -Z1 \"${IPA_B}\" | sort)"),
        ("plist_inspect", "Inspect IPA Info.plist", "Extract and render Info.plist from an IPA bundle.", "read", "user", "unzip -p \"${IPA_A}\" 'Payload/*.app/Info.plist' | plutil -p -"),
        ("export_diff", "Save IPA Diff Report", "Write unified IPA inventory diff to a report file.", "write", "user", "diff -u <(unzip -Z1 \"${IPA_A}\" | sort) <(unzip -Z1 \"${IPA_B}\" | sort) > \"${OUT_FILE}\" || true"),
    ]),
    sub("ios_syslog_live", "iOS Live Syslog & OSLog", "Stream real-time iOS syslog with process/substring filtering and capture.", ["pymobiledevice3"], "pymobiledevice3 syslog --help >/dev/null", [
        ("stream_live", "Stream Live Syslog", "Stream live iOS device syslog output.", "read", "user", "pymobiledevice3 syslog live"),
        ("filter_proc", "Filter Syslog by Process", "Stream syslog entries matching a specific process name.", "read", "user", "pymobiledevice3 syslog live --match \"${PROCESS_NAME}\""),
        ("collect_archive", "Collect OSLog Archive", "Collect an iOS .logarchive bundle for offline inspection.", "write", "user", "pymobiledevice3 syslog collect \"${OUT_DIR}/ios.logarchive\""),
    ]),
    sub("ios_afc_media", "AFC Media & File Transfer", "Browse, pull, and push files in the iOS AFC media partition.", ["pymobiledevice3"], "pymobiledevice3 afc --help >/dev/null", [
        ("ls_afc", "List AFC Root & DCIM", "List directories in the iOS AFC media filesystem.", "read", "user", "pymobiledevice3 afc ls / /DCIM"),
        ("pull_afc", "Pull AFC File/Directory", "Download a file or folder from AFC to local disk.", "write", "user", "pymobiledevice3 afc pull \"${REMOTE_PATH}\" \"${LOCAL_PATH}\""),
        ("push_afc", "Push File to AFC", "Upload a local file into the iOS AFC media directory.", "write", "user", "pymobiledevice3 afc push \"${LOCAL_PATH}\" \"${REMOTE_PATH}\""),
    ]),
    sub("ios_mounter_ddi", "Developer Disk Images (DDI)", "Inspect mounted Developer Disk Images and auto-mount personalized DDIs.", ["pymobiledevice3"], "pymobiledevice3 mounter --help >/dev/null", [
        ("list_mounts", "List Mounted Images", "Show currently mounted Developer/Personalized Disk Images.", "read", "user", "pymobiledevice3 mounter list"),
        ("auto_mount", "Auto-Mount Personalized DDI", "Fetch and mount the matching Developer Disk Image.", "write", "user", "pymobiledevice3 mounter auto-mount"),
        ("unmount_ddi", "Unmount Developer Image", "Unmount the active Developer Disk Image.", "write", "user", "pymobiledevice3 mounter umount-developer"),
    ]),
    sub("ios_dvt_processes", "DVT Process & Launch Inspector", "List running iOS processes, inspect energy/CPU, and launch dev apps via DVT.", ["pymobiledevice3"], "pymobiledevice3 developer dvt --help >/dev/null", [
        ("proclist", "List Running iOS Processes", "Enumerate active PIDs and process names via DVT.", "read", "user", "pymobiledevice3 developer dvt proclist"),
        ("sysmon", "Snapshot CPU & Memory", "Capture a live sysmon process resource snapshot.", "read", "user", "pymobiledevice3 developer dvt sysmon process single"),
        ("launch_app", "Launch App via DVT", "Launch an installed bundle ID with stdout attached.", "write", "user", "pymobiledevice3 developer dvt launch \"${BUNDLE_ID}\""),
    ]),
    sub("ios_screenshot_screen", "iOS Screenshot & Screen Ops", "Capture PNG screenshots and inspect display attributes via DVT.", ["pymobiledevice3"], "pymobiledevice3 developer dvt --help >/dev/null", [
        ("capture_png", "Capture Device Screenshot", "Save a lossless PNG screenshot from the connected iOS device.", "write", "user", "pymobiledevice3 developer dvt screenshot \"${OUT_PNG}\""),
        ("device_info", "Read Display & Device Specs", "Query hardware model, CPU architecture, and screen scale.", "read", "user", "pymobiledevice3 lockdown info | grep -E 'ProductType|ProductVersion|HardwareModel|CPUArchitecture'"),
        ("open_png", "Open Last Screenshot", "Open the captured screenshot in macOS Preview.", "read", "user", "open \"${OUT_PNG}\""),
    ]),
    sub("ios_location_sim", "iOS Location Simulation", "Inject simulated GPS coordinates or clear active location overrides.", ["pymobiledevice3"], "pymobiledevice3 developer dvt simulate-location --help >/dev/null", [
        ("set_gps", "Set Simulated Coordinates", "Override device GPS to target latitude and longitude.", "write", "user", "pymobiledevice3 developer dvt simulate-location set -- \"${LAT}\" \"${LON}\""),
        ("clear_gps", "Clear Location Override", "Restore real GPS location on the connected iOS device.", "write", "user", "pymobiledevice3 developer dvt simulate-location clear"),
        ("check_ddi", "Verify DDI Status", "Check whether Developer Disk Image is mounted for simulation.", "read", "user", "pymobiledevice3 mounter list"),
    ]),
    sub("ios_rvictl_pcap", "iOS RVICTL & Packet Tracing", "Create Remote Virtual Interfaces (rvi0) and capture iOS network traffic.", ["rvictl", "tcpdump"], "which rvictl", [
        ("list_rvi", "List Active RVI Interfaces", "Show currently attached iOS Remote Virtual Interfaces.", "read", "user", "rvictl -l"),
        ("attach_rvi", "Attach RVI for UDID", "Create an rvi0 interface for a connected iOS UDID.", "write", "root_elevated", "rvictl -s \"${UDID}\""),
        ("capture_rvi", "Capture RVI PCAP", "Capture packets from rvi0 into a PCAP file.", "write", "root_elevated", "tcpdump -i rvi0 -w \"${OUT_PCAP}\""),
    ], privilege="root_elevated"),
    sub("ios_springboard_ui", "SpringBoard & Icon Layout", "Inspect SpringBoard icon state, wallpaper, and interface orientation.", ["pymobiledevice3"], "pymobiledevice3 springboard --help >/dev/null", [
        ("icon_state", "Dump SpringBoard Icon State", "Read Home Screen pages, folders, and app positions.", "read", "user", "pymobiledevice3 springboard state get"),
        ("orientation", "Get Interface Orientation", "Query current SpringBoard screen orientation.", "read", "user", "pymobiledevice3 springboard orientation"),
        ("save_icon_state", "Backup Icon Layout JSON", "Export current Home Screen layout to a local JSON file.", "write", "user", "pymobiledevice3 springboard state get > \"${OUT_JSON}\""),
    ]),
    sub("ios_webinspector", "iOS WebInspector & Safari Debug", "List inspectable WKWebView/Safari tabs and open remote debugger sessions.", ["pymobiledevice3"], "pymobiledevice3 webinspector --help >/dev/null", [
        ("list_tabs", "List Inspectable Web Tabs", "Enumerate open Safari and WKWebView debug targets.", "read", "user", "pymobiledevice3 webinspector opened-tabs"),
        ("launch_url", "Open URL in Device Safari", "Launch a target URL directly in Safari on the iOS device.", "write", "user", "pymobiledevice3 webinspector launch \"${TARGET_URL}\""),
        ("inspect_apps", "List WebInspector Apps", "List apps exposing WebInspector contexts.", "read", "user", "pymobiledevice3 webinspector js-shell --help"),
    ]),
    sub("ios_mobilegestalt", "MobileGestalt & Hardware Keys", "Query MobileGestalt hardware capabilities, baseband, and region keys.", ["pymobiledevice3"], "pymobiledevice3 diagnostics mobilegestalt --help >/dev/null", [
        ("query_hw", "Query Core Hardware Keys", "Read ModelNumber, RegionInfo, SerialNumber, and ChipID.", "read", "user", "pymobiledevice3 diagnostics mobilegestalt ModelNumber RegionInfo ProductType HardwarePlatform"),
        ("query_custom", "Query Custom Gestalt Key", "Query any arbitrary MobileGestalt key name.", "read", "user", "pymobiledevice3 diagnostics mobilegestalt \"${GESTALT_KEY}\""),
        ("export_gestalt", "Export Hardware Profile", "Save MobileGestalt key snapshot to JSON.", "write", "user", "pymobiledevice3 diagnostics mobilegestalt ModelNumber RegionInfo ProductType HardwarePlatform > \"${OUT_JSON}\""),
    ]),
    sub("ios_dataprotection_keychain", "iOS Data Protection & Entitlement Audit", "Audit NSFileProtection classes and keychain access groups in signed iOS builds.", ["codesign", "plutil", "otool"], "which otool", [
        ("keychain_groups", "Audit Keychain Access Groups", "Extract keychain-access-groups from app entitlements.", "read", "user", "codesign -d --entitlements - --xml \"${APP_PATH}\" | grep -A 10 'keychain-access-groups'"),
        ("data_protection", "Check Data Protection Class", "Inspect com.apple.developer.default-data-protection entitlement.", "read", "user", "codesign -d --entitlements - --xml \"${APP_PATH}\" | grep -A 3 'data-protection'"),
        ("export_audit", "Export Entitlement Audit XML", "Write full entitlement XML to an audit file.", "write", "user", "codesign -d --entitlements - --xml \"${APP_PATH}\" > \"${OUT_XML}\""),
    ]),
    sub("ios_companion_os", "watchOS, tvOS & visionOS Companion", "List, inspect, and deploy builds to paired Apple Watch, Apple TV, and Vision Pro.", ["xcrun"], "xcrun devicectl --help >/dev/null", [
        ("list_all_apple", "List All Apple OS Targets", "Enumerate iOS, watchOS, tvOS, and visionOS devices.", "read", "user", "xcrun devicectl list devices --columns name identifier hardwareProperties.platform deviceProperties.osVersionNumber"),
        ("install_companion", "Install App to Target", "Deploy an .app/.ipa bundle to a companion device by ID.", "write", "user", "xcrun devicectl device install app --device \"${DEVICE_ID}\" \"${APP_PATH}\""),
        ("launch_companion", "Launch App on Target", "Launch an installed bundle ID on a companion Apple device.", "write", "user", "xcrun devicectl device process launch --device \"${DEVICE_ID}\" \"${BUNDLE_ID}\""),
    ]),
    sub("ios_mac_dfu_cfgutil", "Apple Silicon Mac DFU & Configurator", "Inspect Apple Silicon Macs in DFU/Recovery and run cfgutil workflows.", ["ioreg", "system_profiler"], "which system_profiler", [
        ("detect_mac_dfu", "Detect Mac DFU over USB-C", "Scan USB bus for Apple Silicon Mac in DFU mode (PID 0x1227).", "read", "user", "system_profiler SPUSBDataType | grep -A 12 -i 'Apple Mobile Device (DFU Mode)' || echo 'No Mac in DFU mode detected'"),
        ("cfgutil_list", "List Configurator Devices", "List attached supervised/DFU Apple devices via cfgutil if installed.", "read", "user", "command -v cfgutil >/dev/null && cfgutil list || echo 'Install Apple Configurator Automation Tools'"),
        ("cfgutil_revive", "Revive Apple Silicon DFU", "Non-destructively revive BridgeOS/iBoot on a DFU-connected Mac.", "write", "user", "cfgutil revive"),
    ]),
]

ANDROID_SUBSYSTEMS = [
    sub("and_adb_core", "ADB Devices & Shell Control", "Enumerate ADB devices, query props, and execute shell/reboot commands.", ["adb"], "adb version", [
        ("devices", "List ADB Devices (-l)", "Show connected Android serials, models, and transport IDs.", "read", "user", "adb devices -l"),
        ("getprop", "Dump Device Properties", "Read full Android system getprop table.", "read", "user", "adb shell getprop"),
        ("reboot_bootloader", "Reboot to Bootloader", "Reboot connected Android device into Fastboot/Bootloader mode.", "write", "user", "adb reboot bootloader"),
    ]),
    sub("and_fastboot_bootloader", "Fastboot & Bootloader Ops", "Query fastboot variables, active slots, and flash/boot verified partitions.", ["fastboot"], "fastboot --version", [
        ("devices", "List Fastboot Devices", "Enumerate Android devices in Fastboot/Fastbootd mode.", "read", "user", "fastboot devices -l"),
        ("getvar_all", "Read All Bootloader Vars", "Dump complete fastboot getvar all table.", "read", "user", "fastboot getvar all"),
        ("set_slot", "Switch Active A/B Slot", "Set active boot slot (a or b) in Fastboot.", "write", "user", "fastboot --set-active=\"${SLOT}\""),
    ]),
    sub("and_omnirescue_edl", "OmniRescue Qualcomm EDL (Sahara/Firehose)", "Detect Qualcomm 9008 EDL targets and inspect/flash via bundled OmniRescueCpp.", ["omnirescue"], "omnirescue --version", [
        ("probe_edl", "Probe Qualcomm 9008 EDL", "Scan USB for Qualcomm HS-USB QDLoader 9008 (05c6:9008).", "read", "user", "omnirescue probe --protocol sahara"),
        ("gpt_read", "Read EDL GPT Table", "Read partition table via Firehose programmer.", "read", "user", "omnirescue edl gpt --loader \"${LOADER_ELF}\""),
        ("read_part", "Backup Partition over EDL", "Dump a named partition image over Firehose.", "write", "user", "omnirescue edl read --loader \"${LOADER_ELF}\" --partition \"${PART_NAME}\" --out \"${OUT_IMG}\""),
    ]),
    sub("and_omnirescue_brom", "OmniRescue MediaTek BROM / Preloader", "Probe MediaTek BROM/Preloader devices and inspect silicon/partition info.", ["omnirescue"], "omnirescue --version", [
        ("probe_brom", "Probe MediaTek BROM", "Scan USB for MediaTek BROM/Preloader (0e8d:0003/2000).", "read", "user", "omnirescue probe --protocol mtk-brom"),
        ("brom_info", "Read MTK Chipset Info", "Identify MediaTek SoC hardware code and security config.", "read", "user", "omnirescue mtk info"),
        ("brom_dump", "Dump MTK Partition", "Read a target partition via MediaTek BROM/DA.", "write", "user", "omnirescue mtk read --partition \"${PART_NAME}\" --out \"${OUT_IMG}\""),
    ]),
    sub("and_omnirescue_odin", "OmniRescue Samsung Odin / PIT", "Probe Samsung Download Mode (04e8:685d) and inspect/extract PIT tables.", ["omnirescue"], "omnirescue --version", [
        ("probe_odin", "Probe Samsung Download Mode", "Detect Samsung Odin/Loke USB devices.", "read", "user", "omnirescue probe --protocol odin"),
        ("dump_pit", "Dump Samsung PIT Table", "Download and parse the device PIT partition map.", "read", "user", "omnirescue odin pit --out \"${OUT_PIT}\""),
        ("flash_odin", "Flash Odin Tar Package", "Flash a verified Odin partition image.", "write", "user", "omnirescue odin flash --partition \"${PART_NAME}\" --image \"${IMG_PATH}\""),
    ]),
    sub("and_omnirescue_aoa", "OmniRescue Android AOA HID", "Enumerate USB Accessory targets and run AOA HID rescue sequences.", ["omnirescue"], "omnirescue --version", [
        ("probe_aoa", "Probe AOA Capable Devices", "Check attached Android USB devices for AOA support.", "read", "user", "omnirescue probe --protocol aoa"),
        ("aoa_info", "Inspect AOA Descriptors", "Read Android Open Accessory protocol version.", "read", "user", "omnirescue aoa info"),
        ("aoa_send", "Send AOA HID Key Sequence", "Inject a configured HID navigation sequence via AOA.", "write", "user", "omnirescue aoa hid --script \"${HID_SCRIPT}\""),
    ]),
    sub("and_sparse_simg", "Android Sparse Image (simg) Lab", "Inspect, unsparse, and resparse Android sparse partition images.", ["omnirescue"], "omnirescue --version", [
        ("inspect_simg", "Inspect Sparse Header", "Parse Android sparse magic (0xed26ff3a), block size, and chunks.", "read", "user", "omnirescue image sparse-info \"${IMG_PATH}\""),
        ("simg2img", "Convert Sparse to Raw", "Unsparse an Android sparse image into a raw ext4/erofs image.", "write", "user", "omnirescue image unsparse \"${IMG_PATH}\" \"${OUT_RAW}\""),
        ("img2simg", "Convert Raw to Sparse", "Pack a raw partition image into Android sparse format.", "write", "user", "omnirescue image resparse \"${RAW_IMG}\" \"${OUT_SIMG}\""),
    ]),
    sub("and_bootimg_ramdisk", "Android BootImg & Ramdisk Lab", "Inspect v0-v4 Android boot/init_boot headers and unpack/repack ramdisks.", ["omnirescue"], "omnirescue --version", [
        ("inspect_boot", "Inspect BootImg Header", "Parse ANDROID! magic, header version, kernel/ramdisk sizes, cmdline.", "read", "user", "omnirescue image boot-info \"${BOOT_IMG}\""),
        ("unpack_boot", "Unpack BootImg & Ramdisk", "Extract kernel, ramdisk, and DTB into a working folder.", "write", "user", "omnirescue image boot-unpack \"${BOOT_IMG}\" \"${OUT_DIR}\""),
        ("repack_boot", "Repack Modified BootImg", "Rebuild boot.img from unpacked kernel and ramdisk.", "write", "user", "omnirescue image boot-repack \"${WORK_DIR}\" \"${OUT_BOOT_IMG}\""),
    ]),
    sub("and_avb0_vbmeta", "AVB0 Verified Boot & vbmeta", "Inspect AVB0 footers, hash descriptors, and vbmeta verification flags.", ["omnirescue"], "omnirescue --version", [
        ("avb_info", "Inspect AVB0 / vbmeta", "Parse AVB0 header, algorithm, rollback index, and descriptors.", "read", "user", "omnirescue image avb-info \"${VBMETA_IMG}\""),
        ("verify_vbmeta", "Verify vbmeta Chain", "Check hash/hashtree integrity across vbmeta descriptors.", "read", "user", "omnirescue image avb-verify \"${VBMETA_IMG}\""),
        ("patch_flags", "Build Dev vbmeta Flags", "Generate a local dev vbmeta image with custom flags.", "write", "user", "omnirescue image avb-patch \"${VBMETA_IMG}\" --out \"${OUT_VBMETA}\""),
    ]),
    sub("and_ota_crau", "Android OTA Payload (CrAU) Extractor", "Inspect payload.bin (CrAU) manifests and extract individual partition images.", ["omnirescue"], "omnirescue --version", [
        ("list_ota", "List CrAU OTA Partitions", "List all partition names and sizes inside payload.bin.", "read", "user", "omnirescue image ota-list \"${PAYLOAD_BIN}\""),
        ("extract_one", "Extract Single OTA Partition", "Extract boot, init_boot, or vendor_boot from payload.bin.", "write", "user", "omnirescue image ota-extract \"${PAYLOAD_BIN}\" --partition \"${PART_NAME}\" --out \"${OUT_DIR}\""),
        ("extract_all", "Extract All OTA Partitions", "Unpack all partitions from an Android OTA payload.bin.", "write", "user", "omnirescue image ota-extract \"${PAYLOAD_BIN}\" --all --out \"${OUT_DIR}\""),
    ]),
    sub("and_gpt_super", "GPT & Dynamic super Partitions", "Inspect dynamic partition layouts, A/B slot status, and /dev/block/by-name.", ["adb"], "adb version", [
        ("by_name", "List Block Partitions", "List /dev/block/by-name partition links on device.", "read", "user", "adb shell ls -la /dev/block/by-name"),
        ("slot_status", "Read A/B Slot Suffix", "Check current ro.boot.slot_suffix and dynamic partition flags.", "read", "user", "adb shell getprop | grep -E 'slot_suffix|dynamic_partitions|ab_update'"),
        ("dmctl_list", "List Device-Mapper Targets", "Inspect active dm-linear/dm-verity super partition mappings.", "read", "user", "adb shell dmctl list devices -v"),
    ]),
    sub("and_selinux_audit", "Android SELinux & Policy Auditor", "Check SELinux enforcing state, process contexts, and avc: denied logs.", ["adb"], "adb version", [
        ("getenforce", "Check SELinux Mode", "Read current getenforce status and policy version.", "read", "user", "adb shell getenforce && adb shell ls -la /sys/fs/selinux/policy"),
        ("avc_denials", "Scan AVC Denials", "Extract recent avc: denied audit entries from logcat/dmesg.", "read", "user", "adb logcat -d | grep -i 'avc: denied' | tail -n 80"),
        ("pull_sepolicy", "Pull Compiled sepolicy", "Pull /sys/fs/selinux/policy locally for offline analysis.", "write", "user", "adb pull /sys/fs/selinux/policy \"${OUT_POLICY}\""),
    ]),
    sub("and_apex_mainline", "APEX & Project Mainline Modules", "Inspect installed .apex packages, active mounts, and Mainline versions.", ["adb"], "adb version", [
        ("list_apex", "List Installed APEX Modules", "List all active APEX packages and version codes.", "read", "user", "adb shell pm list packages --apex-only --show-versioncode"),
        ("apex_mounts", "Inspect /apex Mounts", "Show mounted APEX loop devices and paths.", "read", "user", "adb shell mount | grep '/apex/'"),
        ("stage_apex", "Install/Stage APEX Update", "Stage a signed .apex package for next reboot.", "write", "user", "adb install --apex \"${APEX_PATH}\""),
    ]),
    sub("and_apk_signing", "APK Signing & Manifest Lab", "Verify v1-v4 APK signatures, decompile manifests, and resign debug builds.", ["apktool", "java"], "apktool --version", [
        ("verify_apk", "Verify APK Signature Chain", "Inspect APK v1/v2/v3/v4 signing certificates with apksigner.", "read", "user", "apksigner verify --verbose --print-certs \"${APK_PATH}\""),
        ("decode_apk", "Decode APK Resources & Manifest", "Unpack AndroidManifest.xml and smali/resources via apktool.", "write", "user", "apktool d -f \"${APK_PATH}\" -o \"${OUT_DIR}\""),
        ("build_apk", "Rebuild Decoded APK", "Compile modified apktool project back into an APK.", "write", "user", "apktool b \"${WORK_DIR}\" -o \"${OUT_APK}\""),
    ]),
    sub("and_packages_appops", "Packages, Permissions & AppOps", "Install/uninstall APKs, grant/revoke runtime permissions, and inspect AppOps.", ["adb"], "adb version", [
        ("list_3p", "List Third-Party Packages", "List all user-installed packages and APK paths.", "read", "user", "adb shell pm list packages -3 -f"),
        ("install_apk", "Install APK (-r)", "Install or update an APK on the connected device.", "write", "user", "adb install -r \"${APK_PATH}\""),
        ("appops_get", "Inspect Package AppOps", "Show runtime permission and AppOps grants for a package.", "read", "user", "adb shell appops get \"${PKG_NAME}\""),
    ]),
    sub("and_binder_dumpsys", "Binder, Services & Exported Surface", "Enumerate Binder services, inspect exported components, and resolve intents.", ["adb"], "adb version", [
        ("service_list", "List Active Binder Services", "Dump all registered Android Binder system services.", "read", "user", "adb shell service list"),
        ("dumpsys_pkg", "Inspect Package Components", "Dump activities, services, receivers, and providers for a package.", "read", "user", "adb shell dumpsys package \"${PKG_NAME}\""),
        ("start_intent", "Send Explicit Activity Intent", "Launch a specific component via am start.", "write", "user", "adb shell am start -n \"${COMPONENT_NAME}\""),
    ]),
    sub("and_logcat_bugreport", "Logcat & Bugreportz Capture", "Stream filtered logcat buffers and capture full zip bugreports.", ["adb"], "adb version", [
        ("logcat_errors", "Dump Recent Errors & Crashes", "Read recent E/F priority entries from main and crash buffers.", "read", "user", "adb logcat -b main,crash -d '*:E' | tail -n 120"),
        ("clear_logcat", "Clear Logcat Buffers", "Flush all ring buffers before starting a clean capture.", "write", "user", "adb logcat -b all -c"),
        ("capture_bugreport", "Capture Full Bugreport ZIP", "Generate and pull a complete bugreportz archive.", "write", "user", "adb bugreport \"${OUT_ZIP}\""),
    ]),
    sub("and_perfetto_trace", "Perfetto & Systrace Profiling", "Capture Perfetto CPU/scheduler/binder traces for performance triage.", ["adb"], "adb version", [
        ("list_atrace", "List Atrace Categories", "Show supported kernel/userspace trace categories on device.", "read", "user", "adb shell atrace --list_categories"),
        ("capture_trace", "Capture 10s Perfetto Trace", "Record a 10-second sched/gfx/binder Perfetto trace and pull it.", "write", "user", "adb shell perfetto -o /data/misc/perfetto-traces/zpx.perfetto-trace -t 10s sched freq idle am wm gfx view binder_driver && adb pull /data/misc/perfetto-traces/zpx.perfetto-trace \"${OUT_TRACE}\""),
        ("cleanup_trace", "Remove On-Device Trace", "Delete temporary trace file from /data/misc/perfetto-traces/.", "write", "user", "adb shell rm -f /data/misc/perfetto-traces/zpx.perfetto-trace"),
    ]),
    sub("and_battery_wakelocks", "Battery Historian & Wakelocks", "Inspect batterystats, active wakelocks, and jobscheduler queues.", ["adb"], "adb version", [
        ("battery_now", "Read Live Battery State", "Show charge level, voltage, temperature, and health.", "read", "user", "adb shell dumpsys battery"),
        ("wakelocks", "Inspect Active Wakelocks", "List partial/full wakelocks and power manager state.", "read", "user", "adb shell dumpsys power | grep -A 35 'Wake Locks:'"),
        ("reset_stats", "Reset Battery Stats", "Reset batterystats counters before a fresh drain test.", "write", "user", "adb shell dumpsys batterystats --reset"),
    ]),
    sub("and_scrcpy_display", "Display, Input & scrcpy Bridge", "Mirror screen via scrcpy, adjust DPI/resolution, and capture screenshots.", ["adb", "scrcpy"], "scrcpy --version", [
        ("wm_info", "Read Display Size & Density", "Query physical and override resolution/DPI.", "read", "user", "adb shell wm size && adb shell wm density"),
        ("launch_scrcpy", "Launch scrcpy Mirror", "Start low-latency USB screen mirroring with scrcpy.", "write", "user", "scrcpy --stay-awake --turn-screen-off"),
        ("screencap", "Capture PNG Screenshot", "Capture device framebuffer directly to local PNG.", "write", "user", "adb exec-out screencap -p > \"${OUT_PNG}\""),
    ]),
    sub("and_work_profile_dpm", "Work Profile & Device Policy (dpm)", "Inspect Android users, managed profiles, and Device/Profile Owners.", ["adb"], "adb version", [
        ("list_users", "List Android Users & Profiles", "Show primary user, work profiles, and clone profiles.", "read", "user", "adb shell pm list users"),
        ("dumpsys_dpm", "Inspect Device Policy State", "Dump active Device/Profile Owner policies and restrictions.", "read", "user", "adb shell dumpsys device_policy | head -n 120"),
        ("create_user", "Create Test Secondary User", "Create a new secondary user for multi-user QA.", "write", "user", "adb shell pm create-user \"${USER_NAME}\""),
    ]),
    sub("and_art_dex_compile", "ART, DEX & Compile Profiles", "Inspect dexopt status, trigger AOT compilation, and profile DEX artifacts.", ["adb"], "adb version", [
        ("dexopt_info", "Inspect Package Dexopt State", "Check current ART compilation filter (speed/speed-profile/verify).", "read", "user", "adb shell dumpsys package dexopt | grep -A 5 \"${PKG_NAME}\""),
        ("compile_speed", "Force ART speed-profile Compile", "Compile a package using speed-profile for benchmarking.", "write", "user", "adb shell cmd package compile -m speed-profile -f \"${PKG_NAME}\""),
        ("reset_compile", "Reset Package ART Profile", "Clear compiled oat/art profile for a package.", "write", "user", "adb shell cmd package compile --reset \"${PKG_NAME}\""),
    ]),
    sub("and_modem_ril", "Modem, RIL & Baseband Diagnostics", "Read baseband/radio properties, telephony state, and radio logcat buffer.", ["adb"], "adb version", [
        ("baseband_props", "Read Baseband & RIL Props", "Display gsm.version.baseband, operator, and SIM state.", "read", "user", "adb shell getprop | grep -E 'baseband|ril|gsm|telephony'"),
        ("radio_logs", "Dump Radio Logcat Buffer", "Read recent entries from the Android radio log buffer.", "read", "user", "adb logcat -b radio -d | tail -n 100"),
        ("telephony_dump", "Dump Telephony Registry", "Inspect signal strength, data connection, and carrier state.", "read", "user", "adb shell dumpsys telephony.registry | head -n 100"),
    ]),
    sub("and_magisk_kernelsu", "Magisk / KernelSU & Overlay Lab", "Inspect root manager status, installed modules, and overlayfs mounts.", ["adb"], "adb version", [
        ("check_root_mgr", "Check Root Manager & Modules", "Inspect /data/adb/modules if accessible on rooted test devices.", "read", "user", "adb shell su -c 'ls -la /data/adb/modules'"),
        ("overlay_mounts", "Inspect OverlayFS Mounts", "List active overlay mounts across /system and /vendor.", "read", "user", "adb shell mount | grep overlay"),
        ("toggle_module", "Disable Root Module", "Create a disable flag inside a target /data/adb/modules/<id> folder.", "write", "user", "adb shell su -c 'touch /data/adb/modules/\"${MODULE_ID}\"/disable'"),
    ]),
    sub("and_pull_backup", "ADB Pull, Sync & File Transfer", "Pull app data/media, push local binaries, and inspect storage usage.", ["adb"], "adb version", [
        ("df_storage", "Check Device Storage", "Display partition free space with df -h.", "read", "user", "adb shell df -h"),
        ("pull_path", "Pull File/Folder from Device", "Copy a file or directory from Android to local disk.", "write", "user", "adb pull \"${REMOTE_PATH}\" \"${LOCAL_PATH}\""),
        ("push_path", "Push File/Folder to Device", "Upload a local file or directory to Android.", "write", "user", "adb push \"${LOCAL_PATH}\" \"${REMOTE_PATH}\""),
    ]),
]

MACOS_SUBSYSTEMS = [
    sub("mac_launchd_persistence", "Launchd Agents & Daemons", "Audit LaunchAgents/LaunchDaemons and bootstrap/bootout services cleanly.", ["launchctl"], "which launchctl", [
        ("list_services", "List Loaded User Services", "Show all active launchd jobs in the current GUI domain.", "read", "user", "launchctl list"),
        ("audit_plists", "Audit Persistence Directories", "List user and system LaunchAgents/LaunchDaemons plists.", "read", "user", "ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons"),
        ("kickstart_svc", "Kickstart Launchd Service", "Restart a target launchd service cleanly.", "write", "root_elevated", "launchctl kickstart -k \"${SERVICE_TARGET}\""),
    ], privilege="root_elevated"),
    sub("mac_apfs_snapshots", "APFS Snapshots & Volume Groups", "Inspect APFS containers/snapshots and create or thin local snapshots.", ["diskutil", "tmutil"], "which tmutil", [
        ("apfs_list", "List APFS Containers & Volumes", "Display complete APFS container, volume group, and capacity tree.", "read", "user", "diskutil apfs list"),
        ("list_snaps", "List Local APFS Snapshots", "List Time Machine and local APFS snapshots on /.", "read", "user", "tmutil listlocalsnapshots /"),
        ("create_snap", "Create Local APFS Snapshot", "Take an immediate local APFS snapshot before system changes.", "write", "root_elevated", "tmutil localsnapshot"),
    ], privilege="root_elevated"),
    sub("mac_disk_nvme", "Disks, Partitions & NVMe Health", "Inspect physical disks, SMART status, and verify volumes.", ["diskutil"], "which diskutil", [
        ("disk_list", "List All Physical & Virtual Disks", "Show attached internal/external disks and partition schemes.", "read", "user", "diskutil list"),
        ("smart_status", "Read SMART Status (disk0)", "Check SMART health and NVMe metadata on disk0.", "read", "user", "diskutil info disk0 | grep -E 'Device / Media Name|SMART Status|Solid State|Disk Size'"),
        ("verify_vol", "Verify Target Volume", "Run non-destructive filesystem verification on a target volume.", "write", "root_elevated", "diskutil verifyVolume \"${VOLUME_PATH}\""),
    ], privilege="root_elevated"),
    sub("mac_codesign_gatekeeper", "Code Signing & Gatekeeper", "Verify app signatures, entitlements, Hardened Runtime, and Gatekeeper status.", ["codesign", "spctl"], "which spctl", [
        ("verify_app", "Strict Deep Codesign Verify", "Verify full signature chain and sealed resources of an app.", "read", "user", "codesign -vvv --deep --strict \"${APP_PATH}\""),
        ("spctl_assess", "Assess Gatekeeper Policy", "Check whether macOS Gatekeeper accepts an app for execution.", "read", "user", "spctl --assess --type execute -vv \"${APP_PATH}\""),
        ("sign_binary", "Sign Binary with Keychain ID", "Sign a local binary with Hardened Runtime and timestamp.", "write", "user", "codesign --force --options runtime --timestamp --sign \"${SIGN_IDENTITY}\" \"${BIN_PATH}\""),
    ]),
    sub("mac_keychain_certs", "Keychain & Signing Identities", "Inspect code-signing certificates, trust settings, and Keychain search list.", ["security"], "which security", [
        ("list_identities", "List Code-Signing Identities", "List all valid Developer ID and Apple Development certs in Keychain.", "read", "user", "security find-identity -v -p codesigning"),
        ("list_keychains", "List Active Keychains", "Show Keychain search order for the current user.", "read", "user", "security list-keychains"),
        ("export_cert", "Export Public Cert PEM", "Export a public certificate from Keychain by common name.", "write", "user", "security find-certificate -c \"${CERT_CN}\" -p > \"${OUT_PEM}\""),
    ]),
    sub("mac_unified_logging", "macOS Unified Logging (log)", "Query predicate-filtered Unified Logs, stream live events, and export archives.", ["log"], "which log", [
        ("show_errors", "Show Recent System Errors", "Display error/fault Unified Log entries from the last 15 minutes.", "read", "user", "log show --last 15m --style compact --predicate 'messageType >= 16' | tail -n 120"),
        ("stream_sub", "Stream Subsystem Logs", "Stream live Unified Logs for a specific bundle/subsystem.", "read", "user", "log stream --style compact --predicate 'subsystem == \"${SUBSYSTEM}\"'"),
        ("collect_archive", "Collect .logarchive Bundle", "Capture a timestamped macOS .logarchive for offline triage.", "write", "root_elevated", "log collect --last 30m --output \"${OUT_ARCHIVE}\""),
    ], privilege="root_elevated"),
    sub("mac_firewall_pf", "PF Firewall & Application Firewall", "Inspect pfctl rulesets, socketfilterfw posture, and reload PF configs.", ["pfctl"], "which pfctl", [
        ("alf_status", "Check Application Firewall", "Inspect macOS Application Firewall global and stealth status.", "read", "user", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode --listapps"),
        ("pf_rules", "Show Active PF Rules", "Print active Packet Filter rules and anchors.", "read", "root_elevated", "pfctl -sr"),
        ("pf_validate", "Validate & Reload PF Config", "Syntax-check and reload a PF ruleset file.", "write", "root_elevated", "pfctl -nf \"${PF_CONF}\" && pfctl -f \"${PF_CONF}\""),
    ], privilege="root_elevated"),
    sub("mac_power_thermal", "Power, Thermal & Apple Silicon", "Inspect pmset assertions, wake reasons, battery health, and powermetrics.", ["pmset", "powermetrics"], "which pmset", [
        ("pmset_status", "Read Battery, Assertions & Wake", "Inspect battery state, sleep assertions, and last wake reason.", "read", "user", "pmset -g batt && pmset -g assertions && pmset -g log | grep -i 'Wake reason' | tail -n 15"),
        ("thermal_now", "Sample CPU/GPU/Thermal Telemetry", "Run a single-sample Apple Silicon powermetrics snapshot.", "read", "root_elevated", "powermetrics -n 1 --samplers cpu_power,gpu_power,thermal"),
        ("caffeinate_run", "Hold Prevent-Sleep Assertion", "Keep Mac awake for a specified duration in seconds.", "write", "user", "caffeinate -dims -t \"${SECONDS}\""),
    ], privilege="root_elevated"),
    sub("mac_process_mach", "Process & Mach Telemetry", "Inspect top CPU/memory processes, process trees, and signal processes.", ["ps", "top"], "which ps", [
        ("top_cpu", "Top 25 CPU & Memory Processes", "Snapshot top resource-consuming processes on macOS.", "read", "user", "ps aux -r | head -n 26"),
        ("proc_sample", "Sample Process Call Stacks", "Collect a 3-second call-stack sample of a PID.", "write", "user", "sample \"${PID}\" 3 -file \"${OUT_TXT}\""),
        ("signal_pid", "Send Signal to PID", "Send TERM to a target process ID.", "write", "user", "kill -TERM \"${PID}\""),
    ]),
    sub("mac_spotlight_fsevents", "Spotlight & FSEvents Monitor", "Inspect Spotlight indexing status, file metadata (mdls), and reindex volumes.", ["mdutil", "mdls"], "which mdutil", [
        ("mdutil_status", "Check Spotlight Index Status", "Show indexing status across all mounted volumes.", "read", "user", "mdutil -as"),
        ("mdls_file", "Inspect File Spotlight Metadata", "Dump extended Spotlight metadata attributes for a file.", "read", "user", "mdls \"${FILE_PATH}\""),
        ("reindex_vol", "Rebuild Volume Spotlight Index", "Trigger a clean Spotlight metadata reindex on a volume.", "write", "root_elevated", "mdutil -E \"${VOLUME_PATH}\""),
    ], privilege="root_elevated"),
    sub("mac_coreaudio_midi", "CoreAudio & MIDI Inspector", "Enumerate CoreAudio devices, sample rates, and restart coreaudiod.", ["system_profiler"], "which system_profiler", [
        ("audio_devices", "List CoreAudio Devices", "Inspect all input/output audio hardware and sample rates.", "read", "user", "system_profiler SPAudioDataType"),
        ("midi_usb", "List Connected USB Audio/MIDI", "Filter USB bus for audio and MIDI interfaces.", "read", "user", "system_profiler SPUSBDataType | grep -i -C 4 'Audio\\|MIDI'"),
        ("restart_audio", "Restart coreaudiod Daemon", "Gracefully restart CoreAudio when audio routing stalls.", "write", "root_elevated", "killall coreaudiod"),
    ], privilege="root_elevated"),
    sub("mac_display_metal", "Display, GPU & Metal Capabilities", "Inspect connected displays, resolutions, Metal GPU families, and WindowServer.", ["system_profiler"], "which system_profiler", [
        ("gpu_displays", "Inspect GPU & Display Modes", "Dump Apple Silicon GPU cores, Metal support, and display modes.", "read", "user", "system_profiler SPDisplaysDataType"),
        ("ws_stats", "WindowServer CPU & Memory", "Check WindowServer PID, RSS memory, and uptime.", "read", "user", "ps -axo pid,pcpu,pmem,rss,etime,comm | grep WindowServer"),
        ("export_edid", "Export Display IORegistry", "Dump AppleCLCD/Display EDID properties to a file.", "write", "user", "ioreg -lw0 -r -c AppleCLCD2 > \"${OUT_TXT}\""),
    ]),
    sub("mac_users_dscl", "Users, Groups & Directory Services", "Audit local accounts, admin group membership, and dscl records.", ["dscl", "id"], "which dscl", [
        ("list_users", "List Local User Accounts", "List non-system local accounts (UID >= 500).", "read", "user", "dscl . list /Users UniqueID | awk '$2 >= 500'"),
        ("admin_members", "Audit Admin Group Members", "Show every user with local administrator membership.", "read", "user", "dscl . -read /Groups/admin GroupMembership"),
        ("flush_dcache", "Flush Directory Service Cache", "Flush local OpenDirectory/mDNS cache cleanly.", "write", "root_elevated", "dscacheutil -flushcache"),
    ], privilege="root_elevated"),
    sub("mac_ssh_hardening", "SSH Keys, Agent & Config Audit", "Inspect loaded SSH keys, sshd_config posture, and generate Ed25519 keys.", ["ssh-keygen", "ssh-add"], "which ssh-keygen", [
        ("list_keys", "List SSH Agent & ~/.ssh Keys", "Show loaded agent identities and key files in ~/.ssh.", "read", "user", "ssh-add -l || true; ls -la ~/.ssh"),
        ("audit_sshd", "Audit sshd Effective Config", "Print effective sshd_config settings (PasswordAuth, RootLogin).", "read", "root_elevated", "sshd -T | grep -E 'passwordauthentication|permitrootlogin|pubkeyauthentication|port'"),
        ("gen_ed25519", "Generate Ed25519 SSH Key", "Create a new Ed25519 keypair at the specified path.", "write", "user", "ssh-keygen -t ed25519 -C \"${KEY_COMMENT}\" -f \"${KEY_PATH}\""),
    ], privilege="root_elevated"),
    sub("mac_package_hygiene", "Package Manager Hygiene", "Audit Homebrew, pip, and Cargo drift, outdated formulae, and cleanup.", ["brew"], "brew --version", [
        ("brew_audit", "Check Brew Doctor & Outdated", "List outdated Homebrew formulae/casks and run diagnostics.", "read", "user", "brew outdated && brew doctor || true"),
        ("brew_leaves", "List Top-Level Brew Leaves", "Show explicitly installed Homebrew packages.", "read", "user", "brew leaves"),
        ("brew_cleanup", "Prune Stale Brew Caches", "Remove old Homebrew downloads and unused dependencies.", "write", "user", "brew cleanup && brew autoremove"),
    ]),
    sub("mac_network_scutil", "Network Interfaces, Routes & scutil", "Inspect interfaces, routing tables, proxy config, and Wi-Fi diagnostics.", ["ifconfig", "scutil", "netstat"], "which scutil", [
        ("interfaces", "List Active Network Interfaces", "Show hardware ports, IPs, and default routes.", "read", "user", "networksetup -listallhardwareports && netstat -rn -f inet | head -n 30"),
        ("proxy_state", "Read System Proxy Settings", "Inspect active HTTP/HTTPS/SOCKS/PAC proxies via scutil.", "read", "user", "scutil --proxy"),
        ("renew_dhcp", "Renew DHCP Lease", "Request a fresh DHCP lease on Wi-Fi/Ethernet interface.", "write", "root_elevated", "ipconfig set \"${IFACE}\" DHCP"),
    ], privilege="root_elevated"),
    sub("mac_dns_mdns", "DNS, Resolvers & mDNSResponder", "Inspect scoped DNS resolvers, browse Bonjour services, and flush DNS cache.", ["scutil", "dns-sd"], "which dns-sd", [
        ("scutil_dns", "Inspect Active DNS Resolvers", "Display all scoped and default DNS servers.", "read", "user", "scutil --dns | head -n 90"),
        ("browse_ssh", "Browse Local Bonjour Services", "Discover local _ssh._tcp and _apple-mobdev2._tcp services.", "read", "user", "timeout 4 dns-sd -B _services._dns-sd._udp local. || true"),
        ("flush_dns", "Flush mDNSResponder Cache", "Clear macOS DNS cache and restart mDNSResponder.", "write", "root_elevated", "dscacheutil -flushcache && killall -HUP mDNSResponder"),
    ], privilege="root_elevated", tcc="local_network"),
    sub("mac_sysext_kext", "System Extensions & Kernel Exts", "Audit installed macOS System Extensions, DriverKit drivers, and kexts.", ["systemextensionsctl", "kmutil"], "which systemextensionsctl", [
        ("list_sysext", "List System Extensions", "Show all Network, EndpointSecurity, and DriverKit extensions.", "read", "user", "systemextensionsctl list"),
        ("list_kexts", "List Loaded Third-Party Kexts", "Inspect any non-Apple kernel extensions loaded in Darwin.", "read", "user", "kmutil showloaded --list-only | grep -v 'com.apple.' || echo 'No third-party kexts loaded'"),
        ("export_ext", "Export Extension Inventory", "Save System Extension and kext inventory to a log file.", "write", "user", "systemextensionsctl list > \"${OUT_TXT}\""),
    ]),
    sub("mac_quarantine_xattr", "Quarantine & Extended Attributes", "Inspect com.apple.quarantine/provenance xattrs and clear quarantine on verified files.", ["xattr"], "which xattr", [
        ("list_xattr", "Inspect File Extended Attributes", "Print all xattrs including quarantine and provenance metadata.", "read", "user", "xattr -lr \"${TARGET_PATH}\""),
        ("clear_quarantine", "Clear Quarantine Flag", "Remove com.apple.quarantine from a verified local binary/app.", "write", "user", "xattr -dr com.apple.quarantine \"${TARGET_PATH}\""),
        ("set_xattr", "Write Custom Extended Attribute", "Attach a custom metadata xattr key/value to a file.", "write", "user", "xattr -w \"${XATTR_KEY}\" \"${XATTR_VAL}\" \"${TARGET_PATH}\""),
    ]),
    sub("mac_time_ntp", "Time, NTP & Forensic Clock Sync", "Verify clock offset against NTP servers and inspect timed status.", ["sntp"], "which sntp", [
        ("check_drift", "Measure NTP Clock Drift", "Query time.apple.com for millisecond offset without changing time.", "read", "user", "sntp time.apple.com"),
        ("tz_info", "Show System Timezone & UTC", "Display local timezone, ISO-8601 UTC timestamp, and uptime.", "read", "user", "date -u '+%Y-%m-%dT%H:%M:%SZ' && readlink /etc/localtime"),
        ("sync_ntp", "Force NTP Clock Sync", "Synchronize system clock with time.apple.com.", "write", "root_elevated", "sntp -sS time.apple.com"),
    ], privilege="root_elevated"),
    sub("mac_memory_vm", "Virtual Memory, Swap & Pressure", "Inspect vm_stat, memory_pressure, swap usage, and purge inactive disk cache.", ["vm_stat", "memory_pressure"], "which vm_stat", [
        ("vm_summary", "Inspect VM Stat & Swap", "Display page stats, compression ratio, and swap usage.", "read", "user", "vm_stat && sysctl vm.swapusage"),
        ("mem_pressure", "Check Memory Pressure", "Run macOS memory_pressure summary.", "read", "user", "memory_pressure -Q"),
        ("purge_cache", "Purge Disk Buffer Cache", "Flush inactive file caches for clean cold-start benchmarks.", "write", "root_elevated", "purge"),
    ], privilege="root_elevated"),
    sub("mac_open_files_lsof", "Open Files & Listening Sockets (lsof)", "Inspect listening TCP/UDP ports, open file descriptors, and locked volumes.", ["lsof"], "which lsof", [
        ("listen_ports", "List Listening TCP/UDP Sockets", "Show every process listening on a network port.", "read", "user", "lsof -nP -iTCP -sTCP:LISTEN"),
        ("by_pid", "Inspect Open Files for PID", "List all open files and sockets held by a process ID.", "read", "user", "lsof -nP -p \"${PID}\""),
        ("who_locks_vol", "Find Processes Locking Volume", "Identify processes preventing a volume from ejecting.", "read", "root_elevated", "lsof +D \"${VOLUME_PATH}\" | head -n 100"),
    ], privilege="root_elevated"),
    sub("mac_cron_persistence", "Cron, Login Items & Shell Hooks", "Audit user crontabs, shell rc hooks, and periodic scripts.", ["crontab"], "which crontab", [
        ("show_cron", "Inspect User Crontab", "Display scheduled cron jobs for the current user.", "read", "user", "crontab -l 2>/dev/null || echo 'No user crontab configured'"),
        ("shell_hooks", "Audit Shell Startup Files", "List ~/.zshrc, ~/.zprofile, ~/.bash_profile, and /etc/paths.d.", "read", "user", "ls -la ~/.zshrc ~/.zprofile ~/.bashrc /etc/paths.d 2>/dev/null || true"),
        ("backup_cron", "Backup Crontab to File", "Save current crontab entries to a timestamped backup file.", "write", "user", "crontab -l > \"${OUT_FILE}\" 2>/dev/null || true"),
    ]),
    sub("mac_crash_spindump", "macOS CrashReporter & SpinDumps", "List recent macOS DiagnosticReports and capture live spindumps.", ["ls", "spindump"], "which spindump", [
        ("list_reports", "List Recent DiagnosticReports", "Show newest user and system crash/hang reports.", "read", "user", "ls -lt ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports 2>/dev/null | head -n 40"),
        ("read_report", "Inspect Crash Report Header", "Print top 100 lines of a selected .ips or .crash report.", "read", "user", "head -n 100 \"${REPORT_PATH}\""),
        ("capture_spin", "Capture Live SpinDump", "Collect a 5-second spindump for a hung process.", "write", "root_elevated", "spindump \"${PID}\" 5 -file \"${OUT_TXT}\""),
    ], privilege="root_elevated"),
    sub("mac_ioreg_hardware", "System Profiler & IORegistry Bus", "Inspect USB, Thunderbolt, PCIe, and full Apple Silicon hardware specs.", ["ioreg", "system_profiler"], "which ioreg", [
        ("hw_overview", "Hardware & USB/TB Overview", "Print Mac hardware overview and attached USB/Thunderbolt buses.", "read", "user", "system_profiler SPHardwareDataType SPUSBDataType SPThunderboltDataType"),
        ("ioreg_usb", "Dump IOUSBHostDevice Tree", "Inspect live IOUSBHostDevice descriptors and vendor/product IDs.", "read", "user", "ioreg -p IOUSB -l -w0 | grep -E 'USB Product Name|idVendor|idProduct|USB Serial Number'"),
        ("export_profile", "Export Hardware JSON Report", "Write full system_profiler hardware JSON for inventory/triage.", "write", "user", "system_profiler -json SPHardwareDataType SPUSBDataType > \"${OUT_JSON}\""),
    ]),
]

SECURITY_SUBSYSTEMS = [
    sub("sec_macho_header", "Mach-O Header & Load Commands", "Inspect Mach-O fat architectures, load commands, linked dylibs, and RPATHs.", ["otool", "lipo"], "which otool", [
        ("archs", "Inspect Universal Architectures", "List architectures inside a Mach-O binary via lipo.", "read", "user", "lipo -info \"${BIN_PATH}\""),
        ("load_cmds", "Dump Load Commands & Dylibs", "Inspect LC_LOAD_DYLIB, LC_RPATH, and Mach-O header flags.", "read", "user", "otool -hL \"${BIN_PATH}\""),
        ("thin_arch", "Extract Single Architecture", "Extract arm64 slice from a universal Mach-O binary.", "write", "user", "lipo -thin arm64 \"${BIN_PATH}\" -output \"${OUT_BIN}\""),
    ]),
    sub("sec_elf_sections", "ELF Header, Sections & Segments", "Inspect Linux/Android ELF headers, program segments, and dynamic dependencies.", ["llvm-readelf"], "which llvm-readelf", [
        ("elf_hdr", "Dump ELF Header & Segments", "Print ELF header, ABI, and program headers.", "read", "user", "llvm-readelf -h -l \"${ELF_PATH}\""),
        ("elf_dyn", "Dump Dynamic & Needed Libs", "List DT_NEEDED shared libraries and RPATH/RUNPATH entries.", "read", "user", "llvm-readelf -d \"${ELF_PATH}\""),
        ("export_elf", "Export Full ELF Section Map", "Save ELF section table and symbols to a text report.", "write", "user", "llvm-readelf -S -s \"${ELF_PATH}\" > \"${OUT_TXT}\""),
    ]),
    sub("sec_disasm_objdump", "Disassembly Workbench", "Disassemble Mach-O or ELF code sections with llvm-objdump/otool.", ["llvm-objdump"], "which llvm-objdump", [
        ("disasm_text", "Disassemble __text / .text", "Disassemble entry functions from binary text section.", "read", "user", "llvm-objdump -d --demangle \"${BIN_PATH}\" | head -n 200"),
        ("disasm_symbol", "Disassemble Specific Symbol", "Disassemble a single named function symbol.", "read", "user", "llvm-objdump -d --demangle --disassemble-symbols=\"${SYMBOL}\" \"${BIN_PATH}\""),
        ("export_asm", "Export Full Disassembly", "Write demangled disassembly listing to file.", "write", "user", "llvm-objdump -d --demangle \"${BIN_PATH}\" > \"${OUT_ASM}\""),
    ]),
    sub("sec_symbols_dwarf", "Symbols & DWARF Debug Info", "Inspect exported/imported symbols, demangle C++/Swift names, and read DWARF.", ["nm", "llvm-dwarfdump"], "which nm", [
        ("list_syms", "List Exported Symbols", "List externally visible symbols with nm -gU.", "read", "user", "nm -gU \"${BIN_PATH}\" | head -n 150"),
        ("dwarf_info", "Inspect DWARF UUID & Compile Units", "Print binary UUID and DWARF compile unit headers.", "read", "user", "llvm-dwarfdump --uuid \"${BIN_PATH}\""),
        ("strip_copy", "Create Stripped Binary Copy", "Copy binary and strip local debug symbols cleanly.", "write", "user", "cp \"${BIN_PATH}\" \"${OUT_BIN}\" && strip -x \"${OUT_BIN}\""),
    ]),
    sub("sec_strings_entropy", "Strings & Entropy Scanner", "Extract printable ASCII/UTF-16 strings and compute Shannon entropy.", ["strings", "python3"], "which strings", [
        ("extract_urls", "Extract URLs & Paths from Binary", "Scan binary strings for URLs, endpoints, and filesystem paths.", "read", "user", "strings -n 6 \"${BIN_PATH}\" | grep -E 'https?://|/Library/|/data/|/system/' | head -n 120"),
        ("entropy", "Compute Shannon Entropy", "Measure byte entropy (0.0-8.0) to detect packed/encrypted payloads.", "read", "user", "python3 -c 'import math,collections,sys; d=open(sys.argv[1],\"rb\").read(); n=len(d) or 1; c=collections.Counter(d); h=-sum((v/n)*math.log2(v/n) for v in c.values()); print(f\"size={n} bytes entropy={h:.4f} bits/byte\")' \"${BIN_PATH}\""),
        ("dump_strings", "Export All Strings to File", "Write extracted strings (min length 5) to output text file.", "write", "user", "strings -n 5 \"${BIN_PATH}\" > \"${OUT_TXT}\""),
    ]),
    sub("sec_yara_scanner", "YARA Rule Threat Scanner", "Compile and run YARA rule packs against binaries, directories, or firmware.", ["yara"], "yara --version", [
        ("scan_file", "Scan File with YARA Rules", "Run a YARA rule file against a target binary with match strings.", "read", "user", "yara -s \"${RULE_FILE}\" \"${TARGET_PATH}\""),
        ("scan_dir", "Recursive Directory YARA Scan", "Scan an entire extracted folder recursively with YARA.", "read", "user", "yara -r -s \"${RULE_FILE}\" \"${TARGET_DIR}\""),
        ("export_yara", "Save YARA Match Report", "Write YARA scan matches to an audit report file.", "write", "user", "yara -r -s \"${RULE_FILE}\" \"${TARGET_DIR}\" > \"${OUT_TXT}\""),
    ]),
    sub("sec_binary_diff", "Binary Diff & Hex Patcher", "Compare two binary files byte-for-byte and generate hex/checksum diffs.", ["cmp", "xxd", "shasum"], "which xxd", [
        ("cmp_bytes", "Byte-Level Binary Diff", "Show first 60 differing byte offsets between two binaries.", "read", "user", "cmp -l \"${BIN_A}\" \"${BIN_B}\" | head -n 60"),
        ("hexdump_slice", "Hexdump Offset Slice", "Render 512 bytes starting at a specified hex/decimal offset.", "read", "user", "xxd -s \"${OFFSET}\" -l 512 \"${BIN_A}\""),
        ("hash_manifest", "Generate SHA-256 Checksum File", "Write SHA-256 hashes of both files to a manifest.", "write", "user", "shasum -a 256 \"${BIN_A}\" \"${BIN_B}\" > \"${OUT_SHA256}\""),
    ]),
    sub("sec_firmware_binwalk", "Firmware Signature & Unpacker", "Scan firmware images for embedded filesystems, headers, and extract payloads.", ["binwalk"], "binwalk --help >/dev/null", [
        ("scan_fw", "Scan Firmware Signatures", "Identify embedded SquashFS, LZMA, ELF, and U-Boot headers.", "read", "user", "binwalk \"${FW_PATH}\""),
        ("extract_fw", "Extract Embedded Firmware", "Carve and unpack embedded filesystems into an output directory.", "write", "user", "binwalk -e -C \"${OUT_DIR}\" \"${FW_PATH}\""),
        ("entropy_fw", "Scan Firmware Entropy Blocks", "Analyze block-level entropy to locate encrypted regions.", "read", "user", "binwalk -E -N \"${FW_PATH}\""),
    ]),
    sub("sec_sqlite_forensics", "SQLite WAL & Schema Forensics", "Inspect SQLite schemas, PRAGMA integrity, WAL journals, and export CSV.", ["sqlite3"], "sqlite3 --version", [
        ("schema", "Dump Tables & Schema", "List all tables, indexes, and SQL definitions in a database.", "read", "user", "sqlite3 \"${DB_PATH}\" '.schema'"),
        ("integrity", "Check Integrity & Journal Mode", "Run PRAGMA integrity_check and journal_mode.", "read", "user", "sqlite3 \"${DB_PATH}\" 'PRAGMA journal_mode; PRAGMA integrity_check;'"),
        ("export_csv", "Export Table to CSV", "Export a selected SQLite table with headers to CSV.", "write", "user", "sqlite3 -header -csv \"${DB_PATH}\" \"SELECT * FROM ${TABLE_NAME};\" > \"${OUT_CSV}\""),
    ]),
    sub("sec_plist_inspector", "Plist & bplist00 Inspector", "Lint, pretty-print, and convert between binary (bplist00), XML, and JSON plists.", ["plutil"], "which plutil", [
        ("lint_print", "Lint & Pretty-Print Plist", "Validate plist syntax and render human-readable structure.", "read", "user", "plutil -lint \"${PLIST_PATH}\" && plutil -p \"${PLIST_PATH}\""),
        ("to_json", "Convert Plist to JSON", "Export a binary or XML plist into clean JSON.", "write", "user", "plutil -convert json -r -o \"${OUT_JSON}\" \"${PLIST_PATH}\""),
        ("to_xml", "Convert bplist00 to XML", "Convert binary plist copy to editable XML format.", "write", "user", "plutil -convert xml1 -o \"${OUT_XML}\" \"${PLIST_PATH}\""),
    ]),
    sub("sec_protobuf_decoder", "Raw Protobuf Wire Decoder", "Decode schemaless binary Protocol Buffer payloads via protoc --decode_raw.", ["protoc"], "protoc --version", [
        ("decode_raw", "Decode Raw Protobuf File", "Render field numbers and wire values from a .pb payload.", "read", "user", "protoc --decode_raw < \"${PB_PATH}\""),
        ("decode_to_file", "Save Decoded Protobuf Text", "Write decoded raw Protobuf tree to a text file.", "write", "user", "protoc --decode_raw < \"${PB_PATH}\" > \"${OUT_TXT}\""),
        ("compile_proto", "Validate .proto Schema", "Compile a .proto descriptor set to verify schema syntax.", "write", "user", "protoc --descriptor_set_out=\"${OUT_DESC}\" \"${PROTO_PATH}\""),
    ]),
    sub("sec_x509_tls", "X.509 Certificates & TLS Chain Lab", "Inspect live TLS handshakes, cipher suites, cert expiry, and local PEM/DER certs.", ["openssl"], "openssl version", [
        ("live_tls", "Inspect Live TLS Cert Chain", "Connect to host:443 and dump certificate subjects, issuers, and expiry.", "read", "user", "echo | openssl s_client -servername \"${HOST}\" -connect \"${HOST}:443\" 2>/dev/null | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256"),
        ("inspect_pem", "Inspect Local PEM Certificate", "Decode full X.509 extensions, SANs, and key usage.", "read", "user", "openssl x509 -in \"${CERT_PATH}\" -text -noout"),
        ("gen_selfsigned", "Generate Dev TLS Cert & Key", "Create a local self-signed cert for test proxies.", "write", "user", "openssl req -x509 -newkey rsa:2048 -nodes -keyout \"${OUT_KEY}\" -out \"${OUT_CERT}\" -days 30 -subj '/CN=localhost'"),
    ]),
    sub("sec_gpg_ed25519", "GPG & Detached Artifact Signing", "List GPG keys, sign release artifacts, and verify detached signatures.", ["gpg"], "gpg --version", [
        ("list_keys", "List GPG Public & Secret Keys", "Display GPG keyrings and trust fingerprints.", "read", "user", "gpg --list-secret-keys --keyid-format LONG"),
        ("sign_artifact", "Create Detached Signature", "Generate an armored .asc detached signature for a release file.", "write", "user", "gpg --armor --detach-sign \"${FILE_PATH}\""),
        ("verify_sig", "Verify Detached Signature", "Verify a release file against its .asc/.sig signature.", "read", "user", "gpg --verify \"${SIG_PATH}\" \"${FILE_PATH}\""),
    ]),
    sub("sec_jwt_hashes", "JWT Inspector & Cryptographic Hashes", "Decode JWT headers/claims offline and compute SHA-256/SHA-512 digests.", ["python3", "shasum"], "python3 --version", [
        ("decode_jwt", "Decode JWT Header & Claims", "Decode base64url JWT header and payload locally without network calls.", "read", "user", "python3 -c 'import base64,json,sys; parts=sys.argv[1].split(\".\"); dec=lambda s: json.loads(base64.urlsafe_b64decode(s + \"=\"*(-len(s)%4))); print(json.dumps({\"header\":dec(parts[0]),\"payload\":dec(parts[1])}, indent=2))' \"${JWT_TOKEN}\""),
        ("sha256_file", "Compute SHA-256 & SHA-512", "Hash a target file with SHA-256 and SHA-512.", "read", "user", "shasum -a 256 \"${FILE_PATH}\" && shasum -a 512 \"${FILE_PATH}\""),
        ("hash_dir", "Write Directory SHA-256 Manifest", "Hash every file in a directory into a checksums.sha256 manifest.", "write", "user", "find \"${TARGET_DIR}\" -type f -print0 | xargs -0 shasum -a 256 > \"${OUT_MANIFEST}\""),
    ]),
    sub("sec_memory_vmmap", "Process Memory & Heap Inspector", "Inspect virtual memory regions (vmmap) and heap allocations for a PID.", ["vmmap", "heap"], "which vmmap", [
        ("vmmap_summary", "Process Memory Map Summary", "Show dirty/swapped/resident memory breakdown for a PID.", "read", "user", "vmmap --summary \"${PID}\""),
        ("heap_summary", "Inspect Malloc Heap Zones", "Display top Objective-C/Swift/malloc heap allocations for a PID.", "read", "user", "heap --addresses=all \"${PID}\" | head -n 100"),
        ("export_vmmap", "Save Full vmmap Report", "Export complete virtual memory map to a text file.", "write", "user", "vmmap \"${PID}\" > \"${OUT_TXT}\""),
    ]),
    sub("sec_sbom_supplychain", "SBOM Generator (CycloneDX / SPDX)", "Generate CycloneDX and SPDX Software Bills of Materials for repos or images.", ["syft"], "syft version", [
        ("sbom_table", "Scan Directory Packages", "Print detected packages and versions for a repository.", "read", "user", "syft \"dir:${TARGET_DIR}\" -o table"),
        ("export_cdx", "Export CycloneDX JSON SBOM", "Generate a CycloneDX JSON SBOM file.", "write", "user", "syft \"dir:${TARGET_DIR}\" -o cyclonedx-json=\"${OUT_JSON}\""),
        ("export_spdx", "Export SPDX JSON SBOM", "Generate an SPDX JSON SBOM file.", "write", "user", "syft \"dir:${TARGET_DIR}\" -o spdx-json=\"${OUT_JSON}\""),
    ]),
    sub("sec_secrets_scanner", "Secrets & Credential Scanner", "Scan directories and Git history for accidentally committed keys or tokens.", ["gitleaks"], "gitleaks version", [
        ("scan_dir", "Scan Folder for Secrets", "Run gitleaks detect with --no-git against a local folder.", "read", "user", "gitleaks detect --no-git --source \"${TARGET_DIR}\" --verbose"),
        ("scan_git", "Scan Full Git History", "Audit all commits in a repository for leaked secrets.", "read", "user", "gitleaks detect --source \"${REPO_DIR}\" --verbose"),
        ("export_sarif", "Export SARIF Findings Report", "Save secret-scan findings in SARIF format.", "write", "user", "gitleaks detect --source \"${REPO_DIR}\" --report-format sarif --report-path \"${OUT_SARIF}\" || true"),
    ]),
    sub("sec_archive_zipslip", "Archive & Zip-Slip Auditor", "Audit ZIP/TAR archives for path-traversal (../) entries before extraction.", ["python3"], "python3 --version", [
        ("audit_zip", "Audit ZIP for Zip-Slip", "Check every member of a ZIP/IPA/APK for path traversal or symlinks.", "read", "user", "python3 -c 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); bad=[n for n in z.namelist() if n.startswith(\"/\") or \"..\" in n.split(\"/\")]; print(f\"entries={len(z.namelist())} suspicious={len(bad)}\"); print(\"\\n\".join(bad))' \"${ARCHIVE_PATH}\""),
        ("audit_tar", "Audit TAR for Traversal", "Check TAR members for absolute paths or parent-directory escapes.", "read", "user", "python3 -c 'import tarfile,sys; t=tarfile.open(sys.argv[1]); bad=[m.name for m in t.getmembers() if m.name.startswith(\"/\") or \"..\" in m.name.split(\"/\")]; print(f\"entries={len(t.getmembers())} suspicious={len(bad)}\"); print(\"\\n\".join(bad))' \"${ARCHIVE_PATH}\""),
        ("safe_extract", "Safe-Extract Verified ZIP", "Extract ZIP only after confirming zero path-traversal entries.", "write", "user", "python3 -c 'import zipfile,sys,os; z=zipfile.ZipFile(sys.argv[1]); bad=[n for n in z.namelist() if n.startswith(\"/\") or \"..\" in n.split(\"/\")]; assert not bad, bad; os.makedirs(sys.argv[2], exist_ok=True); z.extractall(sys.argv[2]); print(\"SAFE_EXTRACT_OK\")' \"${ARCHIVE_PATH}\" \"${OUT_DIR}\""),
    ]),
    sub("sec_pcap_tshark", "PCAP & Packet Capture Inspector", "Summarize PCAP conversations, DNS/HTTP/TLS streams, and run live captures.", ["tshark"], "tshark --version", [
        ("pcap_summary", "PCAP Protocol Hierarchy", "Print protocol hierarchy and top IP conversations from a PCAP.", "read", "user", "tshark -r \"${PCAP_PATH}\" -q -z io,phs -z conv,ip"),
        ("extract_dns", "Extract DNS & TLS SNI", "List all DNS queries and TLS Server Name Indications from a PCAP.", "read", "user", "tshark -r \"${PCAP_PATH}\" -Y 'dns.qry.name || tls.handshake.extensions_server_name' -T fields -e frame.time_relative -e dns.qry.name -e tls.handshake.extensions_server_name | head -n 120"),
        ("live_capture", "Capture 200 Packets on en0", "Capture live network traffic into a PCAP file.", "write", "root_elevated", "tshark -i \"${IFACE}\" -c 200 -w \"${OUT_PCAP}\""),
    ], privilege="root_elevated"),
    sub("sec_nmap_ports", "Local Network & Service Audit", "Audit open ports and service banners on authorized local hosts/subnets.", ["nmap"], "nmap --version", [
        ("scan_localhost", "Audit Localhost Open Ports", "Inspect exposed TCP services listening on 127.0.0.1.", "read", "user", "nmap -sT -sV 127.0.0.1"),
        ("scan_target", "Service Scan Authorized Target", "Run TCP connect + version detection against a specified lab host.", "read", "user", "nmap -sT -sV \"${TARGET_HOST}\""),
        ("export_xml", "Save Nmap XML Audit", "Write service audit output to an XML report.", "write", "user", "nmap -sT -sV -oX \"${OUT_XML}\" \"${TARGET_HOST}\""),
    ]),
    sub("sec_container_audit", "Container & OCI Layer Inspector", "Inspect local Docker/Podman images, layer history, and running container posture.", ["python3"], "python3 --version", [
        ("list_runtime", "List Local Container Images", "List images from whichever runtime (docker/podman) is installed.", "read", "user", "(command -v docker || command -v podman) >/dev/null && $(command -v docker || command -v podman) images || echo 'No docker/podman CLI installed'"),
        ("inspect_history", "Inspect Image Layer History", "Display Dockerfile/OCI build history for a target image.", "read", "user", "$(command -v docker || command -v podman) history --no-trunc \"${IMAGE_NAME}\""),
        ("export_sbom_img", "Generate Container Image SBOM", "Run syft against an OCI image and save CycloneDX JSON.", "write", "user", "syft \"${IMAGE_NAME}\" -o cyclonedx-json=\"${OUT_JSON}\""),
    ]),
    sub("sec_git_forensics", "Git Commit & Blob Forensics", "Find oversized blobs, verify GPG-signed commits, and audit repo history.", ["git"], "git --version", [
        ("verify_sigs", "Check Commit Signatures", "Show signature verification status for the last 25 commits.", "read", "user", "git -C \"${REPO_DIR}\" log -n 25 --show-signature --oneline"),
        ("largest_blobs", "Find Largest Git Objects", "Identify top 20 largest blobs in Git pack history.", "read", "user", "git -C \"${REPO_DIR}\" rev-list --objects --all | git -C \"${REPO_DIR}\" cat-file --batch-check='%(objecttype) %(objectname) %(objectsize) %(rest)' | awk '/^blob/ {print $3, $4}' | sort -nr | head -n 20"),
        ("export_bundle", "Create Forensic Git Bundle", "Archive full repository history into a single .bundle file.", "write", "user", "git -C \"${REPO_DIR}\" bundle create \"${OUT_BUNDLE}\" --all"),
    ]),
    sub("sec_fuzz_sanitizers", "Fuzzing & Sanitizer Triage", "Build and run Clang ASan/UBSan/libFuzzer targets and inspect crash inputs.", ["clang++"], "clang++ --version", [
        ("check_sanitizers", "Verify Clang Sanitizer Support", "Confirm clang++ version and target triple for ASan/UBSan.", "read", "user", "clang++ --version"),
        ("build_asan", "Compile with ASan + UBSan", "Compile a C++23 file with AddressSanitizer and UndefinedBehaviorSanitizer.", "write", "user", "clang++ -std=c++23 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer \"${SRC_FILE}\" -o \"${OUT_BIN}\""),
        ("run_fuzzer", "Run libFuzzer Corpus (60s)", "Execute a compiled libFuzzer target with a 60-second time cap.", "write", "user", "\"${FUZZ_BIN}\" \"${CORPUS_DIR}\" -max_total_time=60"),
    ]),
    sub("sec_timeline_builder", "Unified Forensic Timeline Builder", "Merge file mtimes, Git commits, and Run Ledger timestamps into a sorted CSV.", ["python3", "sqlite3"], "python3 --version", [
        ("build_fs_timeline", "Build Directory Mtime Timeline", "Generate a UTC-sorted CSV timeline of files in a target folder.", "write", "user", "python3 -c 'import os,sys,datetime,csv; rows=[]; [rows.append((datetime.datetime.fromtimestamp(os.path.getmtime(os.path.join(r,f)), datetime.timezone.utc).isoformat(), os.path.getsize(os.path.join(r,f)), os.path.join(r,f))) for r,_,fs in os.walk(sys.argv[1]) for f in fs]; rows.sort(reverse=True); w=csv.writer(open(sys.argv[2],\"w\",newline=\"\")); w.writerow([\"utc_mtime\",\"size_bytes\",\"path\"]); w.writerows(rows); print(f\"TIMELINE_ROWS={len(rows)}\")' \"${TARGET_DIR}\" \"${OUT_CSV}\""),
        ("preview_timeline", "Preview Latest 40 Timeline Rows", "Display newest entries from a generated timeline CSV.", "read", "user", "head -n 41 \"${OUT_CSV}\""),
        ("ledger_timeline", "Export Run Ledger Timeline", "Export ZeroPhoenix SQLite Run Ledger entries to CSV.", "write", "user", "sqlite3 -header -csv \"$HOME/Library/Application Support/ZeroPhoenix/run_ledger.sqlite3\" \"SELECT id, timestamp, command, exit_code FROM runs ORDER BY id DESC LIMIT 200;\" > \"${OUT_CSV}\""),
    ]),
    sub("sec_evidence_dossier", "Signed Evidence Dossier Exporter", "Bundle logs, hashes, binary reports, and vault artifacts into a checksummed archive.", ["tar", "shasum"], "which shasum", [
        ("list_vault", "List Evidence Vault Contents", "Show stored content-addressed artifacts in the ZeroPhoenix Vault.", "read", "user", "ls -lh \"$HOME/Library/Application Support/ZeroPhoenix/vault\" 2>/dev/null || echo 'Vault empty'"),
        ("pack_dossier", "Create Checksummed Dossier Archive", "Archive target evidence folder and write a companion SHA-256 manifest.", "write", "user", "tar -czf \"${OUT_TAR_GZ}\" -C \"$(dirname \"${EVIDENCE_DIR}\")\" \"$(basename \"${EVIDENCE_DIR}\")\" && shasum -a 256 \"${OUT_TAR_GZ}\" > \"${OUT_TAR_GZ}.sha256\""),
        ("verify_dossier", "Verify Dossier SHA-256", "Verify a packaged evidence archive against its .sha256 file.", "read", "user", "shasum -a 256 -c \"${OUT_TAR_GZ}.sha256\""),
    ]),
]


def write_pack(filename: str, pack_id: str, title: str, domain: str, icon: str, wave: int, subs: list[dict]) -> None:
    payload = {
        "schema_version": "3.0",
        "pack_id": pack_id,
        "title": title,
        "domain": domain,
        "icon": icon,
        "wave": wave,
        "subsystems": subs,
    }
    (PACKS_DIR / filename).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


write_pack("01_ios_apple.json", "ios_apple", "iOS / Apple Devices", "ios", "iphone", 1, IOS_SUBSYSTEMS)
write_pack("02_android_silicon.json", "android_silicon", "Android & Silicon Rescue", "android", "cpu", 1, ANDROID_SUBSYSTEMS)
write_pack("03_macos_darwin.json", "macos_darwin", "macOS & Darwin", "macos", "desktopcomputer", 1, MACOS_SUBSYSTEMS)
write_pack("04_security_re_forensics.json", "security_re_forensics", "Security, RE & Forensics", "security", "shield.lefthalf.filled", 1, SECURITY_SUBSYSTEMS)

REGISTRY = {
    "schema_version": "3.0",
    "target_total_subsystems": 250,
    "packs_per_wave": {"wave_1": 4, "wave_2": 3, "wave_3": 3},
    "packs": [
        {"pack_id": "ios_apple", "title": "iOS / Apple Devices", "domain": "ios", "wave": 1, "target_subsystems": 25, "status": "ready", "manifest": "packs/01_ios_apple.json"},
        {"pack_id": "android_silicon", "title": "Android & Silicon Rescue", "domain": "android", "wave": 1, "target_subsystems": 25, "status": "ready", "manifest": "packs/02_android_silicon.json"},
        {"pack_id": "macos_darwin", "title": "macOS & Darwin", "domain": "macos", "wave": 1, "target_subsystems": 25, "status": "ready", "manifest": "packs/03_macos_darwin.json"},
        {"pack_id": "security_re_forensics", "title": "Security, RE & Forensics", "domain": "security", "wave": 1, "target_subsystems": 25, "status": "ready", "manifest": "packs/04_security_re_forensics.json"},
        {"pack_id": "networking_rf_mesh", "title": "Networking, RF & Mesh", "domain": "networking", "wave": 2, "target_subsystems": 25, "status": "planned", "manifest": "packs/05_networking_rf_mesh.json"},
        {"pack_id": "hardware_embedded_bus", "title": "Hardware, Embedded & Bus", "domain": "hardware", "wave": 2, "target_subsystems": 25, "status": "planned", "manifest": "packs/06_hardware_embedded_bus.json"},
        {"pack_id": "linux_arch_fleet", "title": "Linux / Arch & Remote Fleet", "domain": "linux", "wave": 2, "target_subsystems": 25, "status": "planned", "manifest": "packs/07_linux_arch_fleet.json"},
        {"pack_id": "devops_containers_cloud", "title": "DevOps, Containers & Cloud", "domain": "devops", "wave": 3, "target_subsystems": 25, "status": "planned", "manifest": "packs/08_devops_containers_cloud.json"},
        {"pack_id": "compilers_db_perf", "title": "Compilers, Databases & Perf", "domain": "engineering", "wave": 3, "target_subsystems": 25, "status": "planned", "manifest": "packs/09_compilers_db_perf.json"},
        {"pack_id": "local_ai_media_auto", "title": "Local AI, Media & Automation", "domain": "ai_media", "wave": 3, "target_subsystems": 25, "status": "planned", "manifest": "packs/10_local_ai_media_auto.json"},
    ],
}
(OUT_ROOT / "pack_registry.json").write_text(json.dumps(REGISTRY, indent=2) + "\n", encoding="utf-8")
print("WAVE1_PACKS_GENERATED_OK")

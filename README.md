# ZeroPhoenix + OmniDiagSuite

**ZeroPhoenix** is a single-file C++23 offline code intelligence, binary reverse-engineering, mobile forensics, USB/iOS/Android diagnostics, and local-LLM autonomous analysis suite paired with a native macOS SwiftUI desktop application (**`ZeroPhoenix.app`**, v1.2) and integrated **OmniRescueCpp** (`omnirescue` v4.1.0) hardware/firmware rescue tooling.

---

## Table of Contents

1. [Repository Contents & File Metrics](#1-repository-contents--file-metrics)
2. [System Architecture](#2-system-architecture)
3. [Requirements & External Toolchains](#3-requirements--external-toolchains)
4. [Quick Start & Build Instructions](#4-quick-start--build-instructions)
5. [Standalone macOS Desktop Application (`ZeroPhoenix.app`)](#5-standalone-macos-desktop-application-zerophoenixapp)
6. [CLI, Batch & Interactive REPL Reference](#6-cli-batch--interactive-repl-reference)
7. [Complete Subsystem & Action Reference (108 Actions Across 11 Categories)](#7-complete-subsystem--action-reference-108-actions-across-11-categories)
   - [7.1 AI Assist (`auto`)](#71-ai-assist-1-action)
   - [7.2 Code & Graph (`cpg.*`, `module.*`)](#72-code--graph-21-actions)
   - [7.3 Security & Crypto (`sec.*`, `binary.*`, `crypto.*`)](#73-security--crypto-9-actions)
   - [7.4 Binary & Ghidra (`disasm.*`, `ghidra.*`)](#74-binary--ghidra-7-actions)
   - [7.5 Eclipse CDT / Codan (`cdt.*`)](#75-eclipse-cdt--codan-3-actions)
   - [7.6 Apple iOS & Activation (`imobile.*`, `usb.ios_genie`, `usb.3u_parse`)](#76-apple-ios--activation-16-actions)
   - [7.7 OmniDiag & Rescue (`omnirescue`, `adb`, `fastboot`)](#77-omnidiag--rescue-21-actions)
   - [7.8 USB & Hardware Bus (`usb.*`)](#78-usb--hardware-bus-4-actions)
   - [7.9 Forensics & MVT (`forensics.*`, `mobile.*`, `atk.*`, `suite.*`, `eco.*`)](#79-forensics--mvt-19-actions)
   - [7.10 VirtualRoot & PTY (`vroot.*`, `pty.exec`)](#710-virtualroot--pty-5-actions)
   - [7.11 Audit & Telemetry (`audit.json`, `metrics.snapshot`)](#711-audit--telemetry-2-actions)
8. [Local LLM AI Assist Configuration](#8-local-llm-ai-assist-configuration)
9. [Security Model: PropertyBroker, VirtualRootFS & Unrestricted Host Mode](#9-security-model-propertybroker-virtualrootfs--unrestricted-host-mode)
10. [iTerm2 & Terminal Integration](#10-iterm2--terminal-integration)
11. [Self-Tests & Verification](#11-self-tests--verification)
12. [Environment Variables Reference](#12-environment-variables-reference)
13. [Troubleshooting](#13-troubleshooting)

---

## 1. Repository Contents & File Metrics

| File | Language / Format | Size | Lines | Role |
| :--- | :--- | ---: | ---: | :--- |
| `zerophoenix.cpp` | ISO C++23 | 414,514 B | 9,636 | Complete single-file engine: CPG, security, crypto, x86 disassembler, Ghidra bridge, CDT/Codan, MVT forensics, USB/iOS engine, VirtualRootFS, PropertyBroker, PTY runner, HTTP LLM client, and test suite. |
| `ZeroPhoenixGUI.swift` | Swift / SwiftUI / AppKit | 104,081 B | 1,851 | Native macOS desktop UI (`ZeroPhoenix + OmniDiag`) implementing 108 structured **Item → Action → Outcome** commands, Quick-Click Bar, iTerm2 dispatch, AI Assist strip, and Settings sheet. |
| `build_gui_macos.sh` | Bash | 2,467 B | 78 | Compiles `ZeroPhoenixGUI.swift`, bundles `zerophoenix` and `omnirescue` inside `ZeroPhoenix.app/Contents/MacOS/`, ad-hoc signs the bundle, and installs a standalone copy to `~/Desktop/ZeroPhoenix.app`. |
| `setup_zerophoenix_macos.sh` | Bash | 2,452 B | 80 | Turn-key macOS setup script: installs Homebrew dependencies (`libimobiledevice`, `usbmuxd`, `ollama`, `android-platform-tools`, `ghidra`, `temurin`), compiles `zerophoenix`, configures `~/.zshrc`, pulls `qwen2.5-coder:7b`, and verifies bridges. |
| `.gitignore` | Git | 48 B | 6 | Excludes `.DS_Store`, compiled `zerophoenix` binary, `*.app/` bundles, `*.snap` state files, `*.o`, and `*.dSYM/`. |

---

## 2. System Architecture

ZeroPhoenix is designed around a **zero-external-C++-library core** (`zerophoenix.cpp` compiles using only the C++23 standard library and POSIX/macOS system headers such as `<sys/socket.h>`, `<netdb.h>`, `<util.h>`, and `<unistd.h>`). External capabilities—such as Ghidra headless analysis, `libimobiledevice`, `adb`/`fastboot`, and local OpenAI-compatible LLM inference—are bridged cleanly through process/PTY execution or raw POSIX TCP sockets.

```
┌────────────────────────────────────────────────────────────────────────────┐
│                     ZeroPhoenixGUI.swift (macOS SwiftUI)                   │
│  11 Subsystems • 108 Item→Action→Outcome Specs • Quick Bar • AI Strip      │
└───────┬──────────────────────────┬──────────────────────────┬──────────────┘
        │                          │                          │
        ▼                          ▼                          ▼
┌───────────────┐        ┌──────────────────┐       ┌────────────────────────┐
│  zerophoenix  │        │    omnirescue    │       │  iTerm2 / Terminal.app │
│  (C++23 CLI)  │        │ (OmniRescueCpp)  │       │  (AppleScript / osascript)
└───────┬───────┘        └──────────────────┘       └────────────────────────┘
        │
        ├── deep::core::PropertyBroker      (Policy & Lease Engine + Audit Log)
        ├── deep::core::ObservabilityMetrics (RED Telemetry & Scoped Spans)
        ├── deep::vroot::VirtualRootFS      (Copy-on-Write Overlay + Atomic Commit)
        ├── deep::cpg::CodePropertyGraph    (Symbols, Callers, Impact, SARIF/DOT)
        ├── deep::cpg::GhidraBridge         (Headless ELF/Mach-O/PE + TSV Ingest)
        ├── deep::pty::TerminalPTY          (forkpty() Isolated Execution)
        ├── deep::usb::UsbDiagnostics       (macOS ioreg / Linux sysfs + iOS CLI)
        └── LlmHttpClient / CopilotBridge   (POSIX TCP /v1/chat/completions Loop)
```

### Key Architectural Principles

1. **Single-File Core Engine**: All C++23 subsystems live in `zerophoenix.cpp` so the core engine can be audited, compiled, and deployed with a single `clang++` or `g++` invocation without CMake or third-party package managers.
2. **Self-Contained macOS App Bundle**: `build_gui_macos.sh` embeds `zerophoenix` and `omnirescue` directly inside `ZeroPhoenix.app/Contents/MacOS/`. On launch, `ZeroPhoenixRunner` checks its own bundle executable directory first before falling back to sibling paths, `~/Desktop/ZeroPhoenix`, `/opt/homebrew/bin`, or `/usr/local/bin`.
3. **Persisted CPG State Across Invocations**: The CLI accepts `--state <path>` (used automatically by the GUI via a temporary `.snap` file) so graph ingestion (`cpg.ingest_dir`) persists across subsequent queries (`cpg.hotspots`, `cpg.impact`, `cpg.reachability`, `auto`).
4. **Explicit Item → Action → Outcome Contracts**: Every command exposed in the GUI carries four structured metadata fields:
   - **Item**: Human-readable title and exact underlying tool/subcommand name.
   - **Action**: Exact pipeline executed (e.g., `Executes ideviceactivation state [-u UDID]`).
   - **Outcome**: Expected output or state change.
   - **Requires** *(when applicable)*: External binary, prior step, or policy requirement.

---

## 3. Requirements & External Toolchains

### Core Build Requirements (macOS)
- **macOS 13.0+** (`LSMinimumSystemVersion: 13.0`, Apple Silicon `arm64` or Intel `x86_64`)
- **Xcode Command Line Tools** (`clang++` with C++23 support and `swiftc`)

### Optional Runtime Toolchains (for Device, Binary & AI Bridges)
| Toolchain | Purpose | macOS Install |
| :--- | :--- | :--- |
| `libimobiledevice` + `usbmuxd` | `idevice_id`, `ideviceinfo`, `idevicepair`, `idevicediagnostics`, `idevicedevmodectl` | `brew install libimobiledevice usbmuxd` |
| `ideviceinstaller` | List/inspect installed iOS user apps (`imobile.exec apps`) | `brew install ideviceinstaller` |
| `libideviceactivation` | `ideviceactivation` (`activate`, `deactivate`, `state`, `itunes`) | Build from `libimobiledevice/libideviceactivation` (`./autogen.sh --prefix=/opt/homebrew`) |
| `android-platform-tools` | `adb` and `fastboot` USB/bootloader device bridges | `brew install --cask android-platform-tools` |
| `ghidra` + `temurin` | `analyzeHeadless` binary reverse engineering & TSV export | `brew install --cask ghidra temurin` |
| `ollama` (or `llama.cpp` / MLX) | Local OpenAI-compatible LLM server for `auto` and **Ask AI** | `brew install ollama && ollama pull qwen2.5-coder:7b` |
| `iTerm2` | Enhanced interactive terminal tab dispatch (`Run in iTerm2` `⇧⌘I`) | `brew install --cask iterm2` (falls back to `Terminal.app` if absent) |
| `OmniRescueCpp` (`omnirescue` v4.1.0) | 19 hardware/firmware rescue, ISP, Firehose, PIT, AVB2, and DEX commands | Built from `OmniDiagSuite/OmniRescueCpp` and bundled into `ZeroPhoenix.app` |

---

## 4. Quick Start & Build Instructions

### Option A: Automated macOS Setup (`setup_zerophoenix_macos.sh`)

```bash
chmod +x setup_zerophoenix_macos.sh
./setup_zerophoenix_macos.sh
```

This script installs Homebrew dependencies, compiles `zerophoenix` with strict C++23 flags, runs `--test`, writes `GHIDRA_HOME` and `ZPX_LLM_*` exports to `~/.zshrc`, starts Ollama, pulls `qwen2.5-coder:7b`, and verifies `usb.detect_tools`, `ghidra.detect`, `usb.scan_bus`, and `imobile.cmd list`.

### Option B: Manual C++23 Core Compilation

```bash
clang++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O2 zerophoenix.cpp -o zerophoenix
codesign --force --sign - zerophoenix
./zerophoenix --test
```

On Linux (`x86_64` / `aarch64`):

```bash
g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O2 zerophoenix.cpp -o zerophoenix -lutil -lpthread
./zerophoenix --test
```

### Option C: Build Standalone macOS Desktop App (`ZeroPhoenix.app`)

```bash
chmod +x build_gui_macos.sh
./build_gui_macos.sh
open ~/Desktop/ZeroPhoenix.app
```

`build_gui_macos.sh` performs the following steps:
1. Generates `Contents/Info.plist` (`com.zerophoenix.gui`, version `1.2`, minimum macOS `13.0`) and `Contents/PkgInfo` (`APPL????`).
2. Compiles `ZeroPhoenixGUI.swift` with `swiftc -O -parse-as-library`.
3. Bundles `zerophoenix` and `omnirescue` (if found) into `Contents/MacOS/`.
4. Ad-hoc signs the bundle (`codesign --force --deep --sign -`).
5. Installs a standalone copy directly to `~/Desktop/ZeroPhoenix.app`.

---

## 5. Standalone macOS Desktop Application (`ZeroPhoenix.app`)

The SwiftUI interface (`ZeroPhoenix + OmniDiag`) is organized into a three-column `NavigationSplitView`:

1. **Left Sidebar (11 Specialized Subsystems)**: Displays each subsystem with an SF Symbol icon, action count badge, and hover tooltip summary.
2. **Middle Content Column (Action Browser & Search)**:
   - Live search bar filtering across all **108 action titles, internal tool names, action flows, and expected outcomes**.
   - Category summary banner.
   - Action list showing backend badges (`OMNI` for `omnirescue`, `USB` for `adb`/`fastboot`, unbadged for `zerophoenix`) and expected outcome previews.
3. **Right Detail Workspace**:
   - **Top Control Bar**:
     - `All Actions (108)` hierarchical dropdown menu grouped by category.
     - `Run in iTerm2` / `Run in Terminal` (`⇧⌘I`) to execute the exact command interactively.
     - `Ask AI` button to send the current console output straight to the local LLM (`auto`) for triage and next-step recommendations.
     - `Policy Broker` / `Unrestricted` switch toggling `--unrestricted` (`ZPX_UNRESTRICTED=1`).
     - `Settings` (`⌘,`) modal sheet for configuring binary paths (`zerophoenix`, `omnirescue`, `platform-tools`), workspace directory, CPG snapshot reset (`⌘K`), and LLM endpoint/presets.
     - `Run` (`⌘R`) primary execution button.
   - **AI Assist Configuration Strip**: Inline `Host`, `Port`, `Model`, `Ollama` / `llama.cpp` presets, and `Test` button (probes `GET /v1/models` with live status indicator).
   - **Quick-Click Bar**: 13 one-click buttons for high-frequency diagnostics (`AI Goal`, `Omni Status`, `ADB Devices`, `Fastboot`, `Activate iOS`, `Act. State`, `Pair iOS`, `USB Scan`, `Ingest Dir`, `Hotspots`, `Secrets`, `x86 Disasm`, `Audit Log`).
   - **Item → Action → Outcome Card**: Clearly explains what the selected item does, what it produces, and any prerequisites before execution.
   - **Argument Editors & Output Console**: Multi-line `Arg 1` editor with native File/Folder picker (when applicable), optional `Arg 2` field, `Copy`, `Clear`, exit code badge, and selectable monospace output log.

### Keyboard Shortcuts
| Shortcut | Action |
| :--- | :--- |
| `⌘R` | Run currently selected action |
| `⇧⌘I` | Run currently selected action in iTerm2 (or Terminal.app) |
| `⌘O` | Choose Workspace Folder |
| `⌘,` | Open Paths & AI Settings sheet |
| `⌘K` | Reset persisted CPG snapshot state |
| `⌘T` | Run ZeroPhoenix C++23 self-test suite (`--test`) |
| `⌘L` | Clear output console |

---

## 6. CLI, Batch & Interactive REPL Reference

### Command-Line Flags
```text
zerophoenix [OPTIONS]
```

| Flag | Arguments | Description |
| :--- | :--- | :--- |
| `--test` | *(none)* | Runs the built-in C++23 unit, hardening, character-level audit, LLM client, and Ghidra integration test suite. |
| `--cmd` | `<tool> [arg1] [arg2]` | Executes a single `CopilotBridge` command non-interactively and exits with its status code. |
| `--state` | `<snapshot_path>` | Loads an existing CPGV2 snapshot before running `--cmd` or REPL and saves updated state on exit. |
| `--root` | `<workspace_dir>` | Sets the host root directory for `VirtualRootFS` and `TerminalPTY` (defaults to current working directory). |
| `--unrestricted` | *(none)* | Disables internal `PropertyBroker` restrictions: routes PTY execution directly to host root, bypasses `FsCommitHost` lease checks, and grants `PrivHelper "*"` and `NetEgress "*"` claims. |
| `--help` | *(none)* | Prints CLI usage summary. |

### CLI Examples
```bash
# Run built-in test suite
./zerophoenix --test

# Compute SHA-256 and HMAC-SHA256
./zerophoenix --cmd crypto.sha256 "abc"
./zerophoenix --cmd crypto.hmac "secret-key" "hello"

# Disassemble x86-64 machine code bytes
./zerophoenix --cmd disasm.x86 "554889e54883ec10c3" "0x1000"

# Persist CPG state across commands
./zerophoenix --state /tmp/repo.snap --cmd cpg.ingest_dir "/path/to/repo"
./zerophoenix --state /tmp/repo.snap --cmd cpg.hotspots "15"
./zerophoenix --state /tmp/repo.snap --cmd cpg.impact "authorize" "3"

# Check iOS activation state via live USB bridge
./zerophoenix --cmd imobile.exec activation_state

# Run autonomous local LLM goal over ingested repo
./zerophoenix --state /tmp/repo.snap --cmd auto "Find dangerous C sinks and explain their callers."

# Launch interactive REPL
./zerophoenix --state /tmp/repo.snap
```

---

## 7. Complete Subsystem & Action Reference (108 Actions Across 11 Categories)

### 7.1 AI Assist (1 Action)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| Autonomous Local LLM Goal | `auto` | Sends goal + repo map to OpenAI-compatible LLM → LLM invokes ZeroPhoenix tools in an iterative loop → returns step count, tool call count, and synthesized report. |

### 7.2 Code & Graph (21 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| Ingest Directory | `cpg.ingest_dir` | Walks directory → parses C/C++/Swift/Python/JS symbols & call edges → saves CPG snapshot and outputs counts. |
| Load CPG Snapshot | `cpg.load` | Reads serialized CPGV2 TSV snapshot from disk → restores symbols, occurrences, and edges. |
| Save CPG Snapshot | `cpg.save` | Serializes active Code Property Graph to CPGV2 TSV file → confirms save path. |
| Snapshot Summary | `cpg.snapshot` | Inspects a CPG snapshot file → outputs node, edge, and occurrence counts. |
| Repo Map | `cpg.repo_map` | Ranks top symbols by connectivity up to Max Entries → outputs compact symbol-to-file architectural map. |
| Graph Hotspots | `cpg.hotspots` | Computes fan-in + fan-out degree for every symbol → lists highest-coupling hotspots. |
| Dead Code Report | `cpg.dead` | Finds symbols with zero incoming callers → lists unreachable symbols and file locations. |
| Dead Symbols List | `cpg.dead_symbols` | Queries raw unreferenced symbol IDs → returns newline-separated dead symbol names. |
| Dependency Cycles | `cpg.cycles` | Runs cycle/SCC detection on call edges → lists circular dependency chains. |
| Search Symbols | `cpg.search` | Substring-matches symbol names and file paths → lists matching symbols with kind, file, and idiom tags. |
| Query Callers | `cpg.query_callers` | Traverses incoming call edges → lists all direct callers of target symbol. |
| Impact Analysis | `cpg.impact` | Runs reverse BFS up to Depth hops → lists all transitive callers affected by changes to target symbol. |
| Reachability Path | `cpg.reachability` | Searches shortest call path from Source Symbol to Sink Symbol → outputs call chain or confirms none exists. |
| Find References | `cpg.find_refs` | Looks up definition and reference line numbers → lists `file:line` occurrences. |
| Find Idiom Tag | `cpg.find_idiom` | Filters CPG symbols tagged with an idiom (e.g., `crypto`, `raii`) → lists matching symbols. |
| Module Cut Report | `cpg.module_cut` | Partitions graph around seed symbols → outputs internal cohesion vs. external cut dependencies. |
| Context Packet | `cpg.context_packet` | Packs symbol signature, callers, and callees within Token Budget → outputs LLM-ready context packet. |
| Pattern Rule Scan | `cpg.pattern_scan` | Evaluates built-in static pattern rules over CPG nodes → lists rule hits with severity and location. |
| Export GraphViz DOT | `cpg.dot` | Serializes active CPG nodes and edges → outputs GraphViz `digraph` text. |
| Export CPG SARIF | `cpg.sarif` | Exports CPG pattern findings → outputs SARIF v2.1.0 JSON document. |
| Scaffold Module | `module.scaffold` | Generates `CMakeLists.txt`, header, and test skeleton in VirtualRoot → stages module files in overlay. |

### 7.3 Security & Crypto (9 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| Secret Scanner | `sec.secrets` | Scans text for API keys, tokens, PEM blocks, and high-entropy strings → lists detected secret types, offsets, and redacted previews. |
| Dangerous Sinks | `sec.sinks` | Scans C/C++ source for unsafe APIs (`strcpy`, `gets`, `sprintf`, `system`, `exec`) → reports CWE category and line number. |
| Shannon Entropy | `sec.entropy` | Computes Shannon entropy (bits/byte) over payload → outputs score to flag encrypted or random keys. |
| Security SARIF Export | `sec.sarif` | Runs secret + sink scan → outputs SARIF v2.1.0 JSON report tagged with File URI. |
| Binary Mitigations Check | `binary.mitigations` | Parses Mach-O / ELF / PE headers → reports binary format and hardening flags (PIE, NX, Stack Canary, RELRO/PAC). |
| SHA-256 Digest | `crypto.sha256` | Computes native C++23 SHA-256 hash → outputs 64-character lowercase hex digest. |
| HMAC-SHA256 | `crypto.hmac` | Computes native HMAC-SHA256 using Key and Message → outputs 64-character hex authentication tag. |
| Base64 Encode | `crypto.b64enc` | Encodes plaintext bytes → outputs standard Base64 string. |
| Base64 Decode | `crypto.b64dec` | Decodes Base64 string → outputs raw text/bytes or validation error. |

### 7.4 Binary & Ghidra (7 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| x86/x86-64 Disassembler | `disasm.x86` | Decodes hex machine code bytes starting at Base Address → outputs address, raw bytes, and assembly mnemonics. |
| Disasm Xrefs & Syscalls | `disasm.xrefs` | Disassembles hex bytes and extracts call/branch targets & syscalls → lists instruction stream plus xref/syscall sites. |
| Detect Ghidra Headless | `ghidra.detect` | Searches standard paths or Override Path for `analyzeHeadless` → reports installation status and path. |
| Inspect Mach-O / ELF / PE | `ghidra.inspect_bin` | Reads binary header magic, architecture, and section metadata → outputs container format, bitness, and arch. |
| Ghidra Export Script | `ghidra.export_script` | Generates Python Ghidra post-script → writes TSV exporter script to VirtualRoot overlay. |
| Run Ghidra Headless | `ghidra.analyze` | Invokes `analyzeHeadless` on Binary Path → produces Ghidra TSV export in target directory. |
| Ingest Ghidra Export | `ghidra.ingest_export` | Parses Ghidra TSV export → merges disassembled functions and call edges into active CPG snapshot. |

### 7.5 Eclipse CDT / Codan (3 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| CDT Preprocessor & Indexer | `cdt.index` | Runs C/C++ preprocessor macros, includes, and class/function indexer → outputs extracted symbols. |
| Codan Static Checks | `cdt.codan` | Runs Eclipse Codan-style rules (assignment-in-condition, `goto`, etc.) → lists diagnostics with line number and rule ID. |
| Codan SARIF Export | `cdt.sarif` | Runs Codan static checks → outputs SARIF v2.1.0 JSON report. |

### 7.6 Apple iOS & Activation (16 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| iOS: List Connected Devices | `imobile.exec` (`list`) | Executes `idevice_id -l` → lists UDIDs of connected iOS devices. |
| iOS: Check Activation State | `imobile.exec` (`activation_state`) | Executes `ideviceactivation state [-u UDID]` → reports `Activated` or `Unactivated`. |
| iOS: Activate Device | `imobile.exec` (`activate`) | Executes `ideviceactivation activate [-u UDID]` → contacts Apple activation server and activates device. |
| iOS: Deactivate Device | `imobile.exec` (`deactivate`) | Executes `ideviceactivation deactivate [-u UDID]` → clears activation record on device. |
| iOS: Pair Device (Trust) | `imobile.exec` (`pair`) | Executes `idevicepair [-u UDID] pair` → initiates Trust prompt and saves lockdown pairing record. |
| iOS: Validate Pairing | `imobile.exec` (`validate`) | Executes `idevicepair [-u UDID] validate` → verifies existing lockdown pairing record. |
| iOS: Live Device Info | `imobile.exec` (`info`) | Executes `ideviceinfo -x [-u UDID]` → dumps live device model, iOS version, serial, and lockdown plist. |
| iOS: Live Battery Diagnostics | `imobile.exec` (`battery`) | Executes `idevicediagnostics [-u UDID] ioregentry AppleSmartBattery` → reads cycle count and capacity. |
| iOS: List Installed Apps | `imobile.exec` (`apps`) | Executes `ideviceinstaller [-u UDID] -l -o list_user` → lists user-installed bundle IDs and versions. |
| iOS: Developer Mode Status | `imobile.exec` (`devmode`) | Executes `idevicedevmodectl [-u UDID] list` → reports Developer Mode state on iOS 16+. |
| Build libimobiledevice CLI String | `imobile.cmd` | Validates action & UDID → outputs sanitized `libimobiledevice` CLI invocation without executing it. |
| Parse ideviceinfo Plist | `imobile.info` | Parses XML plist from `ideviceinfo -x` → extracts `ProductType`, `ProductVersion`, and hardware summary. |
| Parse iOS Battery Diagnostics | `imobile.battery` | Parses `AppleSmartBattery` XML plist → computes battery health percentage and cycle summary. |
| Parse iOS Installed Apps | `imobile.apps` | Parses `ideviceinstaller` CSV/text output → counts and lists installed bundle identifiers. |
| iOS Genie Diagnostics & Power | `usb.ios_genie` | Dispatches iOS Genie diagnostic or power action → returns report or `PrivHelper` authorization status. |
| Parse 3uTools / Device Report | `usb.3u_parse` | Extracts key-value fields from 3uTools or iOS diagnostic text → outputs normalized model, OS, and battery metrics. |

### 7.7 OmniDiag & Rescue (21 Actions)
Powered by **OmniRescueCpp** (`omnirescue` v4.1.0) and Android `platform-tools` (`adb`, `fastboot`):

| Title | Backend / Command | Action → Outcome |
| :--- | :--- | :--- |
| OmniRescue: Host & HAL Status | `omnirescue status` | Probes host OS, arch, serial ports, and USB HAL targets → outputs platform readiness. |
| OmniRescue: List C++23 Plugins | `omnirescue plugins` | Enumerates compiled SoC/protocol plugins → lists Sahara, Firehose, MTK BROM, Odin PIT, and ISP plugins. |
| OmniRescue: Run Self-Tests | `omnirescue verify` | Runs unit/protocol checks across all rescue engines and wire codecs → outputs pass/fail report. |
| OmniRescue: Query ISP Board Catalog | `omnirescue isp-db` | Queries eMMC/UFS ISP pinout database → outputs SoC board ID, VCC/VCCQ specs, and pinout notes. |
| OmniRescue: ISP Short-Circuit Gate | `omnirescue isp-check` | Checks `<10 Ohm` electrical safety thresholds before ISP power-on → outputs PASS/ABORT decision. |
| OmniRescue: BMS I2C Revival Frames | `omnirescue bms-sequence` | Generates TI/Maxim battery fuel-gauge I2C wake frames → outputs hex frame sequence. |
| OmniRescue: AOA 2.0 HID Pin Scancodes | `omnirescue rescue-hid` | Generates USB AOA 2.0 HID key frames for blind-unlock recovery → outputs scancode sequence. |
| OmniRescue: Inspect Firehose Loader | `omnirescue inspect-firehose` | Parses ELF32/64 Qualcomm programmer → outputs arch, segments, and signature status. |
| OmniRescue: Parse Samsung Odin PIT | `omnirescue parse-pit` | Decodes Odin/Loke partition table → lists partition names, offsets, sizes, and flash filenames. |
| OmniRescue: Inspect OTA payload.bin | `omnirescue inspect-payload` | Parses CrAU OTA manifest → lists partition updates, operation counts, and SHA-256 hashes. |
| OmniRescue: Unsparse Android Image | `omnirescue unsparse` | Expands Android sparse chunks → writes raw `ext4`/`f2fs` image to output path. |
| OmniRescue: Patch AVB2 vbmeta.img | `omnirescue patch-vbmeta` | Sets AVB2 disable flags → writes patched `vbmeta.img` with dm-verity/verification disabled. |
| OmniRescue: Patch boot.img Cmdline | `omnirescue patch-boot` | Patches kernel cmdline for early-init ADB → writes patched `boot.img`. |
| OmniRescue: Synthesize AOSP BCB misc.img | `omnirescue make-bcb` | Creates 2,048-byte Bootloader Control Block `misc.img` → writes recovery/fastboot boot trigger image. |
| OmniRescue: Audit Bloat/Telemetry Pkgs | `omnirescue audit-debloat` | Scores Android package names → classifies packages as safe-to-remove, caution, or critical. |
| OmniRescue: DroidSafe PScout Perm Audit | `omnirescue audit-perms` | Maps Android permissions against DroidSafe PScout DB → outputs sensitive APIs and risk levels. |
| OmniRescue: Parse Binary AndroidManifest | `omnirescue inspect-axml` | Decodes binary AXML `AndroidManifest.xml` → extracts package, permissions, and exported risk vectors. |
| OmniRescue: DroidSafe DEX API Scan | `omnirescue inspect-dex` | Scans Dalvik `classes.dex` methods → flags DroidSafe sensitive APIs (crypto, exec, SMS, location). |
| OmniRescue: Kernel Panic / AVB Triage | `omnirescue panic-check` | Classifies `dmesg`/`last_kmsg` logs → identifies root-cause signature (AVB, dm-verity, PMIC, watchdog). |
| ADB: List Connected Android Devices | `adb devices -l` | Queries `platform-tools/adb` → lists connected Android serials, USB state, and model/device tags. |
| Fastboot: List Bootloader Devices | `fastboot devices` | Queries `platform-tools/fastboot` → lists Android devices currently in Fastboot/Bootloader mode. |

### 7.8 USB & Hardware Bus (4 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| Detect USB / Mobile Tools | `usb.detect_tools` | Scans `PATH` for `adb`, `fastboot`, `idevice_id`, `ideviceinfo`, and helpers → lists installed CLI tools and paths. |
| Scan USB Bus (macOS/Linux) | `usb.scan_bus` | Queries macOS `ioreg` USB tree (or Linux `sysfs`) → outputs attached device count, `VID:PID`, and product names. |
| USB Allowlist Policy Check | `usb.auth_check` | Scans USB bus and checks each `VID:PID` against allowed CSV → reports PASS or flags unauthorized devices. |
| Check Device Pairing | `usb.pair_check` | Runs `idevicepair validate` (`apple`) or `adb devices` (`android`) → reports pairing/authorization state. |

### 7.9 Forensics & MVT (19 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| Forensics Engine Status | `forensics.status` | Checks loaded IOC database → outputs active IOC rules, package signatures, and domain counts. |
| Ingest MVT Backup / Dir | `forensics.ingest_mvt` | Loads Mobile Verification Toolkit JSON/STIX2 artifacts → indexes indicators and reports record counts. |
| Embedded IOC Summary | `forensics.iocs` | Lists built-in stalkerware package and C2 domain IOC sets → outputs counts and categories. |
| Stalkerware Package Scan | `forensics.scan_packages` | Matches installed package list against stalkerware IOCs → flags spyware or reports clean. |
| C2 / Tracking Domain Scan | `forensics.scan_domains` | Matches domain/DNS list against embedded C2/tracking IOCs → reports malicious/tracking matches. |
| Log Timeline Triage | `forensics.timeline` | Extracts errors, auth failures, and USB/ADB events from syslog/logcat → outputs triaged timeline summary. |
| Inspect Android DEX File | `mobile.dex_inspect` | Parses Dalvik `.dex` header and checksum → outputs DEX version and string/type/method counts. |
| Android Test Kit Status | `atk.status` | Reports status of ingested ATK modules → outputs loaded ATK count and harness readiness. |
| Ingest Android Test Kit | `atk.ingest` | Scans ATK directory for manifests and test classes → indexes tests and prints module count. |
| Parse ATK Manifest / Test | `atk.parse` | Parses Android package/test snippet → outputs package name and test annotations. |
| Scaffold ATK Harness | `atk.scaffold` | Generates Android instrumentation test harness → writes scaffolded files into VirtualRoot overlay. |
| ATK Instrumentation Check | `atk.instrument` | Validates instrumentation runner target → outputs resolved `am instrument` command or error. |
| Mobile Test Suite Status | `suite.status` | Queries Mobile Test Suite runner → outputs suite count and automation readiness. |
| Ingest Mobile Test Suite | `suite.ingest` | Scans suite directory for test specs and configs → indexes suite files and test counts. |
| Scaffold Test Suite | `suite.scaffold` | Creates Mobile Test Suite skeleton for `android`/`ios` → writes template into VirtualRoot overlay. |
| Suite Automation Core | `suite.automation_core` | Dispatches automation core action (`status`/`plan`/`verify`) → outputs core state and summary. |
| Android Ecosystem Status | `eco.status` | Reports status of Android Ecosystem analyzer → outputs ingested project and manifest counts. |
| Ingest Ecosystem Tree | `eco.ingest` | Walks multi-repo Android ecosystem tree for Gradle/Manifests → indexes components. |
| Inspect Ecosystem Manifests | `eco.manifests` | Lists parsed `AndroidManifest.xml` permissions and exported components → outputs manifest inventory. |

### 7.10 VirtualRoot & PTY (5 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| Read Virtual / Host File | `vroot.read` | Reads relative path from VirtualRoot overlay (falling back to Host Root) → outputs file contents (redacted if sensitive). |
| Write Overlay File | `vroot.write` | Writes content to relative path inside isolated VirtualRoot overlay → stages file without altering host disk. |
| Pending Overlay Diff | `vroot.diff` | Compares VirtualRoot overlay files against Host Root → lists all staged/modified files pending commit. |
| Commit Overlay to Host | `vroot.commit` | Atomically copies staged overlay files into Host Root → persists changes (requires Unrestricted mode or `FsCommitHost` lease). |
| PTY Shell Exec | `pty.exec` | Spawns binary with command line inside `forkpty()` pseudo-terminal → captures stdout/stderr and exit code. |

### 7.11 Audit & Telemetry (2 Actions)
| Title | Tool Name | Action → Outcome |
| :--- | :--- | :--- |
| PropertyBroker Audit JSON | `audit.json` | Serializes `PropertyBroker` authorization decisions → outputs JSON array of allowed/denied policy checks. |
| RED Telemetry Snapshot | `metrics.snapshot` | Reads `ObservabilityMetrics` → outputs `reqs`, `errors`, `denials`, and `max_us` latency counters. |

---

## 8. Local LLM AI Assist Configuration

ZeroPhoenix's `LlmHttpClient` speaks the OpenAI `/v1/chat/completions` protocol over raw POSIX TCP sockets (`127.0.0.1` by default) and exposes ZeroPhoenix's analysis, security, disassembly, Ghidra, USB, iOS, forensics, and VirtualRoot functions as tool-calling schemas to the model.

### Supported Local Inference Backends

| Backend | Default Port | Typical Model | Setup |
| :--- | :--- | :--- | :--- |
| **Ollama** *(default)* | `11434` | `qwen2.5-coder:7b` | `brew install ollama && ollama serve && ollama pull qwen2.5-coder:7b` |
| **llama.cpp (`llama-server`)** | `8080` | `local-model` | `./llama-server -m model.gguf --port 8080` |
| **MLX / LM Studio** | `1234` | `local-model` | Start local OpenAI-compatible server on port `1234` |

In `ZeroPhoenix.app`, click **Ollama** or **llama.cpp** in the AI strip (or **MLX** inside `Settings ⌘,`) and click **Test** to verify `GET /v1/models` returns `Online (HTTP 200)`. Clicking **Ask AI** packages up to 2,500 characters of the current output console into an `auto` analysis prompt.

---

## 9. Security Model: PropertyBroker, VirtualRootFS & Unrestricted Host Mode

ZeroPhoenix enforces an internal capability-based authorization layer (`deep::core::PropertyBroker`) paired with a copy-on-write overlay (`deep::vroot::VirtualRootFS`):

- **Default (`Policy Broker` Mode)**:
  - File writes (`vroot.write`, `module.scaffold`, `ghidra.export_script`, `atk.scaffold`) stay isolated inside the `VirtualRootFS` overlay until explicitly committed via `vroot.commit` with an active `FsCommitHost` lease.
  - Privileged operations and network egress require matching `PropertyClaim` scopes.
  - Every authorization decision is recorded in `audit.json` and counted in `metrics.snapshot`.
- **Unrestricted Host Mode (`--unrestricted` or `ZPX_UNRESTRICTED=1`)**:
  - Toggleable directly from the GUI switch (`Policy Broker` ↔ `Unrestricted`) or CLI (`--unrestricted`).
  - Routes `TerminalPTY::run_argv` / `run_command` directly against `host_root_` instead of `overlay_root_`.
  - Disables the `FsCommitHost` lease requirement for `vroot.commit`.
  - Grants wildcard `PrivHelper "*"` and `NetEgress "*"` claims within `PropertyBroker`.
  - *Note*: `Unrestricted` governs ZeroPhoenix's own internal `PropertyBroker` and `VirtualRootFS` policy; it does not alter macOS SIP, TCC, or OS-level kernel entitlements.

---

## 10. iTerm2 & Terminal Integration

`ZeroPhoenix.app` detects whether `/Applications/iTerm.app` (or bundle ID `com.googlecode.iterm2`) is installed:

- **Run Current Action in iTerm2 (`⇧⌘I`)**: Constructs a shell-quoted command with `cd <workspace>`, `PATH` prepended with `platform-tools` and `/opt/homebrew/bin`, and all active flags (`--unrestricted`, `--state`, `--cmd`), then dispatches it to a new iTerm2 tab via `osascript`.
- **Open ZeroPhoenix REPL in iTerm2**: Available from the **iTerm2 & AI** menu bar item to open an interactive `zerophoenix --state ...` REPL session.
- **Automatic Fallback**: When iTerm2 is not installed, `ZeroPhoenix.app` automatically falls back to macOS `Terminal.app`.

---

## 11. Self-Tests & Verification

Run the built-in verification suites after compiling or modifying either engine:

```bash
# ZeroPhoenix C++23 core self-tests (audit, hardening, LLM client, Ghidra bridge)
./zerophoenix --test

# OmniRescueCpp self-tests (9 core rescue engines + 12 plugins)
omnirescue verify

# Smoke-test core CLI bridges
./zerophoenix --cmd crypto.sha256 "abc"
./zerophoenix --cmd disasm.x86 "554889e54883ec10c3"
./zerophoenix --cmd usb.detect_tools
./zerophoenix --cmd imobile.cmd activate
```

---

## 12. Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ZPX_LLM_HOST` | `127.0.0.1` | Hostname or IP of the local OpenAI-compatible LLM server. |
| `ZPX_LLM_PORT` | `8080` *(GUI: `11434`)* | TCP port of the local LLM server. |
| `ZPX_LLM_MODEL` | `local-model` *(GUI: `qwen2.5-coder:7b`)* | Model identifier passed in `/v1/chat/completions` requests. |
| `ZPX_LLM_PATH` | `/v1/chat/completions` | HTTP endpoint path for chat completions. |
| `ZPX_UNRESTRICTED` | `0` | Set to `1` to enable internal Unrestricted Host Mode without passing `--unrestricted`. |
| `GHIDRA_HOME` | *(auto-detected)* | Path to Ghidra installation directory containing `support/analyzeHeadless`. |

---

## 13. Troubleshooting

- **`error: 'ideviceactivation' not found in PATH`**: `ideviceactivation` is not packaged in Homebrew core. Build `libimobiledevice/libideviceactivation` from source with `./autogen.sh --prefix=/opt/homebrew && make && make install` (requires `autoconf`, `automake`, `libtool`, and `pkg-config`).
- **iOS device not listed by `idevice_id -l` / `ideviceactivation`**: Unlock the iOS device, reconnect the USB cable, tap **Trust This Computer**, and run **iOS: Pair Device (Trust)** (`imobile.exec pair`) or `idevicepair pair`.
- **AI Assist reports `Offline (127.0.0.1:11434)`**: Start Ollama (`ollama serve`) and ensure `qwen2.5-coder:7b` is pulled, or switch the preset to `llama.cpp` (`:8080`) / `MLX` (`:1234`).
- **macOS `ZeroPhoenix.app` prompts for folder/device permissions**: Grant access in **System Settings → Privacy & Security** when prompted on first run against Desktop, Downloads, or USB devices.
- **`vroot.commit` denied in Policy Broker mode**: Either issue a `FsCommitHost` lease or toggle **Unrestricted** mode on in the toolbar before committing overlay edits to the host directory.

import AppKit
import Darwin
import Foundation
import IOKit
import IOKit.usb
import SQLite3
import SwiftUI

enum ZpxWorkspacePlane: String, CaseIterable, Identifiable, Sendable {
    case all = "All"
    case mobile = "Mobile"
    case software = "Software"
    var id: String { rawValue }
    var icon: String {
        switch self {
        case .all: return "square.grid.2x2.fill"
        case .mobile: return "iphone.gen3"
        case .software: return "terminal.fill"
        }
    }
}

enum ZpxCategory: String, CaseIterable, Identifiable {
    case ai = "AI Assist"
    case cpg = "Code & Graph"
    case security = "Security & Crypto"
    case disasm = "Binary & Ghidra"
    case cdt = "Eclipse CDT / Codan"
    case ios = "Apple iOS & Activation"
    case iosDeep = "iOS Deep Service & Lockdown"
    case factory = "Factory & Recovery"
    case androidDeep = "Android Deep ADB & System"
    case omni = "OmniDiag & Rescue"
    case usb = "USB & Hardware Bus"
    case forensics = "Forensics & MVT"
    case macos = "macOS System & Hardware"
    case network = "Network & RF Diagnostics"
    case devBin = "Dev, Git & Binary Toolkit"
    case permissions = "Permissions & Entitlements"
    case cryptoPKI = "Crypto, Keys & Certificates"
    case perf = "Performance & Profiling"
    case localAI = "Local AI, Ollama & Models"
    case storage = "Storage, Archives & Disk"
    case dfuBootrom = "DFU, IOKit & Serial"
    case xcodeSwift = "Xcode, Swift & Mach-O"
    case launchdServices = "Launchd, Daemons & XPC"
    case gpuMetal = "Apple Silicon GPU & Metal"
    case mediaAudio = "Audio, Video & Imaging"
    case gitGithub = "Git & GitHub Workflows"
    case brewPackages = "Homebrew & Toolchains"
    case pythonNode = "Python, Node & Runtimes"
    case sysPrefs = "macOS Defaults & Prefs"
    case kernelSysctl = "Kernel, Sysctl & IOReg"
    case vroot = "VirtualRoot & PTY"
    case system = "Audit & Telemetry"

    var id: String { rawValue }

    var plane: ZpxWorkspacePlane {
        switch self {
        case .ios, .iosDeep, .factory, .androidDeep, .omni, .usb, .forensics, .dfuBootrom:
            return .mobile
        default:
            return .software
        }
    }

    func matches(_ filter: ZpxWorkspacePlane) -> Bool {
        filter == .all || plane == filter
    }

    var icon: String {
        switch self {
        case .ai: return "sparkles"
        case .cpg: return "point.3.connected.trianglepath.dotted"
        case .security: return "shield.lefthalf.filled"
        case .disasm: return "cpu"
        case .cdt: return "curlybraces.square"
        case .ios: return "iphone.gen3"
        case .iosDeep: return "lock.iphone"
        case .factory: return "gearshape.2.fill"
        case .androidDeep: return "cpu.fill"
        case .omni: return "wrench.and.screwdriver.fill"
        case .usb: return "cable.connector"
        case .forensics: return "magnifyingglass.circle"
        case .macos: return "desktopcomputer"
        case .network: return "network"
        case .devBin: return "hammer.fill"
        case .permissions: return "hand.raised.fill"
        case .cryptoPKI: return "key.fill"
        case .perf: return "speedometer"
        case .localAI: return "brain.head.profile"
        case .storage: return "externaldrive.fill"
        case .dfuBootrom: return "bolt.horizontal.circle.fill"
        case .xcodeSwift: return "swift"
        case .launchdServices: return "server.rack"
        case .gpuMetal: return "memorychip.fill"
        case .mediaAudio: return "waveform.circle.fill"
        case .gitGithub: return "arrow.triangle.branch"
        case .brewPackages: return "shippingbox.fill"
        case .pythonNode: return "chevron.left.forwardslash.chevron.right"
        case .sysPrefs: return "slider.horizontal.3"
        case .kernelSysctl: return "cpu.fill"
        case .vroot: return "terminal"
        case .system: return "gauge.with.dots.needle.33percent"
        }
    }

    var summary: String {
        switch self {
        case .ai: return "Autonomous multi-step analysis & output triage via local OpenAI-compatible LLM"
        case .cpg: return "Code Property Graph ingestion, callers, impact, reachability & module cuts"
        case .security: return "Secret scanning, dangerous C sinks, entropy, binary mitigations & crypto"
        case .disasm: return "x86/x86-64 disassembly, syscalls, Mach-O/ELF/PE & Ghidra headless"
        case .cdt: return "C/C++ preprocessing, symbol indexing & Codan static analysis"
        case .ios: return "Live iOS activation, pairing, device info, battery, apps & plist parsers"
        case .iosDeep: return "iOS lockdown domains (battery, disk, carrier, MDM, FairPlay), IPA install/remove & GPS"
        case .factory: return "iOS & Android factory diagnostics, recovery/EDL/bootloader reboots, backups, slots & wipes"
        case .androidDeep: return "Deep ADB telemetry, kernel/ABI/RAM/thermal dumps, APK install, pull/push & wireless ADB"
        case .omni: return "OmniRescueCpp v4.1.0 hardware/firmware rescue, ISP, Firehose, PIT & ADB/Fastboot"
        case .usb: return "macOS/Linux USB bus enumeration, allowlist policy & tool detection"
        case .forensics: return "MVT ingestion, stalkerware/domain IOCs, DEX inspection & Android kits"
        case .macos: return "macOS hardware, USB/PCI/APFS, power, SIP/Gatekeeper, Mach-O & unrestricted shell"
        case .network: return "Interfaces, routes, open ports, DNS, ARP, Wi-Fi, ping, traceroute & TLS certs"
        case .devBin: return "Mach-O/ELF inspection (file, lipo, xxd, objdump, otool, plutil, sqlite3) & Git workflows"
        case .permissions: return "macOS TCC privacy panes, quarantine/codesign, POSIX/ACLs, iOS trust & Android pm/appops"
        case .cryptoPKI: return "OpenSSL X.509/CSR/AES-256, SSH Ed25519/RSA keygen, CSPRNG tokens & macOS Keychain identities"
        case .perf: return "CPU/VM/swap/memory pressure, iostat, lsof, process sampling, vmmap, heap & benchmarks"
        case .localAI: return "Ollama daemon control, model catalog/pull/stop, modelfile inspect & /v1/models probes"
        case .storage: return "APFS snapshots, df/du, Spotlight, tar/ditto archives, DMG/hdiutil, mdls & dir diffs"
        case .dfuBootrom: return "DFU/Recovery detection, IOKit IOUSB plane, USB power budgets, serial /dev/cu.* & usbmuxd"
        case .xcodeSwift: return "Xcode CLT, Swift, Clang, Mach-O otool/nm/lipo, codesign entitlements & ZeroPhoenix builds"
        case .launchdServices: return "launchctl jobs, LaunchAgents/Daemons, Login Items, XPC apps, top CPU/RAM & limits"
        case .gpuMetal: return "Apple Silicon AGX GPU cores, Metal/ANE, displays, thermal pressure & Ollama/local LLMs"
        case .mediaAudio: return "CoreAudio devices, cameras, volume control, screencapture, sips, Spotlight & clipboard"
        case .gitGithub: return "Git status, commit graphs, branches, remotes, large blobs, fsck & GitHub CLI (gh)"
        case .brewPackages: return "Homebrew formulae, casks, leaves, outdated checks, services, taps & cache audits"
        case .pythonNode: return "Python3/pip, Node/npm, Rust/Cargo, Go, Docker containers & SQLite3 runtimes"
        case .sysPrefs: return "macOS defaults domains, Finder/Dock tweaks, appearance, /Library/Preferences & DNS flush"
        case .kernelSysctl: return "Darwin XNU sysctl trees, ARMv8/v9 ISA flags, VM/swap & IORegistry hardware planes"
        case .vroot: return "Copy-on-write virtual overlay filesystem & brokered PTY shell execution"
        case .system: return "PropertyBroker authorization audit trail & RED latency telemetry"
        }
    }
}

enum ZpxBackend: Hashable {
    case zerophoenix
    case omnirescue
    case adb
    case fastboot
    case shell
}

enum ZpxArg1PickerMode {
    case none
    case directory
    case file
}

struct ZpxToolSpec: Identifiable, Hashable {
    let id: String
    let category: ZpxCategory
    let backend: ZpxBackend
    let title: String
    let toolName: String
    let actionFlow: String
    let expectedOutcome: String
    let prereqs: String?
    let arg1Label: String
    let arg1Placeholder: String
    let arg2Label: String?
    let arg2Placeholder: String?
    let defaultArg1: String
    let defaultArg2: String
    let pickerMode: ZpxArg1PickerMode
}

let kZpxTools: [ZpxToolSpec] = [
    // =========================================================================
    // 1. AI Assist
    // =========================================================================
    ZpxToolSpec(
        id: "auto", category: .ai, backend: .zerophoenix, title: "Autonomous Local LLM Goal",
        toolName: "auto",
        actionFlow: "Sends goal + repo map to LLM → LLM calls ZeroPhoenix tools in a loop",
        expectedOutcome: "Returns step count, tool call count, and synthesized final report",
        prereqs: "Requires local LLM server (Ollama :11434, llama.cpp :8080, or MLX :1234)",
        arg1Label: "Goal / Prompt", arg1Placeholder: "Audit this repo for security hotspots",
        arg2Label: nil, arg2Placeholder: nil,
        defaultArg1: "Summarize the ingested codebase hotspots and security findings.", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 2. Code & Graph (21 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "cpg.ingest_dir", category: .cpg, backend: .zerophoenix, title: "Ingest Directory",
        toolName: "cpg.ingest_dir",
        actionFlow: "Walks directory → parses C/C++/Swift/Python/JS symbols & call edges",
        expectedOutcome: "Saves CPG snapshot to state file; outputs file, symbol, and edge counts",
        prereqs: nil,
        arg1Label: "Directory Path", arg1Placeholder: "/path/to/repo",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: ".", defaultArg2: "", pickerMode: .directory),
    ZpxToolSpec(
        id: "cpg.load", category: .cpg, backend: .zerophoenix, title: "Load CPG Snapshot",
        toolName: "cpg.load",
        actionFlow: "Reads serialized CPGV2 TSV snapshot from disk into active graph",
        expectedOutcome: "Restores symbols, occurrences, and edges; reports loaded node count",
        prereqs: "Requires an existing snapshot file from cpg.save or cpg.ingest_dir",
        arg1Label: "Snapshot TSV Path", arg1Placeholder: "cpg.snap",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "cpg.snap", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "cpg.save", category: .cpg, backend: .zerophoenix, title: "Save CPG Snapshot",
        toolName: "cpg.save",
        actionFlow: "Serializes active Code Property Graph to CPGV2 TSV file",
        expectedOutcome: "Writes snapshot to disk and confirms save path",
        prereqs: nil,
        arg1Label: "Snapshot TSV Path", arg1Placeholder: "cpg.snap",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "cpg.snap", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.snapshot", category: .cpg, backend: .zerophoenix, title: "Snapshot Summary",
        toolName: "cpg.snapshot",
        actionFlow: "Inspects a CPG snapshot file and summarizes its graph structure",
        expectedOutcome: "Outputs node count, edge count, and occurrence count",
        prereqs: nil,
        arg1Label: "Snapshot TSV Path", arg1Placeholder: "cpg.snap",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "cpg.snap", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "cpg.repo_map", category: .cpg, backend: .zerophoenix, title: "Repo Map",
        toolName: "cpg.repo_map",
        actionFlow: "Ranks top symbols in active CPG by connectivity up to Max Entries",
        expectedOutcome: "Outputs compact symbol-to-file architectural map",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Max Entries", arg1Placeholder: "25",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "25", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.hotspots", category: .cpg, backend: .zerophoenix, title: "Graph Hotspots",
        toolName: "cpg.hotspots",
        actionFlow: "Computes fan-in + fan-out degree for every symbol in CPG",
        expectedOutcome: "Lists highest-coupling hotspot symbols with degree scores",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Limit", arg1Placeholder: "10",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "10", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.dead", category: .cpg, backend: .zerophoenix, title: "Dead Code Report",
        toolName: "cpg.dead",
        actionFlow: "Finds symbols with zero incoming callers across the CPG",
        expectedOutcome: "Lists unreachable/unreferenced symbols and file locations",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.dead_symbols", category: .cpg, backend: .zerophoenix, title: "Dead Symbols List",
        toolName: "cpg.dead_symbols",
        actionFlow: "Queries raw unreferenced symbol IDs in the CPG",
        expectedOutcome: "Returns newline-separated list of dead symbol names",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.cycles", category: .cpg, backend: .zerophoenix, title: "Dependency Cycles",
        toolName: "cpg.cycles",
        actionFlow: "Runs strongly-connected-component / cycle detection on call edges",
        expectedOutcome: "Lists circular dependency chains between symbols/modules",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.search", category: .cpg, backend: .zerophoenix, title: "Search Symbols",
        toolName: "cpg.search",
        actionFlow: "Substring-matches symbol names and file paths in active CPG",
        expectedOutcome: "Lists matching symbols with kind, file, and idiom tags",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Query", arg1Placeholder: "main",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "main", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.query_callers", category: .cpg, backend: .zerophoenix, title: "Query Callers",
        toolName: "cpg.query_callers",
        actionFlow: "Traverses incoming call edges targeting the given symbol",
        expectedOutcome: "Lists all direct callers of the symbol",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Symbol Name", arg1Placeholder: "authorize",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "main", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.impact", category: .cpg, backend: .zerophoenix, title: "Impact Analysis",
        toolName: "cpg.impact",
        actionFlow: "Runs reverse BFS up to Depth hops from target symbol",
        expectedOutcome: "Lists all transitive callers affected if target symbol changes",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Symbol Name", arg1Placeholder: "authorize",
        arg2Label: "Depth", arg2Placeholder: "3", defaultArg1: "main", defaultArg2: "3", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.reachability", category: .cpg, backend: .zerophoenix, title: "Reachability Path",
        toolName: "cpg.reachability",
        actionFlow: "Searches shortest call path from Source Symbol to Sink Symbol",
        expectedOutcome: "Outputs call chain if reachable, or confirms no path exists",
        prereqs: "Run Ingest Directory first",
        arg1Label: "From Symbol", arg1Placeholder: "main",
        arg2Label: "To Symbol", arg2Placeholder: "execve", defaultArg1: "main", defaultArg2: "execve", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.find_refs", category: .cpg, backend: .zerophoenix, title: "Find References",
        toolName: "cpg.find_refs",
        actionFlow: "Looks up recorded definition and reference line numbers",
        expectedOutcome: "Lists file:line occurrences for the symbol",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Symbol Name", arg1Placeholder: "VirtualRootFS",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "main", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.find_idiom", category: .cpg, backend: .zerophoenix, title: "Find Idiom Tag",
        toolName: "cpg.find_idiom",
        actionFlow: "Filters CPG symbols tagged with a specific idiom (e.g. crypto, raii)",
        expectedOutcome: "Lists all symbols matching the idiom tag",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Idiom Tag", arg1Placeholder: "crypto",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "crypto", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.module_cut", category: .cpg, backend: .zerophoenix, title: "Module Cut Report",
        toolName: "cpg.module_cut",
        actionFlow: "Partitions graph around seed symbols and computes boundary edges",
        expectedOutcome: "Outputs internal cohesion vs. external cut dependencies",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Seed Symbols (CSV)", arg1Placeholder: "sym1,sym2",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "main", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.context_packet", category: .cpg, backend: .zerophoenix, title: "Context Packet",
        toolName: "cpg.context_packet",
        actionFlow: "Packs symbol signature, callers, and callees within Token Budget",
        expectedOutcome: "Outputs LLM-ready context packet for the symbol",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Symbol Name", arg1Placeholder: "main",
        arg2Label: "Token Budget", arg2Placeholder: "1024", defaultArg1: "main", defaultArg2: "1024", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.pattern_scan", category: .cpg, backend: .zerophoenix, title: "Pattern Rule Scan",
        toolName: "cpg.pattern_scan",
        actionFlow: "Evaluates built-in static pattern rules over CPG nodes",
        expectedOutcome: "Lists rule hits with severity and symbol location",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Rule Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.dot", category: .cpg, backend: .zerophoenix, title: "Export GraphViz DOT",
        toolName: "cpg.dot",
        actionFlow: "Serializes active CPG nodes and edges into GraphViz DOT syntax",
        expectedOutcome: "Outputs digraph text ready for dot/SVG rendering",
        prereqs: "Run Ingest Directory first",
        arg1Label: "Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cpg.sarif", category: .cpg, backend: .zerophoenix, title: "Export CPG SARIF",
        toolName: "cpg.sarif",
        actionFlow: "Exports CPG pattern findings in SARIF v2.1.0 JSON format",
        expectedOutcome: "Outputs SARIF JSON document for IDE/CI ingestion",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "module.scaffold", category: .cpg, backend: .zerophoenix, title: "Scaffold Module",
        toolName: "module.scaffold",
        actionFlow: "Generates CMakeLists.txt, header, and test skeleton in VirtualRoot",
        expectedOutcome: "Writes scaffolded module files to overlay; inspect via vroot.diff",
        prereqs: nil,
        arg1Label: "Module Name", arg1Placeholder: "auth_core",
        arg2Label: "Seed Symbols (CSV)", arg2Placeholder: "login,verify", defaultArg1: "new_module", defaultArg2: "main", pickerMode: .none),

    // =========================================================================
    // 3. Security & Crypto (9 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "sec.secrets", category: .security, backend: .zerophoenix, title: "Secret Scanner",
        toolName: "sec.secrets",
        actionFlow: "Scans input text for API keys, tokens, PEM blocks, and high-entropy secrets",
        expectedOutcome: "Lists detected secret types, line offsets, and redacted previews",
        prereqs: nil,
        arg1Label: "Source / Text", arg1Placeholder: "Paste code or config...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "const char* api = \"sk-live-1234567890abcdef\";", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "sec.sinks", category: .security, backend: .zerophoenix, title: "Dangerous Sinks",
        toolName: "sec.sinks",
        actionFlow: "Scans C/C++ source for unsafe APIs (strcpy, gets, sprintf, system, exec)",
        expectedOutcome: "Reports vulnerable sink calls with CWE category and line number",
        prereqs: nil,
        arg1Label: "C/C++ Source", arg1Placeholder: "strcpy(buf, in); system(cmd);",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "strcpy(buf, in);\nsystem(cmd);", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "sec.entropy", category: .security, backend: .zerophoenix, title: "Shannon Entropy",
        toolName: "sec.entropy",
        actionFlow: "Computes Shannon entropy (bits/byte) over the input payload",
        expectedOutcome: "Outputs exact entropy score to flag encrypted/random keys",
        prereqs: nil,
        arg1Label: "Payload", arg1Placeholder: "String to measure",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "9f86d081884c7d659a2feaa0c55ad015", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "sec.sarif", category: .security, backend: .zerophoenix, title: "Security SARIF Export",
        toolName: "sec.sarif",
        actionFlow: "Runs secret + dangerous sink scan and formats results as SARIF v2.1.0",
        expectedOutcome: "Outputs SARIF JSON report tagged with File URI",
        prereqs: nil,
        arg1Label: "Source / Text", arg1Placeholder: "strcpy(buf, in);",
        arg2Label: "File URI", arg2Placeholder: "source.cpp", defaultArg1: "strcpy(buf, in);", defaultArg2: "source.cpp", pickerMode: .none),
    ZpxToolSpec(
        id: "binary.mitigations", category: .security, backend: .zerophoenix, title: "Binary Mitigations Check",
        toolName: "binary.mitigations",
        actionFlow: "Parses Mach-O / ELF / PE headers for PIE, NX, Stack Canary, RELRO/PAC",
        expectedOutcome: "Reports binary format and security hardening flags",
        prereqs: "Provide path to an existing Mach-O, ELF, or PE binary",
        arg1Label: "Binary File Path", arg1Placeholder: "/path/to/binary",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "zerophoenix", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "crypto.sha256", category: .security, backend: .zerophoenix, title: "SHA-256 Digest",
        toolName: "crypto.sha256",
        actionFlow: "Computes native C++23 SHA-256 hash of Input Data",
        expectedOutcome: "Outputs 64-character lowercase hex digest",
        prereqs: nil,
        arg1Label: "Input Data", arg1Placeholder: "abc",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "abc", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "crypto.hmac", category: .security, backend: .zerophoenix, title: "HMAC-SHA256",
        toolName: "crypto.hmac",
        actionFlow: "Computes native HMAC-SHA256 using Key and Message",
        expectedOutcome: "Outputs 64-character hex authentication tag",
        prereqs: nil,
        arg1Label: "Key", arg1Placeholder: "secret-key",
        arg2Label: "Message", arg2Placeholder: "payload", defaultArg1: "secret-key", defaultArg2: "hello", pickerMode: .none),
    ZpxToolSpec(
        id: "crypto.b64enc", category: .security, backend: .zerophoenix, title: "Base64 Encode",
        toolName: "crypto.b64enc",
        actionFlow: "Encodes plaintext bytes to standard Base64",
        expectedOutcome: "Outputs Base64-encoded string",
        prereqs: nil,
        arg1Label: "Plaintext", arg1Placeholder: "hello world",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ZeroPhoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "crypto.b64dec", category: .security, backend: .zerophoenix, title: "Base64 Decode",
        toolName: "crypto.b64dec",
        actionFlow: "Decodes Base64 string back to raw text/bytes",
        expectedOutcome: "Outputs decoded payload or validation error on invalid Base64",
        prereqs: nil,
        arg1Label: "Base64 String", arg1Placeholder: "WmVyb1Bob2VuaXg=",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "WmVyb1Bob2VuaXg=", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 4. Binary & Ghidra (7 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "disasm.x86", category: .disasm, backend: .zerophoenix, title: "x86/x86-64 Disassembler",
        toolName: "disasm.x86",
        actionFlow: "Decodes hex machine code bytes starting at Base Address",
        expectedOutcome: "Outputs address, raw bytes, and x86-64 assembly mnemonics",
        prereqs: nil,
        arg1Label: "Hex Bytes", arg1Placeholder: "554889e54883ec10c3",
        arg2Label: "Base Address", arg2Placeholder: "0x1000", defaultArg1: "554889e54883ec10c3", defaultArg2: "0x1000", pickerMode: .none),
    ZpxToolSpec(
        id: "disasm.xrefs", category: .disasm, backend: .zerophoenix, title: "Disasm Xrefs & Syscalls",
        toolName: "disasm.xrefs",
        actionFlow: "Disassembles hex bytes and extracts call/branch targets & syscalls",
        expectedOutcome: "Lists instruction stream plus detected xrefs and syscall sites",
        prereqs: nil,
        arg1Label: "Hex Bytes", arg1Placeholder: "554889e5e8100000000f05c3",
        arg2Label: "Base Address", arg2Placeholder: "0x1000", defaultArg1: "554889e5e8100000000f05c3", defaultArg2: "0x1000", pickerMode: .none),
    ZpxToolSpec(
        id: "ghidra.detect", category: .disasm, backend: .zerophoenix, title: "Detect Ghidra Headless",
        toolName: "ghidra.detect",
        actionFlow: "Searches standard paths or Override Path for analyzeHeadless",
        expectedOutcome: "Reports whether Ghidra is installed and its executable path",
        prereqs: nil,
        arg1Label: "Override Path", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "ghidra.inspect_bin", category: .disasm, backend: .zerophoenix, title: "Inspect Mach-O / ELF / PE",
        toolName: "ghidra.inspect_bin",
        actionFlow: "Reads binary header magic, architecture, and entry/section metadata",
        expectedOutcome: "Outputs container format (Mach-O/ELF/PE), bitness, and arch",
        prereqs: nil,
        arg1Label: "Virtual File Path", arg1Placeholder: "zerophoenix",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "zerophoenix", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "ghidra.export_script", category: .disasm, backend: .zerophoenix, title: "Ghidra Export Script",
        toolName: "ghidra.export_script",
        actionFlow: "Generates Python Ghidra post-script to dump functions/xrefs to TSV",
        expectedOutcome: "Writes export script to VirtualRoot overlay",
        prereqs: nil,
        arg1Label: "Output Script Path", arg1Placeholder: "export_cpg.py",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "export_cpg.py", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ghidra.analyze", category: .disasm, backend: .zerophoenix, title: "Run Ghidra Headless",
        toolName: "ghidra.analyze",
        actionFlow: "Invokes analyzeHeadless on Binary Path and exports function TSV",
        expectedOutcome: "Produces Ghidra TSV export in target directory",
        prereqs: "Requires Ghidra installed (verify with Detect Ghidra Headless)",
        arg1Label: "Binary Path", arg1Placeholder: "/path/to/bin",
        arg2Label: "Project / Export Dir", arg2Placeholder: "/tmp/ghidra_out", defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "ghidra.ingest_export", category: .disasm, backend: .zerophoenix, title: "Ingest Ghidra Export",
        toolName: "ghidra.ingest_export",
        actionFlow: "Parses Ghidra TSV export into Code Property Graph symbols & call edges",
        expectedOutcome: "Merges disassembled functions into active CPG snapshot",
        prereqs: "Requires TSV file generated by Ghidra export script",
        arg1Label: "Ghidra TSV Path", arg1Placeholder: "ghidra_export.tsv",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),

    // =========================================================================
    // 5. Eclipse CDT / Codan (3 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "cdt.index", category: .cdt, backend: .zerophoenix, title: "CDT Preprocessor & Indexer",
        toolName: "cdt.index",
        actionFlow: "Runs C/C++ preprocessor macros, includes, and class/function indexer",
        expectedOutcome: "Outputs extracted macros, includes, namespaces, and classes",
        prereqs: nil,
        arg1Label: "C/C++ Source", arg1Placeholder: "#include <vector>\nclass App {};",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "#include <vector>\n#define ZPX 1\nnamespace core {\nclass Engine {};\n}", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "cdt.codan", category: .cdt, backend: .zerophoenix, title: "Codan Static Checks",
        toolName: "cdt.codan",
        actionFlow: "Runs Eclipse Codan-style rules (assignment-in-condition, goto, etc.)",
        expectedOutcome: "Lists static diagnostics with line number and rule ID",
        prereqs: nil,
        arg1Label: "C/C++ Source", arg1Placeholder: "if (x = 1); goto err;",
        arg2Label: "Filename", arg2Placeholder: "source.cpp", defaultArg1: "if (x = 1) {}\ngoto fail;", defaultArg2: "test.cpp", pickerMode: .none),
    ZpxToolSpec(
        id: "cdt.sarif", category: .cdt, backend: .zerophoenix, title: "Codan SARIF Export",
        toolName: "cdt.sarif",
        actionFlow: "Runs Codan static checks and formats findings as SARIF v2.1.0 JSON",
        expectedOutcome: "Outputs SARIF JSON report for CI/editor integration",
        prereqs: nil,
        arg1Label: "C/C++ Source", arg1Placeholder: "if (x = 1) {}",
        arg2Label: "Filename", arg2Placeholder: "source.cpp", defaultArg1: "if (x = 1) {}", defaultArg2: "test.cpp", pickerMode: .none),

    // =========================================================================
    // 6. Apple iOS & Activation (16 dedicated, self-explanatory items)
    // =========================================================================
    ZpxToolSpec(
        id: "ios.list", category: .ios, backend: .zerophoenix, title: "iOS: List Connected Devices",
        toolName: "imobile.exec",
        actionFlow: "Executes idevice_id -l over USB/usbmuxd",
        expectedOutcome: "Lists UDIDs of all connected iOS devices",
        prereqs: "Requires libimobiledevice (brew install libimobiledevice)",
        arg1Label: "Action", arg1Placeholder: "list",
        arg2Label: "UDID (leave blank)", arg2Placeholder: "", defaultArg1: "list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.activation_state", category: .ios, backend: .zerophoenix, title: "iOS: Check Activation State",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceactivation state [-u UDID]",
        expectedOutcome: "Reports whether connected iOS device is Activated or Unactivated",
        prereqs: "Requires ideviceactivation (brew install ideviceactivation)",
        arg1Label: "Action", arg1Placeholder: "activation_state",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "activation_state", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.activate", category: .ios, backend: .zerophoenix, title: "iOS: Activate Device",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceactivation activate [-u UDID]",
        expectedOutcome: "Contacts Apple activation server and activates connected iOS device",
        prereqs: "Requires ideviceactivation + USB-connected iOS device",
        arg1Label: "Action", arg1Placeholder: "activate",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "activate", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.deactivate", category: .ios, backend: .zerophoenix, title: "iOS: Deactivate Device",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceactivation deactivate [-u UDID]",
        expectedOutcome: "Clears activation record on connected iOS device",
        prereqs: "Requires ideviceactivation + USB-connected iOS device",
        arg1Label: "Action", arg1Placeholder: "deactivate",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "deactivate", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.pair", category: .ios, backend: .zerophoenix, title: "iOS: Pair Device (Trust)",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicepair [-u UDID] pair",
        expectedOutcome: "Initiates Trust This Computer prompt & saves lockdown pairing record",
        prereqs: "Requires libimobiledevice + unlocked iOS device",
        arg1Label: "Action", arg1Placeholder: "pair",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "pair", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.validate", category: .ios, backend: .zerophoenix, title: "iOS: Validate Pairing",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicepair [-u UDID] validate",
        expectedOutcome: "Verifies existing lockdown pairing record is still trusted",
        prereqs: "Requires libimobiledevice",
        arg1Label: "Action", arg1Placeholder: "validate",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "validate", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.info_live", category: .ios, backend: .zerophoenix, title: "iOS: Live Device Info",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceinfo -x [-u UDID]",
        expectedOutcome: "Dumps live device model, iOS version, serial, and lockdown plist",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "info",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "info", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.battery_live", category: .ios, backend: .zerophoenix, title: "iOS: Live Battery Diagnostics",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicediagnostics [-u UDID] ioregentry AppleSmartBattery",
        expectedOutcome: "Reads live battery cycle count, design capacity, and charge health",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "battery",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "battery", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.apps_live", category: .ios, backend: .zerophoenix, title: "iOS: List Installed Apps",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceinstaller [-u UDID] -l -o list_user",
        expectedOutcome: "Lists all user-installed iOS app bundle IDs and versions",
        prereqs: "Requires ideviceinstaller (brew install ideviceinstaller)",
        arg1Label: "Action", arg1Placeholder: "apps",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "apps", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "ios.devmode", category: .ios, backend: .zerophoenix, title: "iOS: Developer Mode Status",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicedevmodectl [-u UDID] list",
        expectedOutcome: "Reports whether Developer Mode is enabled on iOS 16+ device",
        prereqs: "Requires libimobiledevice",
        arg1Label: "Action", arg1Placeholder: "devmode",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "devmode", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "imobile.cmd", category: .ios, backend: .zerophoenix, title: "Build libimobiledevice CLI String",
        toolName: "imobile.cmd",
        actionFlow: "Validates action & UDID → builds sanitized libimobiledevice command string",
        expectedOutcome: "Outputs exact CLI invocation without executing it",
        prereqs: nil,
        arg1Label: "Action (activate|activation_state|deactivate|list|info|pair|validate|battery|apps|devmode)", arg1Placeholder: "activate",
        arg2Label: "UDID (optional)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "activate", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "imobile.info", category: .ios, backend: .zerophoenix, title: "Parse ideviceinfo Plist",
        toolName: "imobile.info",
        actionFlow: "Parses XML plist from ideviceinfo -x",
        expectedOutcome: "Extracts ProductType, ProductVersion, and hardware summary",
        prereqs: nil,
        arg1Label: "XML Plist / Text", arg1Placeholder: "<plist>...</plist>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "<plist><dict><key>ProductType</key><string>iPhone16,2</string><key>ProductVersion</key><string>18.1</string></dict></plist>", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "imobile.battery", category: .ios, backend: .zerophoenix, title: "Parse iOS Battery Diagnostics",
        toolName: "imobile.battery",
        actionFlow: "Parses AppleSmartBattery XML plist for cycle count and capacity",
        expectedOutcome: "Computes battery health percentage and cycle summary",
        prereqs: nil,
        arg1Label: "Battery XML Plist", arg1Placeholder: "<plist>...</plist>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "<plist><dict><key>CycleCount</key><integer>142</integer><key>DesignCapacity</key><integer>4422</integer><key>NominalChargeCapacity</key><integer>4200</integer></dict></plist>", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "imobile.apps", category: .ios, backend: .zerophoenix, title: "Parse iOS Installed Apps",
        toolName: "imobile.apps",
        actionFlow: "Parses ideviceinstaller CSV/text output",
        expectedOutcome: "Counts and lists installed bundle identifiers",
        prereqs: nil,
        arg1Label: "ideviceinstaller Output", arg1Placeholder: "CFBundleIdentifier, ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "CFBundleIdentifier, CFBundleVersion\norg.mozilla.ios.Firefox, 132.0\ncom.signal.Signal, 7.1", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "usb.ios_genie", category: .ios, backend: .zerophoenix, title: "iOS Genie Diagnostics & Power",
        toolName: "usb.ios_genie",
        actionFlow: "Dispatches iOS Genie diagnostic or power action",
        expectedOutcome: "Returns diagnostic report or PrivHelper authorization status",
        prereqs: "Power actions require Unrestricted / PrivHelper claim",
        arg1Label: "Action (info|battery|pair|power)", arg1Placeholder: "info",
        arg2Label: "UDID / Target", arg2Placeholder: "(optional)", defaultArg1: "info", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "usb.3u_parse", category: .ios, backend: .zerophoenix, title: "Parse 3uTools / Device Report",
        toolName: "usb.3u_parse",
        actionFlow: "Extracts key-value fields from 3uTools or iOS diagnostic text",
        expectedOutcome: "Outputs normalized device model, OS version, and battery metrics",
        prereqs: nil,
        arg1Label: "Report Text", arg1Placeholder: "UniqueDeviceID: ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ProductType: iPhone16,2\nProductVersion: 18.1\nCycleCount: 142", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7. OmniDiag & Rescue Suite (OmniRescueCpp + ADB/Fastboot)
    // =========================================================================
    ZpxToolSpec(
        id: "omni.status", category: .omni, backend: .omnirescue, title: "OmniRescue: Host & HAL Status",
        toolName: "status",
        actionFlow: "Runs omnirescue status → probes host OS, arch, serial ports & HAL targets",
        expectedOutcome: "Lists detected serial ports, USB HALs, and platform readiness",
        prereqs: nil,
        arg1Label: "Extra Options", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.plugins", category: .omni, backend: .omnirescue, title: "OmniRescue: List C++23 Plugins",
        toolName: "plugins",
        actionFlow: "Runs omnirescue plugins → enumerates all compiled SoC/protocol plugins",
        expectedOutcome: "Lists Sahara, Firehose, MTK BROM, Odin PIT, and ISP plugins",
        prereqs: nil,
        arg1Label: "Extra Options", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.verify", category: .omni, backend: .omnirescue, title: "OmniRescue: Run Self-Tests",
        toolName: "verify",
        actionFlow: "Runs omnirescue verify across all rescue engines and wire protocol codecs",
        expectedOutcome: "Verifies all OmniRescueCpp engines pass unit/protocol checks",
        prereqs: nil,
        arg1Label: "Extra Options", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.isp_db", category: .omni, backend: .omnirescue, title: "OmniRescue: Query ISP Board Catalog",
        toolName: "isp-db",
        actionFlow: "Runs omnirescue isp-db [board_id] → looks up eMMC/UFS ISP pinouts",
        expectedOutcome: "Outputs SoC board ID, VCC/VCCQ voltage specs, and pinout notes",
        prereqs: nil,
        arg1Label: "Board ID (blank = list all)", arg1Placeholder: "sdm845",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.isp_check", category: .omni, backend: .omnirescue, title: "OmniRescue: ISP Short-Circuit Gate",
        toolName: "isp-check",
        actionFlow: "Runs omnirescue isp-check <board> <vcc> <vccq> → checks <10 Ohm safety gate",
        expectedOutcome: "Validates electrical safety thresholds before ISP power-on",
        prereqs: nil,
        arg1Label: "Board ID", arg1Placeholder: "sdm845",
        arg2Label: "VCC VCCQ (space-separated)", arg2Placeholder: "3.3 1.8", defaultArg1: "sdm845", defaultArg2: "3.3 1.8", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.bms_sequence", category: .omni, backend: .omnirescue, title: "OmniRescue: BMS I2C Revival Frames",
        toolName: "bms-sequence",
        actionFlow: "Runs omnirescue bms-sequence [ti|maxim] → generates I2C wake frames",
        expectedOutcome: "Outputs Texas Instruments / Maxim battery fuel-gauge I2C frames",
        prereqs: nil,
        arg1Label: "Controller (ti | maxim)", arg1Placeholder: "ti",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ti", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.rescue_hid", category: .omni, backend: .omnirescue, title: "OmniRescue: AOA 2.0 HID Pin Scancodes",
        toolName: "rescue-hid",
        actionFlow: "Runs omnirescue rescue-hid <pin> → generates USB AOA 2.0 HID key frames",
        expectedOutcome: "Outputs HID scancode sequence for blind-unlock recovery",
        prereqs: nil,
        arg1Label: "PIN / Passcode", arg1Placeholder: "1234",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "1234", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.inspect_firehose", category: .omni, backend: .omnirescue, title: "OmniRescue: Inspect Firehose Loader",
        toolName: "inspect-firehose",
        actionFlow: "Runs omnirescue inspect-firehose <loader.elf> → parses ELF32/64 & auth",
        expectedOutcome: "Outputs Qualcomm programmer arch, segments, and signature status",
        prereqs: "Select a Firehose .elf/.mbn loader file",
        arg1Label: "Loader ELF Path", arg1Placeholder: "/path/to/prog_firehose.elf",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.parse_pit", category: .omni, backend: .omnirescue, title: "OmniRescue: Parse Samsung Odin PIT",
        toolName: "parse-pit",
        actionFlow: "Runs omnirescue parse-pit <in.pit> → decodes Odin/Loke partition table",
        expectedOutcome: "Lists partition names, block offsets, sizes, and flash filenames",
        prereqs: "Select a Samsung .pit file",
        arg1Label: "PIT File Path", arg1Placeholder: "/path/to/device.pit",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.inspect_payload", category: .omni, backend: .omnirescue, title: "OmniRescue: Inspect OTA payload.bin",
        toolName: "inspect-payload",
        actionFlow: "Runs omnirescue inspect-payload <payload.bin> → parses CrAU OTA manifest",
        expectedOutcome: "Lists OTA partition updates, operation counts, and SHA-256 hashes",
        prereqs: "Select an Android OTA payload.bin",
        arg1Label: "payload.bin Path", arg1Placeholder: "/path/to/payload.bin",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.unsparse", category: .omni, backend: .omnirescue, title: "OmniRescue: Unsparse Android Image",
        toolName: "unsparse",
        actionFlow: "Runs omnirescue unsparse <in.img> <out.img> → expands sparse chunks",
        expectedOutcome: "Writes raw ext4/f2fs image to output path",
        prereqs: "Select a sparse Android .img file",
        arg1Label: "Input Sparse Image", arg1Placeholder: "/path/to/system.img",
        arg2Label: "Output Raw Image", arg2Placeholder: "/tmp/system_raw.img", defaultArg1: "", defaultArg2: "/tmp/unsparsed.img", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.patch_vbmeta", category: .omni, backend: .omnirescue, title: "OmniRescue: Patch AVB2 vbmeta.img",
        toolName: "patch-vbmeta",
        actionFlow: "Runs omnirescue patch-vbmeta <in.img> <out.img> → sets AVB disable flags",
        expectedOutcome: "Writes patched vbmeta image with dm-verity/verification disabled",
        prereqs: "Select a vbmeta.img file",
        arg1Label: "Input vbmeta.img", arg1Placeholder: "/path/to/vbmeta.img",
        arg2Label: "Output vbmeta.img", arg2Placeholder: "/tmp/vbmeta_patched.img", defaultArg1: "", defaultArg2: "/tmp/vbmeta_patched.img", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.patch_boot", category: .omni, backend: .omnirescue, title: "OmniRescue: Patch boot.img Cmdline",
        toolName: "patch-boot",
        actionFlow: "Runs omnirescue patch-boot <in.img> <out.img> → patches cmdline for ADB",
        expectedOutcome: "Writes patched boot.img with early-init ADB kernel flags",
        prereqs: "Select a boot.img file",
        arg1Label: "Input boot.img", arg1Placeholder: "/path/to/boot.img",
        arg2Label: "Output boot.img", arg2Placeholder: "/tmp/boot_patched.img", defaultArg1: "", defaultArg2: "/tmp/boot_patched.img", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.make_bcb", category: .omni, backend: .omnirescue, title: "OmniRescue: Synthesize AOSP BCB misc.img",
        toolName: "make-bcb",
        actionFlow: "Runs omnirescue make-bcb <out.img> [cmd] → creates 2,048-byte BCB image",
        expectedOutcome: "Writes Bootloader Control Block misc.img for recovery/fastboot boot",
        prereqs: nil,
        arg1Label: "Output misc.img Path", arg1Placeholder: "/tmp/misc_bcb.img",
        arg2Label: "BCB Command (optional)", arg2Placeholder: "boot-recovery", defaultArg1: "/tmp/misc_bcb.img", defaultArg2: "boot-recovery", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.audit_debloat", category: .omni, backend: .omnirescue, title: "OmniRescue: Audit Bloat/Telemetry Pkgs",
        toolName: "audit-debloat",
        actionFlow: "Runs omnirescue audit-debloat <pkg...> → scores telemetry & bloatware",
        expectedOutcome: "Classifies packages as safe-to-remove, caution, or critical",
        prereqs: nil,
        arg1Label: "Package Names (space-separated)", arg1Placeholder: "com.facebook.katana com.android.phone",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "com.facebook.katana com.miui.analytics com.android.phone", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.audit_perms", category: .omni, backend: .omnirescue, title: "OmniRescue: DroidSafe PScout Perm Audit",
        toolName: "audit-perms",
        actionFlow: "Runs omnirescue audit-perms <perm...> → checks against DroidSafe PScout DB",
        expectedOutcome: "Maps Android permissions to sensitive APIs and risk levels",
        prereqs: nil,
        arg1Label: "Permissions (space-separated)", arg1Placeholder: "android.permission.READ_SMS",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "android.permission.READ_SMS android.permission.ACCESS_FINE_LOCATION", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.inspect_axml", category: .omni, backend: .omnirescue, title: "OmniRescue: Parse Binary AndroidManifest",
        toolName: "inspect-axml",
        actionFlow: "Runs omnirescue inspect-axml <AndroidManifest.xml> → decodes binary AXML",
        expectedOutcome: "Extracts package, permissions, and exported risk vectors",
        prereqs: "Select a compiled binary AndroidManifest.xml from an APK",
        arg1Label: "AndroidManifest.xml Path", arg1Placeholder: "/path/to/AndroidManifest.xml",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.inspect_dex", category: .omni, backend: .omnirescue, title: "OmniRescue: DroidSafe DEX API Scan",
        toolName: "inspect-dex",
        actionFlow: "Runs omnirescue inspect-dex <classes.dex> → scans Dalvik methods",
        expectedOutcome: "Flags DroidSafe sensitive APIs (crypto, exec, SMS, location)",
        prereqs: "Select a classes.dex file",
        arg1Label: "classes.dex Path", arg1Placeholder: "/path/to/classes.dex",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.panic_check", category: .omni, backend: .omnirescue, title: "OmniRescue: Kernel Panic / AVB Triage",
        toolName: "panic-check",
        actionFlow: "Runs omnirescue panic-check <logfile> → classifies panic/AVB/PMIC errors",
        expectedOutcome: "Identifies root cause signature (AVB, dm-verity, PMIC, watchdog)",
        prereqs: "Select a kernel log / dmesg / last_kmsg file",
        arg1Label: "Log File Path", arg1Placeholder: "/path/to/dmesg.log",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "omni.adb_devices", category: .omni, backend: .adb, title: "ADB: List Connected Android Devices",
        toolName: "adb",
        actionFlow: "Executes platform-tools/adb devices -l",
        expectedOutcome: "Lists connected Android serials, USB state, and model/device tags",
        prereqs: "Uses /Users/grey/Downloads/platform-tools/adb",
        arg1Label: "ADB Arguments", arg1Placeholder: "devices -l",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "devices -l", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "omni.fastboot_devices", category: .omni, backend: .fastboot, title: "Fastboot: List Bootloader Devices",
        toolName: "fastboot",
        actionFlow: "Executes platform-tools/fastboot devices",
        expectedOutcome: "Lists Android devices currently in Fastboot/Bootloader mode",
        prereqs: "Uses platform-tools/fastboot",
        arg1Label: "Fastboot Arguments", arg1Placeholder: "devices",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "devices", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7b. Factory & Recovery (26 iOS + Android + Bootloader + OmniRescue tools)
    // =========================================================================
    ZpxToolSpec(
        id: "factory.ios_diag_all", category: .factory, backend: .zerophoenix, title: "iOS Factory: Full Hardware Diagnostics",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicediagnostics [-u UDID] diagnostics All",
        expectedOutcome: "Dumps factory GasGauge, WiFi, HDMI, Bluetooth, NAND & sensor health plist",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "diagnostics_all",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "diagnostics_all", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_gestalt", category: .factory, backend: .zerophoenix, title: "iOS Factory: MobileGestalt Hardware Keys",
        toolName: "imobile.exec",
        actionFlow: "Queries UniqueChipID, HardwarePlatform, SerialNumber, RegionInfo & Battery",
        expectedOutcome: "Returns Apple MobileGestalt silicon/factory identity keys",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "mobilegestalt",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "mobilegestalt", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_recovery", category: .factory, backend: .zerophoenix, title: "iOS Factory: Enter Recovery Mode",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceenterrecovery <UDID>",
        expectedOutcome: "Reboots target iOS device into Recovery Mode for IPSW restore/service",
        prereqs: "Requires explicit UDID (get from iOS: List Connected Devices)",
        arg1Label: "Action", arg1Placeholder: "enter_recovery",
        arg2Label: "UDID (required)", arg2Placeholder: "00008130-001234567890001E", defaultArg1: "enter_recovery", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_restart", category: .factory, backend: .zerophoenix, title: "iOS Factory: Restart Device",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicediagnostics [-u UDID] restart",
        expectedOutcome: "Cleanly reboots connected iOS device",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "restart",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "restart", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_shutdown", category: .factory, backend: .zerophoenix, title: "iOS Factory: Shutdown Device",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicediagnostics [-u UDID] shutdown",
        expectedOutcome: "Powers off connected iOS device cleanly",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "shutdown",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "shutdown", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_sleep", category: .factory, backend: .zerophoenix, title: "iOS Factory: Sleep Device",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicediagnostics [-u UDID] sleep",
        expectedOutcome: "Puts connected iOS device into low-power sleep state",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "sleep",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "sleep", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_backup", category: .factory, backend: .zerophoenix, title: "iOS Factory: Full Backup (Pre-Reset)",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicebackup2 backup --full <dir>",
        expectedOutcome: "Creates a full local backup before factory erase/restore",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "backup",
        arg2Label: "Backup Output Dir", arg2Placeholder: "/tmp/ios_backup", defaultArg1: "backup", defaultArg2: "/tmp/ios_backup", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_crash", category: .factory, backend: .zerophoenix, title: "iOS Factory: Extract Crash & Panic Logs",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicecrashreport -e <dir>",
        expectedOutcome: "Pulls panic-full and crash reports from iOS device for hardware triage",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "crashreport",
        arg2Label: "Output Dir", arg2Placeholder: "/tmp/ios_crashes", defaultArg1: "crashreport", defaultArg2: "/tmp/ios_crashes", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_provision", category: .factory, backend: .zerophoenix, title: "iOS Factory: List Provisioning Profiles",
        toolName: "imobile.exec",
        actionFlow: "Executes ideviceprovision [-u UDID] list",
        expectedOutcome: "Lists installed enterprise/developer provisioning profiles",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "provision_list",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "provision_list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_unpair", category: .factory, backend: .zerophoenix, title: "iOS Factory: Unpair / Clear Trust",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicepair [-u UDID] unpair",
        expectedOutcome: "Removes lockdown pairing record between this Mac and the iOS device",
        prereqs: "Requires libimobiledevice",
        arg1Label: "Action", arg1Placeholder: "unpair",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "unpair", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_sync_date", category: .factory, backend: .zerophoenix, title: "iOS Factory: Sync Device RTC Clock",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicedate [-u UDID] -s",
        expectedOutcome: "Synchronizes iOS hardware clock to Mac system time (fixes TLS/activation drift)",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "sync_date",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "sync_date", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_screenshot", category: .factory, backend: .zerophoenix, title: "iOS Factory: Capture Live Screenshot",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicescreenshot <out.png>",
        expectedOutcome: "Saves live iOS display framebuffer to PNG file",
        prereqs: "Requires libimobiledevice + Developer Disk Image mounted",
        arg1Label: "Action", arg1Placeholder: "screenshot",
        arg2Label: "Output PNG Path", arg2Placeholder: "/tmp/ios_screenshot.png", defaultArg1: "screenshot", defaultArg2: "/tmp/ios_screenshot.png", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_getprop", category: .factory, backend: .adb, title: "Android Factory: Dump Build & Hardware Props",
        toolName: "adb",
        actionFlow: "Executes adb shell getprop",
        expectedOutcome: "Dumps all ro.product.*, ro.boot.*, baseband, AVB & factory build properties",
        prereqs: "Requires USB debugging enabled on Android device",
        arg1Label: "ADB Arguments", arg1Placeholder: "shell getprop",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell getprop", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_battery", category: .factory, backend: .adb, title: "Android Factory: Battery & Charging Telemetry",
        toolName: "adb",
        actionFlow: "Executes adb shell dumpsys battery",
        expectedOutcome: "Outputs live voltage, temperature, charge counter, health & AC/USB status",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "shell dumpsys battery",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell dumpsys battery", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_packages", category: .factory, backend: .adb, title: "Android Factory: List 3rd-Party Packages",
        toolName: "adb",
        actionFlow: "Executes adb shell cmd package list packages -3",
        expectedOutcome: "Lists all user-installed packages for debloat or stalkerware audit",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "shell cmd package list packages -3",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell cmd package list packages -3", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_reboot_recovery", category: .factory, backend: .adb, title: "Android Factory: Reboot to Recovery Mode",
        toolName: "adb",
        actionFlow: "Executes adb reboot recovery",
        expectedOutcome: "Reboots Android device into Recovery Mode (factory wipe / OTA sideload)",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "reboot recovery",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "reboot recovery", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_reboot_bootloader", category: .factory, backend: .adb, title: "Android Factory: Reboot to Bootloader / Fastboot",
        toolName: "adb",
        actionFlow: "Executes adb reboot bootloader",
        expectedOutcome: "Reboots Android device directly into Fastboot bootloader mode",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "reboot bootloader",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "reboot bootloader", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_reboot_edl", category: .factory, backend: .adb, title: "Android Factory: Reboot to Qualcomm EDL (9008)",
        toolName: "adb",
        actionFlow: "Executes adb reboot edl",
        expectedOutcome: "Reboots supported Qualcomm devices into Emergency Download (QDLoader 9008) mode",
        prereqs: "Requires Qualcomm SoC + USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "reboot edl",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "reboot edl", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_sideload", category: .factory, backend: .adb, title: "Android Factory: Sideload OTA / Factory Zip",
        toolName: "adb",
        actionFlow: "Executes adb sideload <ota.zip>",
        expectedOutcome: "Streams signed OTA or factory update package to device in ADB sideload mode",
        prereqs: "Boot device into Recovery → Apply update from ADB",
        arg1Label: "ADB Arguments (sideload /path/to/ota.zip)", arg1Placeholder: "sideload /path/to/ota.zip",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "sideload ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.fb_getvar_all", category: .factory, backend: .fastboot, title: "Fastboot Factory: Dump All Variables (getvar all)",
        toolName: "fastboot",
        actionFlow: "Executes fastboot getvar all",
        expectedOutcome: "Dumps bootloader version, lock state, active slot, serial, partitions & ARB index",
        prereqs: "Device must be in Fastboot/Bootloader mode",
        arg1Label: "Fastboot Arguments", arg1Placeholder: "getvar all",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "getvar all", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.fb_oem_info", category: .factory, backend: .fastboot, title: "Fastboot Factory: OEM Device & Lock Info",
        toolName: "fastboot",
        actionFlow: "Executes fastboot oem device-info",
        expectedOutcome: "Reports bootloader unlocked, critical-unlocked, charger screen & tamper flags",
        prereqs: "Device must be in Fastboot/Bootloader mode",
        arg1Label: "Fastboot Arguments", arg1Placeholder: "oem device-info",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "oem device-info", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.fb_set_slot", category: .factory, backend: .fastboot, title: "Fastboot Factory: Switch Active A/B Slot",
        toolName: "fastboot",
        actionFlow: "Executes fastboot set_active <a|b>",
        expectedOutcome: "Switches active A/B seamless update slot to recover from bad OTA bootloop",
        prereqs: "Device must be in Fastboot mode (unlocked bootloader)",
        arg1Label: "Fastboot Arguments (set_active a | b)", arg1Placeholder: "set_active a",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "set_active a", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.fb_wipe", category: .factory, backend: .fastboot, title: "Fastboot Factory: Wipe Userdata & Cache (-w)",
        toolName: "fastboot",
        actionFlow: "Executes fastboot -w",
        expectedOutcome: "Performs factory erase of userdata and cache partitions in Fastboot",
        prereqs: "DESTRUCTIVE: erases all user data on connected Fastboot device",
        arg1Label: "Fastboot Arguments", arg1Placeholder: "-w",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "-w", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.fb_reboot", category: .factory, backend: .fastboot, title: "Fastboot Factory: Reboot System / Fastbootd",
        toolName: "fastboot",
        actionFlow: "Executes fastboot reboot [fastboot|recovery|bootloader]",
        expectedOutcome: "Reboots device out of Fastboot into Android OS, userspace fastbootd, or Recovery",
        prereqs: "Device must be in Fastboot mode",
        arg1Label: "Fastboot Arguments (reboot | reboot fastboot | reboot recovery)", arg1Placeholder: "reboot",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "reboot", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.omni_setup_host", category: .factory, backend: .omnirescue, title: "OmniRescue: Host USB / IOKit / udev Setup",
        toolName: "setup-host",
        actionFlow: "Runs omnirescue setup-host",
        expectedOutcome: "Prints macOS IOKit, Linux udev, and WinUSB host driver setup instructions",
        prereqs: nil,
        arg1Label: "Extra Options", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.omni_verify_loader", category: .factory, backend: .omnirescue, title: "OmniRescue: Verify Loader SHA-256/512",
        toolName: "verify-loader",
        actionFlow: "Runs omnirescue verify-loader <file> [expected_sha256]",
        expectedOutcome: "Computes SHA-256/512 digest of Firehose/factory loader and quarantines on mismatch",
        prereqs: "Select a firmware or Firehose loader binary",
        arg1Label: "Loader File Path", arg1Placeholder: "/path/to/loader.elf",
        arg2Label: "Expected SHA-256 (optional)", arg2Placeholder: "", defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "factory.ios_syslog", category: .factory, backend: .shell, title: "iOS Factory: Live Syslog Capture (5s)",
        toolName: "idevicesyslog",
        actionFlow: "Captures 5 seconds of live iOS syslog stream over USB",
        expectedOutcome: "Outputs real-time iOS kernel, SpringBoard, and daemon logs",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "idevicesyslog",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "idevicesyslog & pid=$!; sleep 5; kill $pid 2>/dev/null || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_name", category: .factory, backend: .zerophoenix, title: "iOS Factory: Get Device Name",
        toolName: "imobile.exec",
        actionFlow: "Executes idevicename [-u UDID]",
        expectedOutcome: "Prints configured iOS device name",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Action", arg1Placeholder: "device_name",
        arg2Label: "UDID (optional)", arg2Placeholder: "", defaultArg1: "device_name", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_mounted_imgs", category: .factory, backend: .shell, title: "iOS Factory: List Mounted Disk Images",
        toolName: "ideviceimagemounter",
        actionFlow: "Executes ideviceimagemounter list",
        expectedOutcome: "Lists mounted Developer/Factory disk image signatures on iOS device",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceimagemounter list",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceimagemounter list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.ios_btlogger", category: .factory, backend: .shell, title: "iOS Factory: Bluetooth Packet Capture (5s)",
        toolName: "idevicebtlogger",
        actionFlow: "Captures 5 seconds of iOS Bluetooth HCI traffic via idevicebtlogger",
        expectedOutcome: "Outputs Bluetooth HCI log summary for RF/pairing triage",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "idevicebtlogger",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "idevicebtlogger & pid=$!; sleep 5; kill $pid 2>/dev/null || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_bugreport", category: .factory, backend: .adb, title: "Android Factory: Full Bugreport Zip",
        toolName: "adb",
        actionFlow: "Executes adb bugreport /tmp/android_bugreport.zip",
        expectedOutcome: "Generates complete Android factory diagnostic bugreport archive",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "bugreport /tmp/android_bugreport.zip",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "bugreport /tmp/android_bugreport.zip", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_logcat", category: .factory, backend: .adb, title: "Android Factory: Dump Logcat (Last 200 Lines)",
        toolName: "adb",
        actionFlow: "Executes adb logcat -d -t 200",
        expectedOutcome: "Dumps the most recent 200 Android system/crash logcat entries",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "logcat -d -t 200",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "logcat -d -t 200", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_screencap", category: .factory, backend: .shell, title: "Android Factory: Capture Screen PNG",
        toolName: "adb screencap",
        actionFlow: "Executes adb exec-out screencap -p > /tmp/android_screen.png",
        expectedOutcome: "Saves live Android display screenshot to /tmp/android_screen.png",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb exec-out screencap -p > /tmp/android_screen.png",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb exec-out screencap -p > /tmp/android_screen.png && ls -lh /tmp/android_screen.png", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_df", category: .factory, backend: .adb, title: "Android Factory: Partition & Storage Usage",
        toolName: "adb",
        actionFlow: "Executes adb shell df -h",
        expectedOutcome: "Lists mounted Android partitions, sizes, and free capacity",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "shell df -h",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell df -h", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.adb_selinux", category: .factory, backend: .shell, title: "Android Factory: SELinux & Verified Boot State",
        toolName: "adb selinux/avb",
        actionFlow: "Queries getenforce, ro.boot.verifiedbootstate, and ro.boot.flash.locked",
        expectedOutcome: "Reports SELinux mode, AVB verified boot color, and bootloader lock state",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell getenforce",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "echo -n 'SELinux: '; adb shell getenforce; echo -n 'VerifiedBoot: '; adb shell getprop ro.boot.verifiedbootstate; echo -n 'FlashLocked: '; adb shell getprop ro.boot.flash.locked", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "factory.fb_flash", category: .factory, backend: .fastboot, title: "Fastboot Factory: Flash Partition Image",
        toolName: "fastboot",
        actionFlow: "Executes fastboot flash <partition> <image.img>",
        expectedOutcome: "Flashes raw/sparse partition image (boot, vbmeta, recovery, system) in Fastboot",
        prereqs: "Device must be in Fastboot mode with unlocked bootloader",
        arg1Label: "Fastboot Arguments (flash <partition> <path>)", arg1Placeholder: "flash boot /path/to/boot.img",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "flash boot ", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7c. macOS System & Hardware (18 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "macos.hw_profile", category: .macos, backend: .shell, title: "macOS: System & Apple Silicon Profile",
        toolName: "system_profiler",
        actionFlow: "Runs system_profiler SPHardwareDataType SPSoftwareDataType",
        expectedOutcome: "Outputs Mac model, chip, core count, RAM, serial, and macOS build",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "system_profiler SPHardwareDataType SPSoftwareDataType",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "system_profiler SPHardwareDataType SPSoftwareDataType", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.usb_tree", category: .macos, backend: .shell, title: "macOS: Full USB Device Tree",
        toolName: "system_profiler SPUSBDataType",
        actionFlow: "Runs system_profiler SPUSBDataType",
        expectedOutcome: "Lists every USB controller, hub, VID:PID, current draw, and speed",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "system_profiler SPUSBDataType",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "system_profiler SPUSBDataType", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.tb_pci", category: .macos, backend: .shell, title: "macOS: Thunderbolt & PCI Bus",
        toolName: "system_profiler SPThunderboltDataType",
        actionFlow: "Runs system_profiler SPThunderboltDataType SPPCIDataType",
        expectedOutcome: "Outputs Thunderbolt/USB4 buses and attached PCIe devices",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "system_profiler SPThunderboltDataType SPPCIDataType",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "system_profiler SPThunderboltDataType SPPCIDataType", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.disks", category: .macos, backend: .shell, title: "macOS: Storage, NVMe & APFS Volumes",
        toolName: "diskutil",
        actionFlow: "Runs diskutil list && diskutil apfs list",
        expectedOutcome: "Lists physical disks, partitions, and APFS container/volume hierarchy",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "diskutil list",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "diskutil list && diskutil apfs list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.power", category: .macos, backend: .shell, title: "macOS: Battery & Power Health",
        toolName: "pmset / SPPowerDataType",
        actionFlow: "Runs pmset -g batt && system_profiler SPPowerDataType",
        expectedOutcome: "Reports battery cycle count, max capacity, condition, and AC adapter wattage",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "pmset -g batt",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "pmset -g batt && system_profiler SPPowerDataType", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.thermal", category: .macos, backend: .shell, title: "macOS: Thermal & CPU Telemetry",
        toolName: "pmset -g therm",
        actionFlow: "Reads pmset -g therm and sysctl CPU/memory hardware counters",
        expectedOutcome: "Outputs CPU speed limit, thermal warnings, and core/RAM specs",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "pmset -g therm",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "pmset -g therm; sysctl -n machdep.cpu.brand_string hw.ncpu hw.memsize", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.ps", category: .macos, backend: .shell, title: "macOS: Top Running Processes (CPU)",
        toolName: "ps aux -r",
        actionFlow: "Lists top 35 processes sorted by CPU usage",
        expectedOutcome: "Shows PID, user, %CPU, %MEM, and command path",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ps aux -r | head -n 35",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ps aux -r | head -n 35", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.launchctl", category: .macos, backend: .shell, title: "macOS: LaunchDaemons & LaunchAgents",
        toolName: "launchctl list",
        actionFlow: "Runs launchctl list | head -n 80",
        expectedOutcome: "Lists active user/system launchd jobs with PID and exit status",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "launchctl list",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "launchctl list | head -n 80", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.sysext", category: .macos, backend: .shell, title: "macOS: System Extensions Status",
        toolName: "systemextensionsctl",
        actionFlow: "Runs systemextensionsctl list",
        expectedOutcome: "Lists installed DriverKit, Network, and EndpointSecurity system extensions",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "systemextensionsctl list",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "systemextensionsctl list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.security_state", category: .macos, backend: .shell, title: "macOS: SIP, Gatekeeper & FileVault Status",
        toolName: "csrutil / spctl / fdesetup",
        actionFlow: "Queries csrutil status, spctl --status, and fdesetup status",
        expectedOutcome: "Displays current macOS security posture (read-only)",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "csrutil status",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "csrutil status; spctl --status 2>&1 || true; fdesetup status 2>&1 || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.codesign", category: .macos, backend: .shell, title: "macOS: Inspect App Signature & Entitlements",
        toolName: "codesign -dvv",
        actionFlow: "Runs codesign -dvv --entitlements :- <app_or_bin>",
        expectedOutcome: "Displays TeamID, CDHash, hardened runtime flags, and XML entitlements",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "codesign -dvv --entitlements :- /Users/grey/Desktop/ZeroPhoenix.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "codesign -dvv --entitlements :- /Users/grey/Desktop/ZeroPhoenix.app 2>&1", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.otool", category: .macos, backend: .shell, title: "macOS: Mach-O Linked Dylibs (otool -L)",
        toolName: "otool -L",
        actionFlow: "Runs otool -L on a Mach-O binary",
        expectedOutcome: "Lists all shared libraries, frameworks, and compatibility versions",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "otool -L /opt/homebrew/bin/ideviceactivation",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "otool -L /opt/homebrew/bin/ideviceactivation", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.strings", category: .macos, backend: .shell, title: "macOS: Extract Printable Binary Strings",
        toolName: "strings",
        actionFlow: "Runs strings -n 6 <file> | head -n 200",
        expectedOutcome: "Extracts embedded ASCII strings, URLs, and identifiers from any binary",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "strings -n 6 /path/to/bin | head -n 200",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "strings -n 6 /Users/grey/Desktop/ZeroPhoenix/zerophoenix | head -n 120", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.nm", category: .macos, backend: .shell, title: "macOS: Binary Exported Symbols (nm)",
        toolName: "nm -gU",
        actionFlow: "Runs nm -gU <bin> | head -n 200",
        expectedOutcome: "Lists exported global symbols in Mach-O executable or dylib",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "nm -gU /path/to/bin | head -n 200",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "nm -gU /opt/homebrew/bin/ideviceactivation | head -n 120", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.brew", category: .macos, backend: .shell, title: "macOS: Homebrew Formulae & Casks",
        toolName: "brew list",
        actionFlow: "Runs brew list --versions && brew list --cask --versions",
        expectedOutcome: "Inventories all installed Homebrew CLI packages and GUI casks",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "brew list --versions",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "brew list --versions && echo '--- CASKS ---' && brew list --cask --versions", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.logs", category: .macos, backend: .shell, title: "macOS: Recent Unified System Logs (5m)",
        toolName: "log show",
        actionFlow: "Runs log show --last 5m --style compact | tail -n 100",
        expectedOutcome: "Shows recent macOS unified log entries for USB, kernel, and app errors",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "log show --last 5m --style compact | tail -n 100",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "log show --last 5m --style compact | tail -n 100", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.perm_helper", category: .macos, backend: .shell, title: "macOS: ZeroPhoenix Permission Helper Audit",
        toolName: "permission_helper.sh",
        actionFlow: "Runs /Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --check",
        expectedOutcome: "Audits signatures, quarantine, toolchains, usbmuxd, iOS trust, and ADB",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --check",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --check", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "macos.custom_shell", category: .macos, backend: .shell, title: "Unrestricted Host Shell (bash -lc)",
        toolName: "bash -lc",
        actionFlow: "Executes any shell command, pipe, loop, or script directly in bash -lc",
        expectedOutcome: "Captures full stdout/stderr and exit code with zero argument restrictions",
        prereqs: nil,
        arg1Label: "Shell Command / Pipeline", arg1Placeholder: "ls -la | head -n 30",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "uname -a && pwd && ls -la", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7d. Network & RF Diagnostics (10 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "net.ifconfig", category: .network, backend: .shell, title: "Net: Interfaces & IP Addresses",
        toolName: "ifconfig",
        actionFlow: "Runs ifconfig",
        expectedOutcome: "Lists all active network interfaces, MAC addresses, IPv4/IPv6 & MTU",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ifconfig",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ifconfig", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.routes", category: .network, backend: .shell, title: "Net: Routing Table",
        toolName: "netstat -rn",
        actionFlow: "Runs netstat -rn",
        expectedOutcome: "Displays IPv4/IPv6 kernel routing table and default gateways",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "netstat -rn",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "netstat -rn", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.listen", category: .network, backend: .shell, title: "Net: Listening TCP/UDP Ports",
        toolName: "lsof -i -P -n",
        actionFlow: "Runs lsof -i -P -n | grep LISTEN",
        expectedOutcome: "Lists all local services and PIDs listening on TCP ports (Ollama, ADB, etc.)",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "lsof -i -P -n | grep LISTEN",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "lsof -i -P -n | grep LISTEN || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.conns", category: .network, backend: .shell, title: "Net: Active Socket Connections",
        toolName: "netstat -anv",
        actionFlow: "Runs netstat -anv | head -n 70",
        expectedOutcome: "Lists active TCP/UDP sockets, states, and owning PIDs",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "netstat -anv | head -n 70",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "netstat -anv | head -n 70", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.dns", category: .network, backend: .shell, title: "Net: DNS Resolver Configuration",
        toolName: "scutil --dns",
        actionFlow: "Runs scutil --dns | head -n 70",
        expectedOutcome: "Shows active macOS DNS resolvers, search domains, and VPN split-DNS",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "scutil --dns | head -n 70",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "scutil --dns | head -n 70", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.arp", category: .network, backend: .shell, title: "Net: ARP & Local LAN Neighbors",
        toolName: "arp -a",
        actionFlow: "Runs arp -a",
        expectedOutcome: "Lists discovered IP-to-MAC neighbors on the local LAN",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "arp -a",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "arp -a", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.wifi", category: .network, backend: .shell, title: "Net: Wi-Fi & Hardware Ports",
        toolName: "networksetup / SPAirPortDataType",
        actionFlow: "Runs networksetup -listallhardwareports && system_profiler SPAirPortDataType",
        expectedOutcome: "Outputs Wi-Fi interface, channel, PHY mode, and all hardware ports",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "networksetup -listallhardwareports",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "networksetup -listallhardwareports && system_profiler SPAirPortDataType | head -n 55", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.ping", category: .network, backend: .shell, title: "Net: Ping Host (4 Packets)",
        toolName: "ping",
        actionFlow: "Runs ping -c 4 <host>",
        expectedOutcome: "Measures round-trip latency and packet loss to target host",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ping -c 4 1.1.1.1",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ping -c 4 1.1.1.1", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.traceroute", category: .network, backend: .shell, title: "Net: Traceroute (15 Hops)",
        toolName: "traceroute",
        actionFlow: "Runs traceroute -m 15 <host>",
        expectedOutcome: "Traces L3 hops and per-hop latency to destination",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "traceroute -m 15 1.1.1.1",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "traceroute -m 15 1.1.1.1", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "net.tls", category: .network, backend: .shell, title: "Net: Inspect Remote TLS Certificate",
        toolName: "openssl s_client",
        actionFlow: "Connects via openssl s_client and decodes X.509 subject, issuer & dates",
        expectedOutcome: "Outputs certificate chain subject, issuer, validity window & fingerprint",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl s_client -connect apple.com:443 ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl s_client -connect apple.com:443 -servername apple.com </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7e. iOS Deep Service & Lockdown (12 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "iosdeep.battery_domain", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Battery & GasGauge Domain",
        toolName: "ideviceinfo -q battery",
        actionFlow: "Queries com.apple.mobile.battery lockdown domain",
        expectedOutcome: "Outputs current charge, external power, and GasGauge status",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.mobile.battery",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.mobile.battery", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.disk_usage", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Disk Usage & Storage Quota",
        toolName: "ideviceinfo -q disk_usage",
        actionFlow: "Queries com.apple.disk_usage lockdown domain",
        expectedOutcome: "Outputs total NAND capacity, available bytes, app & media usage",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.disk_usage",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.disk_usage", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.wireless", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Wireless & Carrier Domain",
        toolName: "ideviceinfo -q wireless",
        actionFlow: "Queries com.apple.mobile.wireless_lockdown domain",
        expectedOutcome: "Reports Wi-Fi sync, wireless pairing, and carrier lockdown keys",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.mobile.wireless_lockdown",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.mobile.wireless_lockdown", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.dev_mount", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Developer & Debug Domain",
        toolName: "ideviceinfo -q developer",
        actionFlow: "Queries com.apple.mobile.developer_image_mount domain",
        expectedOutcome: "Reports developer image mount and debug domain keys",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.mobile.developer_image_mount",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.mobile.developer_image_mount", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.itunes", category: .iosDeep, backend: .shell, title: "iOS Lockdown: iTunes & FairPlay Domain",
        toolName: "ideviceinfo -q iTunes",
        actionFlow: "Queries com.apple.mobile.iTunes lockdown domain",
        expectedOutcome: "Outputs sync capabilities, FairPlay family, and library metadata",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.mobile.iTunes",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.mobile.iTunes", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.international", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Locale, Keyboard & Region",
        toolName: "ideviceinfo -q international",
        actionFlow: "Queries com.apple.international lockdown domain",
        expectedOutcome: "Outputs language, locale, calendar, and region configuration",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.international",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.international", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.accessibility", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Accessibility & Display Keys",
        toolName: "ideviceinfo -q Accessibility",
        actionFlow: "Queries com.apple.Accessibility lockdown domain",
        expectedOutcome: "Outputs VoiceOver, Zoom, Invert Colors, and accessibility flags",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.Accessibility",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.Accessibility", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.restriction", category: .iosDeep, backend: .shell, title: "iOS Lockdown: Restrictions & MDM Flags",
        toolName: "ideviceinfo -q restriction",
        actionFlow: "Queries com.apple.mobile.restriction lockdown domain",
        expectedOutcome: "Reports active screen-time/MDM restriction flags on device",
        prereqs: "Requires libimobiledevice + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinfo -q com.apple.mobile.restriction",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinfo -q com.apple.mobile.restriction", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.apps_all", category: .iosDeep, backend: .shell, title: "iOS Service: List All Apps (System + User)",
        toolName: "ideviceinstaller -l",
        actionFlow: "Executes ideviceinstaller list --all",
        expectedOutcome: "Lists every system and user iOS app bundle ID and version",
        prereqs: "Requires ideviceinstaller + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinstaller list --all",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinstaller list --all", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.ipa_install", category: .iosDeep, backend: .shell, title: "iOS Service: Install IPA Package",
        toolName: "ideviceinstaller -i",
        actionFlow: "Executes ideviceinstaller install <path.ipa>",
        expectedOutcome: "Installs signed IPA package onto connected iOS device",
        prereqs: "Requires signed .ipa + ideviceinstaller",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinstaller install /path/to/app.ipa",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinstaller install ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.ipa_uninstall", category: .iosDeep, backend: .shell, title: "iOS Service: Uninstall App by Bundle ID",
        toolName: "ideviceinstaller -U",
        actionFlow: "Executes ideviceinstaller uninstall <bundle_id>",
        expectedOutcome: "Uninstalls target app from connected iOS device",
        prereqs: "Requires ideviceinstaller + paired iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "ideviceinstaller uninstall com.example.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ideviceinstaller uninstall ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "iosdeep.location", category: .iosDeep, backend: .shell, title: "iOS Service: Simulate or Reset GPS Location",
        toolName: "idevicesetlocation",
        actionFlow: "Executes idevicesetlocation reset (or -- <lat> <lon>)",
        expectedOutcome: "Sets or resets simulated GPS coordinates on Developer-enabled iOS device",
        prereqs: "Requires Developer Disk Image mounted",
        arg1Label: "Shell Command", arg1Placeholder: "idevicesetlocation reset",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "idevicesetlocation reset", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7f. Android Deep ADB & System (16 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "adbdeep.kernel", category: .androidDeep, backend: .shell, title: "ADB: Kernel & Linux Build Version",
        toolName: "adb uname",
        actionFlow: "Executes adb shell uname -a && adb shell cat /proc/version",
        expectedOutcome: "Outputs Android kernel version, compiler string, and architecture",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell uname -a",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell uname -a && adb shell cat /proc/version", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.cpu", category: .androidDeep, backend: .shell, title: "ADB: CPU Architecture & ABI List",
        toolName: "adb cpuinfo",
        actionFlow: "Queries ro.product.cpu.abilist and /proc/cpuinfo",
        expectedOutcome: "Lists supported ABIs (arm64-v8a/armeabi-v7a) and SoC hardware cores",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell getprop ro.product.cpu.abilist",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell getprop ro.product.cpu.abilist && adb shell cat /proc/cpuinfo | head -n 35", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.meminfo", category: .androidDeep, backend: .shell, title: "ADB: Memory & RAM Pressure (meminfo)",
        toolName: "adb dumpsys meminfo",
        actionFlow: "Executes adb shell dumpsys meminfo | head -n 50",
        expectedOutcome: "Shows top RAM consumers, free/cached memory, and zRAM stats",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell dumpsys meminfo | head -n 50",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell dumpsys meminfo | head -n 50", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.thermal", category: .androidDeep, backend: .adb, title: "ADB: Thermal Zones & Sensor Temps",
        toolName: "adb",
        actionFlow: "Executes adb shell dumpsys thermalservice",
        expectedOutcome: "Outputs live SoC, battery, and skin thermal throttling status",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "shell dumpsys thermalservice",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell dumpsys thermalservice", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.connectivity", category: .androidDeep, backend: .shell, title: "ADB: Wi-Fi, VPN & Cellular Radio Dump",
        toolName: "adb dumpsys connectivity",
        actionFlow: "Executes adb shell dumpsys connectivity | head -n 65",
        expectedOutcome: "Shows active network transports, DNS servers, and VPN state",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell dumpsys connectivity | head -n 65",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell dumpsys connectivity | head -n 65", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.ps", category: .androidDeep, backend: .shell, title: "ADB: Running Processes (ps -A)",
        toolName: "adb ps -A",
        actionFlow: "Executes adb shell ps -A | head -n 60",
        expectedOutcome: "Lists active Android PIDs, UIDs, PPIDs, and process names",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell ps -A | head -n 60",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell ps -A | head -n 60", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.pm_all", category: .androidDeep, backend: .shell, title: "ADB: All System + User Packages & APK Paths",
        toolName: "adb pm list packages -f",
        actionFlow: "Executes adb shell pm list packages -f | head -n 100",
        expectedOutcome: "Lists APK filesystem paths and package names",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell pm list packages -f | head -n 100",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell pm list packages -f | head -n 100", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.pm_disabled", category: .androidDeep, backend: .adb, title: "ADB: List Disabled Packages",
        toolName: "adb",
        actionFlow: "Executes adb shell pm list packages -d",
        expectedOutcome: "Lists all currently disabled system or user packages",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "shell pm list packages -d",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell pm list packages -d", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.pkg_dump", category: .androidDeep, backend: .shell, title: "ADB: Inspect Package Permissions & Signing",
        toolName: "adb dumpsys package",
        actionFlow: "Executes adb shell dumpsys package <pkg> | head -n 90",
        expectedOutcome: "Displays versionCode, APK path, granted permissions, and signing cert",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell dumpsys package com.android.settings | head -n 90",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell dumpsys package com.android.settings | head -n 90", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.install_apk", category: .androidDeep, backend: .adb, title: "ADB: Install APK (-r -d)",
        toolName: "adb",
        actionFlow: "Executes adb install -r -d <path.apk>",
        expectedOutcome: "Installs or downgrades APK onto connected Android device",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (install -r -d /path/to/app.apk)", arg1Placeholder: "install -r -d /path/to/app.apk",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "install -r -d ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.pull", category: .androidDeep, backend: .adb, title: "ADB: Pull File From Device",
        toolName: "adb",
        actionFlow: "Executes adb pull <remote_path> <local_path>",
        expectedOutcome: "Copies file or directory from Android device to Mac",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (pull /sdcard/file /tmp/)", arg1Placeholder: "pull /sdcard/Download /tmp/",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "pull /sdcard/ /tmp/", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.push", category: .androidDeep, backend: .adb, title: "ADB: Push File To Device",
        toolName: "adb",
        actionFlow: "Executes adb push <local_path> <remote_path>",
        expectedOutcome: "Copies file from Mac onto connected Android device",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (push /local/file /sdcard/)", arg1Placeholder: "push /tmp/test.txt /sdcard/Download/",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "push ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.forward", category: .androidDeep, backend: .adb, title: "ADB: Port Forward (Local → Device)",
        toolName: "adb",
        actionFlow: "Executes adb forward tcp:8080 tcp:8080",
        expectedOutcome: "Tunnels local Mac TCP port over USB to Android device port",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "forward tcp:8080 tcp:8080",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "forward tcp:8080 tcp:8080", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.forward_list", category: .androidDeep, backend: .adb, title: "ADB: List Active Port Forwards",
        toolName: "adb",
        actionFlow: "Executes adb forward --list",
        expectedOutcome: "Lists all active USB TCP/Unix socket forwards",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments", arg1Placeholder: "forward --list",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "forward --list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.tcpip", category: .androidDeep, backend: .adb, title: "ADB: Enable Wireless ADB (TCP 5555)",
        toolName: "adb",
        actionFlow: "Executes adb tcpip 5555",
        expectedOutcome: "Switches adbd on USB-connected Android device to listen on TCP port 5555",
        prereqs: "Requires initial USB connection",
        arg1Label: "ADB Arguments", arg1Placeholder: "tcpip 5555",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "tcpip 5555", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "adbdeep.connect", category: .androidDeep, backend: .adb, title: "ADB: Connect Wireless ADB Host",
        toolName: "adb",
        actionFlow: "Executes adb connect <ip:port>",
        expectedOutcome: "Connects to Android device over Wi-Fi/LAN ADB",
        prereqs: "Device must have Wireless Debugging or tcpip 5555 enabled",
        arg1Label: "ADB Arguments (connect <ip:port>)", arg1Placeholder: "connect 192.168.1.50:5555",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "connect 192.168.1.50:5555", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7g. Dev, Git & Binary Toolkit (18 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "devbin.file", category: .devBin, backend: .shell, title: "Bin: File Magic & Architecture (file)",
        toolName: "file",
        actionFlow: "Runs file <path> to identify magic bytes, binary format, and arch",
        expectedOutcome: "Outputs exact MIME/container type and Mach-O/ELF/PE architecture",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "file /Users/grey/Desktop/ZeroPhoenix/zerophoenix",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "file /Users/grey/Desktop/ZeroPhoenix/zerophoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.lipo", category: .devBin, backend: .shell, title: "Bin: Mach-O Architectures (lipo -info)",
        toolName: "lipo -info",
        actionFlow: "Runs lipo -info <binary>",
        expectedOutcome: "Reports thin vs. universal Mach-O slices (arm64 / x86_64)",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "lipo -info /Users/grey/Desktop/ZeroPhoenix/zerophoenix",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "lipo -info /Users/grey/Desktop/ZeroPhoenix/zerophoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.xxd", category: .devBin, backend: .shell, title: "Bin: Hex Dump First 512 Bytes (xxd)",
        toolName: "xxd",
        actionFlow: "Runs xxd -l 512 <file>",
        expectedOutcome: "Displays offset, hex bytes, and ASCII header preview",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "xxd -l 512 /Users/grey/Desktop/ZeroPhoenix/zerophoenix",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "xxd -l 512 /Users/grey/Desktop/ZeroPhoenix/zerophoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.objdump", category: .devBin, backend: .shell, title: "Bin: Disassemble Executable (objdump -d)",
        toolName: "objdump -d",
        actionFlow: "Runs objdump -d <binary> | head -n 120",
        expectedOutcome: "Outputs native ARM64/x86_64 disassembly of executable text section",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "objdump -d /opt/homebrew/bin/ideviceactivation | head -n 120",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "objdump -d /opt/homebrew/bin/ideviceactivation | head -n 120", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.otool_load", category: .devBin, backend: .shell, title: "Bin: Mach-O Load Commands (otool -l)",
        toolName: "otool -l",
        actionFlow: "Runs otool -l <binary> | head -n 120",
        expectedOutcome: "Dumps Mach-O segments, rpaths, LC_CODE_SIGNATURE, and min OS version",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "otool -l /Users/grey/Desktop/ZeroPhoenix/zerophoenix | head -n 120",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "otool -l /Users/grey/Desktop/ZeroPhoenix/zerophoenix | head -n 120", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.hashes", category: .devBin, backend: .shell, title: "Bin: SHA-256 & MD5 File Checksums",
        toolName: "shasum / md5",
        actionFlow: "Computes SHA-256 and MD5 digests for target file",
        expectedOutcome: "Outputs verified SHA-256 and MD5 hashes",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "shasum -a 256 <file> && md5 <file>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shasum -a 256 /Users/grey/Desktop/ZeroPhoenix/zerophoenix && md5 /Users/grey/Desktop/ZeroPhoenix/zerophoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.unzip", category: .devBin, backend: .shell, title: "Bin: Inspect ZIP / IPA / APK Archive",
        toolName: "unzip -l",
        actionFlow: "Runs unzip -l <archive> | head -n 100",
        expectedOutcome: "Lists compressed files, sizes, and paths without extracting",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "unzip -l /path/to/app.ipa | head -n 100",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "unzip -l /Users/grey/Desktop/ZeroPhoenix/export/ZeroPhoenix-1.2-macOS-arm64.zip | head -n 80", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.plutil", category: .devBin, backend: .shell, title: "Bin: Decode Binary/XML Plist (plutil)",
        toolName: "plutil -p",
        actionFlow: "Runs plutil -p <file.plist>",
        expectedOutcome: "Pretty-prints binary or XML Apple property list contents",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "plutil -p /Users/grey/Desktop/ZeroPhoenix.app/Contents/Info.plist",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "plutil -p /Users/grey/Desktop/ZeroPhoenix.app/Contents/Info.plist", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.sqlite_schema", category: .devBin, backend: .shell, title: "Bin: SQLite Database Schema Dump",
        toolName: "sqlite3 .schema",
        actionFlow: "Runs sqlite3 <db_path> '.schema'",
        expectedOutcome: "Dumps table/index SQL definitions from iOS/Android/macOS SQLite DBs",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "sqlite3 /path/to/file.db '.schema'",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "sqlite3 /path/to/file.db '.schema'", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.sqlite_tables", category: .devBin, backend: .shell, title: "Bin: SQLite List Tables",
        toolName: "sqlite3 .tables",
        actionFlow: "Runs sqlite3 <db_path> '.tables'",
        expectedOutcome: "Lists all table names inside target SQLite database",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "sqlite3 /path/to/file.db '.tables'",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "sqlite3 /path/to/file.db '.tables'", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.git_status", category: .devBin, backend: .shell, title: "Git: Repository Status & Branches",
        toolName: "git status",
        actionFlow: "Runs git status -sb && git branch -a in Workspace",
        expectedOutcome: "Shows modified/untracked files, current branch, and tracking state",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "git status -sb && git branch -a",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "git status -sb && git branch -a", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.git_log", category: .devBin, backend: .shell, title: "Git: Commit Graph (Last 25)",
        toolName: "git log",
        actionFlow: "Runs git log --oneline --graph --decorate -n 25",
        expectedOutcome: "Displays compact branch/commit history graph",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "git log --oneline --graph --decorate -n 25",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "git log --oneline --graph --decorate -n 25", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.git_diff", category: .devBin, backend: .shell, title: "Git: Working Tree Diff Stat",
        toolName: "git diff --stat",
        actionFlow: "Runs git diff --stat",
        expectedOutcome: "Summarizes changed files and line insertions/deletions",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "git diff --stat",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "git diff --stat", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.git_remotes", category: .devBin, backend: .shell, title: "Git: Remotes & URLs",
        toolName: "git remote -v",
        actionFlow: "Runs git remote -v",
        expectedOutcome: "Lists fetch and push URLs for all configured Git remotes",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "git remote -v",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "git remote -v", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.git_push", category: .devBin, backend: .shell, title: "Git: Push Current Branch",
        toolName: "git push",
        actionFlow: "Runs git push in Workspace",
        expectedOutcome: "Pushes local commits to configured remote origin",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "git push",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "git push", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.toolchains", category: .devBin, backend: .shell, title: "Dev: Active Compilers & SDK Versions",
        toolName: "clang++ / swiftc / python3",
        actionFlow: "Queries versions of clang++, swiftc, python3, and git",
        expectedOutcome: "Confirms installed compiler and runtime versions",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "clang++ --version; swiftc --version",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "clang++ --version | head -n 2; swiftc --version | head -n 2; python3 --version; git --version", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.env", category: .devBin, backend: .shell, title: "Dev: Environment Variables Snapshot",
        toolName: "env",
        actionFlow: "Runs env | sort",
        expectedOutcome: "Lists all active environment variables passed to ZeroPhoenix children",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "env | sort",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "env | sort", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "devbin.du", category: .devBin, backend: .shell, title: "Dev: Disk Space by Workspace Folder",
        toolName: "du -sh",
        actionFlow: "Runs du -sh * | sort -hr | head -n 25",
        expectedOutcome: "Ranks workspace files and subdirectories by disk size",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "du -sh * | sort -hr | head -n 25",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "du -sh * 2>/dev/null | sort -hr | head -n 25", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7h. Permissions & Entitlements (28 macOS + iOS + Android actions)
    // =========================================================================
    ZpxToolSpec(
        id: "perm.full_audit", category: .permissions, backend: .shell, title: "Perm: Full ZeroPhoenix & Device Trust Audit",
        toolName: "permission_helper --check",
        actionFlow: "Runs permission_helper.sh --check across apps, toolchains, usbmuxd, iOS & ADB",
        expectedOutcome: "Reports signature/quarantine status, binary paths, iOS trust & ADB readiness",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --check",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --check", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.fix_quarantine", category: .permissions, backend: .shell, title: "Perm: Clear Quarantine & Re-Sign Desktop Apps",
        toolName: "permission_helper --fix-quarantine",
        actionFlow: "Removes com.apple.quarantine and re-applies ad-hoc codesign to Desktop bundles",
        expectedOutcome: "Clears Gatekeeper quarantine xattrs and refreshes bundle signatures",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --fix-quarantine",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --fix-quarantine", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.open_pm_app", category: .permissions, backend: .shell, title: "Perm: Launch PermissionManager.app",
        toolName: "open PermissionManager.app",
        actionFlow: "Opens /Users/grey/Desktop/PermissionManager.app",
        expectedOutcome: "Launches standalone PermissionManager desktop app",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "open /Users/grey/Desktop/PermissionManager.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "open /Users/grey/Desktop/PermissionManager.app", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.privacy_fda", category: .permissions, backend: .shell, title: "Perm: Open macOS Full Disk Access Settings",
        toolName: "open Privacy_AllFiles",
        actionFlow: "Opens System Settings → Privacy & Security → Full Disk Access",
        expectedOutcome: "Lets you grant Full Disk Access to ZeroPhoenix, Terminal, or iTerm2",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy fda",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy fda", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.privacy_files", category: .permissions, backend: .shell, title: "Perm: Open macOS Files & Folders Settings",
        toolName: "open Privacy_FilesAndFolders",
        actionFlow: "Opens System Settings → Privacy & Security → Files & Folders",
        expectedOutcome: "Lets you approve Desktop/Documents/Downloads/Removable Volumes access",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy files",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy files", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.privacy_automation", category: .permissions, backend: .shell, title: "Perm: Open macOS Automation Settings",
        toolName: "open Privacy_Automation",
        actionFlow: "Opens System Settings → Privacy & Security → Automation",
        expectedOutcome: "Lets you allow ZeroPhoenix to dispatch commands to iTerm2 and Terminal",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy automation",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy automation", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.privacy_devtools", category: .permissions, backend: .shell, title: "Perm: Open macOS Developer Tools Settings",
        toolName: "open Privacy_DevTools",
        actionFlow: "Opens System Settings → Privacy & Security → Developer Tools",
        expectedOutcome: "Lets you allow local unsigned/ad-hoc development binaries to run smoothly",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy devtools",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy devtools", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.privacy_all", category: .permissions, backend: .shell, title: "Perm: Open macOS Privacy & Security Overview",
        toolName: "open Privacy",
        actionFlow: "Opens System Settings → Privacy & Security",
        expectedOutcome: "Opens top-level macOS Privacy & Security settings pane",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy all",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --open-privacy all", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.tcc_reset", category: .permissions, backend: .shell, title: "Perm: Reset ZeroPhoenix TCC Prompts (tccutil)",
        toolName: "tccutil reset",
        actionFlow: "Runs tccutil reset All com.zerophoenix.gui",
        expectedOutcome: "Resets cached macOS TCC denials so ZeroPhoenix re-prompts cleanly",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "tccutil reset All com.zerophoenix.gui",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "tccutil reset All com.zerophoenix.gui", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.entitlements", category: .permissions, backend: .shell, title: "Perm: Inspect App Entitlements & CodeSign",
        toolName: "codesign --entitlements",
        actionFlow: "Runs codesign -dvv --entitlements :- <app_path>",
        expectedOutcome: "Shows code signing authority, flags, and embedded entitlements plist",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "codesign -dvv --entitlements :- /Users/grey/Desktop/ZeroPhoenix.app 2>&1",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "codesign -dvv --entitlements :- /Users/grey/Desktop/ZeroPhoenix.app 2>&1", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.posix_acl", category: .permissions, backend: .shell, title: "Perm: Inspect POSIX Mode, ACLs & Flags (ls -leO)",
        toolName: "ls -laeO",
        actionFlow: "Runs ls -laeO <path> to display POSIX permissions, BSD flags, and ACLs",
        expectedOutcome: "Lists owner, group, uchg/schg flags, and ACL entries",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ls -laeO /Users/grey/Desktop/ZeroPhoenix",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ls -laeO /Users/grey/Desktop/ZeroPhoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.xattr_list", category: .permissions, backend: .shell, title: "Perm: Inspect Extended Attributes (xattr -lr)",
        toolName: "xattr -lr",
        actionFlow: "Runs xattr -lr <path> to inspect quarantine, provenance, and metadata xattrs",
        expectedOutcome: "Lists all extended attributes attached to file or app bundle",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "xattr -lr /Users/grey/Desktop/ZeroPhoenix.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "xattr -lr /Users/grey/Desktop/ZeroPhoenix.app", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.chmod_x", category: .permissions, backend: .shell, title: "Perm: Make Script/Binary Executable (chmod +x)",
        toolName: "chmod +x",
        actionFlow: "Runs chmod +x <path>",
        expectedOutcome: "Sets executable bit on target script or binary",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "chmod +x /path/to/script.sh",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "chmod +x /Users/grey/Desktop/ZeroPhoenix/permission_helper.sh", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.chmod_rw", category: .permissions, backend: .shell, title: "Perm: Grant Recursive User Read/Write (chmod -R u+rwX)",
        toolName: "chmod -R u+rwX",
        actionFlow: "Runs chmod -R u+rwX <dir>",
        expectedOutcome: "Ensures current user has full read/write/traverse permissions on folder",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "chmod -R u+rwX /Users/grey/Desktop/ZeroPhoenix",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "chmod -R u+rwX /Users/grey/Desktop/ZeroPhoenix", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.xattr_clear", category: .permissions, backend: .shell, title: "Perm: Remove Quarantine Xattr on Path",
        toolName: "xattr -dr quarantine",
        actionFlow: "Runs xattr -dr com.apple.quarantine <path>",
        expectedOutcome: "Removes macOS download quarantine attribute from target file or app",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "xattr -dr com.apple.quarantine /path/to/app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "xattr -dr com.apple.quarantine /Users/grey/Desktop/ZeroPhoenix.app", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.whoami_groups", category: .permissions, backend: .shell, title: "Perm: Current User UID, GID & Group Memberships",
        toolName: "id / groups",
        actionFlow: "Runs id and lists all macOS groups for the current user",
        expectedOutcome: "Shows UID, GID, admin/staff/wheel/_developer group membership",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "id && id -Gn",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "id && echo 'Groups:' && id -Gn", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.ios_trust", category: .permissions, backend: .shell, title: "iOS Perm: Pair & Trust Connected Device",
        toolName: "permission_helper --trust-ios",
        actionFlow: "Validates or triggers Trust This Computer pairing via idevicepair",
        expectedOutcome: "Establishes trusted lockdown pairing between Mac and iOS device",
        prereqs: "Unlock iOS device and tap Trust when prompted",
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --trust-ios",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --trust-ios", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.ios_validate", category: .permissions, backend: .shell, title: "iOS Perm: Validate Lockdown Pairing",
        toolName: "idevicepair validate",
        actionFlow: "Runs idevicepair validate",
        expectedOutcome: "Confirms existing lockdown pairing certificate is valid",
        prereqs: "Requires libimobiledevice + USB iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "idevicepair validate",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "idevicepair validate", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.ios_unpair", category: .permissions, backend: .shell, title: "iOS Perm: Unpair / Revoke Host Trust",
        toolName: "idevicepair unpair",
        actionFlow: "Runs idevicepair unpair",
        expectedOutcome: "Revokes lockdown trust record for connected iOS device",
        prereqs: "Requires libimobiledevice + USB iOS device",
        arg1Label: "Shell Command", arg1Placeholder: "idevicepair unpair",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "idevicepair unpair", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.ios_hostid", category: .permissions, backend: .shell, title: "iOS Perm: Show Host Pairing Record ID",
        toolName: "idevicepair hostid",
        actionFlow: "Runs idevicepair hostid",
        expectedOutcome: "Prints the Mac HostID UUID used in iOS lockdown pairing records",
        prereqs: "Requires libimobiledevice",
        arg1Label: "Shell Command", arg1Placeholder: "idevicepair hostid",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "idevicepair hostid", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_trust", category: .permissions, backend: .shell, title: "Android Perm: Start ADB & Check USB Trust",
        toolName: "permission_helper --trust-android",
        actionFlow: "Starts ADB daemon and lists attached devices with authorization status",
        expectedOutcome: "Shows authorized vs. unauthorized Android devices",
        prereqs: "Enable USB Debugging on Android device",
        arg1Label: "Shell Command", arg1Placeholder: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --trust-android",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/Users/grey/Desktop/ZeroPhoenix/permission_helper.sh --trust-android", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_grant", category: .permissions, backend: .adb, title: "Android Perm: Grant Runtime Permission (pm grant)",
        toolName: "adb",
        actionFlow: "Executes adb shell pm grant <pkg> <android.permission.*>",
        expectedOutcome: "Grants specified runtime permission to target Android package",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (shell pm grant <pkg> <perm>)", arg1Placeholder: "shell pm grant com.example.app android.permission.CAMERA",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell pm grant ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_revoke", category: .permissions, backend: .adb, title: "Android Perm: Revoke Runtime Permission (pm revoke)",
        toolName: "adb",
        actionFlow: "Executes adb shell pm revoke <pkg> <android.permission.*>",
        expectedOutcome: "Revokes specified runtime permission from target Android package",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (shell pm revoke <pkg> <perm>)", arg1Placeholder: "shell pm revoke com.example.app android.permission.READ_CONTACTS",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell pm revoke ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_list_perms", category: .permissions, backend: .shell, title: "Android Perm: List Declared Dangerous Permissions",
        toolName: "adb pm list permissions",
        actionFlow: "Executes adb shell pm list permissions -g -d | head -n 100",
        expectedOutcome: "Lists grouped dangerous Android permissions on connected device",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell pm list permissions -g -d | head -n 100",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell pm list permissions -g -d | head -n 100", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_appops_get", category: .permissions, backend: .adb, title: "Android Perm: Dump AppOps for Package",
        toolName: "adb",
        actionFlow: "Executes adb shell appops get <pkg>",
        expectedOutcome: "Lists fine-grained Android AppOps rules (allow/ignore/deny) for package",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (shell appops get <pkg>)", arg1Placeholder: "shell appops get com.android.settings",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell appops get com.android.settings", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_appops_set", category: .permissions, backend: .adb, title: "Android Perm: Set AppOps Mode (allow/ignore/deny)",
        toolName: "adb",
        actionFlow: "Executes adb shell appops set <pkg> <op> <allow|ignore|deny>",
        expectedOutcome: "Updates specific AppOps permission policy for target Android package",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (shell appops set <pkg> <op> allow)", arg1Placeholder: "shell appops set com.example.app SYSTEM_ALERT_WINDOW allow",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell appops set ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_appops_reset", category: .permissions, backend: .adb, title: "Android Perm: Reset Package AppOps to Default",
        toolName: "adb",
        actionFlow: "Executes adb shell appops reset <pkg>",
        expectedOutcome: "Restores default AppOps permission state for target Android package",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "ADB Arguments (shell appops reset <pkg>)", arg1Placeholder: "shell appops reset com.example.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shell appops reset ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perm.android_admins", category: .permissions, backend: .shell, title: "Android Perm: Device Admins & Accessibility Services",
        toolName: "adb device_policy",
        actionFlow: "Queries dumpsys device_policy and enabled_accessibility_services",
        expectedOutcome: "Identifies active MDM/Device Admin apps and accessibility listeners",
        prereqs: "Requires USB debugging enabled",
        arg1Label: "Shell Command", arg1Placeholder: "adb shell dumpsys device_policy",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "adb shell dumpsys device_policy | head -n 45 && echo '--- ACCESSIBILITY ---' && adb shell settings get secure enabled_accessibility_services", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7i. Crypto, Keys & Certificates (14 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "pki.ssh_ed25519", category: .cryptoPKI, backend: .shell, title: "Crypto: Generate Ed25519 SSH Keypair",
        toolName: "ssh-keygen -t ed25519",
        actionFlow: "Generates a fresh Ed25519 SSH keypair in /tmp/zpx_ed25519",
        expectedOutcome: "Writes private/public keys and prints SHA-256 fingerprint",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ssh-keygen -t ed25519 -f /tmp/zpx_ed25519 -N ''",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "rm -f /tmp/zpx_ed25519 /tmp/zpx_ed25519.pub && ssh-keygen -t ed25519 -f /tmp/zpx_ed25519 -N '' && ssh-keygen -lf /tmp/zpx_ed25519.pub", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.rsa_4096", category: .cryptoPKI, backend: .shell, title: "Crypto: Generate 4096-bit RSA Keypair",
        toolName: "openssl genrsa",
        actionFlow: "Generates 4096-bit RSA private key and exports PEM public key",
        expectedOutcome: "Writes /tmp/zpx_rsa4096.pem and /tmp/zpx_rsa4096.pub",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl genrsa -out /tmp/zpx_rsa4096.pem 4096",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl genrsa -out /tmp/zpx_rsa4096.pem 4096 2>&1 && openssl rsa -in /tmp/zpx_rsa4096.pem -pubout -out /tmp/zpx_rsa4096.pub 2>&1 && ls -lh /tmp/zpx_rsa4096.*", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.self_signed", category: .cryptoPKI, backend: .shell, title: "Crypto: Generate Self-Signed X.509 Cert",
        toolName: "openssl req -x509",
        actionFlow: "Creates 365-day RSA-2048 self-signed X.509 certificate in /tmp",
        expectedOutcome: "Outputs /tmp/zpx_key.pem and /tmp/zpx_cert.pem with subject/dates",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl req -x509 ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl req -x509 -newkey rsa:2048 -keyout /tmp/zpx_key.pem -out /tmp/zpx_cert.pem -days 365 -nodes -subj '/CN=ZeroPhoenixLocal' 2>&1 && openssl x509 -in /tmp/zpx_cert.pem -noout -subject -dates", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.decode_x509", category: .cryptoPKI, backend: .shell, title: "Crypto: Decode X.509 Certificate",
        toolName: "openssl x509 -text",
        actionFlow: "Parses PEM certificate fields, SANs, key usage, and signature algorithm",
        expectedOutcome: "Outputs full human-readable X.509 certificate structure",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl x509 -in /tmp/zpx_cert.pem -text -noout",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl x509 -in /tmp/zpx_cert.pem -text -noout", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.decode_csr", category: .cryptoPKI, backend: .shell, title: "Crypto: Decode & Verify CSR",
        toolName: "openssl req -verify",
        actionFlow: "Parses and verifies cryptographic signature of a PKCS#10 CSR",
        expectedOutcome: "Outputs CSR subject, public key, and signature verification status",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl req -in /path/to/request.csr -text -noout -verify",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl req -in /path/to/request.csr -text -noout -verify", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.verify_cert", category: .cryptoPKI, backend: .shell, title: "Crypto: Verify Certificate Chain",
        toolName: "openssl verify",
        actionFlow: "Validates X.509 certificate against trusted CA bundle",
        expectedOutcome: "Reports OK or chain verification error code",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl verify /tmp/zpx_cert.pem",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl verify /tmp/zpx_cert.pem", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.rand_hex", category: .cryptoPKI, backend: .shell, title: "Crypto: Generate 32-Byte CSPRNG Hex Token",
        toolName: "openssl rand -hex 32",
        actionFlow: "Reads 256 bits of cryptographic entropy via OpenSSL CSPRNG",
        expectedOutcome: "Outputs 64-character hex secret key",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl rand -hex 32",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl rand -hex 32", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.rand_b64", category: .cryptoPKI, backend: .shell, title: "Crypto: Generate 32-Byte Base64 Secret",
        toolName: "openssl rand -base64 32",
        actionFlow: "Reads 256 bits of cryptographic entropy encoded as Base64",
        expectedOutcome: "Outputs Base64 secret string",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl rand -base64 32",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl rand -base64 32", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.aes_enc", category: .cryptoPKI, backend: .shell, title: "Crypto: AES-256-CBC Encrypt File (PBKDF2)",
        toolName: "openssl enc -aes-256-cbc",
        actionFlow: "Encrypts target file with AES-256-CBC + PBKDF2 key derivation + salt",
        expectedOutcome: "Writes encrypted .enc file",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl enc -aes-256-cbc -pbkdf2 -salt -in <in> -out <out.enc> -pass pass:<key>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl enc -aes-256-cbc -pbkdf2 -salt -in /path/to/in -out /tmp/out.enc -pass pass:changeme", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.aes_dec", category: .cryptoPKI, backend: .shell, title: "Crypto: AES-256-CBC Decrypt File (PBKDF2)",
        toolName: "openssl enc -d",
        actionFlow: "Decrypts AES-256-CBC PBKDF2 ciphertext file back to plaintext",
        expectedOutcome: "Writes decrypted output file",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl enc -d -aes-256-cbc -pbkdf2 -in <in.enc> -out <out> -pass pass:<key>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl enc -d -aes-256-cbc -pbkdf2 -in /tmp/out.enc -out /tmp/out.dec -pass pass:changeme", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.codesign_ids", category: .cryptoPKI, backend: .shell, title: "Crypto: List macOS Code-Signing Identities",
        toolName: "security find-identity",
        actionFlow: "Queries macOS Keychain for valid code-signing certificates",
        expectedOutcome: "Lists valid Developer ID / Apple Development signing identities",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "security find-identity -v -p codesigning",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "security find-identity -v -p codesigning", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.system_roots", category: .cryptoPKI, backend: .shell, title: "Crypto: List Apple System Root Certs",
        toolName: "security find-certificate",
        actionFlow: "Lists Apple root certificates from SystemRootCertificates.keychain",
        expectedOutcome: "Displays installed Apple root CA aliases",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "security find-certificate -a -c Apple ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "security find-certificate -a -c 'Apple' /System/Library/Keychains/SystemRootCertificates.keychain | grep 'alis' | head -n 40", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.ssh_fp", category: .cryptoPKI, backend: .shell, title: "Crypto: Inspect SSH Key Fingerprint",
        toolName: "ssh-keygen -lf",
        actionFlow: "Computes SHA-256 fingerprint and bit length of SSH public key",
        expectedOutcome: "Outputs key type, bit length, and SHA-256 fingerprint",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ssh-keygen -lf /tmp/zpx_ed25519.pub",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ssh-keygen -lf /tmp/zpx_ed25519.pub", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pki.sha512_blake2", category: .cryptoPKI, backend: .shell, title: "Crypto: SHA-512 & BLAKE2b File Digest",
        toolName: "openssl dgst",
        actionFlow: "Computes SHA-512 and BLAKE2b-512 digests over target file",
        expectedOutcome: "Outputs both cryptographic digests for verification",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "openssl dgst -sha512 <file> && openssl dgst -blake2b512 <file>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "openssl dgst -sha512 /Users/grey/Desktop/ZeroPhoenix/zerophoenix && openssl dgst -blake2b512 /Users/grey/Desktop/ZeroPhoenix/zerophoenix", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7j. Performance, Memory & Profiling (12 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "perf.top", category: .perf, backend: .shell, title: "Perf: Live CPU & Load Snapshot (top -l 1)",
        toolName: "top -l 1",
        actionFlow: "Runs non-interactive top snapshot sorted by CPU usage",
        expectedOutcome: "Displays load averages, CPU breakdown, RAM, and top 20 processes",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "top -l 1 -n 20 -o cpu",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "top -l 1 -n 20 -o cpu", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.vmstat", category: .perf, backend: .shell, title: "Perf: Virtual Memory & Swap Stats (vm_stat)",
        toolName: "vm_stat",
        actionFlow: "Runs vm_stat and sysctl vm.swapusage",
        expectedOutcome: "Reports free, active, wired, compressed pages, and swap usage",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "vm_stat && sysctl vm.swapusage",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "vm_stat && sysctl vm.swapusage", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.mempressure", category: .perf, backend: .shell, title: "Perf: macOS Memory Pressure Summary",
        toolName: "memory_pressure",
        actionFlow: "Runs memory_pressure | head -n 35",
        expectedOutcome: "Reports free percentage and system-wide memory pressure level",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "memory_pressure | head -n 35",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "memory_pressure | head -n 35", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.iostat", category: .perf, backend: .shell, title: "Perf: Disk I/O & CPU Throughput (iostat)",
        toolName: "iostat",
        actionFlow: "Samples 3 intervals of disk KB/t, TPS, MB/s, and CPU load",
        expectedOutcome: "Outputs live NVMe/disk throughput and CPU utilization",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "iostat -d -c 3",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "iostat -d -c 3", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.lsof_fd", category: .perf, backend: .shell, title: "Perf: Top Processes by Open File Descriptors",
        toolName: "lsof FD count",
        actionFlow: "Counts open file descriptors per process via lsof",
        expectedOutcome: "Ranks top 25 processes by FD count to detect leaks",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "lsof | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 25",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "lsof 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 25", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.sample", category: .perf, backend: .shell, title: "Perf: Sample Process Call Stack (2s)",
        toolName: "sample",
        actionFlow: "Captures 2-second call stack sample of target PID or process name",
        expectedOutcome: "Outputs hot call stacks to /tmp/zpx_sample.txt",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "sample ZeroPhoenixGUI 2 -file /tmp/zpx_sample.txt",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "sample ZeroPhoenixGUI 2 -file /tmp/zpx_sample.txt && head -n 80 /tmp/zpx_sample.txt", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.vmmap", category: .perf, backend: .shell, title: "Perf: Process Virtual Memory Map (vmmap)",
        toolName: "vmmap --summary",
        actionFlow: "Runs vmmap --summary <pid_or_name> | head -n 60",
        expectedOutcome: "Shows dirty/swapped/resident footprint by memory region type",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "vmmap --summary ZeroPhoenixGUI | head -n 60",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "vmmap --summary ZeroPhoenixGUI | head -n 60", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.heap", category: .perf, backend: .shell, title: "Perf: Process Heap Allocations (heap)",
        toolName: "heap",
        actionFlow: "Runs heap <pid_or_name> | head -n 55",
        expectedOutcome: "Lists top Objective-C/Swift/malloc allocation classes by size",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "heap ZeroPhoenixGUI | head -n 55",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "heap ZeroPhoenixGUI | head -n 55", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.assertions", category: .perf, backend: .shell, title: "Perf: Power & Sleep Assertions (pmset)",
        toolName: "pmset -g assertions",
        actionFlow: "Runs pmset -g assertions",
        expectedOutcome: "Identifies processes preventing display/system sleep",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "pmset -g assertions",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "pmset -g assertions", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.uptime", category: .perf, backend: .shell, title: "Perf: System Uptime & Kernel Boot Time",
        toolName: "uptime / kern.boottime",
        actionFlow: "Runs uptime and sysctl kern.boottime",
        expectedOutcome: "Outputs system uptime, 1/5/15m load averages, and exact boot timestamp",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "uptime && sysctl kern.boottime",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "uptime && sysctl kern.boottime", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.bench_zpx", category: .perf, backend: .shell, title: "Perf: Benchmark ZeroPhoenix Self-Test Suite",
        toolName: "time zerophoenix --test",
        actionFlow: "Times full ZeroPhoenix C++23 audit/hardening/Ghidra/LLM test suite",
        expectedOutcome: "Outputs pass result plus real/user/sys execution times",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "time /Users/grey/Desktop/ZeroPhoenix/zerophoenix --test",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/usr/bin/time -p /Users/grey/Desktop/ZeroPhoenix/zerophoenix --test", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "perf.bench_omni", category: .perf, backend: .shell, title: "Perf: Benchmark OmniRescue Self-Test Suite",
        toolName: "time omnirescue verify",
        actionFlow: "Times full OmniRescueCpp v4.1.0 9-engine + 12-plugin verification",
        expectedOutcome: "Outputs verification summary plus real/user/sys execution times",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "/usr/bin/time -p omnirescue verify",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "/usr/bin/time -p '/Users/grey/Desktop/Organized Desktop/Projects/OmniDiagSuite/OmniRescueCpp/omnirescue' verify", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7k. Local AI, Ollama & Models (12 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "aiops.ollama_list", category: .localAI, backend: .shell, title: "AI: List Installed Ollama Models",
        toolName: "ollama list",
        actionFlow: "Runs ollama list",
        expectedOutcome: "Lists all locally downloaded LLM models, sizes, and digests",
        prereqs: "Requires ollama installed",
        arg1Label: "Shell Command", arg1Placeholder: "ollama list",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama list", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_ps", category: .localAI, backend: .shell, title: "AI: Show Active / Loaded Ollama Models",
        toolName: "ollama ps",
        actionFlow: "Runs ollama ps",
        expectedOutcome: "Shows models currently resident in Apple Silicon unified memory",
        prereqs: "Requires ollama server running",
        arg1Label: "Shell Command", arg1Placeholder: "ollama ps",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama ps", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_status", category: .localAI, backend: .shell, title: "AI: Check Ollama Version & Daemon Status",
        toolName: "ollama --version",
        actionFlow: "Checks ollama version and active daemon PID",
        expectedOutcome: "Confirms whether local Ollama daemon is running",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ollama --version && pgrep -fl ollama",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama --version && (pgrep -fl ollama || echo 'Ollama daemon not running')", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_serve", category: .localAI, backend: .shell, title: "AI: Start Ollama Background Server",
        toolName: "ollama serve",
        actionFlow: "Launches ollama serve in background logging to /tmp/zerophoenix_ollama.log",
        expectedOutcome: "Starts local OpenAI-compatible inference server on 127.0.0.1:11434",
        prereqs: "Requires ollama installed",
        arg1Label: "Shell Command", arg1Placeholder: "nohup ollama serve >/tmp/zerophoenix_ollama.log 2>&1 &",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "pgrep -x ollama >/dev/null || (nohup ollama serve >/tmp/zerophoenix_ollama.log 2>&1 & sleep 2); pgrep -fl ollama", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.pull_qwen", category: .localAI, backend: .shell, title: "AI: Pull qwen2.5-coder:7b Model",
        toolName: "ollama pull qwen2.5-coder:7b",
        actionFlow: "Downloads qwen2.5-coder:7b weights into local Ollama store",
        expectedOutcome: "Installs ZeroPhoenix default coding/RE model (~4.7 GB)",
        prereqs: "Requires Ollama daemon + internet",
        arg1Label: "Shell Command", arg1Placeholder: "ollama pull qwen2.5-coder:7b",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama pull qwen2.5-coder:7b", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.pull_llama32", category: .localAI, backend: .shell, title: "AI: Pull llama3.2:3b Fast Model",
        toolName: "ollama pull llama3.2:3b",
        actionFlow: "Downloads lightweight llama3.2:3b model for low-latency triage",
        expectedOutcome: "Installs fast 3B local model (~2.0 GB)",
        prereqs: "Requires Ollama daemon + internet",
        arg1Label: "Shell Command", arg1Placeholder: "ollama pull llama3.2:3b",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama pull llama3.2:3b", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.pull_deepseek", category: .localAI, backend: .shell, title: "AI: Pull deepseek-r1:8b Reasoning Model",
        toolName: "ollama pull deepseek-r1:8b",
        actionFlow: "Downloads deepseek-r1:8b reasoning model",
        expectedOutcome: "Installs local chain-of-thought reasoning model",
        prereqs: "Requires Ollama daemon + internet",
        arg1Label: "Shell Command", arg1Placeholder: "ollama pull deepseek-r1:8b",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama pull deepseek-r1:8b", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_show", category: .localAI, backend: .shell, title: "AI: Inspect Model Architecture & Context",
        toolName: "ollama show",
        actionFlow: "Runs ollama show qwen2.5-coder:7b",
        expectedOutcome: "Displays quantization, context length, parameters, and template",
        prereqs: "Model must be installed",
        arg1Label: "Shell Command", arg1Placeholder: "ollama show qwen2.5-coder:7b",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama show qwen2.5-coder:7b", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_run", category: .localAI, backend: .shell, title: "AI: Quick One-Shot Local Prompt",
        toolName: "ollama run",
        actionFlow: "Sends a single prompt directly to local Ollama model",
        expectedOutcome: "Returns direct local LLM response in console",
        prereqs: "Model must be installed",
        arg1Label: "Shell Command", arg1Placeholder: "ollama run qwen2.5-coder:7b '...'",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama run qwen2.5-coder:7b 'Summarize Mach-O code signing in 3 concise bullet points.'", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_stop", category: .localAI, backend: .shell, title: "AI: Unload Running Model (Free RAM)",
        toolName: "ollama stop",
        actionFlow: "Runs ollama stop qwen2.5-coder:7b",
        expectedOutcome: "Unloads model from unified memory immediately",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ollama stop qwen2.5-coder:7b",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ollama stop qwen2.5-coder:7b", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.probe_v1", category: .localAI, backend: .shell, title: "AI: Probe Local OpenAI /v1/models JSON",
        toolName: "curl /v1/models",
        actionFlow: "Queries http://127.0.0.1:11434/v1/models via curl",
        expectedOutcome: "Returns raw OpenAI-compatible model catalog JSON",
        prereqs: "Requires local LLM server running",
        arg1Label: "Shell Command", arg1Placeholder: "curl -sS http://127.0.0.1:11434/v1/models",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "curl -sS http://127.0.0.1:11434/v1/models | head -c 2000", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "aiops.ollama_log", category: .localAI, backend: .shell, title: "AI: Tail Ollama Server Log",
        toolName: "tail ollama.log",
        actionFlow: "Reads last 60 lines of /tmp/zerophoenix_ollama.log",
        expectedOutcome: "Shows recent inference requests, GPU layer offload, and errors",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "tail -n 60 /tmp/zerophoenix_ollama.log",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "tail -n 60 /tmp/zerophoenix_ollama.log 2>/dev/null || echo 'No /tmp/zerophoenix_ollama.log yet'", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 7l. Storage, Archives & Disk Forensics (16 actions)
    // =========================================================================
    ZpxToolSpec(
        id: "stor.df", category: .storage, backend: .shell, title: "Disk: Mounted Filesystems & Free Space (df -h)",
        toolName: "df -h",
        actionFlow: "Runs df -h across all mounted volumes",
        expectedOutcome: "Lists volume capacity, used bytes, free space, and mount points",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "df -h",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "df -h", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.apfs_snaps", category: .storage, backend: .shell, title: "Disk: List APFS Local Snapshots",
        toolName: "tmutil listlocalsnapshots",
        actionFlow: "Runs tmutil listlocalsnapshots /",
        expectedOutcome: "Lists local APFS Time Machine / OS update snapshots",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "tmutil listlocalsnapshots /",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "tmutil listlocalsnapshots / 2>&1 || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.spotlight", category: .storage, backend: .shell, title: "Disk: Spotlight Indexing Status (mdutil)",
        toolName: "mdutil -s",
        actionFlow: "Runs mdutil -s /",
        expectedOutcome: "Reports whether Spotlight indexing is enabled on root volume",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "mdutil -s /",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "mdutil -s /", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.large_files", category: .storage, backend: .shell, title: "Disk: Find Largest Files (>50MB) in Workspace",
        toolName: "find -size +50M",
        actionFlow: "Scans workspace for files larger than 50 MB",
        expectedOutcome: "Lists oversized binaries, firmware images, and archives",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "find . -type f -size +50M -exec ls -lh {} +",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "find . -type f -size +50M -exec ls -lh {} + 2>/dev/null | head -n 40", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.recent_24h", category: .storage, backend: .shell, title: "Disk: Find Recently Modified Files (24h)",
        toolName: "find -mtime -1",
        actionFlow: "Finds all files modified within the last 24 hours in workspace",
        expectedOutcome: "Lists recent file edits with timestamps and sizes",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "find . -maxdepth 4 -type f -mtime -1 -ls",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "find . -maxdepth 4 -type f -mtime -1 -ls 2>/dev/null | head -n 50", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.suid_audit", category: .storage, backend: .shell, title: "Disk: Audit SUID / SGID Binaries in Homebrew/Local",
        toolName: "find SUID/SGID",
        actionFlow: "Searches /usr/local and /opt/homebrew for setuid/setgid executables",
        expectedOutcome: "Lists any elevated SUID/SGID files or confirms none present",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "find /usr/local /opt/homebrew -type f ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "find /usr/local /opt/homebrew -type f \\( -perm -4000 -o -perm -2000 \\) -ls 2>/dev/null || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.tar_create", category: .storage, backend: .shell, title: "Disk: Create Compressed tar.gz Archive",
        toolName: "tar -czf",
        actionFlow: "Packs target folder or file into /tmp/zpx_archive.tar.gz",
        expectedOutcome: "Creates gzip-compressed tarball and prints final size",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "tar -czf /tmp/zpx_archive.tar.gz <path>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "tar -czf /tmp/zpx_archive.tar.gz /Users/grey/Desktop/ZeroPhoenix/README.md && ls -lh /tmp/zpx_archive.tar.gz", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.tar_list", category: .storage, backend: .shell, title: "Disk: List tar.gz Archive Contents",
        toolName: "tar -tzf",
        actionFlow: "Inspects contents of target .tar.gz archive without extracting",
        expectedOutcome: "Lists archived paths",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "tar -tzf /tmp/zpx_archive.tar.gz",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "tar -tzf /tmp/zpx_archive.tar.gz | head -n 80", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.ditto_zip", category: .storage, backend: .shell, title: "Disk: Create macOS Resource-Safe Zip (ditto)",
        toolName: "ditto -c -k",
        actionFlow: "Creates macOS-compatible zip preserving code signatures & xattrs",
        expectedOutcome: "Writes /tmp/zpx_export.zip",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "ditto -c -k --sequesterRsrc --keepParent <src> /tmp/zpx_export.zip",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ditto -c -k --sequesterRsrc --keepParent /Users/grey/Desktop/ZeroPhoenix.app /tmp/zpx_export.zip && ls -lh /tmp/zpx_export.zip", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.dmg_attach", category: .storage, backend: .shell, title: "Disk: Mount DMG / Disk Image Read-Only",
        toolName: "hdiutil attach",
        actionFlow: "Runs hdiutil attach -readonly -noverify <image.dmg>",
        expectedOutcome: "Mounts disk image read-only under /Volumes for safe inspection",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "hdiutil attach -readonly -noverify /path/to/image.dmg",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "hdiutil attach -readonly -noverify ", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.dmg_info", category: .storage, backend: .shell, title: "Disk: List Mounted Disk Images (hdiutil info)",
        toolName: "hdiutil info",
        actionFlow: "Runs hdiutil info | head -n 80",
        expectedOutcome: "Lists currently mounted DMG/IMG volumes and device nodes",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "hdiutil info | head -n 80",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "hdiutil info | head -n 80", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.dmg_detach", category: .storage, backend: .shell, title: "Disk: Detach Mounted Volume (hdiutil detach)",
        toolName: "hdiutil detach",
        actionFlow: "Runs hdiutil detach /Volumes/<name>",
        expectedOutcome: "Cleanly ejects mounted DMG/disk image",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "hdiutil detach /Volumes/MyImage",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "hdiutil detach /Volumes/", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.mdls", category: .storage, backend: .shell, title: "Disk: Inspect Spotlight File Metadata (mdls)",
        toolName: "mdls",
        actionFlow: "Runs mdls on target file or app bundle",
        expectedOutcome: "Displays UTI, creation dates, bundle ID, and download metadata",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "mdls /Users/grey/Desktop/ZeroPhoenix.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "mdls /Users/grey/Desktop/ZeroPhoenix.app | head -n 60", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.tree", category: .storage, backend: .shell, title: "Disk: Recursive Workspace Tree (Depth 3)",
        toolName: "find tree",
        actionFlow: "Lists workspace files and folders up to depth 3 excluding .git",
        expectedOutcome: "Outputs sorted directory structure",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "find . -maxdepth 3 -not -path '*/.git/*' | sort",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "find . -maxdepth 3 -not -path '*/.git/*' | sort | head -n 120", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.diff_dirs", category: .storage, backend: .shell, title: "Disk: Compare Two Directories (diff -rq)",
        toolName: "diff -rq",
        actionFlow: "Recursively compares two directories for missing or modified files",
        expectedOutcome: "Lists differing files between both directory trees",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "diff -rq <dir1> <dir2>",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "diff -rq /Users/grey/Desktop/ZeroPhoenix/ZeroPhoenix.app /Users/grey/Desktop/ZeroPhoenix.app || true", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "stor.verify_export", category: .storage, backend: .shell, title: "Disk: Verify Export Zip & Desktop Bundle Integrity",
        toolName: "shasum + codesign",
        actionFlow: "Hashes export zip and runs codesign -vvv on /Users/grey/Desktop/ZeroPhoenix.app",
        expectedOutcome: "Confirms SHA-256 digest and valid on-disk code signature",
        prereqs: nil,
        arg1Label: "Shell Command", arg1Placeholder: "shasum -a 256 ... && codesign -vvv ...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "shasum -a 256 /Users/grey/Desktop/ZeroPhoenix/export/ZeroPhoenix-1.2-macOS-arm64.zip && codesign -vvv /Users/grey/Desktop/ZeroPhoenix.app 2>&1", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 8. USB & Hardware Bus (4 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "usb.detect_tools", category: .usb, backend: .zerophoenix, title: "Detect USB / Mobile Tools",
        toolName: "usb.detect_tools",
        actionFlow: "Scans PATH for adb, fastboot, idevice_id, ideviceinfo, and 3u helpers",
        expectedOutcome: "Lists installed host mobile CLI tools and paths",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "usb.scan_bus", category: .usb, backend: .zerophoenix, title: "Scan USB Bus (macOS/Linux)",
        toolName: "usb.scan_bus",
        actionFlow: "Queries macOS ioreg USB tree (or Linux sysfs) for attached devices",
        expectedOutcome: "Outputs connected USB device count, VID:PID, and product names",
        prereqs: nil,
        arg1Label: "Sysfs Root (blank=auto)", arg1Placeholder: "(auto on macOS)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "usb.auth_check", category: .usb, backend: .zerophoenix, title: "USB Allowlist Policy Check",
        toolName: "usb.auth_check",
        actionFlow: "Scans USB bus and checks each VID:PID against Allowed VID:PID CSV",
        expectedOutcome: "Reports PASS or flags unauthorized USB devices",
        prereqs: nil,
        arg1Label: "Sysfs Root (blank=auto)", arg1Placeholder: "",
        arg2Label: "Allowed VID:PID CSV", arg2Placeholder: "05ac:12a8", defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "usb.pair_check", category: .usb, backend: .zerophoenix, title: "Check Device Pairing",
        toolName: "usb.pair_check",
        actionFlow: "Runs idevicepair validate (apple) or adb devices (android)",
        expectedOutcome: "Reports pairing/authorization state of connected device",
        prereqs: "Requires libimobiledevice (apple) or adb (android)",
        arg1Label: "Mode (apple|android)", arg1Placeholder: "apple",
        arg2Label: "Tool Override", arg2Placeholder: "(optional)", defaultArg1: "apple", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 9. Forensics & MVT (19 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "forensics.status", category: .forensics, backend: .zerophoenix, title: "Forensics Engine Status",
        toolName: "forensics.status",
        actionFlow: "Checks loaded IOC database and forensics module state",
        expectedOutcome: "Outputs active IOC rules, package signatures, and domain counts",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "forensics.ingest_mvt", category: .forensics, backend: .zerophoenix, title: "Ingest MVT Backup / Dir",
        toolName: "forensics.ingest_mvt",
        actionFlow: "Loads Mobile Verification Toolkit (MVT) JSON/STIX2 artifacts from folder",
        expectedOutcome: "Indexes MVT indicators and reports ingested record counts",
        prereqs: "Select an MVT output directory",
        arg1Label: "MVT Output Directory", arg1Placeholder: "/path/to/mvt_out",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .directory),
    ZpxToolSpec(
        id: "forensics.iocs", category: .forensics, backend: .zerophoenix, title: "Embedded IOC Summary",
        toolName: "forensics.iocs",
        actionFlow: "Lists built-in stalkerware package and C2 domain IOC sets",
        expectedOutcome: "Outputs count and categories of embedded IOCs",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "forensics.scan_packages", category: .forensics, backend: .zerophoenix, title: "Stalkerware Package Scan",
        toolName: "forensics.scan_packages",
        actionFlow: "Matches installed Android/iOS package list against stalkerware IOCs",
        expectedOutcome: "Flags known spyware/stalkerware packages or reports clean",
        prereqs: nil,
        arg1Label: "Installed Packages", arg1Placeholder: "com.signal.Signal\ncom.hellospy",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "com.signal.Signal\ncom.hellospy", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "forensics.scan_domains", category: .forensics, backend: .zerophoenix, title: "C2 / Tracking Domain Scan",
        toolName: "forensics.scan_domains",
        actionFlow: "Matches domain/DNS list against embedded C2 and tracking IOCs",
        expectedOutcome: "Reports matched malicious/tracking domains or clean status",
        prereqs: nil,
        arg1Label: "Domains / DNS Log", arg1Placeholder: "example.com",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "apple.com", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "forensics.timeline", category: .forensics, backend: .zerophoenix, title: "Log Timeline Triage",
        toolName: "forensics.timeline",
        actionFlow: "Extracts errors, auth failures, and USB/ADB events from syslog/logcat",
        expectedOutcome: "Outputs triaged timeline summary with anomaly counts",
        prereqs: nil,
        arg1Label: "Log Text", arg1Placeholder: "Paste syslog / logcat...",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "ERROR auth denied\nusb adb connected", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "mobile.dex_inspect", category: .forensics, backend: .zerophoenix, title: "Inspect Android DEX File",
        toolName: "mobile.dex_inspect",
        actionFlow: "Parses Dalvik .dex header, checksum, string/type/method counts",
        expectedOutcome: "Outputs DEX version and structural table counts",
        prereqs: "Select a classes.dex file",
        arg1Label: "DEX Path", arg1Placeholder: "classes.dex",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "atk.status", category: .forensics, backend: .zerophoenix, title: "Android Test Kit Status",
        toolName: "atk.status",
        actionFlow: "Reports status of ingested Android Test Kit (ATK) modules",
        expectedOutcome: "Outputs loaded ATK count and harness readiness",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "atk.ingest", category: .forensics, backend: .zerophoenix, title: "Ingest Android Test Kit",
        toolName: "atk.ingest",
        actionFlow: "Scans Android Test Kit directory for manifests and test classes",
        expectedOutcome: "Indexes ATK tests and prints discovered module count",
        prereqs: "Select an ATK directory",
        arg1Label: "Kit Directory", arg1Placeholder: "/path/to/atk",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .directory),
    ZpxToolSpec(
        id: "atk.parse", category: .forensics, backend: .zerophoenix, title: "Parse ATK Manifest / Test",
        toolName: "atk.parse",
        actionFlow: "Parses Android package/test snippet for test cases and permissions",
        expectedOutcome: "Outputs extracted package name and test annotations",
        prereqs: nil,
        arg1Label: "Manifest / Test Text", arg1Placeholder: "package com.example;",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "atk.scaffold", category: .forensics, backend: .zerophoenix, title: "Scaffold ATK Harness",
        toolName: "atk.scaffold",
        actionFlow: "Generates an Android instrumentation test harness in VirtualRoot",
        expectedOutcome: "Writes scaffolded harness files to overlay",
        prereqs: nil,
        arg1Label: "Module Name", arg1Placeholder: "auth_test",
        arg2Label: "Target Package", arg2Placeholder: "com.example.app", defaultArg1: "auth_test", defaultArg2: "com.example.app", pickerMode: .none),
    ZpxToolSpec(
        id: "atk.instrument", category: .forensics, backend: .zerophoenix, title: "ATK Instrumentation Check",
        toolName: "atk.instrument",
        actionFlow: "Validates instrumentation runner target and arguments",
        expectedOutcome: "Outputs resolved am instrument command or validation error",
        prereqs: nil,
        arg1Label: "Target / Args", arg1Placeholder: "com.example.app",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "suite.status", category: .forensics, backend: .zerophoenix, title: "Mobile Test Suite Status",
        toolName: "suite.status",
        actionFlow: "Queries status of Mobile Test Suite runner and ingested suites",
        expectedOutcome: "Outputs suite count and automation readiness",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "suite.ingest", category: .forensics, backend: .zerophoenix, title: "Ingest Mobile Test Suite",
        toolName: "suite.ingest",
        actionFlow: "Scans Mobile Test Suite directory for test specs and configs",
        expectedOutcome: "Indexes suite files and reports discovered test count",
        prereqs: "Select a test suite directory",
        arg1Label: "Suite Directory", arg1Placeholder: "/path/to/suite",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .directory),
    ZpxToolSpec(
        id: "suite.scaffold", category: .forensics, backend: .zerophoenix, title: "Scaffold Test Suite",
        toolName: "suite.scaffold",
        actionFlow: "Creates a new Mobile Test Suite skeleton for android/ios",
        expectedOutcome: "Writes suite template into VirtualRoot overlay",
        prereqs: nil,
        arg1Label: "Suite Name", arg1Placeholder: "smoke_suite",
        arg2Label: "Target", arg2Placeholder: "android", defaultArg1: "smoke_suite", defaultArg2: "android", pickerMode: .none),
    ZpxToolSpec(
        id: "suite.automation_core", category: .forensics, backend: .zerophoenix, title: "Suite Automation Core",
        toolName: "suite.automation_core",
        actionFlow: "Dispatches automation core action (status/plan/verify)",
        expectedOutcome: "Outputs automation core state and action summary",
        prereqs: nil,
        arg1Label: "Action / Script", arg1Placeholder: "status",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "status", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "eco.status", category: .forensics, backend: .zerophoenix, title: "Android Ecosystem Status",
        toolName: "eco.status",
        actionFlow: "Reports status of Android Ecosystem analyzer",
        expectedOutcome: "Outputs ingested ecosystem project and manifest counts",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "eco.ingest", category: .forensics, backend: .zerophoenix, title: "Ingest Ecosystem Tree",
        toolName: "eco.ingest",
        actionFlow: "Walks multi-repo Android ecosystem tree for Gradle/Manifests",
        expectedOutcome: "Indexes manifests and reports discovered components",
        prereqs: "Select an Android ecosystem directory",
        arg1Label: "Ecosystem Directory", arg1Placeholder: "/path/to/eco",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .directory),
    ZpxToolSpec(
        id: "eco.manifests", category: .forensics, backend: .zerophoenix, title: "Inspect Ecosystem Manifests",
        toolName: "eco.manifests",
        actionFlow: "Lists parsed AndroidManifest.xml permissions and exported components",
        expectedOutcome: "Outputs manifest inventory and permission flags",
        prereqs: "Run Ingest Ecosystem Tree first",
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),

    // =========================================================================
    // 10. VirtualRoot & PTY (5 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "vroot.read", category: .vroot, backend: .zerophoenix, title: "Read Virtual / Host File",
        toolName: "vroot.read",
        actionFlow: "Reads Relative Path from VirtualRoot overlay (falling back to Host Root)",
        expectedOutcome: "Outputs file contents (redacted if sensitive)",
        prereqs: nil,
        arg1Label: "Relative Path", arg1Placeholder: "zerophoenix.cpp",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "zerophoenix.cpp", defaultArg2: "", pickerMode: .file),
    ZpxToolSpec(
        id: "vroot.write", category: .vroot, backend: .zerophoenix, title: "Write Overlay File",
        toolName: "vroot.write",
        actionFlow: "Writes Content to Relative Path inside isolated VirtualRoot overlay",
        expectedOutcome: "Stages file in overlay without modifying host disk until committed",
        prereqs: nil,
        arg1Label: "Relative Path", arg1Placeholder: "notes.txt",
        arg2Label: "Content", arg2Placeholder: "Hello", defaultArg1: "notes.txt", defaultArg2: "ZeroPhoenix overlay note", pickerMode: .none),
    ZpxToolSpec(
        id: "vroot.diff", category: .vroot, backend: .zerophoenix, title: "Pending Overlay Diff",
        toolName: "vroot.diff",
        actionFlow: "Compares VirtualRoot overlay files against Host Root",
        expectedOutcome: "Lists all staged/modified files pending commit",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "vroot.commit", category: .vroot, backend: .zerophoenix, title: "Commit Overlay to Host",
        toolName: "vroot.commit",
        actionFlow: "Atomically copies staged overlay files into Host Root",
        expectedOutcome: "Persists overlay changes to workspace (requires Unrestricted or Lease)",
        prereqs: "Requires Unrestricted toggle or FsCommitHost lease",
        arg1Label: "Confirm / Filter", arg1Placeholder: "(optional)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "pty.exec", category: .vroot, backend: .zerophoenix, title: "PTY Shell Exec",
        toolName: "pty.exec",
        actionFlow: "Spawns Binary Name with Command Line inside forkpty() pseudo-terminal",
        expectedOutcome: "Captures stdout/stderr and exit code",
        prereqs: nil,
        arg1Label: "Binary Name", arg1Placeholder: "ls",
        arg2Label: "Command Line", arg2Placeholder: "ls -la", defaultArg1: "ls", defaultArg2: "ls -la", pickerMode: .none),

    // =========================================================================
    // 11. Audit & Telemetry (2 tools)
    // =========================================================================
    ZpxToolSpec(
        id: "audit.json", category: .system, backend: .zerophoenix, title: "PropertyBroker Audit JSON",
        toolName: "audit.json",
        actionFlow: "Serializes PropertyBroker authorization decisions for this run",
        expectedOutcome: "Outputs JSON array of allowed/denied policy checks",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none),
    ZpxToolSpec(
        id: "metrics.snapshot", category: .system, backend: .zerophoenix, title: "RED Telemetry Snapshot",
        toolName: "metrics.snapshot",
        actionFlow: "Reads ObservabilityMetrics (Requests, Errors, Denials, Max Duration)",
        expectedOutcome: "Outputs reqs, errors, denials, and max_us counters",
        prereqs: nil,
        arg1Label: "Filter", arg1Placeholder: "(none)",
        arg2Label: nil, arg2Placeholder: nil, defaultArg1: "", defaultArg2: "", pickerMode: .none)
]

struct QuickBarItem: Identifiable {
    let id: String
    let label: String
    let icon: String
    let toolId: String
    let autoRun: Bool
}

let kQuickBarItems: [QuickBarItem] = [
    QuickBarItem(id: "qb.ai", label: "AI Goal", icon: "sparkles", toolId: "auto", autoRun: false),
    QuickBarItem(id: "qb.omni_status", label: "Omni Status", icon: "wrench.and.screwdriver", toolId: "omni.status", autoRun: true),
    QuickBarItem(id: "qb.adb", label: "ADB Devices", icon: "candybarphone", toolId: "omni.adb_devices", autoRun: true),
    QuickBarItem(id: "qb.fastboot", label: "Fastboot", icon: "bolt.horizontal.circle", toolId: "omni.fastboot_devices", autoRun: true),
    QuickBarItem(id: "qb.activate", label: "Activate iOS", icon: "iphone.radiowaves.left.and.right", toolId: "ios.activate", autoRun: true),
    QuickBarItem(id: "qb.actstate", label: "Act. State", icon: "checkmark.seal", toolId: "ios.activation_state", autoRun: true),
    QuickBarItem(id: "qb.pair", label: "Pair iOS", icon: "link.badge.plus", toolId: "ios.pair", autoRun: true),
    QuickBarItem(id: "qb.usb", label: "USB Scan", icon: "cable.connector", toolId: "usb.scan_bus", autoRun: true),
    QuickBarItem(id: "qb.ingest", label: "Ingest Dir", icon: "folder.badge.plus", toolId: "cpg.ingest_dir", autoRun: true),
    QuickBarItem(id: "qb.hotspots", label: "Hotspots", icon: "flame", toolId: "cpg.hotspots", autoRun: true),
    QuickBarItem(id: "qb.secrets", label: "Secrets", icon: "key", toolId: "sec.secrets", autoRun: true),
    QuickBarItem(id: "qb.disasm", label: "x86 Disasm", icon: "cpu", toolId: "disasm.x86", autoRun: true),
    QuickBarItem(id: "qb.audit", label: "Audit Log", icon: "doc.text.magnifyingglass", toolId: "audit.json", autoRun: true)
]

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}


// =============================================================================
// Theme System (4 Pro Command-Deck Themes)
// =============================================================================
enum ZpxThemeId: String, CaseIterable, Identifiable {
    case phoenixEmber = "Phoenix Ember"
    case cyberMatrix = "Cyber Matrix"
    case cobaltStealth = "Cobalt Stealth"
    case amethystNeon = "Amethyst Neon"
    case solarizedObsidian = "Solarized Obsidian"
    case titaniumLight = "Titanium Light"

    var id: String { rawValue }
}

struct ZpxTheme {
    let id: ZpxThemeId
    let colorScheme: ColorScheme
    let bgCanvas: Color
    let bgSidebar: Color
    let bgSurface: Color
    let bgElevated: Color
    let bgConsole: Color
    let border: Color
    let accent: Color
    let accentSecondary: Color
    let success: Color
    let warning: Color
    let danger: Color
    let textPrimary: Color
    let textSecondary: Color

    static func forId(_ id: ZpxThemeId) -> ZpxTheme {
        switch id {
        case .phoenixEmber:
            return ZpxTheme(
                id: id,
                colorScheme: .dark,
                bgCanvas: Color(red: 0.045, green: 0.052, blue: 0.075),
                bgSidebar: Color(red: 0.062, green: 0.072, blue: 0.105),
                bgSurface: Color(red: 0.085, green: 0.098, blue: 0.140),
                bgElevated: Color(red: 0.115, green: 0.132, blue: 0.185),
                bgConsole: Color(red: 0.030, green: 0.036, blue: 0.052),
                border: Color(red: 0.22, green: 0.25, blue: 0.34).opacity(0.65),
                accent: Color(red: 1.00, green: 0.36, blue: 0.18),
                accentSecondary: Color(red: 0.00, green: 0.88, blue: 1.00),
                success: Color(red: 0.18, green: 0.90, blue: 0.62),
                warning: Color(red: 1.00, green: 0.72, blue: 0.18),
                danger: Color(red: 1.00, green: 0.28, blue: 0.36),
                textPrimary: Color(red: 0.95, green: 0.96, blue: 0.99),
                textSecondary: Color(red: 0.62, green: 0.67, blue: 0.78)
            )
        case .cyberMatrix:
            return ZpxTheme(
                id: id,
                colorScheme: .dark,
                bgCanvas: Color(red: 0.025, green: 0.045, blue: 0.038),
                bgSidebar: Color(red: 0.035, green: 0.065, blue: 0.052),
                bgSurface: Color(red: 0.052, green: 0.092, blue: 0.075),
                bgElevated: Color(red: 0.072, green: 0.125, blue: 0.100),
                bgConsole: Color(red: 0.015, green: 0.028, blue: 0.022),
                border: Color(red: 0.05, green: 0.55, blue: 0.35).opacity(0.45),
                accent: Color(red: 0.00, green: 0.96, blue: 0.58),
                accentSecondary: Color(red: 0.36, green: 0.90, blue: 0.95),
                success: Color(red: 0.20, green: 1.00, blue: 0.55),
                warning: Color(red: 0.98, green: 0.82, blue: 0.22),
                danger: Color(red: 1.00, green: 0.30, blue: 0.35),
                textPrimary: Color(red: 0.92, green: 1.00, blue: 0.96),
                textSecondary: Color(red: 0.52, green: 0.76, blue: 0.65)
            )
        case .cobaltStealth:
            return ZpxTheme(
                id: id,
                colorScheme: .dark,
                bgCanvas: Color(red: 0.035, green: 0.050, blue: 0.095),
                bgSidebar: Color(red: 0.050, green: 0.070, blue: 0.130),
                bgSurface: Color(red: 0.075, green: 0.100, blue: 0.175),
                bgElevated: Color(red: 0.105, green: 0.138, blue: 0.235),
                bgConsole: Color(red: 0.022, green: 0.032, blue: 0.062),
                border: Color(red: 0.22, green: 0.35, blue: 0.65).opacity(0.55),
                accent: Color(red: 0.26, green: 0.56, blue: 1.00),
                accentSecondary: Color(red: 0.68, green: 0.42, blue: 1.00),
                success: Color(red: 0.20, green: 0.88, blue: 0.64),
                warning: Color(red: 1.00, green: 0.74, blue: 0.24),
                danger: Color(red: 1.00, green: 0.32, blue: 0.42),
                textPrimary: Color(red: 0.95, green: 0.97, blue: 1.00),
                textSecondary: Color(red: 0.60, green: 0.68, blue: 0.84)
            )
        case .amethystNeon:
            return ZpxTheme(
                id: id,
                colorScheme: .dark,
                bgCanvas: Color(red: 0.048, green: 0.032, blue: 0.088),
                bgSidebar: Color(red: 0.068, green: 0.045, blue: 0.125),
                bgSurface: Color(red: 0.095, green: 0.065, blue: 0.170),
                bgElevated: Color(red: 0.132, green: 0.092, blue: 0.228),
                bgConsole: Color(red: 0.030, green: 0.020, blue: 0.056),
                border: Color(red: 0.52, green: 0.28, blue: 0.85).opacity(0.48),
                accent: Color(red: 0.88, green: 0.30, blue: 1.00),
                accentSecondary: Color(red: 0.08, green: 0.92, blue: 0.96),
                success: Color(red: 0.22, green: 0.94, blue: 0.66),
                warning: Color(red: 1.00, green: 0.76, blue: 0.22),
                danger: Color(red: 1.00, green: 0.28, blue: 0.48),
                textPrimary: Color(red: 0.96, green: 0.94, blue: 1.00),
                textSecondary: Color(red: 0.70, green: 0.62, blue: 0.86)
            )
        case .solarizedObsidian:
            return ZpxTheme(
                id: id,
                colorScheme: .dark,
                bgCanvas: Color(red: 0.015, green: 0.085, blue: 0.110),
                bgSidebar: Color(red: 0.022, green: 0.112, blue: 0.145),
                bgSurface: Color(red: 0.032, green: 0.145, blue: 0.185),
                bgElevated: Color(red: 0.048, green: 0.185, blue: 0.235),
                bgConsole: Color(red: 0.008, green: 0.055, blue: 0.072),
                border: Color(red: 0.18, green: 0.42, blue: 0.48).opacity(0.55),
                accent: Color(red: 0.95, green: 0.62, blue: 0.14),
                accentSecondary: Color(red: 0.16, green: 0.78, blue: 0.74),
                success: Color(red: 0.52, green: 0.78, blue: 0.20),
                warning: Color(red: 0.96, green: 0.72, blue: 0.18),
                danger: Color(red: 0.92, green: 0.28, blue: 0.24),
                textPrimary: Color(red: 0.93, green: 0.95, blue: 0.92),
                textSecondary: Color(red: 0.58, green: 0.70, blue: 0.72)
            )
        case .titaniumLight:
            return ZpxTheme(
                id: id,
                colorScheme: .light,
                bgCanvas: Color(red: 0.945, green: 0.955, blue: 0.975),
                bgSidebar: Color(red: 0.910, green: 0.925, blue: 0.955),
                bgSurface: Color.white,
                bgElevated: Color(red: 0.965, green: 0.972, blue: 0.988),
                bgConsole: Color(red: 0.08, green: 0.10, blue: 0.14),
                border: Color(red: 0.78, green: 0.82, blue: 0.89),
                accent: Color(red: 0.88, green: 0.28, blue: 0.12),
                accentSecondary: Color(red: 0.12, green: 0.45, blue: 0.90),
                success: Color(red: 0.08, green: 0.62, blue: 0.38),
                warning: Color(red: 0.82, green: 0.50, blue: 0.04),
                danger: Color(red: 0.85, green: 0.16, blue: 0.22),
                textPrimary: Color(red: 0.08, green: 0.11, blue: 0.18),
                textSecondary: Color(red: 0.36, green: 0.42, blue: 0.52)
            )
        }
    }
}

struct HostBinaryItem: Identifiable, Hashable {
    let id: String
    let name: String
    let dir: String
}

struct CommandHistoryEntry: Identifiable, Hashable {
    let id = UUID()
    let label: String
    let command: String
    let exitCode: Int32
    let durationMs: Int
}


struct ZpxCatalogActionDTO: Codable {
    let id: String
    let category: String
    let backend: String
    let title: String
    let toolName: String
    let actionFlow: String
    let expectedOutcome: String
    let prereqs: String?
    let arg1Label: String
    let arg1Placeholder: String
    let arg2Label: String?
    let arg2Placeholder: String?
    let defaultArg1: String
    let defaultArg2: String
    let pickerMode: String
}

struct ZpxComboStep: Identifiable, Codable, Hashable {
    var id: String = UUID().uuidString
    var title: String
    var command: String

    enum CodingKeys: String, CodingKey {
        case title, command
    }
}

struct ZpxComboSpec: Identifiable, Codable, Hashable {
    var id: String
    var title: String
    var category: String
    var summary: String
    var stopOnError: Bool
    var steps: [ZpxComboStep]
    var isCustom: Bool? = false
}

struct ConnectedDeviceChip: Identifiable, Hashable, Sendable {
    let id: String
    let platform: String // "iOS" or "Android"
    let name: String
    let state: String
    var icon: String {
        switch platform {
        case "iOS": return "iphone"
        case "Android": return "candybarphone"
        default: return "bolt.horizontal.circle.fill"
        }
    }
    var shortId: String {
        if id.count <= 14 { return id }
        return String(id.prefix(8)) + "…" + String(id.suffix(4))
    }
}

enum OutputViewMode: String, CaseIterable, Identifiable, Sendable {
    case raw = "Raw"
    case structured = "Structured"
    case diff = "Diff"
    var id: String { rawValue }
}

struct StructuredOutputRow: Identifiable, Sendable {
    let id: Int
    let key: String
    let value: String
}

struct OutputDiffLine: Identifiable, Sendable {
    enum Kind: Sendable {
        case added
        case removed
        case context
    }
    let id: Int
    let kind: Kind
    let text: String
}

struct RunLedgerEntry: Identifiable, Codable, Sendable {
    let id: Int64
    let tsMs: Int64
    let plane: String
    let actionId: String
    let targetId: String
    let command: String
    let exitCode: Int32
    let durationMs: Int
    let outputHash: String
    let outputPreview: String
    let fullOutput: String

    var formattedDate: String {
        let date = Date(timeIntervalSince1970: TimeInterval(tsMs) / 1000.0)
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f.string(from: date)
    }
}

final class RunLedgerStore: @unchecked Sendable {
    private let lock = NSLock()
    private var db: OpaquePointer?
    let dbPath: String

    init() {
        let appSup = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let dir = appSup.appendingPathComponent("ZeroPhoenix", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.dbPath = dir.appendingPathComponent("run_ledger.sqlite").path
        openAndInit()
    }

    deinit {
        lock.withLock {
            if let db = db {
                sqlite3_close(db)
                self.db = nil
            }
        }
    }

    private func openAndInit() {
        lock.withLock {
            var handle: OpaquePointer?
            guard sqlite3_open(dbPath, &handle) == SQLITE_OK, let handle = handle else {
                if let handle = handle { sqlite3_close(handle) }
                return
            }
            self.db = handle
            let sql = """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms INTEGER NOT NULL,
                plane TEXT NOT NULL,
                action_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                command TEXT NOT NULL,
                exit_code INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                output_hash TEXT NOT NULL,
                output_preview TEXT NOT NULL,
                full_output TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_runs_plane_ts ON runs(plane, ts_ms DESC);
            """
            sqlite3_exec(handle, sql, nil, nil, nil)
            // Migrate older core DBs that lacked full_output
            sqlite3_exec(handle, "ALTER TABLE runs ADD COLUMN full_output TEXT NOT NULL DEFAULT '';", nil, nil, nil)
        }
    }

    static func fnv1a64Hex(_ text: String) -> String {
        var h: UInt64 = 14695981039346656037
        for b in text.utf8 {
            h ^= UInt64(b)
            h = h &* 1099511628211
        }
        return String(format: "%016llx", h)
    }

    func record(
        plane: String,
        actionId: String,
        targetId: String,
        command: String,
        exitCode: Int32,
        durationMs: Int,
        fullOutput: String
    ) {
        let tsMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        let hash = Self.fnv1a64Hex(fullOutput)
        let preview = fullOutput
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .prefix(240)
        let clippedFull = fullOutput.count > 250_000 ? String(fullOutput.prefix(250_000)) + "\n…[truncated at 250KB]" : fullOutput

        lock.withLock {
            guard let db = db else { return }
            let sql = """
            INSERT INTO runs (ts_ms, plane, action_id, target_id, command, exit_code, duration_ms, output_hash, output_preview, full_output)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt = stmt else { return }
            defer { sqlite3_finalize(stmt) }
            let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

            sqlite3_bind_int64(stmt, 1, tsMs)
            sqlite3_bind_text(stmt, 2, (plane as NSString).utf8String, -1, transient)
            sqlite3_bind_text(stmt, 3, (actionId as NSString).utf8String, -1, transient)
            sqlite3_bind_text(stmt, 4, (targetId as NSString).utf8String, -1, transient)
            sqlite3_bind_text(stmt, 5, (command as NSString).utf8String, -1, transient)
            sqlite3_bind_int(stmt, 6, exitCode)
            sqlite3_bind_int64(stmt, 7, Int64(durationMs))
            sqlite3_bind_text(stmt, 8, (hash as NSString).utf8String, -1, transient)
            sqlite3_bind_text(stmt, 9, (String(preview) as NSString).utf8String, -1, transient)
            sqlite3_bind_text(stmt, 10, (clippedFull as NSString).utf8String, -1, transient)
            _ = sqlite3_step(stmt)
        }
    }

    func fetchRecent(plane: String?, query: String, limit: Int = 150) -> [RunLedgerEntry] {
        lock.withLock {
            guard let db = db else { return [] }
            var clauses: [String] = []
            if let plane = plane, !plane.isEmpty {
                clauses.append("plane = ?")
            }
            let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                clauses.append("(action_id LIKE ? OR command LIKE ? OR target_id LIKE ? OR output_preview LIKE ?)")
            }
            let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
            let sql = """
            SELECT id, ts_ms, plane, action_id, target_id, command, exit_code, duration_ms, output_hash, output_preview, full_output
            FROM runs \(whereSQL)
            ORDER BY id DESC LIMIT ?;
            """
            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt = stmt else { return [] }
            defer { sqlite3_finalize(stmt) }
            let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

            var idx: Int32 = 1
            if let plane = plane, !plane.isEmpty {
                sqlite3_bind_text(stmt, idx, (plane as NSString).utf8String, -1, transient)
                idx += 1
            }
            if !q.isEmpty {
                let pat = "%\(q)%"
                for _ in 0..<4 {
                    sqlite3_bind_text(stmt, idx, (pat as NSString).utf8String, -1, transient)
                    idx += 1
                }
            }
            sqlite3_bind_int(stmt, idx, Int32(limit))

            func colStr(_ col: Int32) -> String {
                guard let ptr = sqlite3_column_text(stmt, col) else { return "" }
                return String(cString: ptr)
            }

            var out: [RunLedgerEntry] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                out.append(RunLedgerEntry(
                    id: sqlite3_column_int64(stmt, 0),
                    tsMs: sqlite3_column_int64(stmt, 1),
                    plane: colStr(2),
                    actionId: colStr(3),
                    targetId: colStr(4),
                    command: colStr(5),
                    exitCode: sqlite3_column_int(stmt, 6),
                    durationMs: Int(sqlite3_column_int64(stmt, 7)),
                    outputHash: colStr(8),
                    outputPreview: colStr(9),
                    fullOutput: colStr(10)
                ))
            }
            return out
        }
    }

    func clearAll() {
        lock.withLock {
            guard let db = db else { return }
            sqlite3_exec(db, "DELETE FROM runs;", nil, nil, nil)
        }
    }
}

final class IOKitUSBHotplugMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.zerophoenix.iokit.usb", qos: .utility)
    private var notifyPort: IONotificationPortRef?
    private var addedIterator: io_iterator_t = 0
    private var removedIterator: io_iterator_t = 0
    private var debounceWork: DispatchWorkItem?
    private let onEvent: @Sendable (String) -> Void
    private var isStarted = false

    init(onEvent: @escaping @Sendable (String) -> Void) {
        self.onEvent = onEvent
    }

    @discardableResult
    func start() -> Bool {
        guard !isStarted else { return true }
        guard let port = IONotificationPortCreate(kIOMainPortDefault) else { return false }
        IONotificationPortSetDispatchQueue(port, queue)
        self.notifyPort = port

        let ctx = Unmanaged.passUnretained(self).toOpaque()

        let addedCallback: IOServiceMatchingCallback = { refcon, iterator in
            guard let refcon = refcon else { return }
            let monitor = Unmanaged<IOKitUSBHotplugMonitor>.fromOpaque(refcon).takeUnretainedValue()
            let count = IOKitUSBHotplugMonitor.drainIterator(iterator)
            if count > 0 { monitor.scheduleNotification("attached") }
        }

        let removedCallback: IOServiceMatchingCallback = { refcon, iterator in
            guard let refcon = refcon else { return }
            let monitor = Unmanaged<IOKitUSBHotplugMonitor>.fromOpaque(refcon).takeUnretainedValue()
            let count = IOKitUSBHotplugMonitor.drainIterator(iterator)
            if count > 0 { monitor.scheduleNotification("detached") }
        }

        let matchAdd = IOServiceMatching("IOUSBHostDevice")
        let kr1 = IOServiceAddMatchingNotification(port, kIOFirstMatchNotification, matchAdd, addedCallback, ctx, &addedIterator)
        if kr1 == KERN_SUCCESS {
            _ = Self.drainIterator(addedIterator)
        }

        let matchRem = IOServiceMatching("IOUSBHostDevice")
        let kr2 = IOServiceAddMatchingNotification(port, kIOTerminatedNotification, matchRem, removedCallback, ctx, &removedIterator)
        if kr2 == KERN_SUCCESS {
            _ = Self.drainIterator(removedIterator)
        }

        isStarted = (kr1 == KERN_SUCCESS || kr2 == KERN_SUCCESS)
        return isStarted
    }

    func stop() {
        debounceWork?.cancel()
        debounceWork = nil
        if addedIterator != 0 {
            IOObjectRelease(addedIterator)
            addedIterator = 0
        }
        if removedIterator != 0 {
            IOObjectRelease(removedIterator)
            removedIterator = 0
        }
        if let port = notifyPort {
            IONotificationPortDestroy(port)
            notifyPort = nil
        }
        isStarted = false
    }

    deinit {
        stop()
    }

    private static func drainIterator(_ iterator: io_iterator_t) -> Int {
        var count = 0
        while case let service = IOIteratorNext(iterator), service != 0 {
            count += 1
            IOObjectRelease(service)
        }
        return count
    }

    private func scheduleNotification(_ eventKind: String) {
        debounceWork?.cancel()
        let callback = onEvent
        let item = DispatchWorkItem {
            callback(eventKind)
        }
        debounceWork = item
        queue.asyncAfter(deadline: .now() + 0.25, execute: item)
    }

    /// Directly inspects the IOKit USB registry for low-level bootloader/rescue devices (zero subprocesses).
    static func scanLowLevelUSBDevices() -> [ConnectedDeviceChip] {
        var iterator: io_iterator_t = 0
        guard let matching = IOServiceMatching("IOUSBHostDevice") else { return [] }
        guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS else { return [] }
        defer { IOObjectRelease(iterator) }

        var chips: [ConnectedDeviceChip] = []
        while case let service = IOIteratorNext(iterator), service != 0 {
            defer { IOObjectRelease(service) }
            let vid = (IORegistryEntryCreateCFProperty(service, "idVendor" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? NSNumber)?.uint16Value ?? 0
            let pid = (IORegistryEntryCreateCFProperty(service, "idProduct" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? NSNumber)?.uint16Value ?? 0
            guard vid != 0 else { continue }

            let mode: (platform: String, label: String)? = {
                switch (vid, pid) {
                case (0x05AC, 0x1227): return ("DFU", "Apple DFU")
                case (0x05AC, 0x1281): return ("Recovery", "Apple Recovery/iBoot")
                case (0x05AC, 0x1222): return ("DFU", "Apple WTF")
                case (0x05C6, 0x9008): return ("EDL", "Qualcomm EDL 9008")
                case (0x05C6, 0x9091): return ("EDL", "Qualcomm Diag")
                case (0x0E8D, 0x0003): return ("BROM", "MediaTek BROM")
                case (0x0E8D, 0x2000): return ("BROM", "MediaTek Preloader")
                case (0x04E8, 0x685D): return ("Odin", "Samsung Download")
                case (0x18D1, 0xD00D), (0x18D1, 0x4EE0): return ("Fastboot", "Android Fastboot")
                default: return nil
                }
            }()
            guard let m = mode else { continue }

            let prodName = (IORegistryEntryCreateCFProperty(service, "USB Product Name" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String)
                ?? m.label
            let serial = (IORegistryEntryCreateCFProperty(service, "USB Serial Number" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String)
                ?? String(format: "%04X:%04X", vid, pid)

            chips.append(ConnectedDeviceChip(
                id: serial,
                platform: m.platform,
                name: prodName.isEmpty ? m.label : prodName,
                state: m.platform.lowercased()
            ))
        }
        return chips
    }
}

final class PTYSessionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var masterFd: Int32 = -1

    func setMasterFd(_ fd: Int32) {
        lock.withLock {
            masterFd = fd
        }
    }

    func clearIfMatches(_ fd: Int32) {
        lock.withLock {
            if masterFd == fd { masterFd = -1 }
        }
    }

    func writeString(_ text: String) {
        let fd: Int32 = lock.withLock { masterFd }
        guard fd >= 0, let data = text.data(using: .utf8) else { return }
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var written = 0
            while written < data.count {
                let n = Darwin.write(fd, base.advanced(by: written), data.count - written)
                if n <= 0 { break }
                written += n
            }
        }
    }
}

enum ANSIOutputRenderer {
    static let defaultFg = Color(red: 0.90, green: 0.95, blue: 0.98)

    private static func fgColor(for code: Int) -> Color? {
        switch code {
        case 30: return Color(red: 0.35, green: 0.38, blue: 0.44)
        case 31: return Color(red: 0.96, green: 0.42, blue: 0.42)
        case 32: return Color(red: 0.40, green: 0.88, blue: 0.56)
        case 33: return Color(red: 0.96, green: 0.78, blue: 0.36)
        case 34: return Color(red: 0.44, green: 0.68, blue: 0.98)
        case 35: return Color(red: 0.82, green: 0.56, blue: 0.96)
        case 36: return Color(red: 0.36, green: 0.86, blue: 0.92)
        case 37: return Color(red: 0.90, green: 0.94, blue: 0.98)
        case 90: return Color(red: 0.56, green: 0.60, blue: 0.68)
        case 91: return Color(red: 1.00, green: 0.54, blue: 0.54)
        case 92: return Color(red: 0.52, green: 0.96, blue: 0.68)
        case 93: return Color(red: 1.00, green: 0.88, blue: 0.48)
        case 94: return Color(red: 0.58, green: 0.80, blue: 1.00)
        case 95: return Color(red: 0.92, green: 0.68, blue: 1.00)
        case 96: return Color(red: 0.50, green: 0.94, blue: 0.98)
        case 97: return Color.white
        default: return nil
        }
    }

    private static func bgColor(for code: Int) -> Color? {
        switch code {
        case 40: return Color.black.opacity(0.45)
        case 41, 101: return Color(red: 0.80, green: 0.20, blue: 0.20).opacity(0.32)
        case 42, 102: return Color(red: 0.18, green: 0.65, blue: 0.32).opacity(0.30)
        case 43, 103: return Color(red: 0.78, green: 0.58, blue: 0.14).opacity(0.30)
        case 44, 104: return Color(red: 0.20, green: 0.44, blue: 0.82).opacity(0.32)
        case 45, 105: return Color(red: 0.58, green: 0.28, blue: 0.78).opacity(0.32)
        case 46, 106: return Color(red: 0.16, green: 0.62, blue: 0.70).opacity(0.30)
        case 47, 107: return Color.white.opacity(0.18)
        default: return nil
        }
    }

    static func stripANSI(_ input: String) -> String {
        let normalized = input.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "")
        guard normalized.contains("\u{001B}") else { return normalized }
        var out = ""
        out.reserveCapacity(normalized.count)
        let scalars = Array(normalized.unicodeScalars)
        var i = 0
        while i < scalars.count {
            if scalars[i].value == 0x1B {
                i += 1
                if i < scalars.count && scalars[i] == "[" {
                    i += 1
                    while i < scalars.count {
                        let v = scalars[i].value
                        i += 1
                        if v >= 0x40 && v <= 0x7E { break }
                    }
                } else if i < scalars.count && scalars[i] == "]" {
                    i += 1
                    while i < scalars.count {
                        if scalars[i].value == 0x07 { i += 1; break }
                        if scalars[i].value == 0x1B && i + 1 < scalars.count && scalars[i + 1] == "\\" {
                            i += 2; break
                        }
                        i += 1
                    }
                }
                continue
            }
            out.unicodeScalars.append(scalars[i])
            i += 1
        }
        return out
    }

    static func attributedString(from input: String) -> AttributedString {
        let normalized = input.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "")
        guard normalized.contains("\u{001B}") else {
            var plain = AttributedString(normalized)
            plain.foregroundColor = defaultFg
            return plain
        }

        // Guard against massive multi-megabyte ANSI parses blocking UI frame time
        if normalized.count > 160_000 {
            var plain = AttributedString(stripANSI(normalized))
            plain.foregroundColor = defaultFg
            return plain
        }

        var result = AttributedString()
        var currentFg: Color = defaultFg
        var currentBg: Color? = nil
        var isBold = false
        var isDim = false
        var isUnderline = false

        let scalars = Array(normalized.unicodeScalars)
        var i = 0
        var chunk = ""

        func flushChunk() {
            guard !chunk.isEmpty else { return }
            var seg = AttributedString(chunk)
            seg.foregroundColor = isDim ? currentFg.opacity(0.65) : currentFg
            if let bg = currentBg { seg.backgroundColor = bg }
            if isBold { seg.font = .system(size: 12, weight: .bold, design: .monospaced) }
            if isUnderline { seg.underlineStyle = .single }
            result.append(seg)
            chunk.removeAll(keepingCapacity: true)
        }

        while i < scalars.count {
            if scalars[i].value == 0x1B {
                flushChunk()
                i += 1
                if i < scalars.count && scalars[i] == "[" {
                    i += 1
                    var seq = ""
                    var finalChar: UnicodeScalar = "m"
                    while i < scalars.count {
                        let sc = scalars[i]
                        i += 1
                        if sc.value >= 0x40 && sc.value <= 0x7E {
                            finalChar = sc
                            break
                        }
                        seq.unicodeScalars.append(sc)
                    }
                    if finalChar == "m" {
                        let codes = seq.isEmpty ? [0] : seq.split(separator: ";").compactMap { Int($0) }
                        for code in (codes.isEmpty ? [0] : codes) {
                            switch code {
                            case 0:
                                currentFg = defaultFg; currentBg = nil; isBold = false; isDim = false; isUnderline = false
                            case 1: isBold = true
                            case 2: isDim = true
                            case 4: isUnderline = true
                            case 22: isBold = false; isDim = false
                            case 24: isUnderline = false
                            case 39: currentFg = defaultFg
                            case 49: currentBg = nil
                            default:
                                if let fg = fgColor(for: code) { currentFg = fg }
                                else if let bg = bgColor(for: code) { currentBg = bg }
                            }
                        }
                    }
                } else if i < scalars.count && scalars[i] == "]" {
                    i += 1
                    while i < scalars.count {
                        if scalars[i].value == 0x07 { i += 1; break }
                        if scalars[i].value == 0x1B && i + 1 < scalars.count && scalars[i + 1] == "\\" {
                            i += 2; break
                        }
                        i += 1
                    }
                }
                continue
            }
            chunk.unicodeScalars.append(scalars[i])
            i += 1
        }
        flushChunk()
        return result
    }
}

enum ZpxDAGNodeStatus: String, Sendable {
    case pending = "PENDING"
    case running = "RUNNING"
    case succeeded = "OK"
    case failed = "FAIL"
    case skipped = "SKIP"
}

struct ZpxDAGNodeSpec: Identifiable, Codable, Hashable, Sendable {
    let id: String
    let title: String
    let command: String
    let dependsOn: [String]
    let runIf: String // "all_succeeded", "always", "any_failed"
    let retries: Int
    let fanOutDevices: Bool
}

struct ZpxDAGWorkflowSpec: Identifiable, Codable, Hashable, Sendable {
    let id: String
    let title: String
    let plane: String // "mobile" or "software"
    let summary: String
    let nodes: [ZpxDAGNodeSpec]
}

struct ZpxDAGNodeRuntime: Identifiable, Sendable {
    let id: String
    var status: ZpxDAGNodeStatus = .pending
    var exitCode: Int32 = 0
    var durationMs: Int = 0
    var attempts: Int = 0
    var detail: String = ""
}

let kBuiltInDAGWorkflows: [ZpxDAGWorkflowSpec] = [
    ZpxDAGWorkflowSpec(
        id: "dag.mobile.fleet_fanout",
        title: "Multi-Device Fleet Health Fan-Out",
        plane: "mobile",
        summary: "Fans out in parallel across every connected USB iOS/Android device, then aggregates a fleet status summary.",
        nodes: [
            ZpxDAGNodeSpec(id: "usb_bus", title: "IOKit USB Bus Snapshot", command: #"ioreg -p IOUSB -w0 -l | grep -E 'USB Product Name|idVendor|idProduct' | head -n 30 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "device_probe", title: "Parallel Device Telemetry Fan-Out", command: #"if [ "$ZPX_TARGET_PLATFORM" = "iOS" ]; then ideviceinfo -u "$ZPX_TARGET_DEVICE" 2>/dev/null | grep -E 'DeviceName|ProductType|ProductVersion|HardwareModel' || echo "iOS $ZPX_TARGET_DEVICE"; elif [ "$ZPX_TARGET_PLATFORM" = "Android" ]; then adb -s "$ZPX_TARGET_DEVICE" shell 'echo Model=$(getprop ro.product.model) Android=$(getprop ro.build.version.release) Patch=$(getprop ro.build.version.security_patch)'; else echo "Target=$ZPX_TARGET_DEVICE Platform=$ZPX_TARGET_PLATFORM"; fi"#, dependsOn: ["usb_bus"], runIf: "always", retries: 1, fanOutDevices: true),
            ZpxDAGNodeSpec(id: "fleet_summary", title: "Fleet Audit Summary", command: #"echo "Fleet probe completed at $(date -u +%Y-%m-%dT%H:%M:%SZ)""#, dependsOn: ["device_probe"], runIf: "always", retries: 0, fanOutDevices: false)
        ]
    ),
    ZpxDAGWorkflowSpec(
        id: "dag.mobile.ios_audit",
        title: "iOS Lockdown & CoreDevice Audit DAG",
        plane: "mobile",
        summary: "Runs parallel libimobiledevice + CoreDevice/pymobiledevice3 checks and captures device state.",
        nodes: [
            ZpxDAGNodeSpec(id: "usbmux", title: "Check usbmuxd & Paired UDIDs", command: #"idevice_id -l 2>&1 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "devicectl", title: "CoreDevice / pymobiledevice3 List", command: #"devicectl_helper.sh list 2>&1 | head -n 40 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "lockdown_diag", title: "Device Lockdown Probe", command: #"U=$(idevice_id -l 2>/dev/null | head -n 1); if [ -n "$U" ]; then ideviceinfo -u "$U" 2>&1 | grep -E 'DeviceName|ProductType|ProductVersion|ActivationState|BuildVersion'; else echo 'No iOS device connected'; fi"#, dependsOn: ["usbmux", "devicectl"], runIf: "always", retries: 1, fanOutDevices: false)
        ]
    ),
    ZpxDAGWorkflowSpec(
        id: "dag.mobile.android_security",
        title: "Android ADB Fleet Security DAG",
        plane: "mobile",
        summary: "Parallel ADB state, SELinux, verified boot, and bootloader lock audit across connected Android devices.",
        nodes: [
            ZpxDAGNodeSpec(id: "adb_list", title: "Enumerate ADB Devices", command: #"adb devices -l 2>&1 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "android_sec", title: "Security & Verified Boot Fan-Out", command: #"if [ "$ZPX_TARGET_PLATFORM" = "Android" ]; then adb -s "$ZPX_TARGET_DEVICE" shell 'echo SELinux=$(getenforce) Boot=$(getprop ro.boot.verifiedbootstate) FlashLock=$(getprop ro.boot.flash.locked) Build=$(getprop ro.build.fingerprint)'; else echo 'Skipping non-Android target'; fi"#, dependsOn: ["adb_list"], runIf: "always", retries: 1, fanOutDevices: true)
        ]
    ),
    ZpxDAGWorkflowSpec(
        id: "dag.software.macos_security",
        title: "macOS Security & Posture Audit DAG",
        plane: "software",
        summary: "Executes parallel SIP, Gatekeeper, FileVault, Firewall, and LaunchAgent checks simultaneously.",
        nodes: [
            ZpxDAGNodeSpec(id: "sip", title: "SIP & Gatekeeper Status", command: #"csrutil status 2>&1; spctl --status 2>&1 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "fw", title: "Application Firewall & FileVault", command: #"/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1; fdesetup status 2>&1 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "agents", title: "User LaunchAgents Inventory", command: #"ls -la ~/Library/LaunchAgents 2>/dev/null | head -n 25 || echo 'None'"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "report", title: "Posture Gate Summary", command: #"echo "macOS $(sw_vers -productVersion) ($(uname -m)) security posture audit complete.""#, dependsOn: ["sip", "fw", "agents"], runIf: "always", retries: 0, fanOutDevices: false)
        ]
    ),
    ZpxDAGWorkflowSpec(
        id: "dag.software.toolchain_health",
        title: "Parallel Dev & Toolchain Health DAG",
        plane: "software",
        summary: "Checks Swift, Clang, Git, Python, and Homebrew in parallel waves with instant version aggregation.",
        nodes: [
            ZpxDAGNodeSpec(id: "swift_clang", title: "Swift & Clang Compilers", command: #"swift --version | head -n 1; clang++ --version | head -n 1"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "git_py", title: "Git & Python Runtimes", command: #"git --version; python3 --version"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "brew", title: "Homebrew & Disk Free", command: #"brew --version 2>/dev/null | head -n 1 || echo 'brew not installed'; df -H / | awk 'NR==2{print "Disk Free: "$4" ("$5" used)"}'"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "done", title: "Toolchain Ready Check", command: #"echo "All parallel toolchain probes finished on $(hostname)""#, dependsOn: ["swift_clang", "git_py", "brew"], runIf: "all_succeeded", retries: 0, fanOutDevices: false)
        ]
    ),
    ZpxDAGWorkflowSpec(
        id: "dag.software.net_storage",
        title: "Network & Storage Diagnostics DAG",
        plane: "software",
        summary: "Parallel active interfaces, DNS resolvers, listening ports, and APFS volume health.",
        nodes: [
            ZpxDAGNodeSpec(id: "net_if", title: "Interfaces & Default Route", command: #"route -n get default 2>/dev/null | grep -E 'gateway|interface'; scutil --dns | grep 'nameserver\[' | head -n 6"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "ports", title: "Listening TCP Sockets", command: #"lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | head -n 20 || true"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "apfs", title: "APFS & Volume Summary", command: #"diskutil apfs list 2>/dev/null | grep -E 'Container|Capacity|Name:' | head -n 20 || df -H"#, dependsOn: [], runIf: "all_succeeded", retries: 0, fanOutDevices: false),
            ZpxDAGNodeSpec(id: "net_done", title: "Diagnostics Complete", command: #"echo "Parallel Network & Storage DAG complete at $(date +%H:%M:%S)""#, dependsOn: ["net_if", "ports", "apfs"], runIf: "always", retries: 0, fanOutDevices: false)
        ]
    )
]

final class EvidenceVaultStore: @unchecked Sendable {
    let rootDir: URL

    init() {
        let appSup = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        self.rootDir = appSup.appendingPathComponent("ZeroPhoenix/vault", isDirectory: true)
        try? FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)
    }

    struct Manifest: Codable {
        let bundleId: String
        let createdAtUTC: String
        let plane: String
        let title: String
        let exitCode: Int32
        let durationMs: Int
        let fnv1a64Hash: String
        let outputBytes: Int
    }

    @discardableResult
    func saveBundle(plane: String, title: String, exitCode: Int32, durationMs: Int, output: String) -> URL? {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd_HHmmss"
        let safeTitle = title.lowercased().map { $0.isLetter || $0.isNumber ? $0 : "_" }.prefix(36)
        let bundleId = "\(f.string(from: Date()))_\(String(safeTitle))"
        let dir = rootDir.appendingPathComponent(bundleId, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let clean = ANSIOutputRenderer.stripANSI(output)
            let outURL = dir.appendingPathComponent("output.log")
            try clean.write(to: outURL, atomically: true, encoding: .utf8)

            let iso = ISO8601DateFormatter().string(from: Date())
            let manifest = Manifest(
                bundleId: bundleId,
                createdAtUTC: iso,
                plane: plane,
                title: title,
                exitCode: exitCode,
                durationMs: durationMs,
                fnv1a64Hash: RunLedgerStore.fnv1a64Hex(clean),
                outputBytes: clean.utf8.count
            )
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            let mData = try enc.encode(manifest)
            try mData.write(to: dir.appendingPathComponent("manifest.json"))
            return dir
        } catch {
            return nil
        }
    }
}

struct ZpxPluginParam: Identifiable, Codable, Hashable, Sendable {
    let name: String
    let label: String
    let type: String // "string", "bool", "enum", "file"
    let defaultValue: String
    let options: [String]?
    var id: String { name }
}

struct ZpxPluginAction: Identifiable, Codable, Hashable, Sendable {
    let id: String
    let title: String
    let plane: String // "mobile" or "software"
    let summary: String
    let commandTemplate: String
    let params: [ZpxPluginParam]
}

struct ZpxPluginPack: Identifiable, Codable, Hashable, Sendable {
    let id: String
    let name: String
    let version: String
    let author: String
    let actions: [ZpxPluginAction]
}

final class ZpxPluginStore: @unchecked Sendable {
    let pluginsDir: URL

    init() {
        let appSup = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        self.pluginsDir = appSup.appendingPathComponent("ZeroPhoenix/plugins", isDirectory: true)
        try? FileManager.default.createDirectory(at: pluginsDir, withIntermediateDirectories: true)
        seedStarterPackIfEmpty()
    }

    private func seedStarterPackIfEmpty() {
        let existing = (try? FileManager.default.contentsOfDirectory(at: pluginsDir, includingPropertiesForKeys: nil)) ?? []
        if existing.contains(where: { $0.pathExtension == "json" }) { return }
        let starter = ZpxPluginPack(
            id: "zpx.starter.typed",
            name: "ZeroPhoenix Starter Typed Pack",
            version: "1.0.0",
            author: "ZeroPhoenix",
            actions: [
                ZpxPluginAction(
                    id: "plugin.software.port_probe",
                    title: "Typed TCP Port & TLS Probe",
                    plane: "software",
                    summary: "Checks TCP reachability and optional TLS certificate chain on any host:port.",
                    commandTemplate: #"nc -z -v -G 3 "${host}" "${port}" 2>&1; if [ "${check_tls}" = "true" ]; then echo | openssl s_client -servername "${host}" -connect "${host}:${port}" 2>/dev/null | openssl x509 -noout -subject -issuer -dates; fi"#,
                    params: [
                        ZpxPluginParam(name: "host", label: "Hostname / IP", type: "string", defaultValue: "127.0.0.1", options: nil),
                        ZpxPluginParam(name: "port", label: "Port", type: "string", defaultValue: "443", options: nil),
                        ZpxPluginParam(name: "check_tls", label: "Inspect TLS Certificate", type: "bool", defaultValue: "false", options: nil)
                    ]
                ),
                ZpxPluginAction(
                    id: "plugin.software.file_hash_audit",
                    title: "Typed File Hash & Signature Audit",
                    plane: "software",
                    summary: "Computes SHA-256 and checks macOS codesign/xattr quarantine flags on any file.",
                    commandTemplate: #"shasum -a 256 "${target_file}"; xattr -l "${target_file}" 2>/dev/null || true; if [ "${verify_sign}" = "true" ]; then codesign -dv --verbose=2 "${target_file}" 2>&1 || true; fi"#,
                    params: [
                        ZpxPluginParam(name: "target_file", label: "Target File", type: "file", defaultValue: "/bin/ls", options: nil),
                        ZpxPluginParam(name: "verify_sign", label: "Verify Code Signature", type: "bool", defaultValue: "true", options: nil)
                    ]
                ),
                ZpxPluginAction(
                    id: "plugin.mobile.adb_pkg_filter",
                    title: "Typed Android Package Filter",
                    plane: "mobile",
                    summary: "Lists installed Android packages filtered by scope (all, third-party, system, disabled).",
                    commandTemplate: #"adb shell pm list packages "${scope_flag}" 2>&1 | head -n 80"#,
                    params: [
                        ZpxPluginParam(name: "scope_flag", label: "Package Scope", type: "enum", defaultValue: "-3", options: ["-3", "-s", "-d", "-e", ""])
                    ]
                )
            ]
        )
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(starter) {
            try? data.write(to: pluginsDir.appendingPathComponent("starter_plugins.json"))
        }
    }

    func loadAllPacks() -> [ZpxPluginPack] {
        let urls = (try? FileManager.default.contentsOfDirectory(at: pluginsDir, includingPropertiesForKeys: nil)) ?? []
        var packs: [ZpxPluginPack] = []
        let dec = JSONDecoder()
        for url in urls.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) where url.pathExtension == "json" {
            if let data = try? Data(contentsOf: url), let pack = try? dec.decode(ZpxPluginPack.self, from: data) {
                packs.append(pack)
            }
        }
        return packs
    }
}

struct BinaryInspectionResult: Sendable {
    let path: String
    let formatName: String
    let fileSizeBytes: Int64
    let fnv1a64: String
    let summaryPairs: [(String, String)]
    let deepDetails: String
    let hexDump: String
}

enum BinaryWorkbenchInspector {
    private static func readUInt32LE(_ d: Data, _ off: Int) -> UInt32 {
        guard off + 4 <= d.count else { return 0 }
        return UInt32(d[off]) | (UInt32(d[off+1]) << 8) | (UInt32(d[off+2]) << 16) | (UInt32(d[off+3]) << 24)
    }

    private static func readUInt32BE(_ d: Data, _ off: Int) -> UInt32 {
        guard off + 4 <= d.count else { return 0 }
        return (UInt32(d[off]) << 24) | (UInt32(d[off+1]) << 16) | (UInt32(d[off+2]) << 8) | UInt32(d[off+3])
    }

    private static func readUInt64BE(_ d: Data, _ off: Int) -> UInt64 {
        guard off + 8 <= d.count else { return 0 }
        return (UInt64(readUInt32BE(d, off)) << 32) | UInt64(readUInt32BE(d, off + 4))
    }

    private static func quickExec(_ path: String, _ args: [String]) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        defer { try? pipe.fileHandleForReading.close() }
        guard (try? p.run()) != nil else { return "" }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    static func makeHexDump(_ data: Data, maxBytes: Int = 512) -> String {
        let count = min(data.count, maxBytes)
        var lines: [String] = []
        var offset = 0
        while offset < count {
            let end = min(offset + 16, count)
            var hexPart = ""
            var asciiPart = ""
            for i in offset..<end {
                let b = data[i]
                hexPart += String(format: "%02X ", b)
                if i == offset + 7 { hexPart += " " }
                asciiPart += (b >= 32 && b <= 126) ? String(UnicodeScalar(b)) : "."
            }
            let paddedHex = hexPart.padding(toLength: 50, withPad: " ", startingAt: 0)
            lines.append(String(format: "%08X  %@ |%@|", offset, paddedHex, asciiPart))
            offset += 16
        }
        return lines.joined(separator: "\n")
    }

    static func inspect(path: String) -> BinaryInspectionResult {
        let url = URL(fileURLWithPath: path)
        let attrs = (try? FileManager.default.attributesOfItem(atPath: path)) ?? [:]
        let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        guard let fh = try? FileHandle(forReadingFrom: url) else {
            return BinaryInspectionResult(
                path: path, formatName: "Unreadable / Directory", fileSizeBytes: size, fnv1a64: "0000000000000000",
                summaryPairs: [("Error", "Cannot open file for reading")], deepDetails: "", hexDump: ""
            )
        }
        defer { try? fh.close() }
        let head = (try? fh.read(upToCount: 4096)) ?? Data()
        let hashStr = RunLedgerStore.fnv1a64Hex(String(decoding: head, as: UTF8.self) + ":\(size)")

        var format = "Unknown Binary / Data"
        var pairs: [(String, String)] = [
            ("File", url.lastPathComponent),
            ("Size", "\(size) bytes"),
            ("Header Hash", hashStr)
        ]
        var details = ""

        let magic4BE = readUInt32BE(head, 0)
        let magic4LE = readUInt32LE(head, 0)
        let ascii8 = head.count >= 8 ? String(decoding: head.prefix(8), as: UTF8.self) : ""
        let ascii4 = head.count >= 4 ? String(decoding: head.prefix(4), as: UTF8.self) : ""

        if magic4LE == 0xFEEDFACF || magic4LE == 0xFEEDFACE || magic4BE == 0xCAFEBABE || magic4BE == 0xFEEDFACF {
            format = (magic4BE == 0xCAFEBABE) ? "Mach-O Universal Fat Binary" : "Mach-O Executable / Dylib"
            let archs = quickExec("/usr/bin/lipo", ["-archs", path])
            if !archs.isEmpty { pairs.append(("Architectures", archs)) }
            let sign = quickExec("/usr/bin/codesign", ["-dv", "--verbose=2", path])
            let ents = quickExec("/usr/bin/codesign", ["-d", "--entitlements", ":-", path])
            let deps = quickExec("/usr/bin/otool", ["-L", path])
            details = "=== CODE SIGNATURE ===\n\(sign)\n\n=== LINKED DYLIBS ===\n\(deps)\n\n=== ENTITLEMENTS ===\n\(ents.isEmpty ? "(none)" : ents)"
        } else if head.count >= 20 && head[0] == 0x7F && head[1] == 0x45 && head[2] == 0x4C && head[3] == 0x46 {
            format = "ELF Binary (Linux/Android)"
            let elfClass = head[4] == 2 ? "64-bit" : (head[4] == 1 ? "32-bit" : "Unknown")
            let endian = head[5] == 1 ? "Little-Endian" : "Big-Endian"
            let machine = UInt16(head[18]) | (UInt16(head[19]) << 8)
            let isa: String = {
                switch machine {
                case 0xB7: return "AArch64 (ARM64)"
                case 0x3E: return "x86_64"
                case 0x28: return "ARM 32-bit"
                case 0xF3: return "RISC-V"
                default: return String(format: "0x%04X", machine)
                }
            }()
            pairs.append(("ELF Class", elfClass))
            pairs.append(("Endianness", endian))
            pairs.append(("ISA", isa))
            details = quickExec("/usr/bin/file", ["-b", path])
        } else if magic4LE == 0xED26FF3A && head.count >= 28 {
            format = "Android Sparse Image (simg)"
            let blkSize = readUInt32LE(head, 12)
            let totalBlks = readUInt32LE(head, 16)
            let totalChunks = readUInt32LE(head, 20)
            let rawBytes = UInt64(blkSize) * UInt64(totalBlks)
            pairs.append(("Block Size", "\(blkSize) bytes"))
            pairs.append(("Total Blocks", "\(totalBlks)"))
            pairs.append(("Total Chunks", "\(totalChunks)"))
            pairs.append(("Uncompressed Size", "\(rawBytes) bytes (\(rawBytes / (1024 * 1024)) MB)"))
        } else if ascii8 == "ANDROID!" && head.count >= 44 {
            format = "Android Boot Image (boot.img)"
            let kernelSize = readUInt32LE(head, 8)
            let ramdiskSize = readUInt32LE(head, 16)
            let pageSize = readUInt32LE(head, 36)
            let hdrVer = readUInt32LE(head, 40)
            pairs.append(("Header Version", "v\(hdrVer)"))
            pairs.append(("Kernel Size", "\(kernelSize) bytes"))
            pairs.append(("Ramdisk Size", "\(ramdiskSize) bytes"))
            pairs.append(("Page Size", "\(pageSize) bytes"))
        } else if ascii4 == "AVB0" {
            format = "Android Verified Boot (AVB0 VBMeta)"
            let major = readUInt32BE(head, 4)
            let minor = readUInt32BE(head, 8)
            pairs.append(("AVB Version", "\(major).\(minor)"))
        } else if ascii4 == "CrAU" && head.count >= 24 {
            format = "Android A/B OTA Payload (payload.bin)"
            let ver = readUInt64BE(head, 4)
            let manifestSize = readUInt64BE(head, 12)
            pairs.append(("Payload Format Version", "\(ver)"))
            pairs.append(("Protobuf Manifest Size", "\(manifestSize) bytes"))
        } else if head.count >= 4 && head[0] == 0x50 && head[1] == 0x4B && head[2] == 0x03 && head[3] == 0x04 {
            let ext = url.pathExtension.lowercased()
            format = ext == "ipsw" ? "Apple IPSW Firmware Archive" : (ext == "ipa" ? "iOS App Archive (IPA)" : (ext == "apk" ? "Android Package (APK)" : "ZIP / Firmware Archive"))
            details = quickExec("/usr/bin/unzip", ["-l", path])
        } else if ascii8 == "bplist00" {
            format = "Apple Binary Property List (bplist00)"
            details = quickExec("/usr/bin/plutil", ["-p", path])
        } else if head.count >= 16 && String(decoding: head.prefix(15), as: UTF8.self) == "SQLite format 3" {
            format = "SQLite 3 Database"
            details = quickExec("/usr/bin/sqlite3", [path, ".tables"])
        } else {
            let fileDesc = quickExec("/usr/bin/file", ["-b", path])
            if !fileDesc.isEmpty { format = fileDesc }
        }

        return BinaryInspectionResult(
            path: path,
            formatName: format,
            fileSizeBytes: size,
            fnv1a64: hashStr,
            summaryPairs: pairs,
            deepDetails: details,
            hexDump: makeHexDump(head, maxBytes: 512)
        )
    }
}

final class ProcessControlBox: @unchecked Sendable {
    private let lock = NSLock()
    private var activeProcess: Process?
    private var cancelRequested: Bool = false

    func reset() {
        lock.withLock {
            cancelRequested = false
        }
    }

    func isCancelled() -> Bool {
        lock.withLock { cancelRequested }
    }

    func setActive(_ proc: Process) {
        lock.withLock {
            activeProcess = proc
        }
    }

    func clearIfMatches(_ proc: Process) -> Bool {
        lock.withLock {
            if activeProcess === proc { activeProcess = nil }
            return cancelRequested
        }
    }

    func stop() {
        let proc: Process? = lock.withLock {
            cancelRequested = true
            return activeProcess
        }
        guard let proc = proc, proc.isRunning else { return }
        let pid = proc.processIdentifier
        proc.terminate()
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) {
            if proc.isRunning && pid > 0 {
                kill(pid, SIGKILL)
            }
        }
    }
}

final class OutputStreamBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private var lastPush = Date.distantPast

    func appendAndMaybeSnapshot(_ chunk: Data) -> String? {
        lock.withLock {
            data.append(chunk)
            let now = Date()
            guard now.timeIntervalSince(lastPush) >= 0.12 else { return nil }
            lastPush = now
            return String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
        }
    }

    func finalize(tail: Data) -> Data {
        lock.withLock {
            if !tail.isEmpty { data.append(tail) }
            return data
        }
    }
}

@MainActor
final class ZeroPhoenixRunner: ObservableObject {
    @Published var binaryPath: String
    @Published var omniRescuePath: String
    @Published var platformToolsDir: String
    @Published var workspaceDir: String
    @Published var statePath: String

    @Published var themeId: ZpxThemeId = .phoenixEmber
    var theme: ZpxTheme { ZpxTheme.forId(themeId) }

    @Published var searchQuery: String = ""
    @Published var activePlane: ZpxWorkspacePlane = .all
    @Published var selectedCategory: ZpxCategory = .factory
    @Published var selectedTool: ZpxToolSpec = kZpxTools.first(where: { $0.id == "factory.ios_diag_all" }) ?? kZpxTools[0]
    @Published var arg1: String = "diagnostics_all"
    @Published var arg2: String = ""
    @Published var instantCommand: String = ""
    @Published var outputText: String = "ZeroPhoenix Command Deck ready — \(kZpxTools.count) curated actions across \(ZpxCategory.allCases.count) subsystems + full live host binary discovery (Unrestricted Host Mode active)."
    @Published var previousOutputText: String = ""
    @Published var outputViewMode: OutputViewMode = .raw
    @Published var structuredFilter: String = ""
    @Published var connectedDevices: [ConnectedDeviceChip] = []
    @Published var activeTargetDeviceId: String = ""
    private let runLedger = RunLedgerStore()
    @Published var showLedgerSheet: Bool = false
    @Published var ledgerEntries: [RunLedgerEntry] = []
    @Published var ledgerPlaneFilter: ZpxWorkspacePlane = .all
    @Published var ledgerSearch: String = ""
    private var usbMonitor: IOKitUSBHotplugMonitor?
    @Published var usbHotplugActive: Bool = false
    @Published var lastUsbEventText: String = ""
    private let ptySession = PTYSessionBox()
    @Published var useInteractivePTY: Bool = true
    @Published var ptyInputLine: String = ""
    private let evidenceVault = EvidenceVaultStore()
    @Published var showDAGSheet: Bool = false
    @Published var dagWorkflows: [ZpxDAGWorkflowSpec] = kBuiltInDAGWorkflows
    @Published var activeDAGId: String = ""
    @Published var dagNodeStates: [String: ZpxDAGNodeRuntime] = [:]
    @Published var lastVaultBundlePath: String = ""
    private let pluginStore = ZpxPluginStore()
    @Published var showPluginsSheet: Bool = false
    @Published var pluginPacks: [ZpxPluginPack] = []
    @Published var selectedPluginActionId: String = ""
    @Published var pluginParamValues: [String: String] = [:]

    @Published var showWorkbenchSheet: Bool = false
    @Published var workbenchPath: String = "/bin/ls"
    @Published var workbenchResult: BinaryInspectionResult? = nil






    @Published var isRunning: Bool = false
    @Published var lastExitCode: Int32 = 0
    @Published var lastDurationMs: Int = 0
    @Published var allTools: [ZpxToolSpec] = kZpxTools
    @Published var builtInCombos: [ZpxComboSpec] = []
    @Published var userCombos: [ZpxComboSpec] = []
    @Published var favoriteToolIds: Set<String> = []
    @Published var favoritesOnly: Bool = false
    @Published var showSettingsSheet: Bool = false
    @Published var showHostToolsSheet: Bool = false
    @Published var showCombosSheet: Bool = false
    @Published var wrapConsoleText: Bool = true
    @Published var telemetrySummary: String = "Loading telemetry…"
    @Published var comboSearch: String = ""
    @Published var comboShowBuilder: Bool = false
    @Published var comboNewTitle: String = ""
    @Published var comboNewCategory: String = "macOS System & Hardware"
    @Published var comboNewSummary: String = ""
    @Published var comboNewStopOnError: Bool = false
    @Published var comboDraftSteps: [ZpxComboStep] = [
        ZpxComboStep(title: "Step 1", command: "sw_vers && uptime"),
        ZpxComboStep(title: "Step 2", command: "df -H /")
    ]
    @Published var comboQuickAddTitle: String = ""
    @Published var comboQuickAddCmd: String = ""

    var allCombos: [ZpxComboSpec] { userCombos + builtInCombos }

    // Live Host PATH Binaries (unlocks 1,000+ installed CLI tools)
    @Published var hostBinaries: [HostBinaryItem] = []
    @Published var hostBinarySearch: String = ""
    @Published var commandHistory: [CommandHistoryEntry] = []

    // Internal PropertyBroker Unrestricted Mode (default ON)
    @Published var unrestrictedMode: Bool = true

    // Active process lifecycle control (Stop / Cancel wiring)
    nonisolated private let processControl = ProcessControlBox()

    // AI Assist endpoint configuration
    @Published var llmHost: String = "127.0.0.1"
    @Published var llmPort: String = "11434"
    @Published var llmModel: String = "qwen2.5-coder:7b"
    @Published var llmPath: String = "/v1/chat/completions"
    @Published var aiStatusText: String = "Ready"

    var hasITerm2: Bool {
        FileManager.default.fileExists(atPath: "/Applications/iTerm.app")
            || NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.googlecode.iterm2") != nil
    }

    init() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let fm = FileManager.default
        let bundleBinDir = Bundle.main.executableURL?.deletingLastPathComponent()
        let bundleParentDir = Bundle.main.bundleURL.deletingLastPathComponent()

        let bundledZero = bundleBinDir?.appendingPathComponent("zerophoenix").path ?? ""
        let bundleSibling = bundleParentDir.appendingPathComponent("zerophoenix").path
        let desktopZero = home.appendingPathComponent("Desktop/ZeroPhoenix/zerophoenix").path
        if fm.isExecutableFile(atPath: bundledZero) {
            self.binaryPath = bundledZero
        } else if fm.isExecutableFile(atPath: bundleSibling) {
            self.binaryPath = bundleSibling
        } else if fm.isExecutableFile(atPath: desktopZero) {
            self.binaryPath = desktopZero
        } else if fm.isExecutableFile(atPath: "/opt/homebrew/bin/zerophoenix") {
            self.binaryPath = "/opt/homebrew/bin/zerophoenix"
        } else {
            self.binaryPath = "/usr/local/bin/zerophoenix"
        }

        let bundledOmni = bundleBinDir?.appendingPathComponent("omnirescue").path ?? ""
        let omniDefault = home.appendingPathComponent("Desktop/Organized Desktop/Projects/OmniDiagSuite/OmniRescueCpp/omnirescue").path
        if fm.isExecutableFile(atPath: bundledOmni) {
            self.omniRescuePath = bundledOmni
        } else if fm.isExecutableFile(atPath: omniDefault) {
            self.omniRescuePath = omniDefault
        } else if fm.isExecutableFile(atPath: "/opt/homebrew/bin/omnirescue") {
            self.omniRescuePath = "/opt/homebrew/bin/omnirescue"
        } else {
            self.omniRescuePath = omniDefault
        }

        let desktopPT = home.appendingPathComponent("Desktop/platform-tools").path
        let downloadsPT = home.appendingPathComponent("Downloads/platform-tools").path
        if fm.isExecutableFile(atPath: "/opt/homebrew/bin/adb") {
            self.platformToolsDir = "/opt/homebrew/bin"
        } else if fm.isExecutableFile(atPath: "\(desktopPT)/adb") {
            self.platformToolsDir = desktopPT
        } else if fm.isExecutableFile(atPath: "\(downloadsPT)/adb") {
            self.platformToolsDir = downloadsPT
        } else {
            self.platformToolsDir = "/opt/homebrew/bin"
        }

        let bundleParent = bundleParentDir.path
        let desktopDir = home.appendingPathComponent("Desktop").path
        let zeroDir = home.appendingPathComponent("Desktop/ZeroPhoenix").path
        if bundleParent != "/" && bundleParent != "/Applications" && fm.fileExists(atPath: bundleParent) {
            self.workspaceDir = bundleParent
        } else if fm.fileExists(atPath: zeroDir) {
            self.workspaceDir = zeroDir
        } else {
            self.workspaceDir = desktopDir
        }
        self.statePath = fm.temporaryDirectory.appendingPathComponent("zerophoenix_gui_cpg.snap").path
        loadFavorites()
        loadCatalogActions()
        loadAllCombos()
        scanHostBinaries()
        refreshTelemetry()
        refreshConnectedDevices()
        reloadLedger()
        startUSBHotplugMonitor()
        reloadPlugins()
        self.outputText = "ZeroPhoenix v2.0 Command Deck ready — \(allTools.count) curated actions across \(ZpxCategory.allCases.count) subsystems · \(allCombos.count) Combo Pipelines · \(hostBinaries.count) live host binaries (Unrestricted Mode ON)."
    }

    private var userCombosURL: URL {
        let appSup = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let dir = appSup.appendingPathComponent("ZeroPhoenix", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("user_combos.json")
    }

    func loadFavorites() {
        if let arr = UserDefaults.standard.stringArray(forKey: "zpx_favorite_tool_ids") {
            favoriteToolIds = Set(arr)
        }
    }

    func toggleFavorite(_ toolId: String) {
        if favoriteToolIds.contains(toolId) {
            favoriteToolIds.remove(toolId)
        } else {
            favoriteToolIds.insert(toolId)
        }
        UserDefaults.standard.set(Array(favoriteToolIds), forKey: "zpx_favorite_tool_ids")
    }

    func loadCatalogActions() {
        let fm = FileManager.default
        let candidates: [URL?] = [
            Bundle.main.url(forResource: "zpx_actions_catalog", withExtension: "json"),
            URL(fileURLWithPath: "/Users/grey/Desktop/ZeroPhoenix/resources/zpx_actions_catalog.json")
        ]
        guard let url = candidates.compactMap({ $0 }).first(where: { fm.fileExists(atPath: $0.path) }),
              let data = try? Data(contentsOf: url),
              let dtos = try? JSONDecoder().decode([ZpxCatalogActionDTO].self, from: data) else {
            self.allTools = kZpxTools
            return
        }
        var merged = kZpxTools
        var existingIds = Set(merged.map { $0.id })
        for d in dtos {
            guard !existingIds.contains(d.id) else { continue }
            existingIds.insert(d.id)
            let cat = ZpxCategory(rawValue: d.category) ?? .devBin
            let backend: ZpxBackend
            switch d.backend {
            case "zerophoenix": backend = .zerophoenix
            case "omnirescue": backend = .omnirescue
            case "adb": backend = .adb
            case "fastboot": backend = .fastboot
            default: backend = .shell
            }
            let picker: ZpxArg1PickerMode
            switch d.pickerMode {
            case "directory": picker = .directory
            case "file": picker = .file
            default: picker = .none
            }
            merged.append(ZpxToolSpec(
                id: d.id,
                category: cat,
                backend: backend,
                title: d.title,
                toolName: d.toolName,
                actionFlow: d.actionFlow,
                expectedOutcome: d.expectedOutcome,
                prereqs: d.prereqs,
                arg1Label: d.arg1Label,
                arg1Placeholder: d.arg1Placeholder,
                arg2Label: d.arg2Label,
                arg2Placeholder: d.arg2Placeholder,
                defaultArg1: d.defaultArg1,
                defaultArg2: d.defaultArg2,
                pickerMode: picker
            ))
        }
        self.allTools = merged
    }

    func loadAllCombos() {
        let fm = FileManager.default
        let candidates: [URL?] = [
            Bundle.main.url(forResource: "zpx_combos", withExtension: "json"),
            URL(fileURLWithPath: "/Users/grey/Desktop/ZeroPhoenix/resources/zpx_combos.json")
        ]
        if let url = candidates.compactMap({ $0 }).first(where: { fm.fileExists(atPath: $0.path) }),
           let data = try? Data(contentsOf: url),
           let decoded = try? JSONDecoder().decode([ZpxComboSpec].self, from: data) {
            self.builtInCombos = decoded
        }
        if let udata = try? Data(contentsOf: userCombosURL),
           let udecoded = try? JSONDecoder().decode([ZpxComboSpec].self, from: udata) {
            self.userCombos = udecoded
        }
    }

    func saveCustomCombo(_ combo: ZpxComboSpec) {
        var c = combo
        c.isCustom = true
        if let idx = userCombos.firstIndex(where: { $0.id == c.id }) {
            userCombos[idx] = c
        } else {
            userCombos.insert(c, at: 0)
        }
        if let data = try? JSONEncoder().encode(userCombos) {
            try? data.write(to: userCombosURL)
        }
    }

    func deleteCustomCombo(_ combo: ZpxComboSpec) {
        userCombos.removeAll { $0.id == combo.id }
        if let data = try? JSONEncoder().encode(userCombos) {
            try? data.write(to: userCombosURL)
        }
    }

    func refreshTelemetry() {
        let ptDir = platformToolsDir
        DispatchQueue.global(qos: .utility).async {
            let cmd = """
            PATH="\(ptDir):/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
            LOAD=$(sysctl -n vm.loadavg 2>/dev/null | awk '{print $2}')
            DISK=$(df -H / 2>/dev/null | awk 'NR==2 {print $4}')
            IOS=$(idevice_id -l 2>/dev/null | grep -c . || true)
            ADB=$(adb devices 2>/dev/null | awk 'NR>1 && $2=="device"{c++} END{print c+0}')
            echo "Load ${LOAD:-?} · Free ${DISK:-?} · iOS ${IOS:-0} · ADB ${ADB:-0}"
            """
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/bash")
            p.arguments = ["-c", cmd]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            var out = "Ready"
            defer { try? pipe.fileHandleForReading.close() }
            if (try? p.run()) != nil {
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                out = String(data: data, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? "Ready"
            }
            DispatchQueue.main.async {
                self.telemetrySummary = out.isEmpty ? "Ready" : out
                self.refreshConnectedDevices()
            }
        }
    }

    func refreshConnectedDevices() {
        let ptDir = platformToolsDir
        DispatchQueue.global(qos: .utility).async {
            let cmd = """
            PATH="\(ptDir):/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
            if command -v idevice_id >/dev/null 2>&1; then
                for u in $(idevice_id -l 2>/dev/null); do
                    [ -z "$u" ] && continue
                    name=$(ideviceinfo -u "$u" -k DeviceName 2>/dev/null | head -n1 | tr -d '\r\n')
                    [ -z "$name" ] && name="iOS Device"
                    echo "IOS|$u|$name|connected"
                done
            fi
            if command -v adb >/dev/null 2>&1; then
                adb devices -l 2>/dev/null | awk 'NR>1 && NF>=2 {
                    serial=$1; state=$2; model="Android Device";
                    for(i=3;i<=NF;i++){
                        if($i ~ /^model:/){ sub(/^model:/, "", $i); model=$i }
                    }
                    print "ANDROID|" serial "|" model "|" state
                }'
            fi
            """
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/bash")
            p.arguments = ["-c", cmd]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = Pipe()
            var chips: [ConnectedDeviceChip] = IOKitUSBHotplugMonitor.scanLowLevelUSBDevices()
            var seen = Set<String>(chips.map { $0.id })
            defer { try? pipe.fileHandleForReading.close() }
            if (try? p.run()) != nil {
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                let raw = String(data: data, encoding: .utf8) ?? ""
                // seen already initialized with IOKit low-level USB devices
                for line in raw.components(separatedBy: .newlines) {
                    let parts = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
                    guard parts.count >= 4 else { continue }
                    let kind = parts[0].trimmingCharacters(in: .whitespaces)
                    let uid = parts[1].trimmingCharacters(in: .whitespaces)
                    let name = parts[2].trimmingCharacters(in: .whitespaces)
                    let state = parts[3].trimmingCharacters(in: .whitespaces)
                    guard !uid.isEmpty, seen.insert(uid).inserted else { continue }
                    let platform = kind == "IOS" ? "iOS" : "Android"
                    chips.append(ConnectedDeviceChip(id: uid, platform: platform, name: name.isEmpty ? platform : name, state: state))
                }
            }
            DispatchQueue.main.async {
                self.connectedDevices = chips
                if !self.activeTargetDeviceId.isEmpty && !chips.contains(where: { $0.id == self.activeTargetDeviceId }) {
                    self.activeTargetDeviceId = ""
                }
            }
        }
    }

    func selectDeviceChip(_ chip: ConnectedDeviceChip) {
        activeTargetDeviceId = chip.id
        arg2 = chip.id
    }

    func clearDeviceTarget() {
        let prev = activeTargetDeviceId
        activeTargetDeviceId = ""
        if !prev.isEmpty && arg2 == prev {
            arg2 = ""
        }
    }

    private func startUSBHotplugMonitor() {
        let monitor = IOKitUSBHotplugMonitor { [weak self] eventKind in
            DispatchQueue.main.async {
                guard let self = self else { return }
                let f = DateFormatter()
                f.dateFormat = "HH:mm:ss"
                self.lastUsbEventText = "USB \(eventKind) · \(f.string(from: Date()))"
                self.refreshConnectedDevices()
            }
        }
        self.usbMonitor = monitor
        self.usbHotplugActive = monitor.start()
    }

    func setWorkspacePlane(_ plane: ZpxWorkspacePlane) {
        activePlane = plane
        if !selectedCategory.matches(plane) {
            if let first = ZpxCategory.allCases.first(where: { $0.matches(plane) }) {
                selectCategory(first)
            }
        }
    }

    func reloadLedger() {
        let store = runLedger
        let planeStr: String? = ledgerPlaneFilter == .all ? nil : ledgerPlaneFilter.rawValue.lowercased()
        let query = ledgerSearch
        DispatchQueue.global(qos: .utility).async {
            let rows = store.fetchRecent(plane: planeStr, query: query, limit: 150)
            DispatchQueue.main.async {
                self.ledgerEntries = rows
            }
        }
    }

    func recordLedgerRun(plane: String, actionId: String, targetId: String, command: String, exitCode: Int32, durationMs: Int, output: String) {
        let store = runLedger
        DispatchQueue.global(qos: .utility).async {
            store.record(
                plane: plane,
                actionId: actionId,
                targetId: targetId,
                command: command,
                exitCode: exitCode,
                durationMs: durationMs,
                fullOutput: output
            )
            DispatchQueue.main.async {
                self.reloadLedger()
            }
        }
    }

    func loadLedgerEntryOutput(_ entry: RunLedgerEntry) {
        if !outputText.isEmpty { previousOutputText = outputText }
        outputText = entry.fullOutput.isEmpty ? entry.outputPreview : entry.fullOutput
        lastExitCode = entry.exitCode
        lastDurationMs = entry.durationMs
        outputViewMode = .raw
        showLedgerSheet = false
    }

    func diffAgainstLedgerEntry(_ entry: RunLedgerEntry) {
        previousOutputText = entry.fullOutput.isEmpty ? entry.outputPreview : entry.fullOutput
        outputViewMode = .diff
        showLedgerSheet = false
    }

    func replayLedgerEntry(_ entry: RunLedgerEntry) {
        showLedgerSheet = false
        runInstantCommand(entry.command)
    }

    func clearLedger() {
        let store = runLedger
        DispatchQueue.global(qos: .utility).async {
            store.clearAll()
            DispatchQueue.main.async {
                self.ledgerEntries = []
            }
        }
    }

    func exportLedgerJSON() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "zerophoenix_run_ledger.json"
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(ledgerEntries) {
            try? data.write(to: url)
        }
    }

    var structuredOutputRows: [StructuredOutputRow] {
        let text = ANSIOutputRenderer.stripANSI(outputText).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return [] }
        var pairs: [(String, String)] = []

        func flattenJSON(_ value: Any, prefix: String) {
            if let dict = value as? [String: Any] {
                for key in dict.keys.sorted() {
                    let next = prefix.isEmpty ? key : "\(prefix).\(key)"
                    if let child = dict[key] {
                        flattenJSON(child, prefix: next)
                    }
                }
            } else if let arr = value as? [Any] {
                if arr.isEmpty {
                    pairs.append((prefix.isEmpty ? "[]" : prefix, "[]"))
                } else {
                    for (idx, item) in arr.prefix(200).enumerated() {
                        let next = "\(prefix)[\(idx)]"
                        flattenJSON(item, prefix: next)
                    }
                }
            } else if value is NSNull {
                pairs.append((prefix.isEmpty ? "value" : prefix, "null"))
            } else {
                pairs.append((prefix.isEmpty ? "value" : prefix, String(describing: value)))
            }
        }

        // Attempt full or embedded JSON parse first
        var jsonParsed = false
        if let data = text.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]),
           (obj is [String: Any] || obj is [Any]) {
            flattenJSON(obj, prefix: "")
            jsonParsed = !pairs.isEmpty
        }

        if !jsonParsed {
            for rawLine in text.components(separatedBy: .newlines) {
                let line = rawLine.trimmingCharacters(in: .whitespaces)
                if line.isEmpty { continue }
                if let idx = line.firstIndex(of: ":"), idx > line.startIndex {
                    let k = String(line[..<idx]).trimmingCharacters(in: .whitespaces)
                    let v = String(line[line.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
                    if !k.isEmpty && !v.isEmpty && k.count <= 80 && !k.contains("://") {
                        pairs.append((k, v))
                        continue
                    }
                }
                if let idx = line.firstIndex(of: "="), idx > line.startIndex {
                    let k = String(line[..<idx]).trimmingCharacters(in: .whitespaces)
                    let v = String(line[line.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
                    if !k.isEmpty && !v.isEmpty && k.count <= 80 {
                        pairs.append((k, v))
                    }
                }
            }
        }

        let needle = structuredFilter.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered: [(String, String)]
        if needle.isEmpty {
            filtered = pairs
        } else {
            filtered = pairs.filter { $0.0.lowercased().contains(needle) || $0.1.lowercased().contains(needle) }
        }
        return filtered.enumerated().map { StructuredOutputRow(id: $0.offset, key: $0.element.0, value: $0.element.1) }
    }

    var diffOutputLines: [OutputDiffLine] {
        guard !previousOutputText.isEmpty else { return [] }
        let oldLines = ANSIOutputRenderer.stripANSI(previousOutputText).components(separatedBy: .newlines)
        let newLines = ANSIOutputRenderer.stripANSI(outputText).components(separatedBy: .newlines)
        let diff = newLines.difference(from: oldLines)
        if diff.isEmpty { return [] }

        var removedByOffset: [Int: String] = [:]
        var insertedByOffset: [Int: String] = [:]
        for change in diff {
            switch change {
            case .remove(let offset, let element, _):
                removedByOffset[offset] = element
            case .insert(let offset, let element, _):
                insertedByOffset[offset] = element
            }
        }

        var result: [OutputDiffLine] = []
        var nextId = 0
        var oi = 0
        var ni = 0
        while oi < oldLines.count || ni < newLines.count {
            if let rem = removedByOffset[oi] {
                result.append(OutputDiffLine(id: nextId, kind: .removed, text: rem))
                nextId += 1
                oi += 1
            } else if let ins = insertedByOffset[ni] {
                result.append(OutputDiffLine(id: nextId, kind: .added, text: ins))
                nextId += 1
                ni += 1
            } else if ni < newLines.count {
                result.append(OutputDiffLine(id: nextId, kind: .context, text: newLines[ni]))
                nextId += 1
                oi += 1
                ni += 1
            } else {
                oi += 1
            }
        }
        return result
    }

    func stopCurrentProcess() {
        ptySession.writeString("\u{0003}")
        processControl.stop()
    }

    func sendPTYInputLine() {
        let line = ptyInputLine
        ptyInputLine = ""
        ptySession.writeString(line + "\n")
    }

    func sendPTYCtrlC() {
        ptySession.writeString("\u{0003}")
    }

    func sendPTYEOF() {
        ptySession.writeString("\u{0004}")
    }

    nonisolated private func resolvedWorkingDirectory(_ path: String) -> URL {
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue {
            return URL(fileURLWithPath: path)
        }
        return FileManager.default.homeDirectoryForCurrentUser
    }

    nonisolated private func buildExecutionEnvironment(ptDir: String, unres: Bool, host: String? = nil, port: String? = nil, model: String? = nil, path: String? = nil) -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        var prefixes: [String] = []
        if let resPath = Bundle.main.resourcePath {
            prefixes.append(resPath)
            env["ZPX_RESOURCES_DIR"] = resPath
        }
        if let binDir = Bundle.main.executableURL?.deletingLastPathComponent().path {
            prefixes.append(binDir)
        }
        for xcodeDev in ["/Applications/Xcode.app/Contents/Developer", "/Applications/Xcode-beta.app/Contents/Developer"] {
            if FileManager.default.isExecutableFile(atPath: xcodeDev + "/usr/bin/devicectl") {
                if env["DEVELOPER_DIR"] == nil { env["DEVELOPER_DIR"] = xcodeDev }
                prefixes.append(xcodeDev + "/usr/bin")
                break
            }
        }
        prefixes.append(contentsOf: ["/Users/grey/Desktop/ZeroPhoenix/.venv/bin", ptDir, "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"])
        let currentPath = env["PATH"] ?? "/usr/bin:/bin:/usr/sbin:/sbin"
        env["PATH"] = prefixes.joined(separator: ":") + ":" + currentPath
        env["ZPX_UNRESTRICTED"] = unres ? "1" : "0"
        if let h = host { env["ZPX_LLM_HOST"] = h }
        if let p = port { env["ZPX_LLM_PORT"] = p }
        if let m = model { env["ZPX_LLM_MODEL"] = m }
        if let l = path { env["ZPX_LLM_PATH"] = l }
        return env
    }

    func runCombo(_ combo: ZpxComboSpec) {
        guard !isRunning else { return }
        isRunning = true
        let control = processControl
        control.reset()
        let cwd = workspaceDir
        let ptDir = platformToolsDir
        let unres = unrestrictedMode
        let totalStart = Date()
        if !outputText.isEmpty { previousOutputText = outputText }
        outputText = "▶ Running Combo: \(combo.title) (\(combo.steps.count) steps)\n"
        DispatchQueue.global(qos: .userInitiated).async {
            var accumulated = "▶ COMBO: \(combo.title) — \(combo.summary)\n"
            var overallCode: Int32 = 0
            var wasCancelled = false
            for (idx, step) in combo.steps.enumerated() {
                if control.isCancelled() {
                    wasCancelled = true
                    accumulated += "\n⛔ Cancelled by user before step \(idx + 1).\n"
                    break
                }
                let stepStart = Date()
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/bin/bash")
                proc.arguments = ["-lc", step.command]
                proc.currentDirectoryURL = self.resolvedWorkingDirectory(cwd)
                proc.environment = self.buildExecutionEnvironment(ptDir: ptDir, unres: unres)
                let outPipe = Pipe()
                proc.standardOutput = outPipe
                proc.standardError = outPipe
                let stepBuf = OutputStreamBuffer()
                let stepHandle = outPipe.fileHandleForReading
                let stepHeader = accumulated + "\n═══ [STEP \(idx + 1)/\(combo.steps.count)] \(step.title) (running…) ═══\n"
                stepHandle.readabilityHandler = { handle in
                    let chunk = handle.availableData
                    if chunk.isEmpty {
                        handle.readabilityHandler = nil
                        return
                    }
                    if let snap = stepBuf.appendAndMaybeSnapshot(chunk) {
                        DispatchQueue.main.async {
                            self.outputText = stepHeader + snap
                        }
                    }
                }
                var stepOut = ""
                var code: Int32 = 0
                do {
                    control.setActive(proc)
                    try proc.run()
                    proc.waitUntilExit()
                    stepHandle.readabilityHandler = nil
                    let tail = stepHandle.readDataToEndOfFile()
                    try? stepHandle.close()
                    let fullStepData = stepBuf.finalize(tail: tail)
                    code = proc.terminationStatus
                    stepOut = String(data: fullStepData, encoding: .utf8) ?? String(decoding: fullStepData, as: UTF8.self)
                } catch {
                    stepHandle.readabilityHandler = nil
                    try? stepHandle.close()
                    code = -1
                    stepOut = "Error: \(error.localizedDescription)"
                }
                let cancelledAfter = control.clearIfMatches(proc)
                let stepMs = Int(Date().timeIntervalSince(stepStart) * 1000)
                if code != 0 { overallCode = code }
                let trimmed = stepOut.trimmingCharacters(in: .whitespacesAndNewlines)
                accumulated += "\n═══ [STEP \(idx + 1)/\(combo.steps.count)] \(step.title) (\(stepMs)ms · exit \(code)) ═══\n"
                accumulated += trimmed.isEmpty ? "(no output)\n" : "\(trimmed)\n"
                let snapshot = accumulated
                DispatchQueue.main.async {
                    self.outputText = snapshot
                }
                if cancelledAfter {
                    wasCancelled = true
                    accumulated += "\n⛔ Cancelled by user during step \(idx + 1).\n"
                    break
                }
                if combo.stopOnError && code != 0 {
                    accumulated += "\n⛔ Stopped early on step \(idx + 1) (stopOnError enabled).\n"
                    break
                }
            }
            let totalMs = Int(Date().timeIntervalSince(totalStart) * 1000)
            let finalText = accumulated + (wasCancelled
                ? "\n⛔ Combo cancelled after \(totalMs)ms."
                : "\n✓ Combo finished in \(totalMs)ms (exit \(overallCode)).")
            DispatchQueue.main.async {
                self.outputText = finalText
                self.lastExitCode = overallCode
                self.lastDurationMs = totalMs
                self.isRunning = false
                self.commandHistory.insert(CommandHistoryEntry(
                    label: "Combo: \(combo.title)",
                    command: combo.steps.map { $0.command }.joined(separator: " && "),
                    exitCode: overallCode,
                    durationMs: totalMs
                ), at: 0)
                if self.commandHistory.count > 200 { self.commandHistory.removeLast() }
                let comboPlane = (ZpxCategory(rawValue: combo.category)?.plane ?? .software).rawValue.lowercased()
                self.recordLedgerRun(
                    plane: comboPlane,
                    actionId: "combo:\(combo.id)",
                    targetId: self.activeTargetDeviceId,
                    command: combo.steps.map { $0.command }.joined(separator: " && "),
                    exitCode: overallCode,
                    durationMs: totalMs,
                    output: finalText
                )
            }
        }
    }

    func revealVaultInFinder() {
        NSWorkspace.shared.open(evidenceVault.rootDir)
    }

    func saveCurrentOutputToVault() {
        let plane = selectedTool.category.plane.rawValue.lowercased()
        if let dir = evidenceVault.saveBundle(
            plane: plane,
            title: selectedTool.title,
            exitCode: lastExitCode,
            durationMs: lastDurationMs,
            output: outputText
        ) {
            lastVaultBundlePath = dir.path
            outputText += "\n\n✓ Saved Evidence Vault bundle: \(dir.path)"
        }
    }

    func reloadPlugins() {
        let packs = pluginStore.loadAllPacks()
        self.pluginPacks = packs
        if selectedPluginActionId.isEmpty, let first = packs.first?.actions.first {
            selectPluginAction(first)
        }
    }

    func openPluginsFolderInFinder() {
        NSWorkspace.shared.open(pluginStore.pluginsDir)
    }

    func selectPluginAction(_ action: ZpxPluginAction) {
        selectedPluginActionId = action.id
        var vals: [String: String] = [:]
        for p in action.params {
            vals[p.name] = p.defaultValue
        }
        pluginParamValues = vals
    }

    func runSelectedPluginAction(_ action: ZpxPluginAction) {
        var cmd = action.commandTemplate
        for p in action.params {
            let raw = pluginParamValues[p.name] ?? p.defaultValue
            let escaped = raw.replacingOccurrences(of: #"""#, with: #"\""#)
            cmd = cmd.replacingOccurrences(of: "${\(p.name)}", with: escaped)
        }
        showPluginsSheet = false
        runInstantCommand(cmd)
    }

    func browsePluginFileParam(_ paramName: String) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            pluginParamValues[paramName] = url.path
        }
    }

    func browseWorkbenchFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            workbenchPath = url.path
            inspectWorkbenchFile()
        }
    }

    func inspectWorkbenchFile() {
        let target = workbenchPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let res = BinaryWorkbenchInspector.inspect(path: target)
            DispatchQueue.main.async {
                self.workbenchResult = res
            }
        }
    }

    func sendWorkbenchReportToConsole() {
        guard let r = workbenchResult else { return }
        var text = "=== BINARY & FIRMWARE WORKBENCH ===\n"
        text += "Format: \(r.formatName)\n"
        text += "Path: \(r.path)\n"
        for (k, v) in r.summaryPairs {
            text += "\(k): \(v)\n"
        }
        if !r.deepDetails.isEmpty {
            text += "\n\(r.deepDetails)\n"
        }
        text += "\n=== HEX HEADER (FIRST 512 BYTES) ===\n\(r.hexDump)\n"
        if !outputText.isEmpty { previousOutputText = outputText }
        outputText = text
        outputViewMode = .raw
        showWorkbenchSheet = false
    }

    func runDAGWorkflow(_ workflow: ZpxDAGWorkflowSpec) {
        guard !isRunning else { return }
        isRunning = true
        activeDAGId = workflow.id
        var initialStates: [String: ZpxDAGNodeRuntime] = [:]
        for n in workflow.nodes {
            initialStates[n.id] = ZpxDAGNodeRuntime(id: n.id, status: .pending)
        }
        dagNodeStates = initialStates

        let control = processControl
        control.reset()
        let cwd = workspaceDir
        let ptDir = platformToolsDir
        let unres = unrestrictedMode
        let devicesSnapshot = connectedDevices
        let vault = evidenceVault
        let totalStart = Date()

        if !outputText.isEmpty { previousOutputText = outputText }
        outputText = "▶ Running DAG Workflow: \(workflow.title) (\(workflow.nodes.count) nodes · parallel waves)\n"

        DispatchQueue.global(qos: .userInitiated).async {
            var remaining = workflow.nodes
            var completedStatuses: [String: ZpxDAGNodeStatus] = [:]
            let stateLock = NSLock()
            var accumulated = "▶ DAG WORKFLOW: \(workflow.title) [\(workflow.plane.uppercased())]\n\(workflow.summary)\n"
            var overallCode: Int32 = 0

            while !remaining.isEmpty {
                if control.isCancelled() {
                    accumulated += "\n⛔ DAG cancelled by user.\n"
                    overallCode = 130
                    break
                }

                // Select all nodes whose dependencies are satisfied (run this wave in parallel!)
                let ready = remaining.filter { node in
                    node.dependsOn.allSatisfy { completedStatuses[$0] != nil }
                }
                if ready.isEmpty {
                    accumulated += "\n⛔ DAG cycle or unresolved dependency detected; stopping.\n"
                    overallCode = -1
                    break
                }
                let readyIds = Set(ready.map { $0.id })
                remaining.removeAll { readyIds.contains($0.id) }

                let waveGroup = DispatchGroup()
                for node in ready {
                    // Evaluate runIf condition against upstream dependencies
                    let depStatuses = node.dependsOn.compactMap { completedStatuses[$0] }
                    let shouldRun: Bool
                    switch node.runIf {
                    case "always": shouldRun = true
                    case "any_failed": shouldRun = depStatuses.contains(.failed)
                    default: shouldRun = !depStatuses.contains(.failed) && !depStatuses.contains(.skipped)
                    }

                    if !shouldRun {
                        stateLock.withLock {
                            completedStatuses[node.id] = .skipped
                            accumulated += "\n⊘ [NODE \(node.id)] \(node.title) — SKIPPED (runIf=\(node.runIf))\n"
                        }
                        DispatchQueue.main.async {
                            self.dagNodeStates[node.id] = ZpxDAGNodeRuntime(id: node.id, status: .skipped, detail: "Skipped (\(node.runIf))")
                        }
                        continue
                    }

                    waveGroup.enter()
                    DispatchQueue.global(qos: .userInitiated).async {
                        defer { waveGroup.leave() }
                        let nodeStart = Date()
                        DispatchQueue.main.async {
                            self.dagNodeStates[node.id] = ZpxDAGNodeRuntime(id: node.id, status: .running, detail: node.fanOutDevices ? "Fan-out across \(max(1, devicesSnapshot.count)) target(s)…" : "Running…")
                        }

                        // Build target list: parallel fan-out across connected USB devices if enabled
                        let targets: [(id: String, platform: String)] = node.fanOutDevices && !devicesSnapshot.isEmpty
                            ? devicesSnapshot.map { ($0.id, $0.platform) }
                            : [("", "Host")]

                        let fanGroup = DispatchGroup()
                        var fanOutputs: [String] = []
                        var nodeExit: Int32 = 0
                        var totalAttempts = 0
                        let fanLock = NSLock()

                        for tgt in targets {
                            fanGroup.enter()
                            DispatchQueue.global(qos: .userInitiated).async {
                                defer { fanGroup.leave() }
                                var attempt = 0
                                var lastCode: Int32 = 0
                                var lastOut = ""
                                let maxAttempts = max(1, node.retries + 1)

                                while attempt < maxAttempts {
                                    attempt += 1
                                    let proc = Process()
                                    proc.executableURL = URL(fileURLWithPath: "/bin/bash")
                                    proc.arguments = ["-lc", node.command]
                                    proc.currentDirectoryURL = self.resolvedWorkingDirectory(cwd)
                                    var env = self.buildExecutionEnvironment(ptDir: ptDir, unres: unres)
                                    env["ZPX_TARGET_DEVICE"] = tgt.id
                                    env["ZPX_TARGET_PLATFORM"] = tgt.platform
                                    proc.environment = env

                                    let pipe = Pipe()
                                    proc.standardOutput = pipe
                                    proc.standardError = pipe
                                    do {
                                        try proc.run()
                                        let data = pipe.fileHandleForReading.readDataToEndOfFile()
                                        proc.waitUntilExit()
                                        try? pipe.fileHandleForReading.close()
                                        lastCode = proc.terminationStatus
                                        lastOut = String(data: data, encoding: .utf8) ?? ""
                                    } catch {
                                        try? pipe.fileHandleForReading.close()
                                        lastCode = -1
                                        lastOut = "Launch error: \(error.localizedDescription)"
                                    }
                                    if lastCode == 0 { break }
                                }

                                fanLock.withLock {
                                    totalAttempts += attempt
                                    if lastCode != 0 { nodeExit = lastCode }
                                    let header = tgt.id.isEmpty ? "" : "  [Target \(tgt.platform): \(tgt.id)] "
                                    let body = lastOut.trimmingCharacters(in: .whitespacesAndNewlines)
                                    fanOutputs.append("\(header)\(body.isEmpty ? "(no output)" : body)")
                                }
                            }
                        }
                        fanGroup.wait()

                        let nodeMs = Int(Date().timeIntervalSince(nodeStart) * 1000)
                        let finalStatus: ZpxDAGNodeStatus = (nodeExit == 0) ? .succeeded : .failed
                        let joinedOut = fanOutputs.joined(separator: "\n")

                        stateLock.withLock {
                            completedStatuses[node.id] = finalStatus
                            if nodeExit != 0 { overallCode = nodeExit }
                            accumulated += "\n═══ [NODE \(node.id)] \(node.title) (\(finalStatus.rawValue) · \(nodeMs)ms · exit \(nodeExit)) ═══\n\(joinedOut)\n"
                        }
                        let snap = stateLock.withLock { accumulated }
                        DispatchQueue.main.async {
                            self.dagNodeStates[node.id] = ZpxDAGNodeRuntime(
                                id: node.id,
                                status: finalStatus,
                                exitCode: nodeExit,
                                durationMs: nodeMs,
                                attempts: totalAttempts,
                                detail: "\(targets.count) target(s) · \(nodeMs)ms"
                            )
                            self.outputText = snap
                        }
                    }
                }
                waveGroup.wait()
            }

            let totalMs = Int(Date().timeIntervalSince(totalStart) * 1000)
            let bundleDir = vault.saveBundle(
                plane: workflow.plane,
                title: workflow.title,
                exitCode: overallCode,
                durationMs: totalMs,
                output: accumulated
            )
            let vaultLine = bundleDir.map { "\n✓ Evidence Vault bundle: \($0.path)" } ?? ""
            let finalText = accumulated + "\n✓ DAG finished in \(totalMs)ms (exit \(overallCode))." + vaultLine

            DispatchQueue.main.async {
                self.outputText = finalText
                self.lastExitCode = overallCode
                self.lastDurationMs = totalMs
                self.isRunning = false
                if let p = bundleDir?.path { self.lastVaultBundlePath = p }
                self.recordLedgerRun(
                    plane: workflow.plane,
                    actionId: "dag:\(workflow.id)",
                    targetId: self.activeTargetDeviceId,
                    command: workflow.nodes.map { $0.id }.joined(separator: " -> "),
                    exitCode: overallCode,
                    durationMs: totalMs,
                    output: finalText
                )
            }
        }
    }

    func scanHostBinaries() {
        let dirs = [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin",
            platformToolsDir
        ]
        Task.detached(priority: .utility) {
            let fm = FileManager.default
            var seen = Set<String>()
            var items: [HostBinaryItem] = []
            for dir in dirs {
                guard let entries = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                for name in entries {
                    if seen.contains(name) { continue }
                    let full = (dir as NSString).appendingPathComponent(name)
                    if fm.isExecutableFile(atPath: full) {
                        seen.insert(name)
                        items.append(HostBinaryItem(id: full, name: name, dir: dir))
                    }
                }
            }
            items.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            let finalItems = items
            await MainActor.run {
                self.hostBinaries = finalItems
            }
        }
    }

    func applyLlmPreset(host: String = "127.0.0.1", port: String, model: String) {
        llmHost = host
        llmPort = port
        llmModel = model
        llmPath = "/v1/chat/completions"
        testLlmConnection()
    }

    func testLlmConnection() {
        let urlStr = "http://\(llmHost):\(llmPort)/v1/models"
        guard let url = URL(string: urlStr) else {
            aiStatusText = "Invalid URL"
            return
        }
        aiStatusText = "Checking…"
        Task {
            var req = URLRequest(url: url, timeoutInterval: 2.5)
            req.httpMethod = "GET"
            do {
                let (_, resp) = try await URLSession.shared.data(for: req)
                let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
                aiStatusText = (200..<300).contains(code) ? "Online (HTTP \(code))" : "HTTP \(code)"
            } catch {
                aiStatusText = "Offline (\(llmHost):\(llmPort))"
            }
        }
    }

    func selectCategory(_ category: ZpxCategory) {
        selectedCategory = category
        if let first = allTools.first(where: { $0.category == category }) {
            selectTool(first)
        }
    }

    func selectTool(_ tool: ZpxToolSpec, autoRun: Bool = false) {
        selectedCategory = tool.category
        selectedTool = tool
        arg1 = tool.defaultArg1
        arg2 = tool.defaultArg2
        if autoRun {
            runCurrentTool()
        }
    }

    func triggerQuickBar(_ item: QuickBarItem) {
        guard let tool = kZpxTools.first(where: { $0.id == item.toolId }) else { return }
        selectTool(tool, autoRun: item.autoRun)
    }

    func browseBinary() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.prompt = "Select zerophoenix"
        if panel.runModal() == .OK, let url = panel.url {
            binaryPath = url.path
        }
    }

    func browseOmniRescue() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.prompt = "Select omnirescue"
        if panel.runModal() == .OK, let url = panel.url {
            omniRescuePath = url.path
        }
    }

    func browseWorkspace() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.prompt = "Choose Workspace"
        if panel.runModal() == .OK, let url = panel.url {
            workspaceDir = url.path
        }
    }

    func browseArg1(directories: Bool) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = !directories
        panel.canChooseDirectories = directories
        panel.directoryURL = URL(fileURLWithPath: workspaceDir)
        if panel.runModal() == .OK, let url = panel.url {
            arg1 = url.path
        }
    }

    func browseArg2(directories: Bool) {
        let p = NSOpenPanel()
        p.canChooseFiles = !directories
        p.canChooseDirectories = directories
        p.allowsMultipleSelection = false
        if p.runModal() == .OK, let url = p.url {
            arg2 = url.path
        }
    }

    func saveOutputToFile() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "zerophoenix_output.txt"
        panel.directoryURL = URL(fileURLWithPath: workspaceDir)
        if panel.runModal() == .OK, let url = panel.url {
            try? outputText.write(to: url, atomically: true, encoding: .utf8)
        }
    }

    func resetGraphState() {
        try? FileManager.default.removeItem(atPath: statePath)
        outputText = "Cleared persisted CPG snapshot at \(statePath)."
        lastExitCode = 0
    }

    func askAiAboutCurrentOutput() {
        guard let autoTool = kZpxTools.first(where: { $0.id == "auto" }) else { return }
        let snippet = String(outputText.prefix(16000))
        let prompt = "Analyze this \(selectedTool.title) [\(selectedTool.toolName)] output and recommend next engineering/diagnostic steps:\n\n\(snippet)"
        selectTool(autoTool)
        arg1 = prompt
        runCurrentTool()
    }

    private func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func shellSplit(_ input: String) -> [String] {
        var args: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var escaped = false
        for ch in input {
            if escaped {
                current.append(ch)
                escaped = false
            } else if ch == "\\" && !inSingle {
                escaped = true
            } else if ch == "'" && !inDouble {
                inSingle.toggle()
            } else if ch == "\"" && !inSingle {
                inDouble.toggle()
            } else if ch.isWhitespace && !inSingle && !inDouble {
                if !current.isEmpty {
                    args.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { args.append(current) }
        return args
    }

    func buildShellCommandForCurrentTool() -> String {
        let cdPrefix = "cd \(shellQuote(workspaceDir)) && "
        var pathParts: [String] = []
        if let resPath = Bundle.main.resourcePath { pathParts.append(resPath) }
        if let binDir = Bundle.main.executableURL?.deletingLastPathComponent().path { pathParts.append(binDir) }
        pathParts.append(contentsOf: ["/Users/grey/Desktop/ZeroPhoenix/.venv/bin", platformToolsDir, "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"])
        let envPrefix = "PATH=\"\(pathParts.joined(separator: ":")):$PATH\" "
        switch selectedTool.backend {
        case .zerophoenix:
            var parts = [shellQuote(binaryPath)]
            parts.append(unrestrictedMode ? "--unrestricted" : "--restricted")
            parts.append(contentsOf: ["--state", shellQuote(statePath), "--cmd", shellQuote(selectedTool.toolName)])
            if !arg1.isEmpty { parts.append(shellQuote(arg1)) }
            if !arg2.isEmpty { parts.append(shellQuote(arg2)) }
            return cdPrefix + envPrefix + parts.joined(separator: " ")
        case .omnirescue:
            var parts = [shellQuote(omniRescuePath), shellQuote(selectedTool.toolName)]
            if !arg1.trimmingCharacters(in: .whitespaces).isEmpty {
                parts.append(contentsOf: arg1.split(separator: " ").map { shellQuote(String($0)) })
            }
            if !arg2.trimmingCharacters(in: .whitespaces).isEmpty {
                parts.append(contentsOf: arg2.split(separator: " ").map { shellQuote(String($0)) })
            }
            return cdPrefix + parts.joined(separator: " ")
        case .adb:
            let exe = "\(platformToolsDir)/adb"
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            var tail = a1.isEmpty ? "devices -l" : a1
            if tail.contains("{arg2}") {
                tail = tail.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))
            } else if !a2.isEmpty {
                tail += " " + shellQuote(a2)
            }
            return cdPrefix + envPrefix + shellQuote(exe) + " " + tail
        case .fastboot:
            let exe = "\(platformToolsDir)/fastboot"
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            var tail = a1.isEmpty ? "devices" : a1
            if tail.contains("{arg2}") {
                tail = tail.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))
            } else if !a2.isEmpty {
                tail += " " + shellQuote(a2)
            }
            return cdPrefix + envPrefix + shellQuote(exe) + " " + tail
        case .shell:
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            var cmd = a1
            if cmd.contains("{arg1}") {
                cmd = cmd.replacingOccurrences(of: "{arg1}", with: shellQuote(a1))
            }
            if cmd.contains("{arg2}") {
                cmd = cmd.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))
            } else if !a2.isEmpty {
                cmd += " " + shellQuote(a2)
            }
            return cdPrefix + envPrefix + cmd
        }
    }

    func runInITerm2(commandOverride: String? = nil) {
        let cmd = commandOverride ?? buildShellCommandForCurrentTool()
        let script: String
        if hasITerm2 {
            script = """
            on run argv
                set cmdText to item 1 of argv
                tell application "iTerm"
                    activate
                    if (count of windows) = 0 then
                        create window with default profile
                    else
                        tell current window to create tab with default profile
                    end if
                    tell current session of current window
                        write text cmdText
                    end tell
                end tell
            end run
            """
        } else {
            script = """
            on run argv
                set cmdText to item 1 of argv
                tell application "Terminal"
                    activate
                    do script cmdText
                end tell
            end run
            """
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script, "--", cmd]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = outPipe
        defer { try? outPipe.fileHandleForReading.close() }
        do {
            try proc.run()
            let errData = outPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            if proc.terminationStatus != 0 {
                let err = String(data: errData, encoding: .utf8) ?? ""
                outputText = "Terminal launch error: \(err)"
                lastExitCode = proc.terminationStatus
            } else {
                outputText = "Dispatched to \(hasITerm2 ? "iTerm2" : "Terminal.app"):\n\(cmd)"
                lastExitCode = 0
            }
        } catch {
            outputText = "Failed to launch terminal: \(error.localizedDescription)"
            lastExitCode = -1
        }
    }

    func openInteractiveReplInITerm2() {
        let cmd = "cd \(shellQuote(workspaceDir)) && \(shellQuote(binaryPath)) --unrestricted --state \(shellQuote(statePath))"
        runInITerm2(commandOverride: cmd)
    }

    func runInstantCommand(_ custom: String? = nil) {
        let raw = (custom ?? instantCommand).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return }
        instantCommand = raw
        execute(executable: "/bin/bash", arguments: ["-lc", raw], label: "Shell: \(raw)")
    }

    func runCurrentTool() {
        switch selectedTool.backend {
        case .zerophoenix:
            var args: [String] = []
            args.append(unrestrictedMode ? "--unrestricted" : "--restricted")
            args.append(contentsOf: ["--state", statePath, "--cmd", selectedTool.toolName, arg1, arg2])
            execute(executable: binaryPath, arguments: args, label: selectedTool.title)
        case .omnirescue:
            var args: [String] = [selectedTool.toolName]
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            if a1.contains("{arg2}") {
                args.append(contentsOf: shellSplit(a1.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))))
            } else {
                if !a1.isEmpty { args.append(contentsOf: shellSplit(a1)) }
                if !a2.isEmpty { args.append(contentsOf: shellSplit(a2)) }
            }
            execute(executable: omniRescuePath, arguments: args, label: selectedTool.title)
        case .adb:
            let exe = shellQuote("\(platformToolsDir)/adb")
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            var tail = a1.isEmpty ? "devices -l" : a1
            if tail.contains("{arg2}") {
                tail = tail.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))
            } else if !a2.isEmpty {
                tail += " " + shellQuote(a2)
            }
            execute(executable: "/bin/bash", arguments: ["-lc", "\(exe) \(tail)"], label: selectedTool.title)
        case .fastboot:
            let exe = shellQuote("\(platformToolsDir)/fastboot")
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            var tail = a1.isEmpty ? "devices" : a1
            if tail.contains("{arg2}") {
                tail = tail.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))
            } else if !a2.isEmpty {
                tail += " " + shellQuote(a2)
            }
            execute(executable: "/bin/bash", arguments: ["-lc", "\(exe) \(tail)"], label: selectedTool.title)
        case .shell:
            let a1 = arg1.trimmingCharacters(in: .whitespacesAndNewlines)
            let a2 = arg2.trimmingCharacters(in: .whitespacesAndNewlines)
            var cmd = a1
            if cmd.contains("{arg2}") {
                cmd = cmd.replacingOccurrences(of: "{arg2}", with: shellQuote(a2))
            } else if !a2.isEmpty {
                cmd += " " + shellQuote(a2)
            }
            execute(executable: "/bin/bash", arguments: ["-lc", cmd], label: selectedTool.title)
        }
    }

    func runSelfTests() {
        execute(executable: binaryPath, arguments: ["--test"], label: "Self-Test Suite")
    }

    private func execute(executable: String, arguments: [String], label: String) {
        let cwd = workspaceDir
        let ptDir = platformToolsDir
        let envHost = llmHost
        let envPort = llmPort
        let envModel = llmModel
        let envPath = llmPath
        let isUnrestricted = unrestrictedMode
        let usePTY = useInteractivePTY
        let ptyBox = ptySession
        let cmdStr = executable == "/bin/bash" && arguments.count == 2 ? arguments[1] : ([executable] + arguments).joined(separator: " ")

        guard FileManager.default.isExecutableFile(atPath: executable) else {
            outputText = "Error: Executable not found or not executable at:\n\(executable)\n\nOpen Settings (⌘,) to verify the path."
            lastExitCode = -1
            return
        }

        isRunning = true
        let control = processControl
        control.reset()
        if !outputText.isEmpty { previousOutputText = outputText }
        outputText = "Running \(label)…"
        let startTime = Date()

        Task.detached(priority: .userInitiated) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = arguments
            process.currentDirectoryURL = self.resolvedWorkingDirectory(cwd)
            var env = self.buildExecutionEnvironment(
                ptDir: ptDir, unres: isUnrestricted,
                host: envHost, port: envPort, model: envModel, path: envPath
            )

            var masterFd: Int32 = -1
            var slaveFd: Int32 = -1
            var ptyOpened = false
            if usePTY {
                var ws = winsize(ws_row: 40, ws_col: 140, ws_xpixel: 0, ws_ypixel: 0)
                if openpty(&masterFd, &slaveFd, nil, nil, &ws) == 0 {
                    ptyOpened = true
                    env["TERM"] = "xterm-256color"
                    env["COLORTERM"] = "truecolor"
                    env["CLICOLOR"] = "1"
                    env["CLICOLOR_FORCE"] = "1"
                    env["FORCE_COLOR"] = "1"
                }
            }
            process.environment = env

            let streamBuf = OutputStreamBuffer()
            let readHandle: FileHandle
            var slaveHandle: FileHandle? = nil
            var fallbackPipe: Pipe? = nil

            if ptyOpened {
                readHandle = FileHandle(fileDescriptor: masterFd, closeOnDealloc: false)
                let sh = FileHandle(fileDescriptor: slaveFd, closeOnDealloc: false)
                slaveHandle = sh
                process.standardInput = sh
                process.standardOutput = sh
                process.standardError = sh
                ptyBox.setMasterFd(masterFd)
            } else {
                let pipe = Pipe()
                fallbackPipe = pipe
                process.standardOutput = pipe
                process.standardError = pipe
                readHandle = pipe.fileHandleForReading
            }
            _ = fallbackPipe

            readHandle.readabilityHandler = { handle in
                let chunk = handle.availableData
                if chunk.isEmpty {
                    handle.readabilityHandler = nil
                    return
                }
                if let textSnap = streamBuf.appendAndMaybeSnapshot(chunk) {
                    DispatchQueue.main.async {
                        self.outputText = textSnap
                    }
                }
            }

            do {
                control.setActive(process)
                try process.run()
                if ptyOpened, let sh = slaveHandle {
                    try? sh.close()
                    slaveHandle = nil
                }
                process.waitUntilExit()
                readHandle.readabilityHandler = nil
                var tail = Data()
                if ptyOpened {
                    // Drain any remaining buffered PTY bytes without blocking on EIO
                    var buf = [UInt8](repeating: 0, count: 4096)
                    let flags = fcntl(masterFd, F_GETFL)
                    _ = fcntl(masterFd, F_SETFL, flags | O_NONBLOCK)
                    while true {
                        let n = Darwin.read(masterFd, &buf, buf.count)
                        if n > 0 { tail.append(contentsOf: buf[0..<n]) }
                        else { break }
                    }
                    ptyBox.clearIfMatches(masterFd)
                    Darwin.close(masterFd)
                } else {
                    tail = readHandle.readDataToEndOfFile()
                    try? readHandle.close()
                }
                let finalData = streamBuf.finalize(tail: tail)
                let wasCancelled = control.clearIfMatches(process)

                let rawText = String(data: finalData, encoding: .utf8) ?? String(decoding: finalData, as: UTF8.self)
                let finalOutputText = wasCancelled
                    ? rawText + (rawText.isEmpty ? "" : "\n") + "⛔ Process stopped by user."
                    : rawText
                let status = process.terminationStatus
                let elapsedMs = Int(Date().timeIntervalSince(startTime) * 1000)
                await MainActor.run {
                    self.outputText = finalOutputText.isEmpty ? "(no output)" : finalOutputText
                    self.lastExitCode = status
                    self.lastDurationMs = elapsedMs
                    self.isRunning = false
                    self.commandHistory.insert(CommandHistoryEntry(label: label, command: cmdStr, exitCode: status, durationMs: elapsedMs), at: 0)
                    if self.commandHistory.count > 200 { self.commandHistory.removeLast() }
                    let runPlane = self.selectedTool.category.plane.rawValue.lowercased()
                    self.recordLedgerRun(
                        plane: runPlane,
                        actionId: label,
                        targetId: self.activeTargetDeviceId,
                        command: cmdStr,
                        exitCode: status,
                        durationMs: elapsedMs,
                        output: finalOutputText.isEmpty ? "(no output)" : ANSIOutputRenderer.stripANSI(finalOutputText)
                    )
                }
            } catch {
                readHandle.readabilityHandler = nil
                if ptyOpened {
                    if let sh = slaveHandle { try? sh.close() }
                    ptyBox.clearIfMatches(masterFd)
                    Darwin.close(masterFd)
                } else {
                    try? readHandle.close()
                }
                _ = control.clearIfMatches(process)
                await MainActor.run {
                    self.outputText = "Failed to launch process: \(error.localizedDescription)"
                    self.lastExitCode = -1
                    self.isRunning = false
                }
            }
        }
    }
}

struct PluginsSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    private var allActions: [ZpxPluginAction] {
        runner.pluginPacks.flatMap { $0.actions }
    }

    private var currentAction: ZpxPluginAction? {
        allActions.first(where: { $0.id == runner.selectedPluginActionId }) ?? allActions.first
    }

    var body: some View {
        let t = runner.theme
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("JSON Schema Plugin SDK (\(runner.pluginPacks.count) pack(s) · \(allActions.count) typed actions)")
                        .font(.title3.bold())
                        .foregroundStyle(t.textPrimary)
                    Text("Drop .json packs into Application Support/ZeroPhoenix/plugins/ — auto-generates typed forms")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary)
                }
                Spacer()
                Button("Open Folder") { runner.openPluginsFolderInFinder() }
                Button("Reload") { runner.reloadPlugins() }
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
            }

            HStack(spacing: 12) {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(allActions) { act in
                            let selected = act.id == currentAction?.id
                            Button {
                                runner.selectPluginAction(act)
                            } label: {
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack {
                                        Text(act.plane.uppercased())
                                            .font(.system(size: 8.5, weight: .black, design: .monospaced))
                                            .padding(.horizontal, 5).padding(.vertical, 1)
                                            .background((act.plane == "mobile" ? t.accent : t.accentSecondary).opacity(0.2))
                                            .foregroundStyle(act.plane == "mobile" ? t.accent : t.accentSecondary)
                                            .cornerRadius(3)
                                        Text(act.title)
                                            .font(.system(size: 12, weight: .bold))
                                            .foregroundStyle(t.textPrimary)
                                        Spacer()
                                    }
                                    Text(act.summary)
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(t.textSecondary)
                                        .lineLimit(2)
                                }
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(selected ? t.bgElevated : t.bgSurface)
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(selected ? t.accent : t.border, lineWidth: 1))
                                .cornerRadius(8)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .frame(width: 300)

                if let act = currentAction {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(act.title)
                            .font(.headline)
                            .foregroundStyle(t.textPrimary)
                        Text(act.summary)
                            .font(.caption)
                            .foregroundStyle(t.textSecondary)

                        Divider()

                        ScrollView {
                            VStack(alignment: .leading, spacing: 10) {
                                ForEach(act.params) { param in
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text(param.label)
                                            .font(.system(size: 11, weight: .bold))
                                            .foregroundStyle(t.textSecondary)
                                        if param.type == "bool" {
                                            Toggle(isOn: Binding(
                                                get: { (runner.pluginParamValues[param.name] ?? param.defaultValue) == "true" },
                                                set: { runner.pluginParamValues[param.name] = $0 ? "true" : "false" }
                                            )) {
                                                Text(param.name)
                                                    .font(.system(size: 11, design: .monospaced))
                                            }
                                        } else if param.type == "enum", let opts = param.options, !opts.isEmpty {
                                            Picker(param.label, selection: Binding(
                                                get: { runner.pluginParamValues[param.name] ?? param.defaultValue },
                                                set: { runner.pluginParamValues[param.name] = $0 }
                                            )) {
                                                ForEach(opts, id: \.self) { opt in
                                                    Text(opt.isEmpty ? "(none)" : opt).tag(opt)
                                                }
                                            }
                                            .labelsHidden()
                                        } else if param.type == "file" {
                                            HStack {
                                                TextField(param.defaultValue, text: Binding(
                                                    get: { runner.pluginParamValues[param.name] ?? param.defaultValue },
                                                    set: { runner.pluginParamValues[param.name] = $0 }
                                                ))
                                                .textFieldStyle(.roundedBorder)
                                                .font(.system(size: 11.5, design: .monospaced))
                                                Button("Browse…") { runner.browsePluginFileParam(param.name) }
                                            }
                                        } else {
                                            TextField(param.defaultValue, text: Binding(
                                                get: { runner.pluginParamValues[param.name] ?? param.defaultValue },
                                                set: { runner.pluginParamValues[param.name] = $0 }
                                            ))
                                            .textFieldStyle(.roundedBorder)
                                            .font(.system(size: 11.5, design: .monospaced))
                                        }
                                    }
                                }
                            }
                        }

                        Spacer()

                        HStack {
                            Spacer()
                            Button {
                                runner.runSelectedPluginAction(act)
                            } label: {
                                Label("Run Typed Action", systemImage: "play.fill")
                                    .font(.system(size: 12, weight: .bold))
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(t.accent)
                            .disabled(runner.isRunning)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                    .background(t.bgSurface)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(t.border, lineWidth: 1))
                    .cornerRadius(10)
                }
            }
        }
        .padding(16)
        .frame(width: 860, height: 560)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
    }
}

struct BinaryWorkbenchSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let t = runner.theme
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("v5.0 Binary & Firmware Workbench")
                        .font(.title3.bold())
                        .foregroundStyle(t.textPrimary)
                    Text("Inspect Mach-O, ELF, IPSW/IPA/APK, Android Sparse (simg), BootImg, AVB0, OTA CrAU, bplist, SQLite & Hex")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary)
                }
                Spacer()
                if runner.workbenchResult != nil {
                    Button("Send to Console") { runner.sendWorkbenchReportToConsole() }
                }
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
            }

            HStack(spacing: 8) {
                TextField("Absolute path to binary, firmware, IPSW, boot.img, payload.bin…", text: $runner.workbenchPath)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 11.5, design: .monospaced))
                    .onSubmit { runner.inspectWorkbenchFile() }
                Button("Browse…") { runner.browseWorkbenchFile() }
                Button("Inspect") { runner.inspectWorkbenchFile() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accentSecondary)
            }

            if let res = runner.workbenchResult {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(res.formatName)
                            .font(.system(size: 13, weight: .black, design: .monospaced))
                            .foregroundStyle(t.accent)
                        Spacer()
                        Text("\(res.fileSizeBytes) bytes · #\(res.fnv1a64)")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(t.textSecondary)
                    }

                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            VStack(alignment: .leading, spacing: 3) {
                                ForEach(Array(res.summaryPairs.enumerated()), id: \.offset) { _, pair in
                                    HStack(alignment: .top, spacing: 10) {
                                        Text(pair.0)
                                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                                            .foregroundStyle(t.accentSecondary)
                                            .frame(width: 170, alignment: .leading)
                                        Text(pair.1)
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(t.textPrimary)
                                            .textSelection(.enabled)
                                    }
                                }
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(t.bgSurface)
                            .cornerRadius(8)

                            if !res.deepDetails.isEmpty {
                                Text("DEEP ANALYSIS (SIGNATURES / DYLIBS / ENTRIES)")
                                    .font(.system(size: 10, weight: .black, design: .monospaced))
                                    .foregroundStyle(t.textSecondary)
                                Text(res.deepDetails)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(t.textPrimary)
                                    .textSelection(.enabled)
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(t.bgConsole)
                                    .cornerRadius(8)
                            }

                            Text("HEX HEADER (FIRST 512 BYTES)")
                                .font(.system(size: 10, weight: .black, design: .monospaced))
                                .foregroundStyle(t.textSecondary)
                            Text(res.hexDump)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(Color(red: 0.85, green: 0.94, blue: 0.98))
                                .textSelection(.enabled)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(t.bgConsole)
                                .cornerRadius(8)
                        }
                    }
                }
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "doc.viewfinder")
                        .font(.system(size: 30))
                        .foregroundStyle(t.textSecondary)
                    Text("Pick any binary or firmware image and click Inspect.")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(t.textSecondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .padding(16)
        .frame(width: 900, height: 640)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
        .onAppear {
            if runner.workbenchResult == nil { runner.inspectWorkbenchFile() }
        }
    }
}

struct DAGWorkflowsSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    private func statusColor(_ status: ZpxDAGNodeStatus, theme t: ZpxTheme) -> Color {
        switch status {
        case .pending: return t.textSecondary
        case .running: return t.accent
        case .succeeded: return t.success
        case .failed: return t.danger
        case .skipped: return t.warning
        }
    }

    var body: some View {
        let t = runner.theme
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("v4.0 DAG Workflows & Fleet Fan-Out (\(runner.dagWorkflows.count))")
                        .font(.title3.bold())
                        .foregroundStyle(t.textPrimary)
                    Text("Parallel wave execution, conditional runIf gates, automatic retries, multi-device USB fan-out, and Evidence Vault capture")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary)
                }
                Spacer()
                Button("Open Evidence Vault") { runner.revealVaultInFinder() }
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
            }

            ScrollView {
                LazyVStack(spacing: 10) {
                    ForEach(runner.dagWorkflows) { wf in
                        let isActiveWF = runner.activeDAGId == wf.id
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                Text(wf.plane.uppercased())
                                    .font(.system(size: 9, weight: .black, design: .monospaced))
                                    .padding(.horizontal, 6).padding(.vertical, 2)
                                    .background((wf.plane == "mobile" ? t.accent : t.accentSecondary).opacity(0.2))
                                    .foregroundStyle(wf.plane == "mobile" ? t.accent : t.accentSecondary)
                                    .cornerRadius(4)
                                Text(wf.title)
                                    .font(.system(size: 13, weight: .bold))
                                    .foregroundStyle(t.textPrimary)
                                Spacer()
                                Button {
                                    runner.runDAGWorkflow(wf)
                                } label: {
                                    Label(isActiveWF && runner.isRunning ? "Running…" : "Run DAG", systemImage: "play.fill")
                                        .font(.system(size: 11, weight: .bold))
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(wf.plane == "mobile" ? t.accent : t.accentSecondary)
                                .disabled(runner.isRunning)
                            }

                            Text(wf.summary)
                                .font(.system(size: 11))
                                .foregroundStyle(t.textSecondary)

                            // Visual Node Graph Status Rows
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(wf.nodes) { node in
                                    let rt = isActiveWF ? (runner.dagNodeStates[node.id] ?? ZpxDAGNodeRuntime(id: node.id)) : ZpxDAGNodeRuntime(id: node.id)
                                    HStack(spacing: 8) {
                                        Text(rt.status.rawValue)
                                            .font(.system(size: 9, weight: .black, design: .monospaced))
                                            .frame(width: 56)
                                            .padding(.vertical, 2)
                                            .background(statusColor(rt.status, theme: t).opacity(0.2))
                                            .foregroundStyle(statusColor(rt.status, theme: t))
                                            .cornerRadius(4)
                                        Text(node.title)
                                            .font(.system(size: 11, weight: .semibold))
                                            .foregroundStyle(t.textPrimary)
                                        if node.fanOutDevices {
                                            Text("FAN-OUT")
                                                .font(.system(size: 8.5, weight: .black, design: .monospaced))
                                                .padding(.horizontal, 5).padding(.vertical, 1)
                                                .background(t.warning.opacity(0.2))
                                                .foregroundStyle(t.warning)
                                                .cornerRadius(3)
                                        }
                                        if !node.dependsOn.isEmpty {
                                            Text("← \(node.dependsOn.joined(separator: ", "))")
                                                .font(.system(size: 9.5, design: .monospaced))
                                                .foregroundStyle(t.textSecondary)
                                        }
                                        Spacer()
                                        if !rt.detail.isEmpty {
                                            Text(rt.detail)
                                                .font(.system(size: 10, design: .monospaced))
                                                .foregroundStyle(t.textSecondary)
                                        }
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(t.bgElevated.opacity(0.55))
                                    .cornerRadius(6)
                                }
                            }
                        }
                        .padding(12)
                        .background(t.bgSurface)
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(isActiveWF ? t.accent : t.border, lineWidth: isActiveWF ? 1.5 : 1))
                        .cornerRadius(10)
                    }
                }
            }
        }
        .padding(16)
        .frame(width: 880, height: 620)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
    }
}

struct RunLedgerSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let t = runner.theme
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("SQLite WAL Run Ledger (\(runner.ledgerEntries.count) runs)")
                        .font(.title3.bold())
                        .foregroundStyle(t.textPrimary)
                    Text("Persistent execution history across Mobile & Software planes — Load, Diff against current output, or Replay")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary)
                }
                Spacer()
                Button("Export JSON…") { runner.exportLedgerJSON() }
                Button("Clear All") { runner.clearLedger() }
                    .foregroundStyle(t.danger)
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
            }

            HStack(spacing: 8) {
                HStack(spacing: 3) {
                    ForEach(ZpxWorkspacePlane.allCases) { plane in
                        let active = runner.ledgerPlaneFilter == plane
                        Button {
                            runner.ledgerPlaneFilter = plane
                            runner.reloadLedger()
                        } label: {
                            Text(plane.rawValue)
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(active ? t.accent : t.bgSurface)
                                .foregroundStyle(active ? Color.black : t.textSecondary)
                                .cornerRadius(6)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(3)
                .background(t.bgElevated)
                .cornerRadius(8)

                TextField("Filter by action, command, target device, or output…", text: $runner.ledgerSearch)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { runner.reloadLedger() }

                Button("Search") { runner.reloadLedger() }
            }

            if runner.ledgerEntries.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "clock.arrow.circlepath")
                        .font(.system(size: 28))
                        .foregroundStyle(t.textSecondary)
                    Text("No recorded runs match this filter.")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(t.textSecondary)
                    Text("Every action or combo you run is automatically persisted in SQLite WAL mode.")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary.opacity(0.8))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(runner.ledgerEntries) { entry in
                            VStack(alignment: .leading, spacing: 5) {
                                HStack(spacing: 8) {
                                    Text(entry.plane.uppercased())
                                        .font(.system(size: 9, weight: .black, design: .monospaced))
                                        .padding(.horizontal, 6).padding(.vertical, 2)
                                        .background((entry.plane == "mobile" ? t.accent : t.accentSecondary).opacity(0.2))
                                        .foregroundStyle(entry.plane == "mobile" ? t.accent : t.accentSecondary)
                                        .cornerRadius(4)
                                    Text(entry.actionId)
                                        .font(.system(size: 12, weight: .bold))
                                        .foregroundStyle(t.textPrimary)
                                        .lineLimit(1)
                                    if !entry.targetId.isEmpty {
                                        Text(entry.targetId)
                                            .font(.system(size: 10, design: .monospaced))
                                            .foregroundStyle(t.warning)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Text(entry.formattedDate)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(t.textSecondary)
                                    Text("\(entry.durationMs)ms")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(t.textSecondary)
                                    Text("EXIT \(entry.exitCode)")
                                        .font(.system(size: 9, weight: .black, design: .monospaced))
                                        .padding(.horizontal, 6).padding(.vertical, 2)
                                        .background((entry.exitCode == 0 ? t.success : t.danger).opacity(0.2))
                                        .foregroundStyle(entry.exitCode == 0 ? t.success : t.danger)
                                        .cornerRadius(4)
                                }

                                Text(entry.command)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(t.textSecondary)
                                    .lineLimit(1)

                                HStack(spacing: 8) {
                                    Text("#\(entry.outputHash)")
                                        .font(.system(size: 9.5, design: .monospaced))
                                        .foregroundStyle(t.textSecondary.opacity(0.7))
                                    Text(entry.outputPreview)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(t.textPrimary.opacity(0.8))
                                        .lineLimit(1)
                                    Spacer()
                                    Button("Load") { runner.loadLedgerEntryOutput(entry) }
                                        .font(.caption)
                                    Button("Diff") { runner.diffAgainstLedgerEntry(entry) }
                                        .font(.caption)
                                    Button("Replay") { runner.replayLedgerEntry(entry) }
                                        .font(.caption)
                                        .disabled(runner.isRunning)
                                }
                            }
                            .padding(10)
                            .background(t.bgSurface)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.border, lineWidth: 1))
                            .cornerRadius(8)
                        }
                    }
                }
            }
        }
        .padding(16)
        .frame(width: 860, height: 600)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
        .onAppear { runner.reloadLedger() }
    }
}

struct HostToolsSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    var filteredBins: [HostBinaryItem] {
        let q = runner.hostBinarySearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return runner.hostBinaries }
        return runner.hostBinaries.filter {
            $0.name.lowercased().contains(q) || $0.dir.lowercased().contains(q)
        }
    }

    var body: some View {
        let t = runner.theme
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Live Host Binary Explorer (\(runner.hostBinaries.count) Tools)")
                        .font(.title3.bold())
                        .foregroundStyle(t.textPrimary)
                    Text("Every executable discovered across Homebrew, /usr/bin, /bin, /sbin, and platform-tools")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary)
                }
                Spacer()
                Button("Rescan") { runner.scanHostBinaries() }
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
            }

            TextField("Filter \(runner.hostBinaries.count) host binaries (e.g. idevice, adb, openssl, python, brew, git)…", text: $runner.hostBinarySearch)
                .textFieldStyle(.roundedBorder)

            List(filteredBins) { bin in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(bin.name)
                            .font(.system(.body, design: .monospaced).bold())
                            .foregroundStyle(t.textPrimary)
                        Text(bin.id)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(t.textSecondary)
                    }
                    Spacer()
                    Button("--help") {
                        runner.runInstantCommand("\(bin.id) --help 2>&1 | head -n 100")
                        dismiss()
                    }
                    .buttonStyle(.bordered)
                    Button("Load in Bar") {
                        runner.instantCommand = "\(bin.name) "
                        dismiss()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
                }
                .padding(.vertical, 2)
            }
        }
        .padding(18)
        .frame(width: 720, height: 560)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
    }
}


struct CombosSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    var filteredCombos: [ZpxComboSpec] {
        let q = runner.comboSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty { return runner.allCombos }
        return runner.allCombos.filter {
            $0.title.lowercased().contains(q)
                || $0.category.lowercased().contains(q)
                || $0.summary.lowercased().contains(q)
                || $0.steps.contains { $0.title.lowercased().contains(q) || $0.command.lowercased().contains(q) }
        }
    }

    var body: some View {
        let t = runner.theme
        VStack(spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Combo Actions & Multi-Step Pipelines")
                        .font(.title3.bold())
                        .foregroundStyle(t.textPrimary)
                    Text("\(runner.allCombos.count) ready-to-run multi-step combos (\(runner.userCombos.count) custom) — execute chains in one click")
                        .font(.caption)
                        .foregroundStyle(t.textSecondary)
                }
                Spacer()
                Button {
                    runner.comboShowBuilder.toggle()
                } label: {
                    Label(runner.comboShowBuilder ? "Back to Combos" : "+ New Custom Combo", systemImage: runner.comboShowBuilder ? "list.bullet" : "plus.circle.fill")
                        .font(.system(size: 12, weight: .bold))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(t.accent)
                        .foregroundStyle(.white)
                        .cornerRadius(7)
                }
                .buttonStyle(.plain)

                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }

            if runner.comboShowBuilder {
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Build Custom Combo Pipeline")
                            .font(.headline)
                            .foregroundStyle(t.accent)
                        HStack(spacing: 8) {
                            TextField("Combo Title (e.g. Morning Device & Git Sweep)", text: $runner.comboNewTitle)
                                .textFieldStyle(.roundedBorder)
                            Picker("Category", selection: $runner.comboNewCategory) {
                                ForEach(ZpxCategory.allCases) { c in
                                    Text(c.rawValue).tag(c.rawValue)
                                }
                            }
                            .frame(width: 230)
                        }
                        TextField("Short description of what this combo accomplishes", text: $runner.comboNewSummary)
                            .textFieldStyle(.roundedBorder)
                        Toggle("Stop chain immediately if a step exits non-zero", isOn: $runner.comboNewStopOnError)
                            .font(.caption)

                        Divider()
                        Text("Pipeline Steps (\(runner.comboDraftSteps.count))")
                            .font(.subheadline.bold())
                            .foregroundStyle(t.textPrimary)

                        ForEach(Array(runner.comboDraftSteps.enumerated()), id: \.element.id) { idx, _ in
                            HStack(spacing: 8) {
                                Text("#\(idx + 1)")
                                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                                    .foregroundStyle(t.accentSecondary)
                                    .frame(width: 28)
                                TextField("Step title", text: $runner.comboDraftSteps[idx].title)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(width: 170)
                                TextField("Shell command", text: $runner.comboDraftSteps[idx].command)
                                    .textFieldStyle(.roundedBorder)
                                    .font(.system(.caption, design: .monospaced))
                                Button {
                                    if runner.comboDraftSteps.count > 1 { runner.comboDraftSteps.remove(at: idx) }
                                } label: {
                                    Image(systemName: "trash").foregroundStyle(t.danger)
                                }
                                .buttonStyle(.plain)
                            }
                        }

                        HStack(spacing: 8) {
                            TextField("New step label", text: $runner.comboQuickAddTitle)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 170)
                            TextField("Shell / adb / fastboot / idevice command", text: $runner.comboQuickAddCmd)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.caption, design: .monospaced))
                            Button("Add Step") {
                                let cmd = runner.comboQuickAddCmd.trimmingCharacters(in: .whitespacesAndNewlines)
                                guard !cmd.isEmpty else { return }
                                let lbl = runner.comboQuickAddTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                                runner.comboDraftSteps.append(ZpxComboStep(title: lbl.isEmpty ? "Step \(runner.comboDraftSteps.count + 1)" : lbl, command: cmd))
                                runner.comboQuickAddTitle = ""
                                runner.comboQuickAddCmd = ""
                            }
                            .buttonStyle(.bordered)
                        }

                        HStack {
                            Spacer()
                            Button("Save Custom Combo") {
                                let title = runner.comboNewTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                                let validSteps = runner.comboDraftSteps.filter { !$0.command.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
                                guard !title.isEmpty, !validSteps.isEmpty else { return }
                                let combo = ZpxComboSpec(
                                    id: "custom.\(UUID().uuidString.prefix(8))",
                                    title: title,
                                    category: runner.comboNewCategory,
                                    summary: runner.comboNewSummary.isEmpty ? "Custom \(validSteps.count)-step combo" : runner.comboNewSummary,
                                    stopOnError: runner.comboNewStopOnError,
                                    steps: validSteps,
                                    isCustom: true
                                )
                                runner.saveCustomCombo(combo)
                                runner.comboNewTitle = ""
                                runner.comboNewSummary = ""
                                runner.comboShowBuilder = false
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(t.accent)
                        }
                    }
                    .padding(12)
                    .background(t.bgSurface)
                    .cornerRadius(10)
                }
            } else {
                TextField("Filter \(runner.allCombos.count) combos by name, subsystem, or command…", text: $runner.comboSearch)
                    .textFieldStyle(.roundedBorder)

                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(filteredCombos) { combo in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(combo.title)
                                                .font(.system(size: 13, weight: .bold))
                                                .foregroundStyle(t.textPrimary)
                                            if combo.isCustom == true {
                                                Text("CUSTOM")
                                                    .font(.system(size: 9, weight: .black, design: .monospaced))
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 2)
                                                    .background(t.accent.opacity(0.22))
                                                    .foregroundStyle(t.accent)
                                                    .cornerRadius(4)
                                            }
                                            Text("\(combo.steps.count) STEPS")
                                                .font(.system(size: 9, weight: .bold, design: .monospaced))
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 2)
                                                .background(t.accentSecondary.opacity(0.18))
                                                .foregroundStyle(t.accentSecondary)
                                                .cornerRadius(4)
                                        }
                                        Text("\(combo.category) · \(combo.summary)")
                                            .font(.caption)
                                            .foregroundStyle(t.textSecondary)
                                    }
                                    Spacer()
                                    if combo.isCustom == true {
                                        Button {
                                            runner.deleteCustomCombo(combo)
                                        } label: {
                                            Image(systemName: "trash")
                                                .foregroundStyle(t.danger)
                                        }
                                        .buttonStyle(.plain)
                                        .padding(.trailing, 6)
                                    }
                                    Button {
                                        dismiss()
                                        runner.runCombo(combo)
                                    } label: {
                                        Label("Run Combo", systemImage: "play.fill")
                                            .font(.system(size: 11, weight: .bold))
                                            .padding(.horizontal, 10)
                                            .padding(.vertical, 6)
                                            .background(t.accent)
                                            .foregroundStyle(.white)
                                            .cornerRadius(7)
                                    }
                                    .buttonStyle(.plain)
                                }

                                VStack(alignment: .leading, spacing: 3) {
                                    ForEach(Array(combo.steps.enumerated()), id: \.element.id) { idx, st in
                                        HStack(spacing: 6) {
                                            Text("\(idx + 1).")
                                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                                .foregroundStyle(t.accent)
                                            Text(st.title)
                                                .font(.system(size: 11, weight: .semibold))
                                                .foregroundStyle(t.textPrimary.opacity(0.9))
                                            Text(st.command)
                                                .font(.system(size: 10, design: .monospaced))
                                                .foregroundStyle(t.textSecondary)
                                                .lineLimit(1)
                                        }
                                    }
                                }
                                .padding(8)
                                .background(t.bgConsole.opacity(0.75))
                                .cornerRadius(6)
                            }
                            .padding(10)
                            .background(t.bgSurface)
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(t.border, lineWidth: 1))
                            .cornerRadius(9)
                        }
                    }
                }
            }
        }
        .padding(18)
        .frame(width: 820, height: 600)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
    }
}

struct SettingsSheetView: View {
    @ObservedObject var runner: ZeroPhoenixRunner
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let t = runner.theme
        VStack(alignment: .leading, spacing: 14) {
            Text("ZeroPhoenix Engine, Paths & Policy")
                .font(.title3.bold())
                .foregroundStyle(t.textPrimary)

            GroupBox("Core Binaries & Workspace") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("ZeroPhoenix:").font(.caption.bold()).frame(width: 96, alignment: .leading)
                        TextField("zerophoenix path", text: $runner.binaryPath).textFieldStyle(.roundedBorder)
                        Button("Browse…") { runner.browseBinary() }
                    }
                    HStack {
                        Text("OmniRescue:").font(.caption.bold()).frame(width: 96, alignment: .leading)
                        TextField("omnirescue path", text: $runner.omniRescuePath).textFieldStyle(.roundedBorder)
                        Button("Browse…") { runner.browseOmniRescue() }
                    }
                    HStack {
                        Text("platform-tools:").font(.caption.bold()).frame(width: 96, alignment: .leading)
                        TextField("adb / fastboot dir", text: $runner.platformToolsDir).textFieldStyle(.roundedBorder)
                    }
                    HStack {
                        Text("Workspace:").font(.caption.bold()).frame(width: 96, alignment: .leading)
                        TextField("Working directory", text: $runner.workspaceDir).textFieldStyle(.roundedBorder)
                        Button("Folder…") { runner.browseWorkspace() }
                    }
                }
                .padding(6)
            }

            GroupBox("Execution Policy & AI Endpoint") {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle("Unrestricted Host Mode (disables internal PropertyBroker & overlay limits)", isOn: $runner.unrestrictedMode)
                        .font(.caption.bold())
                    HStack {
                        Text("Host / Port:").font(.caption.bold()).frame(width: 96, alignment: .leading)
                        TextField("127.0.0.1", text: $runner.llmHost).textFieldStyle(.roundedBorder)
                        TextField("11434", text: $runner.llmPort).textFieldStyle(.roundedBorder).frame(width: 80)
                        Button("Test") { runner.testLlmConnection() }
                        Text(runner.aiStatusText).font(.caption).foregroundStyle(t.textSecondary)
                    }
                    HStack {
                        Text("Model:").font(.caption.bold()).frame(width: 96, alignment: .leading)
                        TextField("qwen2.5-coder:7b", text: $runner.llmModel).textFieldStyle(.roundedBorder)
                        Button("Ollama") { runner.applyLlmPreset(port: "11434", model: "qwen2.5-coder:7b") }
                        Button("llama.cpp") { runner.applyLlmPreset(port: "8080", model: "local-model") }
                        Button("MLX") { runner.applyLlmPreset(port: "1234", model: "local-model") }
                    }
                }
                .padding(6)
            }

            HStack {
                Button("Reset CPG Snapshot") { runner.resetGraphState() }
                Spacer()
                Button("Done") { dismiss() }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
            }
        }
        .padding(20)
        .frame(width: 640)
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
    }
}

struct ContentView: View {
    @ObservedObject var runner: ZeroPhoenixRunner

    var filteredTools: [ZpxToolSpec] {
        let planeTools = runner.allTools.filter { $0.category.matches(runner.activePlane) }
        let base = runner.favoritesOnly
            ? planeTools.filter { runner.favoriteToolIds.contains($0.id) }
            : planeTools
        let q = runner.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if q.isEmpty {
            return runner.favoritesOnly ? base : base.filter { $0.category == runner.selectedCategory }
        }
        return base.filter {
            $0.title.lowercased().contains(q)
                || $0.toolName.lowercased().contains(q)
                || $0.defaultArg1.lowercased().contains(q)
                || $0.actionFlow.lowercased().contains(q)
                || $0.expectedOutcome.lowercased().contains(q)
        }
    }

    private func badgeColor(_ backend: ZpxBackend, theme: ZpxTheme) -> (String, Color) {
        switch backend {
        case .zerophoenix: return ("ZPX", theme.accent)
        case .omnirescue: return ("OMNI", theme.accentSecondary)
        case .adb: return ("ADB", theme.success)
        case .fastboot: return ("FB", theme.warning)
        case .shell: return ("SH", Color.purple)
        }
    }

    @ViewBuilder
    private func softwareCategorySubmenu(_ cat: ZpxCategory) -> some View {
        let items = runner.allTools.filter { $0.category == cat }
        Menu("\(cat.rawValue) (\(items.count))") {
            ForEach(items.prefix(200)) { tool in
                Button("\(tool.title)  →  \(tool.expectedOutcome)") {
                    runner.setWorkspacePlane(.software)
                    runner.selectTool(tool)
                }
            }
        }
    }

    @ViewBuilder
    private func mobileToolbarMenu(theme t: ZpxTheme) -> some View {
        let mobileCount = runner.allTools.filter { $0.category.plane == .mobile }.count
        Menu {
            Menu("USB Targets (\(runner.connectedDevices.count))") {
                if runner.connectedDevices.isEmpty {
                    Text("No USB devices detected")
                } else {
                    ForEach(runner.connectedDevices) { chip in
                        Button {
                            runner.selectDeviceChip(chip)
                        } label: {
                            Label(
                                "\(chip.platform): \(chip.name) [\(chip.shortId)]",
                                systemImage: runner.activeTargetDeviceId == chip.id ? "checkmark.circle.fill" : chip.icon
                            )
                        }
                    }
                }
                Divider()
                Button("Rescan USB Devices") { runner.refreshConnectedDevices() }
                if !runner.activeTargetDeviceId.isEmpty {
                    Button("Clear Active Target") { runner.clearDeviceTarget() }
                }
            }
            Menu("Mobile Combos") {
                ForEach(runner.allCombos.filter { ZpxCategory(rawValue: $0.category)?.plane == .mobile }) { combo in
                    Button("\(combo.title) (\(combo.steps.count) steps)") {
                        runner.setWorkspacePlane(.mobile)
                        runner.runCombo(combo)
                    }
                }
            }
            Divider()
            ForEach(ZpxCategory.allCases.filter { $0.plane == .mobile }) { cat in
                let items = runner.allTools.filter { $0.category == cat }
                Menu("\(cat.rawValue) (\(items.count))") {
                    ForEach(items.prefix(200)) { tool in
                        Button("\(tool.title)  →  \(tool.expectedOutcome)") {
                            runner.setWorkspacePlane(.mobile)
                            runner.selectTool(tool)
                        }
                    }
                }
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "iphone.gen3")
                    .foregroundStyle(t.accent)
                Text("Mobile (\(mobileCount))")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(t.textPrimary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(runner.activePlane == .mobile ? t.accent.opacity(0.18) : t.bgElevated)
            .overlay(RoundedRectangle(cornerRadius: 7).stroke(runner.activePlane == .mobile ? t.accent : t.border, lineWidth: 1))
            .cornerRadius(7)
        }
        .menuStyle(.borderlessButton)
    }

    @ViewBuilder
    private func softwareToolbarMenu(theme t: ZpxTheme) -> some View {
        let softwareCount = runner.allTools.filter { $0.category.plane == .software }.count
        Menu {
            Menu("Software Combos") {
                ForEach(runner.allCombos.filter { (ZpxCategory(rawValue: $0.category)?.plane ?? .software) == .software }) { combo in
                    Button("\(combo.title) (\(combo.steps.count) steps)") {
                        runner.setWorkspacePlane(.software)
                        runner.runCombo(combo)
                    }
                }
            }
            Divider()
            Menu("Engineering & Builds") {
                softwareCategorySubmenu(.xcodeSwift)
                softwareCategorySubmenu(.devBin)
                softwareCategorySubmenu(.gitGithub)
                softwareCategorySubmenu(.brewPackages)
                softwareCategorySubmenu(.pythonNode)
                softwareCategorySubmenu(.cpg)
                softwareCategorySubmenu(.disasm)
                softwareCategorySubmenu(.cdt)
            }
            Menu("macOS & Kernel") {
                softwareCategorySubmenu(.macos)
                softwareCategorySubmenu(.kernelSysctl)
                softwareCategorySubmenu(.launchdServices)
                softwareCategorySubmenu(.sysPrefs)
                softwareCategorySubmenu(.gpuMetal)
                softwareCategorySubmenu(.perf)
                softwareCategorySubmenu(.vroot)
            }
            Menu("Security, Network & Storage") {
                softwareCategorySubmenu(.permissions)
                softwareCategorySubmenu(.security)
                softwareCategorySubmenu(.cryptoPKI)
                softwareCategorySubmenu(.network)
                softwareCategorySubmenu(.storage)
                softwareCategorySubmenu(.mediaAudio)
                softwareCategorySubmenu(.system)
            }
            Menu("AI & Local Models") {
                softwareCategorySubmenu(.ai)
                softwareCategorySubmenu(.localAI)
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: "terminal.fill")
                    .foregroundStyle(t.accentSecondary)
                Text("Software (\(softwareCount))")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(t.textPrimary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(runner.activePlane == .software ? t.accentSecondary.opacity(0.18) : t.bgElevated)
            .overlay(RoundedRectangle(cornerRadius: 7).stroke(runner.activePlane == .software ? t.accentSecondary : t.border, lineWidth: 1))
            .cornerRadius(7)
        }
        .menuStyle(.borderlessButton)
    }

    var body: some View {
        let t = runner.theme
        HStack(spacing: 0) {
            // =================================================================
            // PANE 1: Branded Subsystem Sidebar
            // =================================================================
            VStack(spacing: 0) {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 9)
                            .fill(LinearGradient(colors: [t.accent, t.accentSecondary], startPoint: .topLeading, endPoint: .bottomTrailing))
                            .frame(width: 32, height: 32)
                        Image(systemName: "flame.fill")
                            .font(.system(size: 16, weight: .bold))
                            .foregroundStyle(.white)
                    }
                    VStack(alignment: .leading, spacing: 1) {
                        Text("ZEROPHOENIX")
                            .font(.system(size: 13, weight: .black, design: .rounded))
                            .tracking(1.2)
                            .foregroundStyle(t.textPrimary)
                        Text("\(kZpxTools.count) Actions · \(runner.hostBinaries.count) Host Bins")
                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                            .foregroundStyle(t.accentSecondary)
                    }
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 12)
                .background(t.bgElevated.opacity(0.6))

                Rectangle().fill(t.border).frame(height: 1)

                // v3.0 Workspace Plane Switcher (All | Mobile | Software)
                HStack(spacing: 4) {
                    ForEach(ZpxWorkspacePlane.allCases) { plane in
                        let isActive = runner.activePlane == plane
                        Button {
                            runner.setWorkspacePlane(plane)
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: plane.icon)
                                    .font(.system(size: 10, weight: .bold))
                                Text(plane.rawValue)
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 5)
                            .background(isActive ? t.accent : t.bgSurface)
                            .foregroundStyle(isActive ? Color.black : t.textSecondary)
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(isActive ? t.accent : t.border, lineWidth: 1))
                            .cornerRadius(6)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 7)
                .background(t.bgElevated.opacity(0.35))

                Rectangle().fill(t.border).frame(height: 1)

                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(ZpxCategory.allCases.filter { $0.matches(runner.activePlane) }) { category in
                            let isSelected = runner.selectedCategory == category && runner.searchQuery.isEmpty
                            let count = runner.allTools.filter { $0.category == category }.count
                            Button {
                                runner.searchQuery = ""
                                runner.selectCategory(category)
                            } label: {
                                HStack(spacing: 8) {
                                    Image(systemName: category.icon)
                                        .font(.system(size: 12, weight: .semibold))
                                        .foregroundStyle(isSelected ? t.accent : t.textSecondary)
                                        .frame(width: 18)
                                    Text(category.rawValue)
                                        .font(.system(size: 12, weight: isSelected ? .bold : .medium))
                                        .foregroundStyle(isSelected ? t.textPrimary : t.textSecondary)
                                        .lineLimit(1)
                                    Spacer()
                                    Text("\(count)")
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(isSelected ? t.accent.opacity(0.22) : t.bgElevated.opacity(0.7))
                                        .foregroundStyle(isSelected ? t.accent : t.textSecondary)
                                        .clipShape(Capsule())
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 7)
                                .background(
                                    RoundedRectangle(cornerRadius: 8)
                                        .fill(isSelected ? t.bgElevated : Color.clear)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 8)
                                                .stroke(isSelected ? t.accent.opacity(0.65) : Color.clear, lineWidth: 1)
                                        )
                                )
                            }
                            .buttonStyle(.plain)
                            .help(category.summary)
                        }
                    }
                    .padding(8)
                }

                Rectangle().fill(t.border).frame(height: 1)

                VStack(spacing: 6) {
                    Button {
                        runner.showCombosSheet = true
                    } label: {
                        HStack {
                            Image(systemName: "bolt.circle.fill")
                                .foregroundStyle(t.accent)
                            Text("Combo Pipelines (\(runner.allCombos.count))")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(t.textPrimary)
                            Spacer()
                            Image(systemName: "play.fill")
                                .font(.caption2)
                                .foregroundStyle(t.accent)
                        }
                        .padding(9)
                        .background(t.accent.opacity(0.14))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.accent.opacity(0.55), lineWidth: 1))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)

                    Button {
                        runner.favoritesOnly.toggle()
                    } label: {
                        HStack {
                            Image(systemName: runner.favoritesOnly ? "star.fill" : "star")
                                .foregroundStyle(t.warning)
                            Text(runner.favoritesOnly ? "Showing Favorites (\(runner.favoriteToolIds.count))" : "Pinned Favorites (\(runner.favoriteToolIds.count))")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(t.textPrimary)
                            Spacer()
                        }
                        .padding(8)
                        .background(runner.favoritesOnly ? t.warning.opacity(0.18) : t.bgElevated)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(runner.favoritesOnly ? t.warning.opacity(0.6) : t.border, lineWidth: 1))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 8)
                .padding(.top, 8)

                Button {
                    runner.showHostToolsSheet = true
                } label: {
                    HStack {
                        Image(systemName: "square.grid.3x3.fill")
                            .foregroundStyle(t.accentSecondary)
                        Text("All \(runner.hostBinaries.count) Host Binaries…")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(t.textPrimary)
                        Spacer()
                        Image(systemName: "arrow.up.right")
                            .font(.caption2)
                            .foregroundStyle(t.textSecondary)
                    }
                    .padding(10)
                    .background(t.bgElevated)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.accentSecondary.opacity(0.45), lineWidth: 1))
                    .cornerRadius(8)
                }
                .buttonStyle(.plain)
                .padding(8)
            }
            .frame(width: 245)
            .background(t.bgSidebar)

            Rectangle().fill(t.border).frame(width: 1)

            // =================================================================
            // PANE 2: Action List & Global Search
            // =================================================================
            VStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(t.accent)
                            .font(.caption)
                        TextField("Search \(runner.allTools.count) actions or commands…", text: $runner.searchQuery)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12))
                            .foregroundStyle(t.textPrimary)
                        if !runner.searchQuery.isEmpty {
                            Button { runner.searchQuery = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(t.textSecondary)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(8)
                    .background(t.bgElevated)
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.border, lineWidth: 1))
                    .cornerRadius(8)

                    Text(runner.searchQuery.isEmpty ? runner.selectedCategory.summary : "\(filteredTools.count) matching actions")
                        .font(.system(size: 10))
                        .foregroundStyle(t.textSecondary)
                        .lineLimit(2)
                }
                .padding(10)
                .background(t.bgSurface.opacity(0.6))

                Rectangle().fill(t.border).frame(height: 1)

                ScrollView {
                    LazyVStack(spacing: 5) {
                        ForEach(filteredTools) { tool in
                            let isSelected = runner.selectedTool.id == tool.id
                            let badge = badgeColor(tool.backend, theme: t)
                            Button {
                                runner.selectTool(tool)
                            } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(alignment: .top, spacing: 6) {
                                        Button {
                                            runner.toggleFavorite(tool.id)
                                        } label: {
                                            Image(systemName: runner.favoriteToolIds.contains(tool.id) ? "star.fill" : "star")
                                                .font(.system(size: 10))
                                                .foregroundStyle(runner.favoriteToolIds.contains(tool.id) ? t.warning : t.textSecondary.opacity(0.55))
                                        }
                                        .buttonStyle(.plain)
                                        Text(tool.title)
                                            .font(.system(size: 12, weight: .bold))
                                            .foregroundStyle(isSelected ? t.textPrimary : t.textPrimary.opacity(0.9))
                                            .multilineTextAlignment(.leading)
                                        Spacer()
                                        Text(badge.0)
                                            .font(.system(size: 9, weight: .black, design: .monospaced))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 2)
                                            .background(badge.1.opacity(0.18))
                                            .foregroundStyle(badge.1)
                                            .cornerRadius(4)
                                    }
                                    Text(tool.toolName)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(t.accentSecondary)
                                    Text("→ \(tool.expectedOutcome)")
                                        .font(.system(size: 10))
                                        .foregroundStyle(t.textSecondary)
                                        .lineLimit(2)
                                }
                                .padding(9)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    RoundedRectangle(cornerRadius: 8)
                                        .fill(isSelected ? t.bgElevated : t.bgSurface.opacity(0.55))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 8)
                                                .stroke(isSelected ? t.accent : t.border.opacity(0.5), lineWidth: isSelected ? 1.5 : 1)
                                        )
                                )
                            }
                            .buttonStyle(.plain)
                            .contextMenu {
                                Button {
                                    runner.selectTool(tool)
                                    runner.runCurrentTool()
                                } label: {
                                    Label("Run Now", systemImage: "play.fill")
                                }
                                .disabled(runner.isRunning)

                                Button {
                                    runner.selectTool(tool)
                                    runner.runInITerm2()
                                } label: {
                                    Label("Run in iTerm2", systemImage: "terminal")
                                }

                                Divider()

                                Button {
                                    runner.toggleFavorite(tool.id)
                                } label: {
                                    Label(
                                        runner.favoriteToolIds.contains(tool.id) ? "Remove from Favorites" : "Add to Favorites",
                                        systemImage: runner.favoriteToolIds.contains(tool.id) ? "star.slash" : "star.fill"
                                    )
                                }

                                Button {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(tool.defaultArg1, forType: .string)
                                } label: {
                                    Label("Copy Default Command", systemImage: "doc.on.doc")
                                }
                            }
                        }
                    }
                    .padding(8)
                }
            }
            .frame(width: 295)
            .background(t.bgCanvas)

            Rectangle().fill(t.border).frame(width: 1)

            // =================================================================
            // PANE 3: Command Deck Detail Workspace
            // =================================================================
            VStack(alignment: .leading, spacing: 10) {
                // Top Action & Theme Bar (Separated Mobile & Software Menus)
                HStack(spacing: 8) {
                    mobileToolbarMenu(theme: t)
                    softwareToolbarMenu(theme: t)

                    // Live Theme Switcher
                    Menu {
                        ForEach(ZpxThemeId.allCases) { tid in
                            Button {
                                runner.themeId = tid
                            } label: {
                                Label(tid.rawValue, systemImage: runner.themeId == tid ? "checkmark" : "paintpalette")
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Circle().fill(t.accent).frame(width: 8, height: 8)
                            Text(runner.themeId.rawValue)
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(t.textPrimary)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 6)
                        .background(t.bgElevated)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(t.border, lineWidth: 1))
                        .cornerRadius(7)
                    }
                    .menuStyle(.borderlessButton)

                    // Unrestricted Status Pill
                    Text(runner.unrestrictedMode ? "UNRESTRICTED" : "POLICY BROKER")
                        .font(.system(size: 10, weight: .black, design: .monospaced))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background((runner.unrestrictedMode ? t.success : t.warning).opacity(0.18))
                        .foregroundStyle(runner.unrestrictedMode ? t.success : t.warning)
                        .overlay(Capsule().stroke((runner.unrestrictedMode ? t.success : t.warning).opacity(0.6), lineWidth: 1))
                        .clipShape(Capsule())

                    Button {
                        runner.showCombosSheet = true
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "bolt.fill")
                                .foregroundStyle(t.accent)
                            Text("Combos (\(runner.allCombos.count))")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(t.textPrimary)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 6)
                        .background(t.bgElevated)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(t.accent.opacity(0.5), lineWidth: 1))
                        .cornerRadius(7)
                    }
                    .buttonStyle(.plain)

                    Button {
                        runner.refreshTelemetry()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "waveform.path.ecg")
                                .foregroundStyle(t.accentSecondary)
                            Text(runner.telemetrySummary)
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .foregroundStyle(t.textSecondary)
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(t.bgSurface)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(t.border, lineWidth: 1))
                        .cornerRadius(7)
                    }
                    .buttonStyle(.plain)
                    .help("Click to refresh live CPU load, free disk, and connected iOS/ADB device counts")

                    Spacer()

                    Button {
                        runner.runInITerm2()
                    } label: {
                        Label(runner.hasITerm2 ? "iTerm2" : "Terminal", systemImage: "terminal.fill")
                            .font(.system(size: 11, weight: .semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(t.accentSecondary)

                    Button {
                        runner.askAiAboutCurrentOutput()
                    } label: {
                        Label("Ask AI", systemImage: "sparkles")
                            .font(.system(size: 11, weight: .semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(t.accent)
                    .disabled(runner.isRunning)

                    Button {
                        runner.showSettingsSheet = true
                    } label: {
                        Image(systemName: "gearshape.fill")
                    }
                    .buttonStyle(.bordered)

                    if runner.isRunning {
                        Button(action: { runner.stopCurrentProcess() }) {
                            Label("STOP", systemImage: "stop.fill")
                                .font(.system(size: 12, weight: .black))
                                .padding(.horizontal, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(t.danger)
                        .keyboardShortcut(".", modifiers: .command)
                    }

                    Button(action: { runner.runCurrentTool() }) {
                        Label(runner.isRunning ? "Running…" : "RUN", systemImage: "play.fill")
                            .font(.system(size: 12, weight: .black))
                            .padding(.horizontal, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(t.accent)
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(runner.isRunning)
                }

                // Universal Instant Arbitrary Command Bar
                HStack(spacing: 8) {
                    Text("$")
                        .font(.system(size: 13, weight: .black, design: .monospaced))
                        .foregroundStyle(t.accent)
                    TextField("Instant Unrestricted Shell — run ANY command, pipe, script, adb, fastboot, idevice, or host binary…", text: $runner.instantCommand)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(t.textPrimary)
                        .onSubmit { runner.runInstantCommand() }

                    if !runner.commandHistory.isEmpty {
                        Menu {
                            ForEach(runner.commandHistory.prefix(50)) { entry in
                                Button("[\(entry.exitCode)] \(entry.label) (\(entry.durationMs)ms)") {
                                    runner.runInstantCommand(entry.command)
                                }
                            }
                        } label: {
                            Image(systemName: "clock.arrow.circlepath")
                                .foregroundStyle(t.textSecondary)
                        }
                        .menuStyle(.borderlessButton)
                        .frame(width: 24)
                    }

                    Button("Exec") { runner.runInstantCommand() }
                        .font(.system(size: 11, weight: .bold))
                        .buttonStyle(.borderedProminent)
                        .tint(t.accentSecondary)
                        .disabled(runner.isRunning || runner.instantCommand.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(t.bgSurface)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.accentSecondary.opacity(0.45), lineWidth: 1))
                .cornerRadius(8)

                // Quick-Click High-Frequency Strip
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(kQuickBarItems) { item in
                            let isCurrent = runner.selectedTool.id == item.toolId
                            Button {
                                runner.triggerQuickBar(item)
                            } label: {
                                Label(item.label, systemImage: item.icon)
                                    .font(.system(size: 11, weight: .semibold))
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 5)
                                    .background(isCurrent ? t.accent.opacity(0.22) : t.bgSurface)
                                    .foregroundStyle(isCurrent ? t.accent : t.textPrimary)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(isCurrent ? t.accent : t.border, lineWidth: 1))
                                    .cornerRadius(7)
                            }
                            .buttonStyle(.plain)
                            .disabled(runner.isRunning)
                        }
                    }
                }

                // Clickable Multi-Device Target Pills (shown in All & Mobile planes)
                if runner.activePlane != .software {
                HStack(spacing: 8) {
                    HStack(spacing: 4) {
                        Circle()
                            .fill(runner.usbHotplugActive ? t.success : t.textSecondary.opacity(0.4))
                            .frame(width: 6, height: 6)
                        Text(runner.usbHotplugActive ? "IOKit LIVE" : "TARGETS")
                            .font(.system(size: 9, weight: .black, design: .monospaced))
                            .tracking(0.7)
                            .foregroundStyle(runner.usbHotplugActive ? t.success : t.textSecondary)
                    }
                    .help(runner.lastUsbEventText.isEmpty ? "IOKit USB hot-plug notifications active (iOS, Android, DFU, Recovery, EDL, BROM, Fastboot)" : runner.lastUsbEventText)

                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            if runner.connectedDevices.isEmpty {
                                HStack(spacing: 4) {
                                    Image(systemName: "cable.connector.slash")
                                        .font(.system(size: 10))
                                    Text("No USB devices")
                                        .font(.system(size: 10, weight: .semibold))
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(t.bgSurface)
                                .foregroundStyle(t.textSecondary)
                                .overlay(RoundedRectangle(cornerRadius: 12).stroke(t.border, lineWidth: 1))
                                .cornerRadius(12)
                            } else {
                                ForEach(runner.connectedDevices) { chip in
                                    let isSelected = runner.activeTargetDeviceId == chip.id
                                    Button {
                                        runner.selectDeviceChip(chip)
                                    } label: {
                                        HStack(spacing: 5) {
                                            Image(systemName: chip.icon)
                                                .font(.system(size: 10, weight: .bold))
                                            Text("\(chip.platform): \(chip.name)")
                                                .font(.system(size: 10, weight: .bold))
                                            Text(chip.shortId)
                                                .font(.system(size: 9, design: .monospaced))
                                                .opacity(0.8)
                                        }
                                        .padding(.horizontal, 9)
                                        .padding(.vertical, 4)
                                        .background(isSelected ? t.accent : t.bgSurface)
                                        .foregroundStyle(isSelected ? Color.black : t.textPrimary)
                                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(isSelected ? t.accent : t.border, lineWidth: 1))
                                        .cornerRadius(12)
                                    }
                                    .buttonStyle(.plain)
                                    .help("Click to target \(chip.platform) device \(chip.id) (auto-fills Target/Arg2)")
                                }
                            }
                        }
                    }

                    if !runner.activeTargetDeviceId.isEmpty {
                        Button("Clear") {
                            runner.clearDeviceTarget()
                        }
                        .font(.system(size: 10, weight: .semibold))
                        .buttonStyle(.plain)
                        .foregroundStyle(t.warning)
                    }

                    Button {
                        runner.refreshConnectedDevices()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 10, weight: .bold))
                            .padding(5)
                            .background(t.bgElevated)
                            .foregroundStyle(t.textSecondary)
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(t.border, lineWidth: 1))
                            .cornerRadius(6)
                    }
                    .buttonStyle(.plain)
                    .help("Rescan USB iOS & Android devices")
                }
                }

                // Styled Item -> Action -> Outcome Card
                VStack(alignment: .leading, spacing: 5) {
                    HStack(alignment: .top, spacing: 8) {
                        Text("ITEM")
                            .font(.system(size: 9, weight: .black, design: .monospaced))
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .background(t.accent.opacity(0.2)).foregroundStyle(t.accent).cornerRadius(4)
                            .frame(width: 66, alignment: .leading)
                        Text("\(runner.selectedTool.title)  [\(runner.selectedTool.toolName)]")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(t.textPrimary)
                    }
                    HStack(alignment: .top, spacing: 8) {
                        Text("ACTION")
                            .font(.system(size: 9, weight: .black, design: .monospaced))
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .background(t.accentSecondary.opacity(0.2)).foregroundStyle(t.accentSecondary).cornerRadius(4)
                            .frame(width: 66, alignment: .leading)
                        Text(runner.selectedTool.actionFlow)
                            .font(.system(size: 11))
                            .foregroundStyle(t.textPrimary.opacity(0.9))
                    }
                    HStack(alignment: .top, spacing: 8) {
                        Text("OUTCOME")
                            .font(.system(size: 9, weight: .black, design: .monospaced))
                            .padding(.horizontal, 6).padding(.vertical, 2)
                            .background(t.success.opacity(0.2)).foregroundStyle(t.success).cornerRadius(4)
                            .frame(width: 66, alignment: .leading)
                        Text(runner.selectedTool.expectedOutcome)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(t.success)
                    }
                    if let req = runner.selectedTool.prereqs {
                        HStack(alignment: .top, spacing: 8) {
                            Text("NOTE")
                                .font(.system(size: 9, weight: .black, design: .monospaced))
                                .padding(.horizontal, 6).padding(.vertical, 2)
                                .background(t.warning.opacity(0.2)).foregroundStyle(t.warning).cornerRadius(4)
                                .frame(width: 66, alignment: .leading)
                            Text(req)
                                .font(.system(size: 11))
                                .foregroundStyle(t.warning)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(11)
                .background(t.bgSurface)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(t.border, lineWidth: 1))
                .cornerRadius(10)

                // Arguments Editor
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(runner.selectedTool.arg1Label)
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(t.textSecondary)
                        Spacer()
                        if runner.selectedTool.pickerMode != .none {
                            Button(runner.selectedTool.pickerMode == .directory ? "Pick Folder…" : "Pick File…") {
                                runner.browseArg1(directories: runner.selectedTool.pickerMode == .directory)
                            }
                            .font(.caption)
                        }
                    }
                    TextEditor(text: $runner.arg1)
                        .font(.system(size: 12, design: .monospaced))
                        .scrollContentBackground(.hidden)
                        .padding(6)
                        .background(t.bgSurface)
                        .foregroundStyle(t.textPrimary)
                        .frame(minHeight: 48, maxHeight: 82)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.border, lineWidth: 1))
                        .cornerRadius(8)
                }

                if let a2Label = runner.selectedTool.arg2Label {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(a2Label)
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(t.textSecondary)
                        HStack(spacing: 6) {
                            TextField(runner.selectedTool.arg2Placeholder ?? "", text: $runner.arg2)
                                .textFieldStyle(.plain)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(t.textPrimary)
                                .padding(7)
                                .background(t.bgSurface)
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(t.border, lineWidth: 1))
                                .cornerRadius(8)
                            let isDir = a2Label.lowercased().contains("dir") || a2Label.lowercased().contains("folder")
                            Button {
                                runner.browseArg2(directories: isDir)
                            } label: {
                                Label(isDir ? "Folder…" : "Browse…", systemImage: isDir ? "folder" : "doc")
                                    .font(.system(size: 11, weight: .semibold))
                                    .padding(.horizontal, 9)
                                    .padding(.vertical, 7)
                                    .background(t.bgElevated)
                                    .foregroundStyle(t.textPrimary)
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(t.border, lineWidth: 1))
                                    .cornerRadius(7)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                // Console Header + Mode Switcher
                HStack(spacing: 8) {
                    Text("OUTPUT CONSOLE")
                        .font(.system(size: 10, weight: .black, design: .monospaced))
                        .tracking(1.0)
                        .foregroundStyle(t.textSecondary)

                    HStack(spacing: 2) {
                        ForEach(OutputViewMode.allCases) { mode in
                            let active = runner.outputViewMode == mode
                            Button {
                                runner.outputViewMode = mode
                            } label: {
                                Text(mode.rawValue)
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(active ? t.accent : Color.clear)
                                    .foregroundStyle(active ? Color.black : t.textSecondary)
                                    .cornerRadius(5)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(2)
                    .background(t.bgSurface)
                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(t.border, lineWidth: 1))
                    .cornerRadius(7)

                    Button {
                        runner.useInteractivePTY.toggle()
                    } label: {
                        Text(runner.useInteractivePTY ? "PTY ON" : "PIPE")
                            .font(.system(size: 9, weight: .black, design: .monospaced))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background((runner.useInteractivePTY ? t.success : t.textSecondary).opacity(0.18))
                            .foregroundStyle(runner.useInteractivePTY ? t.success : t.textSecondary)
                            .overlay(RoundedRectangle(cornerRadius: 5).stroke((runner.useInteractivePTY ? t.success : t.border).opacity(0.5), lineWidth: 1))
                            .cornerRadius(5)
                    }
                    .buttonStyle(.plain)
                    .help("Toggle live interactive POSIX PTY with ANSI colors vs standard pipe")

                    if runner.outputViewMode == .structured {
                        TextField("Filter keys/values…", text: $runner.structuredFilter)
                            .textFieldStyle(.plain)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(t.textPrimary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .frame(width: 150)
                            .background(t.bgSurface)
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(t.border, lineWidth: 1))
                            .cornerRadius(6)
                    }

                    Spacer()
                    Button("Bin") { runner.showWorkbenchSheet = true }
                        .font(.caption)
                    Button("Plugins") {
                        runner.reloadPlugins()
                        runner.showPluginsSheet = true
                    }
                    .font(.caption)
                                        Button("DAGs") { runner.showDAGSheet = true }
                        .font(.caption)
                    Button("Vault") { runner.saveCurrentOutputToVault() }
                        .font(.caption)
                                        Button("Ledger (\(runner.ledgerEntries.count))") {
                        runner.reloadLedger()
                        runner.showLedgerSheet = true
                    }
                    .font(.caption)
                    Button("Save…") { runner.saveOutputToFile() }
                        .font(.caption)
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(runner.outputText, forType: .string)
                    }
                    .font(.caption)
                    Button("Clear") { runner.outputText = "" }
                        .font(.caption)
                    Text("\(runner.lastDurationMs) ms")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(t.textSecondary)
                    Text("EXIT \(runner.lastExitCode)")
                        .font(.system(size: 10, weight: .black, design: .monospaced))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background((runner.lastExitCode == 0 ? t.success : t.danger).opacity(0.2))
                        .foregroundStyle(runner.lastExitCode == 0 ? t.success : t.danger)
                        .cornerRadius(4)
                }

                // Terminal-Grade Output Console (Raw | Structured | Diff)
                Group {
                    switch runner.outputViewMode {
                    case .raw:
                        VStack(spacing: 0) {
                            ScrollView([.vertical, .horizontal]) {
                                Text(ANSIOutputRenderer.attributedString(from: runner.outputText))
                                    .font(.system(size: 12, design: .monospaced))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(12)
                            }
                            if runner.isRunning && runner.useInteractivePTY {
                                Divider().background(t.border)
                                HStack(spacing: 6) {
                                    Text("PTY ›")
                                        .font(.system(size: 10, weight: .black, design: .monospaced))
                                        .foregroundStyle(t.success)
                                    TextField("Send stdin to live PTY (Enter to send)…", text: $runner.ptyInputLine)
                                        .textFieldStyle(.plain)
                                        .font(.system(size: 11.5, design: .monospaced))
                                        .foregroundStyle(t.textPrimary)
                                        .onSubmit { runner.sendPTYInputLine() }
                                    Button("Send") { runner.sendPTYInputLine() }
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .buttonStyle(.borderedProminent)
                                        .tint(t.accent)
                                        .controlSize(.small)
                                    Button("^C") { runner.sendPTYCtrlC() }
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                    Button("EOF") { runner.sendPTYEOF() }
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                        .buttonStyle(.bordered)
                                        .controlSize(.small)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(t.bgElevated.opacity(0.85))
                            }
                        }
                    case .structured:
                        let rows = runner.structuredOutputRows
                        if rows.isEmpty {
                            VStack(spacing: 6) {
                                Text("No structured JSON or key:value pairs detected.")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(t.textSecondary)
                                Text("Run a JSON or key-value diagnostic action, or clear the filter.")
                                    .font(.system(size: 11))
                                    .foregroundStyle(t.textSecondary.opacity(0.8))
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .padding(20)
                        } else {
                            ScrollView(.vertical) {
                                LazyVStack(alignment: .leading, spacing: 2) {
                                    ForEach(rows) { row in
                                        HStack(alignment: .top, spacing: 10) {
                                            Text(row.key)
                                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                                                .foregroundStyle(t.accent)
                                                .frame(width: 240, alignment: .leading)
                                                .textSelection(.enabled)
                                            Text(row.value)
                                                .font(.system(size: 11, design: .monospaced))
                                                .foregroundStyle(Color(red: 0.90, green: 0.95, blue: 0.98))
                                                .frame(maxWidth: .infinity, alignment: .leading)
                                                .textSelection(.enabled)
                                        }
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 4)
                                        .background(row.id % 2 == 0 ? Color.white.opacity(0.03) : Color.clear)
                                        .cornerRadius(4)
                                    }
                                }
                                .padding(8)
                            }
                        }
                    case .diff:
                        let diffLines = runner.diffOutputLines
                        if runner.previousOutputText.isEmpty {
                            VStack(spacing: 6) {
                                Text("No previous output to diff against yet.")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(t.textSecondary)
                                Text("Run a second action or combo to compare line-by-line changes.")
                                    .font(.system(size: 11))
                                    .foregroundStyle(t.textSecondary.opacity(0.8))
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .padding(20)
                        } else if diffLines.isEmpty {
                            VStack(spacing: 6) {
                                Text("Identical output — 0 line differences.")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(t.success)
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .padding(20)
                        } else {
                            ScrollView([.vertical, .horizontal]) {
                                LazyVStack(alignment: .leading, spacing: 1) {
                                    ForEach(diffLines) { line in
                                        let prefix: String = line.kind == .added ? "+ " : (line.kind == .removed ? "- " : "  ")
                                        let fg: Color = line.kind == .added ? t.success : (line.kind == .removed ? t.danger : Color(red: 0.72, green: 0.78, blue: 0.84))
                                        let bg: Color = line.kind == .added ? t.success.opacity(0.14) : (line.kind == .removed ? t.danger.opacity(0.14) : Color.clear)
                                        Text(prefix + line.text)
                                            .font(.system(size: 11.5, design: .monospaced))
                                            .foregroundStyle(fg)
                                            .textSelection(.enabled)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                            .padding(.horizontal, 10)
                                            .padding(.vertical, 2)
                                            .background(bg)
                                    }
                                }
                                .padding(.vertical, 8)
                            }
                        }
                    }
                }
                .background(t.bgConsole)
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(t.border, lineWidth: 1))
                .cornerRadius(10)
            }
            .padding(14)
            .frame(minWidth: 680, maxWidth: .infinity, maxHeight: .infinity)
            .background(t.bgCanvas)
        }
        .background(t.bgCanvas)
        .preferredColorScheme(t.colorScheme)
        .sheet(isPresented: $runner.showSettingsSheet) {
            SettingsSheetView(runner: runner)
        }
        .sheet(isPresented: $runner.showHostToolsSheet) {
            HostToolsSheetView(runner: runner)
        }
        .sheet(isPresented: $runner.showCombosSheet) {
            CombosSheetView(runner: runner)
        }
        .sheet(isPresented: $runner.showLedgerSheet) {
            RunLedgerSheetView(runner: runner)
        }
        .sheet(isPresented: $runner.showDAGSheet) {
            DAGWorkflowsSheetView(runner: runner)
        }
        .sheet(isPresented: $runner.showPluginsSheet) {
            PluginsSheetView(runner: runner)
        }
        .sheet(isPresented: $runner.showWorkbenchSheet) {
            BinaryWorkbenchSheetView(runner: runner)
        }
    }
}

@main
struct ZeroPhoenixApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var runner = ZeroPhoenixRunner()

    private func categoryMenu(_ cat: ZpxCategory) -> some View {
        Menu(cat.rawValue) {
            ForEach(runner.allTools.filter { $0.category == cat }.prefix(200)) { tool in
                Button("\(tool.title)  →  \(tool.expectedOutcome)") {
                    runner.selectTool(tool)
                }
            }
        }
    }

    var body: some Scene {
        WindowGroup("ZeroPhoenix Command Deck") {
            ContentView(runner: runner)
        }
        .defaultSize(width: 1380, height: 880)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Choose Workspace Folder…") { runner.browseWorkspace() }
                    .keyboardShortcut("o", modifiers: .command)
                Button("Save Output to File…") { runner.saveOutputToFile() }
                    .keyboardShortcut("s", modifiers: .command)
                Button("Copy Output") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(runner.outputText, forType: .string)
                }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                Divider()
                Button("All Host Binaries Explorer…") { runner.showHostToolsSheet = true }
                    .keyboardShortcut("b", modifiers: [.command, .shift])
                Button("Combo Pipelines…") { runner.showCombosSheet = true }
                    .keyboardShortcut("k", modifiers: [.command, .shift])
                Button("Run Ledger & History…") {
                    runner.reloadLedger()
                    runner.showLedgerSheet = true
                }
                .keyboardShortcut("h", modifiers: [.command, .shift])
                Button("DAG Workflows & Fleet Fan-Out…") { runner.showDAGSheet = true }
                    .keyboardShortcut("d", modifiers: [.command, .shift])
                Button("Open Evidence Vault in Finder") { runner.revealVaultInFinder() }
                Button("Typed Plugins SDK…") {
                    runner.reloadPlugins()
                    runner.showPluginsSheet = true
                }
                .keyboardShortcut("p", modifiers: [.command, .shift])
                Button("Binary & Firmware Workbench…") { runner.showWorkbenchSheet = true }
                    .keyboardShortcut("w", modifiers: [.command, .shift])
                Button("Paths & AI Settings…") { runner.showSettingsSheet = true }
                    .keyboardShortcut(",", modifiers: .command)
                Divider()
                Button("Reset Persisted CPG State") { runner.resetGraphState() }
                    .keyboardShortcut("k", modifiers: .command)
            }

            CommandMenu("Workspace") {
                Section("Active Plane") {
                    Button("All Planes") { runner.setWorkspacePlane(.all) }
                        .keyboardShortcut("1", modifiers: .command)
                    Button("Mobile & Silicon") { runner.setWorkspacePlane(.mobile) }
                        .keyboardShortcut("2", modifiers: .command)
                    Button("Software & Systems") { runner.setWorkspacePlane(.software) }
                        .keyboardShortcut("3", modifiers: .command)
                }
                Divider()
                Section("Output View") {
                    Button("Raw Console") { runner.outputViewMode = .raw }
                        .keyboardShortcut("1", modifiers: [.command, .option])
                    Button("Structured Table") { runner.outputViewMode = .structured }
                        .keyboardShortcut("2", modifiers: [.command, .option])
                    Button("Diff vs Previous") { runner.outputViewMode = .diff }
                        .keyboardShortcut("3", modifiers: [.command, .option])
                }
                Divider()
                Toggle("Favorites Only", isOn: $runner.favoritesOnly)
                    .keyboardShortcut("f", modifiers: [.command, .shift])
                Toggle("Unrestricted Host Mode", isOn: $runner.unrestrictedMode)
                Toggle("Interactive PTY + ANSI Color", isOn: $runner.useInteractivePTY)
                Divider()
                Menu("Switch UI Theme") {
                    ForEach(ZpxThemeId.allCases) { tid in
                        Button(runner.themeId == tid ? "✓ \(tid.rawValue)" : tid.rawValue) {
                            runner.themeId = tid
                        }
                    }
                }
                Button("Refresh Telemetry & USB Devices") { runner.refreshTelemetry() }
                    .keyboardShortcut("r", modifiers: .command)
            }

            CommandMenu("Mobile") {
                Menu("Active USB Targets (\(runner.connectedDevices.count))") {
                    if runner.connectedDevices.isEmpty {
                        Text("No USB devices detected")
                    } else {
                        ForEach(runner.connectedDevices) { chip in
                            Button(runner.activeTargetDeviceId == chip.id
                                   ? "✓ \(chip.platform): \(chip.name) [\(chip.shortId)]"
                                   : "\(chip.platform): \(chip.name) [\(chip.shortId)]") {
                                runner.selectDeviceChip(chip)
                            }
                        }
                    }
                    Divider()
                    Button("Rescan USB Devices") { runner.refreshConnectedDevices() }
                    if !runner.activeTargetDeviceId.isEmpty {
                        Button("Clear Active Target") { runner.clearDeviceTarget() }
                    }
                }
                Menu("Mobile Combos") {
                    ForEach(runner.allCombos.filter { ZpxCategory(rawValue: $0.category)?.plane == .mobile }) { combo in
                        Button("\(combo.title) (\(combo.steps.count) steps)") {
                            runner.setWorkspacePlane(.mobile)
                            runner.runCombo(combo)
                        }
                    }
                }
                Divider()
                Section("Apple iOS & BootROM") {
                    categoryMenu(.ios)
                    categoryMenu(.iosDeep)
                    categoryMenu(.factory)
                    categoryMenu(.dfuBootrom)
                }
                Divider()
                Section("Android, Silicon & Forensics") {
                    categoryMenu(.androidDeep)
                    categoryMenu(.omni)
                    categoryMenu(.usb)
                    categoryMenu(.forensics)
                }
            }

            CommandMenu("Software") {
                Menu("Software Combos") {
                    ForEach(runner.allCombos.filter { (ZpxCategory(rawValue: $0.category)?.plane ?? .software) == .software }) { combo in
                        Button("\(combo.title) (\(combo.steps.count) steps)") {
                            runner.setWorkspacePlane(.software)
                            runner.runCombo(combo)
                        }
                    }
                }
                Divider()
                Menu("Engineering & Builds") {
                    categoryMenu(.xcodeSwift)
                    categoryMenu(.devBin)
                    categoryMenu(.gitGithub)
                    categoryMenu(.brewPackages)
                    categoryMenu(.pythonNode)
                    categoryMenu(.cpg)
                    categoryMenu(.disasm)
                    categoryMenu(.cdt)
                }
                Menu("macOS & Kernel") {
                    categoryMenu(.macos)
                    categoryMenu(.kernelSysctl)
                    categoryMenu(.launchdServices)
                    categoryMenu(.sysPrefs)
                    categoryMenu(.gpuMetal)
                    categoryMenu(.perf)
                    categoryMenu(.vroot)
                }
                Menu("Security, Network & Storage") {
                    categoryMenu(.permissions)
                    categoryMenu(.security)
                    categoryMenu(.cryptoPKI)
                    categoryMenu(.network)
                    categoryMenu(.storage)
                    categoryMenu(.mediaAudio)
                    categoryMenu(.system)
                }
                Menu("AI & Local Models") {
                    categoryMenu(.ai)
                    categoryMenu(.localAI)
                }
            }

            CommandMenu("Run") {
                Button("Run Selected Action") { runner.runCurrentTool() }
                    .keyboardShortcut(.return, modifiers: .command)
                    .disabled(runner.isRunning)
                Button("Stop Running Process") { runner.stopCurrentProcess() }
                    .keyboardShortcut(".", modifiers: .command)
                    .disabled(!runner.isRunning)
                Button("Clear Output Console") { runner.outputText = "" }
                    .keyboardShortcut("l", modifiers: .command)
                Divider()
                Button("Run Current Action in iTerm2") { runner.runInITerm2() }
                    .keyboardShortcut("i", modifiers: [.command, .shift])
                Button("Open ZeroPhoenix REPL in iTerm2") { runner.openInteractiveReplInITerm2() }
                Button("Run Self-Test Suite") { runner.runSelfTests() }
                    .keyboardShortcut("t", modifiers: .command)
                Divider()
                Button("Ask AI About Current Output") { runner.askAiAboutCurrentOutput() }
                    .keyboardShortcut("a", modifiers: [.command, .shift])
                Button("Test Local LLM Connection") { runner.testLlmConnection() }
                Menu("LLM Endpoint Presets") {
                    Button("Ollama (127.0.0.1:11434)") { runner.applyLlmPreset(port: "11434", model: "qwen2.5-coder:7b") }
                    Button("llama.cpp (127.0.0.1:8080)") { runner.applyLlmPreset(port: "8080", model: "local-model") }
                    Button("MLX / LM Studio (127.0.0.1:1234)") { runner.applyLlmPreset(port: "1234", model: "local-model") }
                }
            }
        }
    }
}

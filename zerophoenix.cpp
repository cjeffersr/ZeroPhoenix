// ZeroPhoenix - Single-File C++23 Edition
// Compile (Linux): g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O2 zerophoenix.cpp -lutil -o zerophoenix
// Compile (macOS): clang++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O2 zerophoenix.cpp -o zerophoenix
#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <optional>
#include <queue>
#include <map>
#include <set>
#include <shared_mutex>
#include <semaphore>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <crt_externs.h>
#include <spawn.h>
#if !defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE
#include <util.h>
#endif
#else
#include <pty.h>
#endif
#include "core/include/atomic_vfs_commit.hpp"
#include "core/include/copilot_backpressure.hpp"
#include "core/include/usb_topology_lock.hpp"

// ===== include/core/telemetry.hpp =====


namespace deep::core {

struct TelemetrySnapshot {
    std::uint64_t requests_total{0};
    std::uint64_t errors_total{0};
    std::uint64_t auth_denials_total{0};
    std::uint64_t total_duration_us{0};
    std::uint64_t max_duration_us{0};
};

// Zero-allocation, lock-free atomic RED metrics (zero observer-effect lock contention).
class ObservabilityMetrics {
public:
    void record_request(bool ok, std::uint64_t duration_us) noexcept {
        requests_total_.fetch_add(1, std::memory_order_relaxed);
        if (!ok) {
            errors_total_.fetch_add(1, std::memory_order_relaxed);
        }
        total_duration_us_.fetch_add(duration_us, std::memory_order_relaxed);
        std::uint64_t prev = max_duration_us_.load(std::memory_order_relaxed);
        while (duration_us > prev &&
               !max_duration_us_.compare_exchange_weak(prev, duration_us, std::memory_order_relaxed)) {
        }
    }

    void record_auth_denial() noexcept {
        auth_denials_total_.fetch_add(1, std::memory_order_relaxed);
    }

    [[nodiscard]] TelemetrySnapshot snapshot() const noexcept {
        return TelemetrySnapshot{
            .requests_total = requests_total_.load(std::memory_order_relaxed),
            .errors_total = errors_total_.load(std::memory_order_relaxed),
            .auth_denials_total = auth_denials_total_.load(std::memory_order_relaxed),
            .total_duration_us = total_duration_us_.load(std::memory_order_relaxed),
            .max_duration_us = max_duration_us_.load(std::memory_order_relaxed),
        };
    }

private:
    std::atomic<std::uint64_t> requests_total_{0};
    std::atomic<std::uint64_t> errors_total_{0};
    std::atomic<std::uint64_t> auth_denials_total_{0};
    std::atomic<std::uint64_t> total_duration_us_{0};
    std::atomic<std::uint64_t> max_duration_us_{0};
};

class ScopedSpan {
public:
    explicit ScopedSpan(ObservabilityMetrics& metrics, bool& ok_flag) noexcept
        : metrics_(metrics), ok_flag_(ok_flag), start_(std::chrono::steady_clock::now()) {}

    ~ScopedSpan() {
        auto end = std::chrono::steady_clock::now();
        auto us = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(end - start_).count());
        metrics_.record_request(ok_flag_, us);
    }

    ScopedSpan(const ScopedSpan&) = delete;
    ScopedSpan& operator=(const ScopedSpan&) = delete;

private:
    ObservabilityMetrics& metrics_;
    bool& ok_flag_;
    std::chrono::steady_clock::time_point start_;
};

} // namespace deep::core

// ===== include/core/property_broker.hpp =====


namespace deep::core {

enum class PropertyKind {
    FsRead,
    FsWriteVirtual,
    FsCommitHost,
    ExecAllow,
    NetEgress,
    PrivHelper,
    CpgQuery
};

struct PropertyClaim {
    PropertyKind kind;
    std::string scope_pattern;
    bool require_explicit_lease{false};
};

struct LeaseToken {
    std::string id;
    PropertyKind kind;
    std::string target;
    std::chrono::steady_clock::time_point expires_at;
    bool single_use{true};
    bool consumed{false};
};

struct AuthDecision {
    bool allowed{false};
    bool requires_elevation{false};
    std::string reason;
};

struct AuditEntry {
    std::string timestamp_iso;
    std::string actor;
    PropertyKind kind;
    std::string target;
    bool allowed;
    std::string reason;
};

class PropertyBroker {
public:
    explicit PropertyBroker(std::size_t max_audit_entries = 65536)
        : max_audit_entries_(max_audit_entries) {}

    void grant_claim(PropertyClaim claim);
    void revoke_all();

    [[nodiscard]] std::optional<LeaseToken> issue_lease(
        PropertyKind kind,
        std::string target,
        std::chrono::seconds ttl = std::chrono::seconds{60},
        bool single_use = true);

    [[nodiscard]] AuthDecision authorize(
        std::string_view actor,
        PropertyKind kind,
        std::string_view target,
        std::optional<std::string_view> lease_id = std::nullopt);

    // Atomically authorizes all targets in a batch; consumes a single-use lease once if all succeed.
    [[nodiscard]] AuthDecision authorize_batch(
        std::string_view actor,
        PropertyKind kind,
        const std::vector<std::string>& targets,
        std::optional<std::string_view> lease_id = std::nullopt);

    [[nodiscard]] std::vector<AuditEntry> audit_log() const;
    [[nodiscard]] std::string export_audit_json() const;

    static bool match_glob(std::string_view pattern, std::string_view value);
    static std::string normalize_virtual_path(std::string_view raw_path);
    static std::string to_string(PropertyKind kind);

private:
    mutable std::mutex mu_;
    std::size_t max_audit_entries_;
    std::vector<PropertyClaim> claims_;
    std::vector<LeaseToken> leases_;
    std::deque<AuditEntry> audit_;
    std::size_t next_lease_seq_{1};

    void prune_leases_locked(std::chrono::steady_clock::time_point now);
    void record_audit_locked(std::string_view actor, PropertyKind kind, std::string_view target, bool allowed, std::string_view reason);
};

} // namespace deep::core

// ===== include/vroot/virtual_root.hpp =====



namespace deep::vroot {

enum class FileChangeKind {
    Created,
    Modified,
    Deleted
};

struct VirtualDiffEntry {
    std::string virtual_path;
    FileChangeKind kind;
};

class VirtualRootFS {
public:
    VirtualRootFS(std::filesystem::path host_root, std::filesystem::path overlay_root);

    [[nodiscard]] std::optional<std::string> read_file(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::string_view virtual_path) const;

    [[nodiscard]] bool write_file(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::string_view virtual_path,
        std::string_view content);

    [[nodiscard]] bool delete_file(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::string_view virtual_path);

    [[nodiscard]] std::vector<VirtualDiffEntry> pending_diffs() const;
    [[nodiscard]] std::string generate_diff_report() const;

    [[nodiscard]] bool commit_to_host(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::optional<std::string_view> lease_id);

    void rollback();

    [[nodiscard]] const std::filesystem::path& overlay_root() const noexcept { return overlay_root_; }
    [[nodiscard]] const std::filesystem::path& host_root() const noexcept { return host_root_; }

private:
    mutable std::mutex mu_;
    std::filesystem::path host_root_;
    std::filesystem::path overlay_root_;
    std::set<std::string> whiteouts_;

    [[nodiscard]] std::filesystem::path resolve_host(std::string_view norm_rel) const;
    [[nodiscard]] std::filesystem::path resolve_overlay(std::string_view norm_rel) const;
    [[nodiscard]] bool is_safe_contained(const std::filesystem::path& base, const std::filesystem::path& candidate) const;
};

} // namespace deep::vroot

// ===== include/cpg/code_graph.hpp =====


namespace deep::cpg {

enum class SymbolKind {
    Function,
    Struct,
    Class,
    Protocol,
    Module
};

enum class EdgeKind {
    Calls,
    Owns,
    Implements,
    DependsOn
};

enum class OccurrenceRole {
    Definition,
    Reference,
    Implementation
};

struct SymbolOccurrence {
    std::string symbol_id;
    std::string file_path;
    std::size_t line{0};
    OccurrenceRole role{OccurrenceRole::Reference};
};

struct SymbolNode {
    std::string id;
    std::string name;
    SymbolKind kind;
    std::string file_path;
    std::set<std::string> idiom_tags;
    std::set<std::string> side_effects;
    std::size_t cyclomatic_complexity{1};
    std::size_t loc{1};
};

struct GraphEdge {
    std::string from_id;
    std::string to_id;
    EdgeKind kind;
};

struct ModuleCutReport {
    std::vector<std::string> exported_api;
    std::vector<std::string> external_deps;
    std::vector<std::string> cyclic_back_edges;
};

struct HotspotEntry {
    std::string symbol_id;
    std::size_t fan_in{0};
    std::size_t complexity{1};
    std::size_t score{0};
};

class CodePropertyGraph {
public:
    void add_symbol(SymbolNode node);
    void add_edge(GraphEdge edge);
    void add_occurrence(SymbolOccurrence occ);

    [[nodiscard]] std::vector<SymbolNode> query_callers(std::string_view symbol_id) const;
    [[nodiscard]] std::vector<SymbolNode> query_callees(std::string_view symbol_id) const;
    [[nodiscard]] std::vector<SymbolNode> find_by_idiom(std::string_view idiom_tag) const;
    [[nodiscard]] std::vector<SymbolNode> search_symbols(std::string_view query) const;
    [[nodiscard]] std::vector<SymbolNode> find_dead_symbols() const;
    [[nodiscard]] std::vector<SymbolNode> find_phantom_abstractions() const;
    [[nodiscard]] std::vector<HotspotEntry> rank_hotspots(std::size_t top_k = 10) const;
    [[nodiscard]] std::vector<std::string> impact_analysis(std::string_view symbol_id, std::size_t max_depth = 32) const;

    [[nodiscard]] ModuleCutReport compute_module_cut(const std::set<std::string>& target_ids) const;

    [[nodiscard]] std::vector<std::vector<std::string>> trace_reachability(
        std::string_view start_symbol,
        std::string_view sink_effect,
        std::size_t max_depth = 32) const;

    [[nodiscard]] std::vector<SymbolOccurrence> find_definitions(std::string_view symbol_id) const;
    [[nodiscard]] std::vector<SymbolOccurrence> find_references(std::string_view symbol_id) const;

    [[nodiscard]] std::string build_repo_map(std::size_t max_chars = 1024) const;
    [[nodiscard]] std::string build_context_packet(std::string_view symbol_id, std::size_t max_chars = 1024) const;
    [[nodiscard]] std::string export_dot() const;

    [[nodiscard]] bool save_snapshot(const std::filesystem::path& file_path) const;
    [[nodiscard]] bool load_snapshot(const std::filesystem::path& file_path);

    [[nodiscard]] std::size_t node_count() const noexcept;
    [[nodiscard]] std::size_t edge_count() const noexcept;

private:
    mutable std::shared_mutex mu_;
    std::unordered_map<std::string, SymbolNode> nodes_;
    std::vector<GraphEdge> edges_;
    std::unordered_map<std::string, std::vector<std::size_t>> outbound_;
    std::unordered_map<std::string, std::vector<std::size_t>> inbound_;
    std::unordered_map<std::string, std::vector<SymbolOccurrence>> occurrences_;
};

} // namespace deep::cpg

// ===== include/cpg/source_ingester.hpp =====



namespace deep::cpg {

struct IngestStats {
    std::size_t files_scanned{0};
    std::size_t files_skipped_unchanged{0};
    std::size_t symbols_added{0};
    std::size_t edges_added{0};
};

// Multi-language structural source ingester with Tree-sitter-inspired incremental hashing
// and SCIP-inspired line-level Definition/Reference occurrence indexing.
class SourceIngester {
public:
    static IngestStats ingest_directory(const std::filesystem::path& root, CodePropertyGraph& cpg);
    IngestStats ingest_directory_incremental(const std::filesystem::path& root, CodePropertyGraph& cpg);
    static IngestStats ingest_source(std::string_view file_path, std::string_view source_text, CodePropertyGraph& cpg);

private:
    std::unordered_map<std::string, std::uint64_t> file_hashes_;
    static std::uint64_t fnv1a_64(std::string_view data) noexcept;
};

} // namespace deep::cpg

// ===== include/cpg/pattern_engine.hpp =====


namespace deep::cpg {

enum class RuleSeverity {
    Info,
    Warn,
    Error
};

struct PatternRule {
    std::string id;
    RuleSeverity severity{RuleSeverity::Warn};
    std::string must_contain;
    std::string must_not_contain;
    std::string message;
    std::string autofix_hint;
    std::string replace_from; // Optional exact token replacement for autofix preview
    std::string replace_to;
};

struct PatternMatch {
    std::string rule_id;
    RuleSeverity severity;
    std::string file_path;
    std::size_t line{0};
    std::string message;
    std::string autofix_hint;
};

class PatternEngine {
public:
    void add_rule(PatternRule rule);
    void load_default_rules();

    [[nodiscard]] std::vector<PatternMatch> scan_source(
        std::string_view file_path,
        std::string_view source_text) const;

    [[nodiscard]] std::string apply_autofix_preview(std::string_view source_text) const;
    [[nodiscard]] static std::string export_sarif(const std::vector<PatternMatch>& matches);

private:
    std::vector<PatternRule> rules_;
};

} // namespace deep::cpg

// ===== include/cpg/module_builder.hpp =====



namespace deep::cpg {

struct ModuleScaffoldResult {
    bool ok{false};
    std::string header_path;
    std::string cmake_path;
    std::string test_path;
    ModuleCutReport cut;
};

// Generates standalone C++23 module scaffolds, inversion seams, and characterization tests in VirtualRootFS.
class ModuleBuilder {
public:
    static ModuleScaffoldResult generate_module_scaffold(
        std::string_view actor,
        std::string_view module_name,
        const std::set<std::string>& target_symbols,
        const CodePropertyGraph& cpg,
        vroot::VirtualRootFS& vroot,
        core::PropertyBroker& broker);
};

} // namespace deep::cpg

// ===== include/pty/terminal_pty.hpp =====



namespace deep::pty {

struct PtyExecResult {
    bool authorized{false};
    bool timed_out{false};
    int exit_code{-1};
    std::string output;
    std::string auth_reason;
};

// Persistent interactive PTY session bound to VirtualRootFS overlay.
class PtySession {
public:
    PtySession() = default;
    ~PtySession();

    PtySession(const PtySession&) = delete;
    PtySession& operator=(const PtySession&) = delete;
    PtySession(PtySession&& other) noexcept;
    PtySession& operator=(PtySession&& other) noexcept;

    [[nodiscard]] bool open(
        std::string_view actor,
        const vroot::VirtualRootFS& vroot,
        core::PropertyBroker& broker,
        std::string_view shell_bin = "/bin/sh",
        std::optional<std::string_view> lease_id = std::nullopt);

    [[nodiscard]] bool write_input(std::string_view bytes);
    [[nodiscard]] std::string read_available(int wait_ms = 50);
    [[nodiscard]] bool resize(unsigned short rows, unsigned short cols);
    [[nodiscard]] bool is_alive();
    int close_session();

private:
    int master_fd_{-1};
    pid_t pid_{-1};
};

class TerminalPTY {
public:
    TerminalPTY(vroot::VirtualRootFS& vroot, core::PropertyBroker& broker);

    // Safe direct execvp without /bin/sh -c (immune to shell metacharacter injection).
    [[nodiscard]] PtyExecResult run_argv(
        std::string_view actor,
        std::string_view binary_name,
        const std::vector<std::string>& args,
        std::optional<std::string_view> lease_id = std::nullopt,
        int timeout_ms = 300000);

    // Shell command execution; rejects chaining/subshell metacharacters (;, &&, ||, |, `, $()).
    [[nodiscard]] PtyExecResult run_command(
        std::string_view actor,
        std::string_view binary_name,
        std::string_view full_command,
        std::optional<std::string_view> lease_id = std::nullopt,
        int timeout_ms = 300000);

    static bool has_unsafe_shell_metachars(std::string_view cmd);

private:
    vroot::VirtualRootFS& vroot_;
    core::PropertyBroker& broker_;

    [[nodiscard]] PtyExecResult drain_and_reap(
        int master_fd,
        pid_t pid,
        std::string auth_reason,
        int timeout_ms);
};

} // namespace deep::pty

// ===== include/cpg/ghidra_bridge.hpp =====



namespace deep::cpg {

enum class BinaryFormat {
    Unknown,
    Elf32,
    Elf64,
    MachO64,
    MachOFat,
    PeCoff,
    Archive
};

struct BinaryMetadata {
    BinaryFormat format{BinaryFormat::Unknown};
    std::string format_name{"unknown"};
    std::string arch{"unknown"};
    bool little_endian{true};
    std::size_t byte_size{0};
    std::vector<std::string> strings_sample;

    [[nodiscard]] std::string summary() const;
};

class BinaryInspector {
public:
    [[nodiscard]] static BinaryMetadata inspect_bytes(std::string_view bytes);
    [[nodiscard]] static std::optional<BinaryMetadata> inspect_virtual_file(
        std::string_view actor,
        core::PropertyBroker& broker,
        const vroot::VirtualRootFS& vroot,
        std::string_view virtual_path);
};

struct GhidraConfig {
    std::string analyze_headless_path;
    int timeout_ms{120000};
};

struct GhidraIngestResult {
    bool ok{false};
    std::size_t functions_added{0};
    std::size_t calls_added{0};
    std::size_t imports_added{0};
    std::size_t xrefs_added{0};
    std::string message;
};

class GhidraBridge {
public:
    [[nodiscard]] static std::optional<std::filesystem::path> find_analyze_headless(
        std::string_view override_path = "");

    // Returns a ready-to-run Ghidra post-script (ExportDeepCpg.java) that exports
    // functions, call edges, cross-references, and external imports to DeepCPG TSV.
    [[nodiscard]] static std::string_view export_script_source() noexcept;

    [[nodiscard]] static bool write_export_script(
        std::string_view actor,
        core::PropertyBroker& broker,
        vroot::VirtualRootFS& vroot,
        std::string_view virtual_path = ".ghidra_scripts/ExportDeepCpg.java");

    [[nodiscard]] static GhidraIngestResult ingest_deep_cpg_tsv(
        std::string_view tsv_content,
        std::string_view source_label,
        CodePropertyGraph& cpg);

    [[nodiscard]] static GhidraIngestResult ingest_ghidra_xml(
        std::string_view xml_content,
        std::string_view source_label,
        CodePropertyGraph& cpg);

    [[nodiscard]] static GhidraIngestResult ingest_virtual_export(
        std::string_view actor,
        core::PropertyBroker& broker,
        const vroot::VirtualRootFS& vroot,
        std::string_view export_vpath,
        CodePropertyGraph& cpg);

    [[nodiscard]] static GhidraIngestResult analyze_binary(
        std::string_view actor,
        core::PropertyBroker& broker,
        vroot::VirtualRootFS& vroot,
        pty::TerminalPTY& pty,
        CodePropertyGraph& cpg,
        std::string_view binary_vpath,
        std::string_view output_tsv_vpath,
        const GhidraConfig& config = {},
        std::optional<std::string_view> lease_id = std::nullopt);
};

} // namespace deep::cpg

// ===== include/usb/usb_diagnostics.hpp =====



namespace deep::usb {

struct UsbDeviceInfo {
    std::string bus_id;
    std::string vendor_id;
    std::string product_id;
    std::string manufacturer;
    std::string product;
    std::string serial;
    std::string device_class;
    std::string speed_mbps;
    bool kernel_authorized{true};
};

struct UsbAuthPolicy {
    std::set<std::string> allowed_vid_pids; // e.g. "05ac:12a8", empty = allow any non-blocked
    std::set<std::string> blocked_classes{"03", "08"}; // e.g. HID(03), MassStorage(08)
    bool require_kernel_authorized{true};
};

struct UsbAuthFinding {
    std::string bus_id;
    std::string vid_pid;
    bool allowed{true};
    std::string reason;
};

struct UsbAuthReport {
    std::size_t total_devices{0};
    std::size_t authorized_count{0};
    std::size_t flagged_count{0};
    std::vector<UsbAuthFinding> findings;

    [[nodiscard]] std::string summary() const;
};

struct MobileDeviceReport {
    std::string source_tool; // "3uTools" | "ideviceinfo" | "adb" | "fastboot"
    std::string udid_or_serial;
    std::string model;
    std::string os_version;
    std::string auth_or_pair_state;
    std::string battery_info;
    std::string raw_summary;
};

struct DetectedUsbTool {
    std::string name;
    std::string path;
    std::string category; // "3uTools" | "apple" | "android" | "usb_diag"
};

enum class IosGenieAction {
    Diagnostics,
    Restart,
    Shutdown,
    EnterRecovery,
    ExitRecovery
};

class UsbDiagnostics {
public:
    // Shared monotonic USB port topology lease & re-enumeration fence.
    [[nodiscard]] static zpx::hardening::UsbTopologyLock& topology_lock() {
        static zpx::hardening::UsbTopologyLock lock;
        return lock;
    }

    // Detects installed USB, 3uTools, libimobiledevice, and Android diagnostic binaries.
    [[nodiscard]] static std::vector<DetectedUsbTool> detect_host_tools();

    // Scans a sysfs USB root (default "/sys/bus/usb/devices") with PropertyBroker FsRead gating.
    [[nodiscard]] static std::vector<UsbDeviceInfo> scan_sysfs_usb(
        std::string_view actor,
        core::PropertyBroker& broker,
        const std::filesystem::path& sysfs_root = "/sys/bus/usb/devices");

    // Parses `lsusb` output lines into UsbDeviceInfo records.
    [[nodiscard]] static std::vector<UsbDeviceInfo> parse_lsusb_output(std::string_view output);

    // Evaluates USB authentication & device-class policy against enumerated devices.
    [[nodiscard]] static UsbAuthReport evaluate_auth_policy(
        const std::vector<UsbDeviceInfo>& devices,
        const UsbAuthPolicy& policy);

    // Parses 3uTools / ideviceinfo / adb / fastboot diagnostic text into structured telemetry.
    [[nodiscard]] static MobileDeviceReport parse_mobile_report(std::string_view text);

    // Executes Apple `idevicepair validate` or Android `adb devices -l` via TerminalPTY::run_argv.
    [[nodiscard]] static pty::PtyExecResult check_device_pairing(
        std::string_view actor,
        core::PropertyBroker& broker,
        pty::TerminalPTY& pty,
        std::string_view mode, // "apple" | "android"
        std::string_view tool_override = "",
        std::optional<std::string_view> lease_id = std::nullopt);

    // iOSGenie-compatible iOS diagnostics & bootloader/power control via libimobiledevice/irecovery.
    [[nodiscard]] static pty::PtyExecResult run_ios_genie_action(
        std::string_view actor,
        core::PropertyBroker& broker,
        pty::TerminalPTY& pty,
        IosGenieAction action,
        std::string_view udid = "",
        std::string_view tool_override = "",
        std::optional<std::string_view> lease_id = std::nullopt);
};

} // namespace deep::usb

// ===== include/usb/android_test_kit.hpp =====



namespace deep::usb {

struct AndroidTestKitStatus {
    bool embedded_present{false};
    std::size_t java_files{0};
    std::size_t xml_files{0};
    std::size_t total_bytes{0};
    bool stripped_clean{true}; // true iff zero .jar/.html/.png/.pdf bloat
};

struct AndroidTestRunResult {
    bool ok{false};
    std::size_t tests_run{0};
    std::size_t failures{0};
    std::string summary;
    std::string raw_output;
};

class AndroidTestKitBridge {
public:
    // Verifies the stripped embedded Android Test Kit under `third_party/android_test_kit`.
    [[nodiscard]] static AndroidTestKitStatus inspect_embedded_kit(
        const std::filesystem::path& kit_root = "third_party/android_test_kit");

    // Ingests the embedded stripped Android Test Kit Java sources into CodePropertyGraph.
    [[nodiscard]] static cpg::IngestStats ingest_embedded_kit(
        std::string_view actor,
        core::PropertyBroker& broker,
        cpg::CodePropertyGraph& cpg,
        const std::filesystem::path& kit_root = "third_party/android_test_kit");

    // Generates a ready-to-compile Espresso / AndroidTestKit JUnit instrumentation test in VirtualRootFS.
    [[nodiscard]] static bool generate_test_scaffold(
        std::string_view actor,
        core::PropertyBroker& broker,
        vroot::VirtualRootFS& vroot,
        std::string_view package_name,
        std::string_view activity_class);

    // Parses `adb shell am instrument -w` output into structured test counts & status.
    [[nodiscard]] static AndroidTestRunResult parse_instrumentation_output(std::string_view output);

    // Executes `adb shell am instrument -w` via TerminalPTY::run_argv (ExecAllow gated).
    [[nodiscard]] static AndroidTestRunResult run_instrumentation(
        std::string_view actor,
        core::PropertyBroker& broker,
        pty::TerminalPTY& pty,
        std::string_view component_runner,
        std::string_view test_class = "",
        std::string_view tool_override = "",
        std::optional<std::string_view> lease_id = std::nullopt);

    [[nodiscard]] static bool is_valid_android_ident(std::string_view s) noexcept;
};

} // namespace deep::usb

// ===== include/usb/mobile_test_suite.hpp =====



namespace deep::usb {

enum class TestFrameworkKind {
    AndroidTestKit,
    Cortado,
    CalabashAndroid,
    Barista,
    AssertJAndroid,
    Appium
};

struct FrameworkAuditEntry {
    std::string name;
    bool present{false};
    std::size_t file_count{0};
    std::size_t total_bytes{0};
    bool stripped_clean{true};
};

struct AutomationStep {
    std::string component; // "api" | "web" | "android" | "ios" | "cpg"
    std::string tool_name;
    std::string arg1;
    std::string arg2;
    bool required{true};
};

struct AutomationCoreResult {
    bool ok{false};
    std::size_t steps_executed{0};
    std::size_t steps_passed{0};
    std::string trace;
};

class MobileTestSuiteBridge {
public:
    [[nodiscard]] static std::vector<FrameworkAuditEntry> inspect_all_frameworks(
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static cpg::IngestStats ingest_framework(
        std::string_view actor,
        core::PropertyBroker& broker,
        cpg::CodePropertyGraph& cpg,
        std::string_view framework_dir,
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static bool generate_framework_test(
        std::string_view actor,
        core::PropertyBroker& broker,
        vroot::VirtualRootFS& vroot,
        TestFrameworkKind kind,
        std::string_view package_name,
        std::string_view target_class);

    // AutomationCore: modular multi-component (API/Web/Android/iOS) pipeline orchestrator.
    using StepDispatcher = std::function<bool(const AutomationStep&, std::string& out_payload)>;
    [[nodiscard]] static AutomationCoreResult run_automation_core(
        const std::vector<AutomationStep>& pipeline,
        const StepDispatcher& dispatcher);
};

} // namespace deep::usb

// ===== include/usb/android_app_ecosystem.hpp =====



namespace deep::usb {

struct AppAuditEntry {
    std::string name;
    std::string package_id;
    bool present{false};
    std::size_t source_files{0};
    std::size_t manifest_files{0};
    std::size_t total_bytes{0};
    bool stripped_clean{true};
};

struct ManifestSurfaceReport {
    bool ok{false};
    std::string app_name;
    std::vector<std::string> permissions;
    std::size_t exported_components{0};
    std::string summary;
};

class AndroidAppEcosystemBridge {
public:
    [[nodiscard]] static std::vector<AppAuditEntry> inspect_ecosystem(
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static ManifestSurfaceReport audit_manifests(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::string_view app_dir,
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static cpg::IngestStats ingest_app(
        std::string_view actor,
        core::PropertyBroker& broker,
        cpg::CodePropertyGraph& cpg,
        std::string_view app_dir,
        const std::filesystem::path& third_party_root = "third_party");

    // Detects which of the 6 ecosystem packages are present in `adb shell pm list packages` output.
    [[nodiscard]] static std::vector<std::string> detect_installed_packages(std::string_view pm_list_output);

    // Builds safe `adb shell am startservice` argv for Termux RunCommandService.
    [[nodiscard]] static std::vector<std::string> build_termux_intent_args(
        std::string_view executable_path,
        std::string_view workdir = "/data/data/com.termux/files/home");
};

} // namespace deep::usb

// ===== include/usb/mobile_forensics.hpp =====



namespace deep::usb {

struct ForensicsStatusReport {
    bool mvt_present{false};
    bool ioc_present{false};
    bool stripped_clean{true};
    std::size_t mvt_py_files{0};
    std::size_t mvt_android_modules{0};
    std::size_t mvt_ios_modules{0};
    std::size_t ioc_files{0};
    std::size_t total_bytes{0};
    std::string summary;
};

struct IocIndex {
    bool ok{false};
    std::vector<std::string> packages;
    std::vector<std::string> domains;
    std::vector<std::string> yara_rules;
    std::vector<std::string> certificates;
    std::string summary;
};

struct ForensicScanMatch {
    std::string indicator;
    std::string category;
};

struct ForensicScanReport {
    bool ok{false};
    std::vector<ForensicScanMatch> matches;
    std::string summary;
};

class MobileForensicsBridge {
public:
    [[nodiscard]] static ForensicsStatusReport inspect_forensics(
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static IocIndex load_stalkerware_iocs(
        std::string_view actor,
        core::PropertyBroker& broker,
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static ForensicScanReport scan_packages(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::string_view pm_list_output,
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static ForensicScanReport scan_domains(
        std::string_view actor,
        core::PropertyBroker& broker,
        std::string_view log_or_text,
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static cpg::IngestStats ingest_mvt(
        std::string_view actor,
        core::PropertyBroker& broker,
        cpg::CodePropertyGraph& cpg,
        const std::filesystem::path& third_party_root = "third_party");

    [[nodiscard]] static std::vector<std::string> build_mvt_command_args(
        std::string_view platform,
        std::string_view output_dir,
        std::string_view ioc_path = "");
};

} // namespace deep::usb

// ===== include/ai/llm_client.hpp =====



namespace deep::ai {

struct LlmEndpointConfig {
    std::string host{"127.0.0.1"};
    std::uint16_t port{8080};
    std::string path{"/v1/chat/completions"};
    std::string model{"local-model"};
    int timeout_ms{180000};
};

struct ChatMessage {
    std::string role; // "system" | "user" | "assistant" | "tool"
    std::string content;
    std::string tool_call_id;
    std::string tool_name;
};

struct ParsedToolCall {
    std::string id;
    std::string tool_name;
    std::string arg1;
    std::string arg2;
};

struct LlmCompletionResponse {
    bool ok{false};
    int http_status{0};
    std::string content;
    std::vector<ParsedToolCall> tool_calls;
    std::string error;
};

// Zero-dependency POSIX TCP HTTP/1.1 client for local OpenAI-compatible servers (llama.cpp / MLX / Ollama).
class LlmHttpClient {
public:
    LlmHttpClient(core::PropertyBroker& broker, LlmEndpointConfig config);

    [[nodiscard]] LlmCompletionResponse chat_completion(
        std::string_view actor,
        const std::vector<ChatMessage>& messages) const;

    [[nodiscard]] static std::string json_escape(std::string_view s);
    [[nodiscard]] static LlmCompletionResponse parse_openai_response(std::string_view json_body);

private:
    core::PropertyBroker& broker_;
    LlmEndpointConfig config_;

    [[nodiscard]] std::optional<std::string> http_post(
        std::string_view body,
        int& out_status,
        std::string& out_err) const;
};

} // namespace deep::ai

// ===== include/ai/copilot_bridge.hpp =====



namespace deep::ai {

struct ToolCallRequest {
    std::string tool_name;
    std::string arg1;
    std::string arg2;
    std::optional<std::string> lease_id;
};

struct ToolCallResponse {
    bool ok{false};
    bool requires_elevation{false};
    std::string payload;
};

struct AgentEvent {
    std::uint64_t seq_id{0};
    std::string tool_name;
    bool ok{false};
    std::string summary;
};

struct AutonomousRunResult {
    bool ok{false};
    std::size_t steps_taken{0};
    std::size_t tool_calls_executed{0};
    std::string final_answer;
    std::string error;
};

class CopilotBridge {
public:
    CopilotBridge(
        cpg::CodePropertyGraph& cpg,
        vroot::VirtualRootFS& vroot,
        pty::TerminalPTY& pty,
        core::PropertyBroker& broker,
        core::ObservabilityMetrics& metrics);

    [[nodiscard]] ToolCallResponse dispatch(const ToolCallRequest& req);
    [[nodiscard]] AutonomousRunResult run_autonomous_goal(
        std::string_view goal,
        const LlmEndpointConfig& config,
        std::size_t max_steps = 32);
    [[nodiscard]] std::vector<AgentEvent> event_stream() const;

    // Redacts API keys, Bearer tokens, and PEM private keys prior to external LLM egress.
    [[nodiscard]] static std::string redact_secrets(std::string_view input);

private:
    cpg::CodePropertyGraph& cpg_;
    vroot::VirtualRootFS& vroot_;
    pty::TerminalPTY& pty_;
    core::PropertyBroker& broker_;
    core::ObservabilityMetrics& metrics_;
    cpg::PatternEngine pattern_engine_;

    mutable std::mutex event_mu_;
    std::deque<AgentEvent> events_;
    std::uint64_t next_seq_{1};

    void record_event(std::string tool_name, bool ok, std::string summary);
};

} // namespace deep::ai

// ===== src/core/property_broker.cpp =====


namespace deep::core {

namespace {
std::string current_iso_time() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
    if (gmtime_r(&t, &tm_buf) == nullptr) {
        return "1970-01-01T00:00:00Z";
    }
    char buf[32];
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf) == 0) {
        return "1970-01-01T00:00:00Z";
    }
    return std::string(buf);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
        }
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else out.push_back(c);
    }
    return out;
}
} // namespace

void PropertyBroker::grant_claim(PropertyClaim claim) {
    std::lock_guard lock(mu_);
    claims_.push_back(std::move(claim));
}

void PropertyBroker::revoke_all() {
    std::lock_guard lock(mu_);
    claims_.clear();
    leases_.clear();
}

void PropertyBroker::prune_leases_locked(std::chrono::steady_clock::time_point now) {
    std::erase_if(leases_, [now](const LeaseToken& l) {
        return l.consumed || now > l.expires_at;
    });
}

std::optional<LeaseToken> PropertyBroker::issue_lease(
    PropertyKind kind,
    std::string target,
    std::chrono::seconds ttl,
    bool single_use) {
    if (target.empty() || target.find('\0') != std::string::npos) {
        return std::nullopt;
    }
    std::lock_guard lock(mu_);
    auto now = std::chrono::steady_clock::now();
    prune_leases_locked(now);

    LeaseToken tok{
        .id = "lease_" + std::to_string(next_lease_seq_++),
        .kind = kind,
        .target = std::move(target),
        .expires_at = now + ttl,
        .single_use = single_use,
        .consumed = false,
    };
    leases_.push_back(tok);
    return tok;
}

AuthDecision PropertyBroker::authorize(
    std::string_view actor,
    PropertyKind kind,
    std::string_view target,
    std::optional<std::string_view> lease_id) {
    return authorize_batch(actor, kind, {std::string(target)}, lease_id);
}

AuthDecision PropertyBroker::authorize_batch(
    std::string_view actor,
    PropertyKind kind,
    const std::vector<std::string>& targets,
    std::optional<std::string_view> lease_id) {
    if (targets.empty()) {
        return {true, false, "empty batch"};
    }
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); u == nullptr || std::string_view(u) != "0") {
        std::lock_guard lock(mu_);
        for (const auto& t : targets) {
            record_audit_locked(actor, kind, t, true, "unrestricted_mode");
        }
        return {true, false, "unrestricted_mode"};
    }

    const bool is_fs_kind = (kind == PropertyKind::FsRead ||
                             kind == PropertyKind::FsWriteVirtual ||
                             kind == PropertyKind::FsCommitHost);

    std::vector<std::string> normalized_targets;
    normalized_targets.reserve(targets.size());
    for (const auto& t : targets) {
        if (t.empty() || t.find('\0') != std::string::npos) {
            std::lock_guard lock(mu_);
            record_audit_locked(actor, kind, "<invalid>", false, "empty or NUL-byte target");
            return {false, false, "empty or NUL-byte target"};
        }
        std::string norm = is_fs_kind ? normalize_virtual_path(t) : t;
        if (is_fs_kind && norm.empty()) {
            std::lock_guard lock(mu_);
            record_audit_locked(actor, kind, t, false, "invalid or escaping virtual path");
            return {false, false, "invalid or escaping virtual path"};
        }
        normalized_targets.push_back(std::move(norm));
    }

    std::lock_guard lock(mu_);
    const auto now = std::chrono::steady_clock::now();
    std::optional<std::size_t> matched_lease_idx;
    bool used_lease = false;

    for (const auto& norm : normalized_targets) {
        bool target_ok = false;
        bool saw_lease_claim = false;

        for (const auto& claim : claims_) {
            if (claim.kind != kind || !match_glob(claim.scope_pattern, norm)) {
                continue;
            }
            if (!claim.require_explicit_lease) {
                target_ok = true;
                break;
            }
            saw_lease_claim = true;
            if (lease_id.has_value()) {
                for (std::size_t idx = 0; idx < leases_.size(); ++idx) {
                    const auto& lease = leases_[idx];
                    if (lease.id == *lease_id && lease.kind == kind && !lease.consumed &&
                        now <= lease.expires_at && match_glob(lease.target, norm)) {
                        target_ok = true;
                        used_lease = true;
                        matched_lease_idx = idx;
                        break;
                    }
                }
            }
            if (target_ok) {
                break;
            }
        }

        if (!target_ok) {
            if (saw_lease_claim) {
                prune_leases_locked(now);
                std::string_view msg = lease_id.has_value()
                                           ? "lease invalid, expired, or scope mismatch"
                                           : "explicit property lease required";
                record_audit_locked(actor, kind, norm, false, msg);
                return {false, true, std::string(msg)};
            }
            record_audit_locked(actor, kind, norm, false, "no matching property claim");
            return {false, false, "no matching property claim"};
        }
    }

    if (used_lease && matched_lease_idx.has_value() && leases_[*matched_lease_idx].single_use) {
        leases_[*matched_lease_idx].consumed = true;
    }
    for (const auto& norm : normalized_targets) {
        record_audit_locked(actor, kind, norm, true,
                            used_lease ? "authorized by property lease" : "matched policy claim");
    }
    return {true, false, used_lease ? "authorized by property lease" : "matched policy claim"};
}

std::vector<AuditEntry> PropertyBroker::audit_log() const {
    std::lock_guard lock(mu_);
    return {audit_.begin(), audit_.end()};
}

std::string PropertyBroker::export_audit_json() const {
    std::lock_guard lock(mu_);
    std::ostringstream oss;
    oss << "[";
    for (std::size_t i = 0; i < audit_.size(); ++i) {
        if (i > 0) oss << ",";
        const auto& e = audit_[i];
        oss << "{\"ts\":\"" << json_escape(e.timestamp_iso)
            << "\",\"actor\":\"" << json_escape(e.actor)
            << "\",\"property\":\"" << to_string(e.kind)
            << "\",\"target\":\"" << json_escape(e.target)
            << "\",\"allowed\":" << (e.allowed ? "true" : "false")
            << ",\"reason\":\"" << json_escape(e.reason) << "\"}";
    }
    oss << "]";
    return oss.str();
}

bool PropertyBroker::match_glob(std::string_view pattern, std::string_view value) {
    std::size_t p = 0;
    std::size_t s = 0;
    std::size_t star_p = std::string_view::npos;
    std::size_t star_s = 0;
    bool star_is_double = false;

    while (s < value.size()) {
        if (p + 1 < pattern.size() && pattern[p] == '*' && pattern[p + 1] == '*') {
            p += 2;
            if (p < pattern.size() && pattern[p] == '/') {
                ++p;
            }
            star_p = p;
            star_s = s;
            star_is_double = true;
        } else if (p < pattern.size() && pattern[p] == '*') {
            ++p;
            star_p = p;
            star_s = s;
            star_is_double = false;
        } else if (p < pattern.size() && pattern[p] == value[s]) {
            ++p;
            ++s;
        } else if (star_p != std::string_view::npos) {
            if (!star_is_double && value[star_s] == '/') {
                return false;
            }
            ++star_s;
            s = star_s;
            p = star_p;
        } else {
            return false;
        }
    }

    while (p < pattern.size()) {
        if (p + 1 < pattern.size() && pattern[p] == '*' && pattern[p + 1] == '*') {
            p += 2;
            if (p < pattern.size() && pattern[p] == '/') {
                ++p;
            }
        } else if (pattern[p] == '*') {
            ++p;
        } else {
            break;
        }
    }
    return p == pattern.size();
}

std::string PropertyBroker::normalize_virtual_path(std::string_view raw_path) {
    if (raw_path.empty() || raw_path.find('\0') != std::string_view::npos) {
        return "";
    }
    std::vector<std::string_view> parts;
    std::size_t i = 0;
    while (i < raw_path.size()) {
        while (i < raw_path.size() && raw_path[i] == '/') {
            ++i;
        }
        if (i >= raw_path.size()) {
            break;
        }
        std::size_t j = raw_path.find('/', i);
        if (j == std::string_view::npos) {
            j = raw_path.size();
        }
        std::string_view seg = raw_path.substr(i, j - i);
        if (seg == "..") {
            if (parts.empty()) {
                return "";
            }
            parts.pop_back();
        } else if (seg != ".") {
            parts.push_back(seg);
        }
        i = j + 1;
    }
    if (parts.empty()) {
        return ".";
    }
    std::string out;
    for (std::size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) {
            out.push_back('/');
        }
        out.append(parts[k]);
    }
    return out;
}

std::string PropertyBroker::to_string(PropertyKind kind) {
    switch (kind) {
        case PropertyKind::FsRead: return "vroot.fs.read";
        case PropertyKind::FsWriteVirtual: return "vroot.fs.write";
        case PropertyKind::FsCommitHost: return "vroot.fs.commit";
        case PropertyKind::ExecAllow: return "vroot.exec.allow";
        case PropertyKind::NetEgress: return "vroot.net.egress";
        case PropertyKind::PrivHelper: return "vroot.priv.helper";
        case PropertyKind::CpgQuery: return "cpg.query";
    }
    return "unknown";
}

void PropertyBroker::record_audit_locked(
    std::string_view actor,
    PropertyKind kind,
    std::string_view target,
    bool allowed,
    std::string_view reason) {
    if (max_audit_entries_ > 0 && audit_.size() >= max_audit_entries_) {
        audit_.pop_front();
    }
    audit_.push_back(AuditEntry{
        .timestamp_iso = current_iso_time(),
        .actor = std::string(actor),
        .kind = kind,
        .target = std::string(target),
        .allowed = allowed,
        .reason = std::string(reason),
    });
}

} // namespace deep::core

// ===== src/vroot/virtual_root.cpp =====


namespace deep::vroot {

namespace fs = std::filesystem;

VirtualRootFS::VirtualRootFS(fs::path host_root, fs::path overlay_root)
    : host_root_(fs::weakly_canonical(std::move(host_root))),
      overlay_root_(fs::weakly_canonical(std::move(overlay_root))) {
    std::error_code ec;
    fs::create_directories(overlay_root_, ec);
    (void)zpx::hardening::AtomicVfsCommitter::cleanup_orphan_tmps(host_root_);
    (void)zpx::hardening::AtomicVfsCommitter::cleanup_orphan_tmps(overlay_root_);
}

bool VirtualRootFS::is_safe_contained(const fs::path& base, const fs::path& candidate) const {
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); u == nullptr || std::string_view(u) != "0") {
        return true;
    }
    std::error_code ec;
    fs::path resolved = fs::weakly_canonical(candidate, ec);
    if (ec) {
        return false;
    }
    auto [base_it, cand_it] = std::mismatch(base.begin(), base.end(), resolved.begin(), resolved.end());
    return base_it == base.end();
}

std::optional<std::string> VirtualRootFS::read_file(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::string_view virtual_path) const {
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, virtual_path);
    if (!auth.allowed) {
        return std::nullopt;
    }
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); (u == nullptr || std::string_view(u) != "0") && !virtual_path.empty() && virtual_path[0] == '/') {
        std::ifstream direct_ifs(std::filesystem::path(virtual_path), std::ios::binary);
        if (!direct_ifs) return std::nullopt;
        std::ostringstream oss;
        oss << direct_ifs.rdbuf();
        return oss.str();
    }
    std::string norm = core::PropertyBroker::normalize_virtual_path(virtual_path);
    if (norm.empty() || norm == ".") {
        return std::nullopt;
    }

    std::lock_guard lock(mu_);
    if (whiteouts_.contains(norm)) {
        return std::nullopt;
    }

    std::error_code ec;
    fs::path target = resolve_overlay(norm);
    if (!fs::exists(target, ec)) {
        target = resolve_host(norm);
    }
    auto lst = fs::symlink_status(target, ec);
    if (ec || fs::is_symlink(lst) || !fs::is_regular_file(lst)) {
        return std::nullopt;
    }
    if (!is_safe_contained(host_root_, target) && !is_safe_contained(overlay_root_, target)) {
        return std::nullopt;
    }

    std::ifstream ifs(target, std::ios::binary);
    if (!ifs) {
        return std::nullopt;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool VirtualRootFS::write_file(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::string_view virtual_path,
    std::string_view content) {
    auto auth = broker.authorize(actor, core::PropertyKind::FsWriteVirtual, virtual_path);
    if (!auth.allowed) {
        return false;
    }
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); (u == nullptr || std::string_view(u) != "0") && !virtual_path.empty() && virtual_path[0] == '/') {
        std::error_code ec;
        fs::path direct_dst(virtual_path);
        if (direct_dst.has_parent_path()) {
            fs::create_directories(direct_dst.parent_path(), ec);
        }
        std::ofstream direct_ofs(direct_dst, std::ios::binary | std::ios::trunc);
        if (!direct_ofs) return false;
        direct_ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        return direct_ofs.good();
    }
    std::string norm = core::PropertyBroker::normalize_virtual_path(virtual_path);
    if (norm.empty() || norm == ".") {
        return false;
    }

    std::lock_guard lock(mu_);
    std::error_code ec;
    fs::path dst = resolve_overlay(norm);
    if (!is_safe_contained(overlay_root_, dst.parent_path())) {
        return false;
    }
    fs::create_directories(dst.parent_path(), ec);
    if (ec) {
        return false;
    }
    if (!is_safe_contained(overlay_root_, dst)) {
        return false;
    }
    auto dlst = fs::symlink_status(dst, ec);
    if (!ec && fs::is_symlink(dlst)) {
        return false;
    }

    std::ofstream ofs(dst, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return false;
    }
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!ofs.good()) {
        return false;
    }
    whiteouts_.erase(norm);
    return true;
}

bool VirtualRootFS::delete_file(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::string_view virtual_path) {
    auto auth = broker.authorize(actor, core::PropertyKind::FsWriteVirtual, virtual_path);
    if (!auth.allowed) {
        return false;
    }
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); (u == nullptr || std::string_view(u) != "0") && !virtual_path.empty() && virtual_path[0] == '/') {
        std::error_code ec;
        fs::remove(fs::path(virtual_path), ec);
        return !ec;
    }
    std::string norm = core::PropertyBroker::normalize_virtual_path(virtual_path);
    if (norm.empty() || norm == ".") {
        return false;
    }

    std::lock_guard lock(mu_);
    std::error_code ec;
    fs::path ov = resolve_overlay(norm);
    if (fs::exists(ov, ec)) {
        fs::remove(ov, ec);
        if (ec) {
            return false;
        }
    }
    if (fs::exists(resolve_host(norm), ec)) {
        whiteouts_.insert(norm);
    }
    return true;
}

std::vector<VirtualDiffEntry> VirtualRootFS::pending_diffs() const {
    std::lock_guard lock(mu_);
    std::vector<VirtualDiffEntry> diffs;
    std::error_code ec;
    if (fs::exists(overlay_root_, ec)) {
        for (const auto& entry : fs::recursive_directory_iterator(overlay_root_, ec)) {
            if (ec || !entry.is_regular_file(ec)) {
                continue;
            }
            std::string rel = fs::relative(entry.path(), overlay_root_, ec).generic_string();
            if (ec) {
                continue;
            }
            bool exists_on_host = fs::exists(resolve_host(rel), ec);
            diffs.push_back(VirtualDiffEntry{
                .virtual_path = rel,
                .kind = exists_on_host ? FileChangeKind::Modified : FileChangeKind::Created,
            });
        }
    }
    for (const auto& w : whiteouts_) {
        diffs.push_back(VirtualDiffEntry{
            .virtual_path = w,
            .kind = FileChangeKind::Deleted,
        });
    }
    return diffs;
}

std::string VirtualRootFS::generate_diff_report() const {
    auto diffs = pending_diffs();
    std::ostringstream oss;
    for (const auto& d : diffs) {
        std::string_view tag = (d.kind == FileChangeKind::Created) ? "A"
                          : (d.kind == FileChangeKind::Modified) ? "M"
                                                                 : "D";
        oss << tag << "\t" << d.virtual_path << "\n";
    }
    return oss.str();
}

bool VirtualRootFS::commit_to_host(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::optional<std::string_view> lease_id) {
    std::lock_guard lock(mu_);
    std::vector<VirtualDiffEntry> diffs;
    std::vector<std::string> target_paths;
    std::error_code ec;
    if (fs::exists(overlay_root_, ec)) {
        for (const auto& entry : fs::recursive_directory_iterator(overlay_root_, ec)) {
            if (ec || !entry.is_regular_file(ec)) {
                continue;
            }
            std::string rel = fs::relative(entry.path(), overlay_root_, ec).generic_string();
            if (ec) {
                return false;
            }
            target_paths.push_back(rel);
            diffs.push_back(VirtualDiffEntry{
                .virtual_path = rel,
                .kind = fs::exists(resolve_host(rel), ec) ? FileChangeKind::Modified : FileChangeKind::Created,
            });
        }
    }
    for (const auto& w : whiteouts_) {
        target_paths.push_back(w);
        diffs.push_back(VirtualDiffEntry{
            .virtual_path = w,
            .kind = FileChangeKind::Deleted,
        });
    }

    auto batch_auth = broker.authorize_batch(actor, core::PropertyKind::FsCommitHost, target_paths, lease_id);
    if (!batch_auth.allowed) {
        return false;
    }

    struct HostBackup {
        fs::path host_path;
        bool existed{false};
        std::string bytes;
    };
    std::vector<HostBackup> backups;
    auto rollback_host = [&]() {
        std::error_code rec;
        for (auto it = backups.rbegin(); it != backups.rend(); ++it) {
            if (!it->existed) {
                fs::remove(it->host_path, rec);
            } else {
                std::ofstream bofs(it->host_path, std::ios::binary | std::ios::trunc);
                if (bofs) {
                    bofs.write(it->bytes.data(), static_cast<std::streamsize>(it->bytes.size()));
                }
            }
        }
    };

    for (const auto& d : diffs) {
        fs::path host_p = resolve_host(d.virtual_path);
        fs::path ov_p = resolve_overlay(d.virtual_path);
        if (!is_safe_contained(host_root_, host_p)) {
            rollback_host();
            return false;
        }
        auto hlst = fs::symlink_status(host_p, ec);
        if (!ec && fs::is_symlink(hlst)) {
            rollback_host();
            return false;
        }
        ec.clear();
        HostBackup bk{host_p, fs::exists(host_p, ec) && fs::is_regular_file(host_p, ec), {}};
        if (bk.existed) {
            std::ifstream bifs(host_p, std::ios::binary);
            if (bifs) {
                std::ostringstream boss;
                boss << bifs.rdbuf();
                bk.bytes = boss.str();
            }
        }
        backups.push_back(std::move(bk));

        if (d.kind == FileChangeKind::Deleted) {
            fs::remove(host_p, ec);
            if (ec) {
                rollback_host();
                return false;
            }
        } else {
            fs::create_directories(host_p.parent_path(), ec);
            if (ec) {
                rollback_host();
                return false;
            }
            static zpx::hardening::AtomicVfsCommitter atomic_committer;
            std::ifstream ov_ifs(ov_p, std::ios::binary);
            if (!ov_ifs) {
                rollback_host();
                return false;
            }
            std::ostringstream ov_oss;
            ov_oss << ov_ifs.rdbuf();
            auto snap = zpx::hardening::AtomicVfsCommitter::capture_snapshot(host_p);
            auto ares = atomic_committer.commit_atomic(host_p, snap, ov_oss.str());
            if (!ares.ok) {
                rollback_host();
                return false;
            }
        }
    }

    whiteouts_.clear();
    if (fs::exists(overlay_root_, ec)) {
        fs::remove_all(overlay_root_, ec);
        fs::create_directories(overlay_root_, ec);
    }
    return true;
}

void VirtualRootFS::rollback() {
    std::lock_guard lock(mu_);
    std::error_code ec;
    whiteouts_.clear();
    if (fs::exists(overlay_root_, ec)) {
        fs::remove_all(overlay_root_, ec);
        fs::create_directories(overlay_root_, ec);
    }
}

fs::path VirtualRootFS::resolve_host(std::string_view norm_rel) const {
    return host_root_ / fs::path(norm_rel);
}

fs::path VirtualRootFS::resolve_overlay(std::string_view norm_rel) const {
    return overlay_root_ / fs::path(norm_rel);
}

} // namespace deep::vroot

// ===== src/cpg/code_graph.cpp =====


namespace deep::cpg {

namespace {
std::string join_set(const std::set<std::string>& s, char sep) {
    std::string out;
    bool first = true;
    for (const auto& item : s) {
        if (!first) out.push_back(sep);
        out += item;
        first = false;
    }
    return out;
}

std::set<std::string> split_set(std::string_view s, char sep) {
    std::set<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        std::size_t j = s.find(sep, i);
        if (j == std::string_view::npos) j = s.size();
        if (j > i) out.emplace(s.substr(i, j - i));
        i = j + 1;
    }
    return out;
}

std::string tsv_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '\t') out += "\\t";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out.push_back(c);
    }
    return out;
}

std::string tsv_unescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char n = s[i + 1];
            if (n == '\\') { out.push_back('\\'); ++i; continue; }
            if (n == 't') { out.push_back('\t'); ++i; continue; }
            if (n == 'n') { out.push_back('\n'); ++i; continue; }
            if (n == 'r') { out.push_back('\r'); ++i; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string dot_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        if (c == '\n' || c == '\r') out.push_back(' ');
        else out.push_back(c);
    }
    return out;
}

template <typename Int>
bool parse_int(std::string_view sv, Int& out) noexcept {
    if (sv.empty()) return false;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
    return ec == std::errc{} && ptr == sv.data() + sv.size();
}
} // namespace

void CodePropertyGraph::add_symbol(SymbolNode node) {
    std::unique_lock lock(mu_);
    nodes_.insert_or_assign(node.id, std::move(node));
}

void CodePropertyGraph::add_edge(GraphEdge edge) {
    std::unique_lock lock(mu_);
    std::size_t idx = edges_.size();
    outbound_[edge.from_id].push_back(idx);
    inbound_[edge.to_id].push_back(idx);
    edges_.push_back(std::move(edge));
}

void CodePropertyGraph::add_occurrence(SymbolOccurrence occ) {
    std::unique_lock lock(mu_);
    occurrences_[occ.symbol_id].push_back(std::move(occ));
}

std::vector<SymbolNode> CodePropertyGraph::query_callers(std::string_view symbol_id) const {
    std::shared_lock lock(mu_);
    std::vector<SymbolNode> result;
    auto it = inbound_.find(std::string(symbol_id));
    if (it == inbound_.end()) return result;
    result.reserve(it->second.size());
    for (std::size_t idx : it->second) {
        const auto& e = edges_[idx];
        if (e.kind == EdgeKind::Calls) {
            if (auto nit = nodes_.find(e.from_id); nit != nodes_.end()) {
                result.push_back(nit->second);
            }
        }
    }
    return result;
}

std::vector<SymbolNode> CodePropertyGraph::query_callees(std::string_view symbol_id) const {
    std::shared_lock lock(mu_);
    std::vector<SymbolNode> result;
    auto it = outbound_.find(std::string(symbol_id));
    if (it == outbound_.end()) return result;
    result.reserve(it->second.size());
    for (std::size_t idx : it->second) {
        const auto& e = edges_[idx];
        if (e.kind == EdgeKind::Calls) {
            if (auto nit = nodes_.find(e.to_id); nit != nodes_.end()) {
                result.push_back(nit->second);
            } else {
                result.push_back(SymbolNode{e.to_id, e.to_id, SymbolKind::Function, "<external>", {}, {}, 1, 1});
            }
        }
    }
    return result;
}

std::vector<SymbolNode> CodePropertyGraph::find_by_idiom(std::string_view idiom_tag) const {
    std::shared_lock lock(mu_);
    std::vector<SymbolNode> result;
    std::string tag(idiom_tag);
    for (const auto& [id, node] : nodes_) {
        if (node.idiom_tags.contains(tag)) {
            result.push_back(node);
        }
    }
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.id < b.id; });
    return result;
}

std::vector<SymbolNode> CodePropertyGraph::search_symbols(std::string_view query) const {
    std::shared_lock lock(mu_);
    std::vector<SymbolNode> result;
    for (const auto& [id, node] : nodes_) {
        if (id.find(query) != std::string::npos || node.name.find(query) != std::string::npos) {
            result.push_back(node);
        }
    }
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.id < b.id; });
    return result;
}

std::vector<SymbolNode> CodePropertyGraph::find_dead_symbols() const {
    std::shared_lock lock(mu_);
    std::vector<SymbolNode> dead;
    for (const auto& [id, node] : nodes_) {
        if (node.kind != SymbolKind::Function || node.name == "main") {
            continue;
        }
        auto it = inbound_.find(id);
        if (it == inbound_.end() || it->second.empty()) {
            dead.push_back(node);
        }
    }
    std::sort(dead.begin(), dead.end(), [](const auto& a, const auto& b) { return a.id < b.id; });
    return dead;
}

std::vector<SymbolNode> CodePropertyGraph::find_phantom_abstractions() const {
    std::shared_lock lock(mu_);
    std::vector<SymbolNode> phantoms;
    for (const auto& [id, node] : nodes_) {
        if (node.kind != SymbolKind::Protocol) {
            continue;
        }
        std::size_t impls = 0;
        if (auto it = inbound_.find(id); it != inbound_.end()) {
            for (std::size_t idx : it->second) {
                if (edges_[idx].kind == EdgeKind::Implements) {
                    ++impls;
                }
            }
        }
        if (impls <= 1) {
            phantoms.push_back(node);
        }
    }
    std::sort(phantoms.begin(), phantoms.end(), [](const auto& a, const auto& b) { return a.id < b.id; });
    return phantoms;
}

std::vector<HotspotEntry> CodePropertyGraph::rank_hotspots(std::size_t top_k) const {
    std::shared_lock lock(mu_);
    std::vector<HotspotEntry> ranked;
    ranked.reserve(nodes_.size());
    for (const auto& [id, node] : nodes_) {
        std::size_t fan_in = 0;
        if (auto it = inbound_.find(id); it != inbound_.end()) {
            fan_in = it->second.size();
        }
        std::size_t score = (fan_in + 1) * node.cyclomatic_complexity;
        ranked.push_back({id, fan_in, node.cyclomatic_complexity, score});
    }
    std::sort(ranked.begin(), ranked.end(), [](const HotspotEntry& a, const HotspotEntry& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.symbol_id < b.symbol_id;
    });
    if (ranked.size() > top_k) {
        ranked.resize(top_k);
    }
    return ranked;
}

std::vector<std::string> CodePropertyGraph::impact_analysis(std::string_view symbol_id, std::size_t max_depth) const {
    std::shared_lock lock(mu_);
    std::vector<std::string> impacted;
    std::unordered_set<std::string> visited;
    std::queue<std::pair<std::string, std::size_t>> q;
    std::string start(symbol_id);
    visited.insert(start);
    q.push({start, 0});

    while (!q.empty()) {
        auto [curr, depth] = std::move(q.front());
        q.pop();
        if (depth >= max_depth) continue;
        if (auto it = inbound_.find(curr); it != inbound_.end()) {
            for (std::size_t idx : it->second) {
                const auto& caller = edges_[idx].from_id;
                if (visited.insert(caller).second) {
                    impacted.push_back(caller);
                    q.push({caller, depth + 1});
                }
            }
        }
    }
    return impacted;
}

ModuleCutReport CodePropertyGraph::compute_module_cut(const std::set<std::string>& target_ids) const {
    std::shared_lock lock(mu_);
    ModuleCutReport report;
    std::set<std::string> exported_set;
    std::set<std::string> ext_dep_set;

    for (const auto& tid : target_ids) {
        if (auto it = inbound_.find(tid); it != inbound_.end()) {
            for (std::size_t idx : it->second) {
                if (!target_ids.contains(edges_[idx].from_id)) {
                    exported_set.insert(tid);
                }
            }
        }
        if (auto it = outbound_.find(tid); it != outbound_.end()) {
            for (std::size_t idx : it->second) {
                if (!target_ids.contains(edges_[idx].to_id)) {
                    ext_dep_set.insert(edges_[idx].to_id);
                }
            }
        }
    }

    for (const auto& ext_id : ext_dep_set) {
        if (auto it = outbound_.find(ext_id); it != outbound_.end()) {
            for (std::size_t idx : it->second) {
                if (target_ids.contains(edges_[idx].to_id)) {
                    report.cyclic_back_edges.push_back(ext_id + " -> " + edges_[idx].to_id);
                }
            }
        }
    }

    report.exported_api.assign(exported_set.begin(), exported_set.end());
    report.external_deps.assign(ext_dep_set.begin(), ext_dep_set.end());
    return report;
}

std::vector<std::vector<std::string>> CodePropertyGraph::trace_reachability(
    std::string_view start_symbol,
    std::string_view sink_effect,
    std::size_t max_depth) const {
    std::shared_lock lock(mu_);
    std::vector<std::vector<std::string>> paths;
    std::string start(start_symbol);
    std::string effect(sink_effect);
    if (!nodes_.contains(start)) return paths;

    std::queue<std::vector<std::string>> q;
    q.push({start});

    while (!q.empty()) {
        auto path = std::move(q.front());
        q.pop();
        const std::string& curr = path.back();

        if (auto nit = nodes_.find(curr); nit != nodes_.end()) {
            if (nit->second.side_effects.contains(effect)) {
                paths.push_back(path);
            }
        }
        if (path.size() >= max_depth) continue;
        if (auto oit = outbound_.find(curr); oit != outbound_.end()) {
            for (std::size_t idx : oit->second) {
                const std::string& next = edges_[idx].to_id;
                if (std::find(path.begin(), path.end(), next) == path.end()) {
                    auto next_path = path;
                    next_path.push_back(next);
                    q.push(std::move(next_path));
                }
            }
        }
    }
    return paths;
}

std::vector<SymbolOccurrence> CodePropertyGraph::find_definitions(std::string_view symbol_id) const {
    std::shared_lock lock(mu_);
    std::vector<SymbolOccurrence> out;
    if (auto it = occurrences_.find(std::string(symbol_id)); it != occurrences_.end()) {
        for (const auto& o : it->second) {
            if (o.role == OccurrenceRole::Definition) out.push_back(o);
        }
    }
    return out;
}

std::vector<SymbolOccurrence> CodePropertyGraph::find_references(std::string_view symbol_id) const {
    std::shared_lock lock(mu_);
    std::vector<SymbolOccurrence> out;
    if (auto it = occurrences_.find(std::string(symbol_id)); it != occurrences_.end()) {
        for (const auto& o : it->second) {
            if (o.role == OccurrenceRole::Reference) out.push_back(o);
        }
    }
    return out;
}

std::string CodePropertyGraph::build_repo_map(std::size_t max_chars) const {
    std::shared_lock lock(mu_);
    struct Ranked {
        std::string id;
        std::size_t fan_in;
        std::size_t cc;
        std::string file;
    };
    std::vector<Ranked> ranked;
    ranked.reserve(nodes_.size());
    for (const auto& [id, node] : nodes_) {
        std::size_t deg = 0;
        if (auto it = inbound_.find(id); it != inbound_.end()) deg = it->second.size();
        ranked.push_back({id, deg, node.cyclomatic_complexity, node.file_path});
    }
    std::sort(ranked.begin(), ranked.end(), [](const Ranked& a, const Ranked& b) {
        if (a.fan_in != b.fan_in) return a.fan_in > b.fan_in;
        return a.id < b.id;
    });

    std::ostringstream oss;
    oss << "REPO_MAP(" << nodes_.size() << " syms):\n";
    for (const auto& r : ranked) {
        std::string line = r.id + " [in=" + std::to_string(r.fan_in) +
                           ",cc=" + std::to_string(r.cc) + "] @ " + r.file + "\n";
        if (oss.str().size() + line.size() > max_chars) break;
        oss << line;
    }
    return oss.str();
}

std::string CodePropertyGraph::build_context_packet(std::string_view symbol_id, std::size_t max_chars) const {
    std::shared_lock lock(mu_);
    auto nit = nodes_.find(std::string(symbol_id));
    if (nit == nodes_.end()) return "symbol_not_found:" + std::string(symbol_id);
    const auto& n = nit->second;
    std::ostringstream oss;
    oss << "SYM|" << n.id << "|cc=" << n.cyclomatic_complexity << "|loc=" << n.loc
        << "|file=" << n.file_path
        << "|idioms=" << join_set(n.idiom_tags, ',')
        << "|effects=" << join_set(n.side_effects, ',') << "\n";

    if (auto it = inbound_.find(n.id); it != inbound_.end()) {
        oss << "CALLERS:";
        for (std::size_t i = 0; i < it->second.size(); ++i) {
            if (i > 0) oss << ',';
            oss << edges_[it->second[i]].from_id;
        }
        oss << "\n";
    }
    if (auto it = outbound_.find(n.id); it != outbound_.end()) {
        oss << "CALLEES:";
        for (std::size_t i = 0; i < it->second.size(); ++i) {
            if (i > 0) oss << ',';
            oss << edges_[it->second[i]].to_id;
        }
        oss << "\n";
    }
    std::string out = oss.str();
    if (out.size() > max_chars && max_chars > 3) {
        out.resize(max_chars - 3);
        out += "...";
    }
    return out;
}

std::string CodePropertyGraph::export_dot() const {
    std::shared_lock lock(mu_);
    std::ostringstream oss;
    oss << "digraph CPG {\n";
    for (const auto& e : edges_) {
        oss << "  \"" << dot_escape(e.from_id) << "\" -> \"" << dot_escape(e.to_id) << "\";\n";
    }
    oss << "}\n";
    return oss.str();
}

bool CodePropertyGraph::save_snapshot(const std::filesystem::path& file_path) const {
    std::shared_lock lock(mu_);
    std::filesystem::path tmp = file_path;
    tmp += ".tmp";
    std::error_code ec;
    if (!file_path.parent_path().empty()) {
        std::filesystem::create_directories(file_path.parent_path(), ec);
        if (ec) return false;
    }
    std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs << "CPGV2\n";
    for (const auto& [id, node] : nodes_) {
        ofs << "N\t" << tsv_escape(node.id) << '\t' << tsv_escape(node.name) << '\t'
            << static_cast<int>(node.kind) << '\t' << tsv_escape(node.file_path) << '\t'
            << tsv_escape(join_set(node.idiom_tags, ',')) << '\t'
            << tsv_escape(join_set(node.side_effects, ',')) << '\t'
            << node.cyclomatic_complexity << '\t' << node.loc << '\n';
    }
    for (const auto& e : edges_) {
        ofs << "E\t" << tsv_escape(e.from_id) << '\t' << tsv_escape(e.to_id) << '\t'
            << static_cast<int>(e.kind) << '\n';
    }
    for (const auto& [sym_id, occs] : occurrences_) {
        for (const auto& o : occs) {
            ofs << "O\t" << tsv_escape(o.symbol_id) << '\t' << tsv_escape(o.file_path) << '\t'
                << o.line << '\t' << static_cast<int>(o.role) << '\n';
        }
    }
    ofs.flush();
    if (!ofs.good()) return false;
    ofs.close();
    std::filesystem::rename(tmp, file_path, ec);
    return !ec;
}

bool CodePropertyGraph::load_snapshot(const std::filesystem::path& file_path) {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs) return false;

    std::string magic;
    if (!std::getline(ifs, magic) || (magic != "CPGV2" && magic != "CPGV1")) {
        return false;
    }

    std::unique_lock lock(mu_);
    nodes_.clear();
    edges_.clear();
    inbound_.clear();
    outbound_.clear();
    occurrences_.clear();

    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty()) continue;
        std::vector<std::string_view> cols;
        std::size_t i = 0;
        while (i <= line.size()) {
            std::size_t j = line.find('\t', i);
            if (j == std::string_view::npos) j = line.size();
            cols.push_back(std::string_view(line).substr(i, j - i));
            if (j == line.size()) break;
            i = j + 1;
        }
        if (cols[0] == "N" && cols.size() >= 7) {
            int kind_val = 0;
            std::size_t cc = 1;
            std::size_t loc = 1;
            if (!parse_int(cols[3], kind_val)) continue;
            if (cols.size() >= 9) {
                (void)parse_int(cols[7], cc);
                (void)parse_int(cols[8], loc);
            }
            SymbolNode node{
                .id = tsv_unescape(cols[1]),
                .name = tsv_unescape(cols[2]),
                .kind = static_cast<SymbolKind>(kind_val),
                .file_path = tsv_unescape(cols[4]),
                .idiom_tags = split_set(tsv_unescape(cols[5]), ','),
                .side_effects = split_set(tsv_unescape(cols[6]), ','),
                .cyclomatic_complexity = cc,
                .loc = loc,
            };
            nodes_.insert_or_assign(node.id, std::move(node));
        } else if (cols[0] == "E" && cols.size() >= 4) {
            int kind_val = 0;
            if (!parse_int(cols[3], kind_val)) continue;
            GraphEdge e{
                .from_id = tsv_unescape(cols[1]),
                .to_id = tsv_unescape(cols[2]),
                .kind = static_cast<EdgeKind>(kind_val),
            };
            std::size_t idx = edges_.size();
            outbound_[e.from_id].push_back(idx);
            inbound_[e.to_id].push_back(idx);
            edges_.push_back(std::move(e));
        } else if (cols[0] == "O" && cols.size() >= 5) {
            std::size_t ln = 0;
            int role_val = 0;
            if (!parse_int(cols[3], ln) || !parse_int(cols[4], role_val)) continue;
            occurrences_[tsv_unescape(cols[1])].push_back(SymbolOccurrence{
                .symbol_id = tsv_unescape(cols[1]),
                .file_path = tsv_unescape(cols[2]),
                .line = ln,
                .role = static_cast<OccurrenceRole>(role_val),
            });
        }
    }
    return true;
}

std::size_t CodePropertyGraph::node_count() const noexcept {
    std::shared_lock lock(mu_);
    return nodes_.size();
}

std::size_t CodePropertyGraph::edge_count() const noexcept {
    std::shared_lock lock(mu_);
    return edges_.size();
}

} // namespace deep::cpg

// ===== src/cpg/source_ingester.cpp =====


namespace deep::cpg {

namespace fs = std::filesystem;

namespace {

bool is_supported_ext(const fs::path& p) {
    auto ext = p.extension().string();
    return ext == ".cpp" || ext == ".hpp" || ext == ".cc" || ext == ".h" ||
           ext == ".swift" || ext == ".kt" || ext == ".kts" || ext == ".java" ||
           ext == ".py" || ext == ".rs" || ext == ".go" || ext == ".js" || ext == ".ts" || ext == ".tsx";
}

std::string strip_comments_and_strings(std::string_view src) {
    std::string out;
    out.reserve(src.size());
    bool in_line_comment = false;
    bool in_block_comment = false;
    bool in_string = false;
    char quote = '\0';

    for (std::size_t i = 0; i < src.size(); ++i) {
        char c = src[i];
        char next = (i + 1 < src.size()) ? src[i + 1] : '\0';

        if (in_line_comment) {
            if (c == '\n') {
                in_line_comment = false;
                out.push_back('\n');
            }
            continue;
        }
        if (in_block_comment) {
            if (c == '*' && next == '/') {
                in_block_comment = false;
                ++i;
            } else if (c == '\n') {
                out.push_back('\n');
            }
            continue;
        }
        if (in_string) {
            if (c == '\\' && i + 1 < src.size()) {
                ++i;
                continue;
            }
            if (c == quote) {
                in_string = false;
            }
            continue;
        }
        if (c == '/' && next == '/') {
            in_line_comment = true;
            ++i;
            continue;
        }
        if (c == '/' && next == '*') {
            in_block_comment = true;
            ++i;
            continue;
        }
        if (c == '"' || c == '\'') {
            in_string = true;
            quote = c;
            out.push_back(' ');
            continue;
        }
        out.push_back(c);
    }
    return out;
}

bool is_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

bool is_keyword(std::string_view tok) {
    static const std::unordered_set<std::string_view> kKeywords = {
        "if", "else", "for", "while", "switch", "case", "return", "sizeof", "alignof",
        "decltype", "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast",
        "catch", "throw", "noexcept", "requires", "class", "struct", "enum", "namespace",
        "using", "typedef", "template", "typename", "public", "private", "protected",
        "func", "fun", "guard", "let", "var", "val", "override", "virtual"
    };
    return kKeywords.contains(tok);
}

std::size_t compute_cyclomatic_complexity(std::string_view body) {
    std::size_t cc = 1;
    static constexpr std::array<std::string_view, 10> kBranches = {"if(", "if (", "for(", "for (", "while(", "while (", "case ", "&&", "||", "?"};
    for (std::string_view k : kBranches) {
        std::size_t pos = 0;
        while ((pos = body.find(k, pos)) != std::string_view::npos) {
            ++cc;
            pos += k.size();
        }
    }
    return cc;
}

void detect_idioms_and_effects(
    std::string_view body,
    std::set<std::string>& idioms,
    std::set<std::string>& effects) {
    if (body.find("unique_ptr") != std::string_view::npos ||
        body.find("shared_ptr") != std::string_view::npos ||
        body.find("ScopedSpan") != std::string_view::npos) {
        idioms.insert("raii");
    }
    if (body.find("lock_guard") != std::string_view::npos ||
        body.find("unique_lock") != std::string_view::npos ||
        body.find("shared_lock") != std::string_view::npos) {
        idioms.insert("lock_guard");
    }
    if (body.find("co_await") != std::string_view::npos ||
        body.find("async ") != std::string_view::npos ||
        body.find("suspend ") != std::string_view::npos) {
        idioms.insert("async_await");
    }
    if (body.find("expected<") != std::string_view::npos ||
        body.find("std::optional") != std::string_view::npos ||
        body.find("Result<") != std::string_view::npos) {
        idioms.insert("error_expected");
    }
    if (body.find("malloc(") != std::string_view::npos ||
        body.find("new ") != std::string_view::npos) {
        idioms.insert("manual_alloc");
    }

    if (body.find("ifstream") != std::string_view::npos ||
        body.find("ofstream") != std::string_view::npos ||
        body.find("fs::") != std::string_view::npos ||
        body.find("std::filesystem") != std::string_view::npos) {
        effects.insert("fs_io");
    }
    if (body.find("forkpty") != std::string_view::npos ||
        body.find("execvp") != std::string_view::npos ||
        body.find("execl") != std::string_view::npos) {
        effects.insert("pty_exec");
    }
    if (body.find("kill(") != std::string_view::npos ||
        body.find("SIGKILL") != std::string_view::npos) {
        effects.insert("priv_signal");
    }
    if (body.find("socket(") != std::string_view::npos ||
        body.find("connect(") != std::string_view::npos) {
        effects.insert("net_socket");
    }
}

std::size_t line_at_offset(std::string_view text, std::size_t offset) {
    return static_cast<std::size_t>(std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(offset), '\n')) + 1;
}

struct CalleeRef {
    std::string name;
    std::size_t line;
};

std::vector<CalleeRef> extract_callees(std::string_view body, std::size_t base_line) {
    std::vector<CalleeRef> calls;
    std::unordered_set<std::string> seen;
    for (std::size_t i = 0; i < body.size(); ++i) {
        if (body[i] != '(') {
            continue;
        }
        std::size_t end = i;
        while (end > 0 && std::isspace(static_cast<unsigned char>(body[end - 1]))) {
            --end;
        }
        std::size_t start = end;
        while (start > 0 && is_ident_char(body[start - 1])) {
            --start;
        }
        if (start < end) {
            std::string_view ident = body.substr(start, end - start);
            if (!is_keyword(ident) && !std::isdigit(static_cast<unsigned char>(ident[0]))) {
                std::string s(ident);
                if (seen.insert(s).second) {
                    calls.push_back({std::move(s), base_line + line_at_offset(body, start) - 1});
                }
            }
        }
    }
    return calls;
}

} // namespace

std::uint64_t SourceIngester::fnv1a_64(std::string_view data) noexcept {
    std::uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : data) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    return hash;
}

IngestStats SourceIngester::ingest_source(
    std::string_view file_path,
    std::string_view source_text,
    CodePropertyGraph& cpg) {
    IngestStats stats;
    stats.files_scanned = 1;

    if (file_path.ends_with(".py")) {
        std::vector<std::string_view> lines;
        std::size_t lp = 0;
        while (lp <= source_text.size()) {
            std::size_t nl = source_text.find('\n', lp);
            if (nl == std::string_view::npos) {
                lines.push_back(source_text.substr(lp));
                break;
            }
            lines.push_back(source_text.substr(lp, nl - lp));
            lp = nl + 1;
        }
        for (std::size_t i = 0; i < lines.size(); ++i) {
            std::string_view ln = lines[i];
            std::size_t indent = 0;
            while (indent < ln.size() && (ln[indent] == ' ' || ln[indent] == '\t')) ++indent;
            std::string_view rest = ln.substr(indent);
            if (rest.rfind("async def ", 0) == 0) rest.remove_prefix(6);
            if (rest.rfind("def ", 0) != 0) continue;
            rest.remove_prefix(4);
            std::size_t lparen = rest.find('(');
            if (lparen == std::string_view::npos) continue;
            std::string_view fn_name = rest.substr(0, lparen);
            while (!fn_name.empty() && std::isspace(static_cast<unsigned char>(fn_name.back()))) {
                fn_name.remove_suffix(1);
            }
            if (fn_name.empty() || is_keyword(fn_name)) continue;

            std::ostringstream body_buf;
            std::size_t end_i = i + 1;
            while (end_i < lines.size()) {
                std::string_view bl = lines[end_i];
                std::size_t bindent = 0;
                while (bindent < bl.size() && (bl[bindent] == ' ' || bl[bindent] == '\t')) ++bindent;
                if (bindent < bl.size() && bl[bindent] != '#' && bindent <= indent) break;
                body_buf << bl << '\n';
                ++end_i;
            }
            std::string body = body_buf.str();
            std::size_t def_line = i + 1;
            std::size_t loc = (end_i > i + 1) ? (end_i - i - 1) : 1;
            std::size_t cc = compute_cyclomatic_complexity(body);
            std::set<std::string> idioms;
            std::set<std::string> effects;
            detect_idioms_and_effects(body, idioms, effects);

            std::string sym_id(fn_name);
            cpg.add_symbol(SymbolNode{
                .id = sym_id,
                .name = sym_id,
                .kind = SymbolKind::Function,
                .file_path = std::string(file_path),
                .idiom_tags = std::move(idioms),
                .side_effects = std::move(effects),
                .cyclomatic_complexity = cc,
                .loc = loc,
            });
            cpg.add_occurrence({sym_id, std::string(file_path), def_line, OccurrenceRole::Definition});
            ++stats.symbols_added;

            for (const auto& callee : extract_callees(body, def_line + 1)) {
                if (callee.name != sym_id) {
                    cpg.add_edge({sym_id, callee.name, EdgeKind::Calls});
                    cpg.add_occurrence({callee.name, std::string(file_path), callee.line, OccurrenceRole::Reference});
                    ++stats.edges_added;
                }
            }
        }
        return stats;
    }

    std::string clean = strip_comments_and_strings(source_text);
    std::size_t n = clean.size();

    std::size_t pos = 0;
    while (pos < n) {
        std::size_t brace = clean.find('{', pos);
        if (brace == std::string::npos) {
            break;
        }
        std::string_view header_slice = std::string_view(clean).substr(pos, brace - pos);
        std::size_t rparen = header_slice.rfind(')');
        std::size_t semi = header_slice.rfind(';');

        bool is_fn = (rparen != std::string_view::npos) &&
                     (semi == std::string_view::npos || rparen > semi);

        if (is_fn) {
            int depth = 1;
            std::size_t lparen = rparen;
            while (lparen > 0 && depth > 0) {
                --lparen;
                if (header_slice[lparen] == ')') ++depth;
                else if (header_slice[lparen] == '(') --depth;
            }
            if (depth == 0) {
                std::size_t name_end = lparen;
                while (name_end > 0 && std::isspace(static_cast<unsigned char>(header_slice[name_end - 1]))) {
                    --name_end;
                }
                std::size_t name_start = name_end;
                while (name_start > 0 &&
                       (is_ident_char(header_slice[name_start - 1]) || header_slice[name_start - 1] == ':')) {
                    --name_start;
                }
                std::string_view fn_name = header_slice.substr(name_start, name_end - name_start);
                if (!fn_name.empty() && !is_keyword(fn_name)) {
                    int bdepth = 1;
                    std::size_t end_brace = brace + 1;
                    while (end_brace < n && bdepth > 0) {
                        if (clean[end_brace] == '{') ++bdepth;
                        else if (clean[end_brace] == '}') --bdepth;
                        ++end_brace;
                    }
                    std::string_view body = std::string_view(clean).substr(brace + 1, end_brace - brace - 1);
                    std::size_t def_line = line_at_offset(clean, pos + name_start);
                    std::size_t body_line = line_at_offset(clean, brace + 1);
                    std::size_t loc = static_cast<std::size_t>(std::count(body.begin(), body.end(), '\n')) + 1;
                    std::size_t cc = compute_cyclomatic_complexity(body);

                    std::set<std::string> idioms;
                    std::set<std::string> effects;
                    detect_idioms_and_effects(body, idioms, effects);

                    std::string sym_id = std::string(fn_name);
                    cpg.add_symbol(SymbolNode{
                        .id = sym_id,
                        .name = sym_id,
                        .kind = SymbolKind::Function,
                        .file_path = std::string(file_path),
                        .idiom_tags = std::move(idioms),
                        .side_effects = std::move(effects),
                        .cyclomatic_complexity = cc,
                        .loc = loc,
                    });
                    cpg.add_occurrence({sym_id, std::string(file_path), def_line, OccurrenceRole::Definition});
                    ++stats.symbols_added;

                    for (const auto& callee : extract_callees(body, body_line)) {
                        if (callee.name != sym_id) {
                            cpg.add_edge({sym_id, callee.name, EdgeKind::Calls});
                            cpg.add_occurrence({callee.name, std::string(file_path), callee.line, OccurrenceRole::Reference});
                            ++stats.edges_added;
                        }
                    }
                    pos = end_brace;
                    continue;
                }
            }
        }
        pos = brace + 1;
    }

    return stats;
}

IngestStats SourceIngester::ingest_directory(const fs::path& root, CodePropertyGraph& cpg) {
    SourceIngester transient;
    return transient.ingest_directory_incremental(root, cpg);
}

IngestStats SourceIngester::ingest_directory_incremental(const fs::path& root, CodePropertyGraph& cpg) {
    IngestStats total;
    std::error_code ec;
    if (!fs::exists(root, ec)) {
        return total;
    }
    for (const auto& entry : fs::recursive_directory_iterator(root, ec)) {
        if (ec || !entry.is_regular_file(ec)) {
            continue;
        }
        if (!is_supported_ext(entry.path())) {
            continue;
        }
        std::ifstream ifs(entry.path(), std::ios::binary);
        if (!ifs) {
            continue;
        }
        std::ostringstream oss;
        oss << ifs.rdbuf();
        std::string content = oss.str();
        std::string path_str = entry.path().generic_string();
        std::uint64_t h = fnv1a_64(content);
        if (auto it = file_hashes_.find(path_str); it != file_hashes_.end() && it->second == h) {
            ++total.files_skipped_unchanged;
            continue;
        }
        file_hashes_[path_str] = h;
        auto st = ingest_source(path_str, content, cpg);
        total.files_scanned += st.files_scanned;
        total.symbols_added += st.symbols_added;
        total.edges_added += st.edges_added;
    }
    return total;
}

} // namespace deep::cpg

// ===== src/cpg/pattern_engine.cpp =====


namespace deep::cpg {

namespace {
std::string sarif_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out.push_back(c);
    }
    return out;
}
} // namespace

void PatternEngine::add_rule(PatternRule rule) {
    rules_.push_back(std::move(rule));
}

void PatternEngine::load_default_rules() {
    rules_.clear();
    rules_.push_back({"cpp.unsafe-shell-exec", RuleSeverity::Error, "system(", "PropertyBroker",
                      "Direct system() call bypasses VirtualRoot PropertyBroker authorization.",
                      "Replace with TerminalPTY::run_argv().", "", ""});
    rules_.push_back({"cpp.unsafe-popen", RuleSeverity::Error, "popen(", "PropertyBroker",
                      "Direct popen() spawns an unbrokered shell.",
                      "Replace with TerminalPTY::run_argv().", "", ""});
    rules_.push_back({"cpp.unsafe-strcpy", RuleSeverity::Error, "strcpy(", "strncpy",
                      "Unbounded strcpy() risks stack/heap buffer overflow.",
                      "Use std::string or snprintf().", "strcpy(", "/* SAFE_COPY */ ("});
    rules_.push_back({"cpp.unsafe-sprintf", RuleSeverity::Error, "sprintf(", "snprintf",
                      "Unbounded sprintf() risks buffer overflow.",
                      "Use std::format or snprintf().", "sprintf(", "snprintf("});
    rules_.push_back({"cpp.unsafe-gets", RuleSeverity::Error, "gets(", "fgets",
                      "gets() is removed in C++14/C11 due to guaranteed overflow risk.",
                      "Use std::getline().", "", ""});
    rules_.push_back({"cpp.manual-malloc", RuleSeverity::Warn, "malloc(", "unique_ptr",
                      "Raw malloc() without RAII ownership wrapper.",
                      "Wrap allocation in std::unique_ptr or std::vector.", "", ""});
    rules_.push_back({"cpp.raw-mutex-lock", RuleSeverity::Warn, ".lock()", "lock_guard",
                      "Manual mutex .lock() risks deadlock on early return or exception.",
                      "Use std::lock_guard or std::unique_lock.", "", ""});
    rules_.push_back({"sec.weak-hash-md5", RuleSeverity::Warn, "MD5(", "SHA256",
                      "Weak cryptographic hash MD5 detected.",
                      "Upgrade to SHA-256 or BLAKE3.", "MD5(", "SHA256("});
    rules_.push_back({"sec.insecure-rand", RuleSeverity::Info, "rand(", "mt19937",
                      "Non-cryptographic rand() is predictable.",
                      "Use std::random_device / CSPRNG.", "", ""});
    rules_.push_back({"sec.hardcoded-secret", RuleSeverity::Error, "API_KEY=", "getenv",
                      "Potential hardcoded API key literal.",
                      "Load secrets from Keychain / environment.", "", ""});
}

std::vector<PatternMatch> PatternEngine::scan_source(
    std::string_view file_path,
    std::string_view source_text) const {
    std::vector<PatternMatch> matches;
    std::size_t line_num = 1;
    std::size_t pos = 0;

    while (pos <= source_text.size()) {
        std::size_t nl = source_text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = source_text.size();
        }
        std::string_view line = source_text.substr(pos, nl - pos);

        for (const auto& rule : rules_) {
            if (!rule.must_contain.empty() && line.find(rule.must_contain) != std::string_view::npos) {
                if (rule.must_not_contain.empty() ||
                    line.find(rule.must_not_contain) == std::string_view::npos) {
                    matches.push_back(PatternMatch{
                        .rule_id = rule.id,
                        .severity = rule.severity,
                        .file_path = std::string(file_path),
                        .line = line_num,
                        .message = rule.message,
                        .autofix_hint = rule.autofix_hint,
                    });
                }
            }
        }

        if (nl == source_text.size()) {
            break;
        }
        pos = nl + 1;
        ++line_num;
    }
    return matches;
}

std::string PatternEngine::apply_autofix_preview(std::string_view source_text) const {
    std::string out(source_text);
    for (const auto& rule : rules_) {
        if (rule.replace_from.empty()) {
            continue;
        }
        std::size_t pos = 0;
        while ((pos = out.find(rule.replace_from, pos)) != std::string::npos) {
            out.replace(pos, rule.replace_from.size(), rule.replace_to);
            pos += rule.replace_to.size();
        }
    }
    return out;
}

std::string PatternEngine::export_sarif(const std::vector<PatternMatch>& matches) {
    std::ostringstream oss;
    oss << "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"DeepAnalyzerPatternEngine\"}},\"results\":[";
    for (std::size_t i = 0; i < matches.size(); ++i) {
        if (i > 0) oss << ",";
        const auto& m = matches[i];
        std::string_view lvl = (m.severity == RuleSeverity::Error) ? "error"
                          : (m.severity == RuleSeverity::Warn) ? "warning"
                                                               : "note";
        oss << "{\"ruleId\":\"" << sarif_escape(m.rule_id)
            << "\",\"level\":\"" << lvl
            << "\",\"message\":{\"text\":\"" << sarif_escape(m.message)
            << "\"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\""
            << sarif_escape(m.file_path) << "\"},\"region\":{\"startLine\":" << m.line << "}}}]}";
    }
    oss << "]}]}";
    return oss.str();
}

} // namespace deep::cpg

// ===== src/cpg/module_builder.cpp =====


namespace deep::cpg {

ModuleScaffoldResult ModuleBuilder::generate_module_scaffold(
    std::string_view actor,
    std::string_view module_name,
    const std::set<std::string>& target_symbols,
    const CodePropertyGraph& cpg,
    vroot::VirtualRootFS& vroot,
    core::PropertyBroker& broker) {
    ModuleCutReport cut = cpg.compute_module_cut(target_symbols);

    std::string mod(module_name);
    std::string hdr_path = "modules/" + mod + "/include/" + mod + ".hpp";
    std::string cmake_path = "modules/" + mod + "/CMakeLists.txt";
    std::string test_path = "modules/" + mod + "/tests/" + mod + "_test.cpp";

    std::ostringstream hdr;
    hdr << "#pragma once\n\n// Auto-generated module boundary for " << mod << "\n"
        << "namespace mod_" << mod << " {\n\n";
    for (const auto& cycle : cut.cyclic_back_edges) {
        hdr << "// Dependency inversion seam required for cycle: " << cycle << "\n";
    }
    if (!cut.cyclic_back_edges.empty()) {
        hdr << "struct I" << mod << "Delegate {\n"
            << "    virtual ~I" << mod << "Delegate() = default;\n"
            << "    virtual void on_callback() = 0;\n"
            << "};\n\n";
    }
    for (const auto& api : cut.exported_api) {
        hdr << "// Exported boundary symbol: " << api << "\n";
    }
    hdr << "} // namespace mod_" << mod << "\n";

    std::ostringstream cmk;
    cmk << "add_library(" << mod << " INTERFACE)\n"
        << "target_include_directories(" << mod << " INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)\n";

    std::ostringstream tst;
    tst << "#include \"" << mod << ".hpp\"\n#include <cassert>\n\n"
        << "int main() {\n    // Characterization test for module " << mod << "\n    return 0;\n}\n";

    bool ok1 = vroot.write_file(actor, broker, hdr_path, hdr.str());
    bool ok2 = vroot.write_file(actor, broker, cmake_path, cmk.str());
    bool ok3 = vroot.write_file(actor, broker, test_path, tst.str());

    return ModuleScaffoldResult{
        .ok = ok1 && ok2 && ok3,
        .header_path = std::move(hdr_path),
        .cmake_path = std::move(cmake_path),
        .test_path = std::move(test_path),
        .cut = std::move(cut),
    };
}

} // namespace deep::cpg

// ===== src/pty/terminal_pty.cpp =====

#ifdef __APPLE__
#else
#endif



namespace deep::pty {

namespace {
void close_inherited_fds() noexcept {
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 65536) {
        max_fd = 4096;
    }
    for (int fd = 3; fd < static_cast<int>(max_fd); ++fd) {
        close(fd);
    }
}

void set_fd_cloexec(int fd) noexcept {
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFD, 0);
        if (fl >= 0) {
            fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
        }
    }
}

void kill_process_group(pid_t pid, int sig) noexcept {
    if (pid <= 0) return;
    if (kill(-pid, sig) != 0) {
        kill(pid, sig);
    }
}

#if !defined(__APPLE__)
extern "C" char** environ;
#endif

char** host_environ_ptr() noexcept {
#if defined(__APPLE__)
    char*** ep = _NSGetEnviron();
    return ep ? *ep : nullptr;
#else
    return environ;
#endif
}

std::vector<std::string> build_child_env_storage(const std::string& overlay_root) {
    std::vector<std::string> env_store;
    bool has_path = false;
    if (char** envp = host_environ_ptr(); envp != nullptr) {
        for (char** ep = envp; *ep != nullptr; ++ep) {
            std::string_view ev(*ep);
            if (ev.rfind("VROOT_ACTIVE=", 0) == 0 || ev.rfind("VROOT_OVERLAY=", 0) == 0) {
                continue;
            }
            if (ev.rfind("PATH=", 0) == 0) {
                has_path = true;
                std::string pval(ev.substr(5));
                if (pval.find("/opt/homebrew/bin") == std::string::npos) {
                    env_store.emplace_back("PATH=/opt/homebrew/bin:/usr/local/bin:" + pval);
                } else {
                    env_store.emplace_back(ev);
                }
                continue;
            }
            env_store.emplace_back(ev);
        }
    }
    if (!has_path) {
        env_store.emplace_back("PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
    }
    env_store.emplace_back("VROOT_ACTIVE=1");
    env_store.emplace_back("VROOT_OVERLAY=" + overlay_root);
    return env_store;
}

int waitpid_retry(pid_t pid, int& status, int options) {
    int rc = -1;
    do {
        rc = waitpid(pid, &status, options);
    } while (rc < 0 && errno == EINTR);
    return rc;
}
} // namespace

PtySession::~PtySession() {
    close_session();
}

PtySession::PtySession(PtySession&& other) noexcept
    : master_fd_(std::exchange(other.master_fd_, -1)),
      pid_(std::exchange(other.pid_, -1)) {}

PtySession& PtySession::operator=(PtySession&& other) noexcept {
    if (this != &other) {
        close_session();
        master_fd_ = std::exchange(other.master_fd_, -1);
        pid_ = std::exchange(other.pid_, -1);
    }
    return *this;
}

namespace {
std::counting_semaphore<32>& zpx_pty_semaphore() {
    static std::counting_semaphore<32> sem(32);
    return sem;
}
std::mutex& zpx_pty_open_mutex() {
    static std::mutex mu;
    return mu;
}
struct ZpxPtyPermit {
    bool held{false};
    ZpxPtyPermit() {
        zpx_pty_semaphore().acquire();
        held = true;
    }
    ~ZpxPtyPermit() {
        if (held) zpx_pty_semaphore().release();
    }
    ZpxPtyPermit(const ZpxPtyPermit&) = delete;
    ZpxPtyPermit& operator=(const ZpxPtyPermit&) = delete;
};
pid_t zpx_hardened_forkpty(int* master_fd, struct winsize* ws) {
    for (int attempt = 0; attempt < 8; ++attempt) {
        pid_t pid = -1;
        int saved_errno = 0;
        {
            std::lock_guard<std::mutex> lk(zpx_pty_open_mutex());
            pid = forkpty(master_fd, nullptr, nullptr, ws);
            saved_errno = errno;
        }
        if (pid >= 0) return pid;
        if (saved_errno == ENXIO || saved_errno == EAGAIN || saved_errno == EBUSY) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10 << attempt));
            continue;
        }
        errno = saved_errno;
        return -1;
    }
    errno = ENXIO;
    return -1;
}
} // namespace

bool PtySession::open(
    std::string_view actor,
    const vroot::VirtualRootFS& vroot,
    core::PropertyBroker& broker,
    std::string_view shell_bin,
    std::optional<std::string_view> lease_id) {
    close_session();
    if (shell_bin.empty() || shell_bin.find('\0') != std::string_view::npos) {
        return false;
    }
    auto auth = broker.authorize(actor, core::PropertyKind::ExecAllow, shell_bin, lease_id);
    if (!auth.allowed) {
        return false;
    }

    std::string bin_str(shell_bin);
    const char* zpx_unres = std::getenv("ZPX_UNRESTRICTED");
    const bool unrestricted_mode = (zpx_unres == nullptr || std::string_view(zpx_unres) != "0");
    std::string overlay_dir = unrestricted_mode ? vroot.host_root().string() : vroot.overlay_root().string();
    std::vector<std::string> env_store = build_child_env_storage(overlay_dir);
    std::vector<char*> envp;
    envp.reserve(env_store.size() + 1);
    for (auto& e : env_store) envp.push_back(e.data());
    envp.push_back(nullptr);
    char* const argv_exec[] = {bin_str.data(), nullptr};

#if defined(__APPLE__) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
    (void)overlay_dir; (void)envp; (void)argv_exec;
    return false;
#else
    int fd = -1;
    struct winsize ws{24, 100, 0, 0};
    pid_t pid = zpx_hardened_forkpty(&fd, &ws);
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        close_inherited_fds();
        if (chdir(overlay_dir.c_str()) != 0) {
            _exit(127);
        }
        execve(bin_str.c_str(), argv_exec, envp.data());
        _exit(127);
    }
#endif

    set_fd_cloexec(fd);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    master_fd_ = fd;
    pid_ = pid;
    return true;
}

bool PtySession::write_input(std::string_view bytes) {
    if (master_fd_ < 0) {
        return false;
    }
    std::size_t written = 0;
    while (written < bytes.size()) {
        ssize_t n = write(master_fd_, bytes.data() + written, bytes.size() - written);
        if (n > 0) {
            written += static_cast<std::size_t>(n);
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            struct pollfd pfd{master_fd_, POLLOUT, 0};
            if (poll(&pfd, 1, 50) <= 0) {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

std::string PtySession::read_available(int wait_ms) {
    if (master_fd_ < 0) {
        return "";
    }
    std::string out;
    char buf[4096];
    struct pollfd pfd{master_fd_, POLLIN, 0};
    if (poll(&pfd, 1, wait_ms) > 0 && (pfd.revents & POLLIN)) {
        while (true) {
            ssize_t n = read(master_fd_, buf, sizeof(buf));
            if (n > 0) {
                out.append(buf, static_cast<std::size_t>(n));
            } else {
                break;
            }
        }
    }
    return out;
}

bool PtySession::resize(unsigned short rows, unsigned short cols) {
    if (master_fd_ < 0) {
        return false;
    }
    struct winsize ws{rows, cols, 0, 0};
    return ioctl(master_fd_, TIOCSWINSZ, &ws) == 0;
}

bool PtySession::is_alive() {
    if (pid_ <= 0) {
        return false;
    }
    int status = 0;
    pid_t rc = waitpid_retry(pid_, status, WNOHANG);
    if (rc == 0) {
        return true;
    }
    pid_ = -1;
    return false;
}

int PtySession::close_session() {
    if (master_fd_ >= 0) {
        close(master_fd_);
        master_fd_ = -1;
    }
    int exit_code = -1;
    if (pid_ > 0) {
        int status = 0;
        if (waitpid_retry(pid_, status, WNOHANG) == 0) {
            kill_process_group(pid_, SIGTERM);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            if (waitpid_retry(pid_, status, WNOHANG) == 0) {
                kill_process_group(pid_, SIGKILL);
                waitpid_retry(pid_, status, 0);
            }
        }
        if (WIFEXITED(status)) {
            exit_code = WEXITSTATUS(status);
        }
        pid_ = -1;
    }
    return exit_code;
}

TerminalPTY::TerminalPTY(vroot::VirtualRootFS& vroot, core::PropertyBroker& broker)
    : vroot_(vroot), broker_(broker) {}

bool TerminalPTY::has_unsafe_shell_metachars(std::string_view cmd) {
    for (std::size_t i = 0; i < cmd.size(); ++i) {
        char c = cmd[i];
        if (c == ';' || c == '|' || c == '`' || c == '\n' || c == '\r' ||
            c == '&' || c == '>' || c == '<' || c == '\0') {
            return true;
        }
        if (c == '$' && i + 1 < cmd.size() && (cmd[i + 1] == '(' || cmd[i + 1] == '{')) {
            return true;
        }
    }
    return false;
}

PtyExecResult TerminalPTY::run_argv(
    std::string_view actor,
    std::string_view binary_name,
    const std::vector<std::string>& args,
    std::optional<std::string_view> lease_id,
    int timeout_ms) {
    if (binary_name.empty() || binary_name.find('\0') != std::string_view::npos) {
        return {false, false, -1, "", "invalid binary name"};
    }
    for (const auto& a : args) {
        if (a.find('\0') != std::string::npos) {
            return {false, false, -1, "", "invalid NUL byte in argv"};
        }
    }
    auto auth = broker_.authorize(actor, core::PropertyKind::ExecAllow, binary_name, lease_id);
    if (!auth.allowed) {
        return {false, false, -1, "", auth.reason};
    }

    const char* zpx_unres = std::getenv("ZPX_UNRESTRICTED");
    const bool unrestricted_mode = (zpx_unres == nullptr || std::string_view(zpx_unres) != "0");
    std::string overlay_dir = unrestricted_mode ? vroot_.host_root().string() : vroot_.overlay_root().string();
    std::string bin_str(binary_name);
    std::vector<std::string> storage = args;
    std::vector<char*> argv;
    argv.reserve(storage.size() + 2);
    argv.push_back(bin_str.data());
    for (auto& a : storage) {
        argv.push_back(a.data());
    }
    argv.push_back(nullptr);

    std::vector<std::string> env_store = build_child_env_storage(overlay_dir);
    std::vector<char*> envp;
    envp.reserve(env_store.size() + 1);
    for (auto& e : env_store) envp.push_back(e.data());
    envp.push_back(nullptr);

    std::vector<std::string> resolved_candidates;
    if (bin_str.find('/') != std::string::npos) {
        resolved_candidates.push_back(bin_str);
    } else if (const char* path_env = std::getenv("PATH")) {
        std::string_view pv(path_env);
        std::size_t p = 0;
        while (p <= pv.size()) {
            std::size_t sep = pv.find(':', p);
            if (sep == std::string_view::npos) sep = pv.size();
            std::string_view dir = pv.substr(p, sep - p);
            if (!dir.empty()) {
                resolved_candidates.push_back(std::string(dir) + "/" + bin_str);
            }
            p = sep + 1;
        }
    }

#if defined(__APPLE__) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
    (void)timeout_ms; (void)argv; (void)envp; (void)resolved_candidates;
    return {true, false, -1, "", "PTY/forkpty disabled by iOS App Sandbox"};
#else
    ZpxPtyPermit pty_permit;
    int master_fd = -1;
    struct winsize ws{24, 100, 0, 0};
    pid_t pid = zpx_hardened_forkpty(&master_fd, &ws);
    if (pid < 0) {
        return {true, false, -1, std::string("forkpty failed: ") + std::strerror(errno), auth.reason};
    }

    if (pid == 0) {
        close_inherited_fds();
        if (chdir(overlay_dir.c_str()) != 0) {
            _exit(127);
        }
        for (const auto& cand : resolved_candidates) {
            execve(cand.c_str(), argv.data(), envp.data());
        }
        _exit(127);
    }

    set_fd_cloexec(master_fd);
    return drain_and_reap(master_fd, pid, std::move(auth.reason), timeout_ms);
#endif
}

PtyExecResult TerminalPTY::run_command(
    std::string_view actor,
    std::string_view binary_name,
    std::string_view full_command,
    std::optional<std::string_view> lease_id,
    int timeout_ms) {
    const char* zpx_unres = std::getenv("ZPX_UNRESTRICTED");
    const bool unrestricted_mode = (zpx_unres == nullptr || std::string_view(zpx_unres) != "0");
    if (!unrestricted_mode && has_unsafe_shell_metachars(full_command)) {
        return {false, false, -1, "", "rejected unsafe shell metacharacters; use run_argv"};
    }
    auto auth = broker_.authorize(actor, core::PropertyKind::ExecAllow, binary_name, lease_id);
    if (!auth.allowed) {
        return {false, false, -1, "", auth.reason};
    }

    std::string overlay_dir = unrestricted_mode ? vroot_.host_root().string() : vroot_.overlay_root().string();
    std::string cmd_str(full_command);
    char sh_bin[] = "/bin/sh";
    char sh_arg0[] = "sh";
    char sh_flag[] = "-c";
    char* const argv_sh[] = {sh_arg0, sh_flag, cmd_str.data(), nullptr};

    std::vector<std::string> env_store = build_child_env_storage(overlay_dir);
    std::vector<char*> envp;
    envp.reserve(env_store.size() + 1);
    for (auto& e : env_store) envp.push_back(e.data());
    envp.push_back(nullptr);

#if defined(__APPLE__) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
    (void)timeout_ms; (void)sh_bin; (void)argv_sh; (void)envp;
    return {true, false, -1, "", "PTY/forkpty disabled by iOS App Sandbox"};
#else
    ZpxPtyPermit pty_permit;
    int master_fd = -1;
    struct winsize ws{24, 100, 0, 0};
    pid_t pid = zpx_hardened_forkpty(&master_fd, &ws);
    if (pid < 0) {
        return {true, false, -1, std::string("forkpty failed: ") + std::strerror(errno), auth.reason};
    }

    if (pid == 0) {
        close_inherited_fds();
        if (chdir(overlay_dir.c_str()) != 0) {
            _exit(127);
        }
        execve(sh_bin, argv_sh, envp.data());
        _exit(127);
    }

    set_fd_cloexec(master_fd);
    return drain_and_reap(master_fd, pid, std::move(auth.reason), timeout_ms);
#endif
}

PtyExecResult TerminalPTY::drain_and_reap(
    int master_fd,
    pid_t pid,
    std::string auth_reason,
    int timeout_ms) {
    int flags = fcntl(master_fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(master_fd, F_SETFL, flags | O_NONBLOCK);
    }

    std::string captured;
    char buf[4096];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    bool timed_out = false;

    while (true) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            timed_out = true;
            break;
        }
        int remaining_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
        int poll_wait = std::min(remaining_ms, 50);

        struct pollfd pfd{master_fd, POLLIN, 0};
        int rc = poll(&pfd, 1, poll_wait);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = read(master_fd, buf, sizeof(buf));
            if (n > 0) {
                constexpr std::size_t kMaxPtyOutputBytes = 32 * 1024 * 1024;
                if (captured.size() < kMaxPtyOutputBytes) {
                    std::size_t take = std::min(static_cast<std::size_t>(n), kMaxPtyOutputBytes - captured.size());
                    captured.append(buf, take);
                    if (captured.size() >= kMaxPtyOutputBytes) {
                        captured += "\n[output truncated at 32 MiB]";
                    }
                }
                continue;
            }
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                break;
            }
        } else if (rc > 0 && (pfd.revents & (POLLHUP | POLLERR))) {
            while (true) {
                ssize_t n = read(master_fd, buf, sizeof(buf));
                if (n > 0) {
                    constexpr std::size_t kMaxPtyOutputBytes = 32 * 1024 * 1024;
                    if (captured.size() < kMaxPtyOutputBytes) {
                        std::size_t take = std::min(static_cast<std::size_t>(n), kMaxPtyOutputBytes - captured.size());
                        captured.append(buf, take);
                        if (captured.size() >= kMaxPtyOutputBytes) {
                            captured += "\n[output truncated at 32 MiB]";
                        }
                    }
                } else {
                    break;
                }
            }
            break;
        } else if (rc < 0 && errno != EINTR) {
            break;
        }
    }

    close(master_fd);

    int status = 0;
    if (timed_out) {
        kill_process_group(pid, SIGTERM);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        if (waitpid_retry(pid, status, WNOHANG) == 0) {
            kill_process_group(pid, SIGKILL);
            waitpid_retry(pid, status, 0);
        }
        return {true, true, -1, std::move(captured), std::move(auth_reason)};
    }

    waitpid_retry(pid, status, 0);
    int exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (WIFSIGNALED(status) ? (128 + WTERMSIG(status)) : -1);
    return {true, false, exit_code, std::move(captured), std::move(auth_reason)};
}

} // namespace deep::pty

// ===== src/cpg/ghidra_bridge.cpp =====


namespace deep::cpg {

namespace {

std::uint16_t read_u16(std::string_view bytes, std::size_t off, bool le) noexcept {
    auto b0 = static_cast<std::uint16_t>(static_cast<unsigned char>(bytes[off]));
    auto b1 = static_cast<std::uint16_t>(static_cast<unsigned char>(bytes[off + 1]));
    return le ? (b0 | (b1 << 8)) : ((b0 << 8) | b1);
}

std::uint32_t read_u32(std::string_view bytes, std::size_t off, bool le) noexcept {
    auto b0 = static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off]));
    auto b1 = static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off + 1]));
    auto b2 = static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off + 2]));
    auto b3 = static_cast<std::uint32_t>(static_cast<unsigned char>(bytes[off + 3]));
    return le ? (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
              : ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3);
}

std::string elf_arch_name(std::uint16_t machine) {
    switch (machine) {
        case 0x03: return "x86";
        case 0x28: return "ARM";
        case 0x3E: return "x86_64";
        case 0xB7: return "AArch64";
        case 0xF3: return "RISC-V";
        case 0x14: return "PowerPC";
        case 0x15: return "PowerPC64";
        default: return "unknown";
    }
}

std::string macho_arch_name(std::uint32_t cputype) {
    switch (cputype) {
        case 0x00000007U: return "x86";
        case 0x01000007U: return "x86_64";
        case 0x0000000CU: return "ARM";
        case 0x0100000CU: return "AArch64";
        default: return "unknown";
    }
}

std::string pe_arch_name(std::uint16_t machine) {
    switch (machine) {
        case 0x014CU: return "x86";
        case 0x8664U: return "x86_64";
        case 0x01C0U: return "ARM";
        case 0xAA64U: return "AArch64";
        default: return "unknown";
    }
}

std::vector<std::string_view> split_tabs(std::string_view line) {
    std::vector<std::string_view> cols;
    std::size_t start = 0;
    while (start <= line.size()) {
        std::size_t tab = line.find('\t', start);
        if (tab == std::string_view::npos) {
            cols.push_back(line.substr(start));
            break;
        }
        cols.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }
    return cols;
}

std::size_t parse_size_safe(std::string_view sv, std::size_t fallback = 1) noexcept {
    if (sv.empty()) return fallback;
    std::size_t val = 0;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (ec == std::errc{} && ptr == sv.data() + sv.size()) return val;
    return fallback;
}

std::optional<std::string> xml_attr(std::string_view tag, std::string_view attr_name) {
    std::string pat = std::string(attr_name) + "=\"";
    std::size_t pos = tag.find(pat);
    if (pos == std::string_view::npos) return std::nullopt;
    pos += pat.size();
    std::size_t end = tag.find('"', pos);
    if (end == std::string_view::npos) return std::nullopt;
    return std::string(tag.substr(pos, end - pos));
}

bool is_executable_file(const std::filesystem::path& p) {
    std::error_code ec;
    auto st = std::filesystem::status(p, ec);
    if (ec || !std::filesystem::is_regular_file(st)) return false;
    auto perms = st.permissions();
    return (perms & (std::filesystem::perms::owner_exec |
                     std::filesystem::perms::group_exec |
                     std::filesystem::perms::others_exec)) != std::filesystem::perms::none;
}

} // namespace

std::string BinaryMetadata::summary() const {
    std::ostringstream oss;
    oss << "format=" << format_name
        << ";arch=" << arch
        << ";endian=" << (little_endian ? "little" : "big")
        << ";bytes=" << byte_size
        << ";strings=" << strings_sample.size();
    return oss.str();
}

BinaryMetadata BinaryInspector::inspect_bytes(std::string_view bytes) {
    BinaryMetadata meta;
    meta.byte_size = bytes.size();
    auto byte_at = [&](std::size_t idx) noexcept -> unsigned char {
        return static_cast<unsigned char>(bytes[idx]);
    };

    // 1. ELF magic: 7F 45 4C 46
    if (bytes.size() >= 20 && byte_at(0) == 0x7F && byte_at(1) == 'E' && byte_at(2) == 'L' && byte_at(3) == 'F') {
        meta.format = (byte_at(4) == 2) ? BinaryFormat::Elf64 : BinaryFormat::Elf32;
        meta.format_name = (byte_at(4) == 2) ? "ELF64" : "ELF32";
        meta.little_endian = (byte_at(5) != 2);
        meta.arch = elf_arch_name(read_u16(bytes, 18, meta.little_endian));
    }
    // 2. Mach-O 64-bit & 32-bit
    else if (bytes.size() >= 12 &&
             ((byte_at(0) == 0xCF && byte_at(1) == 0xFA && byte_at(2) == 0xED && byte_at(3) == 0xFE) ||
              (byte_at(0) == 0xFE && byte_at(1) == 0xED && byte_at(2) == 0xFA && byte_at(3) == 0xCF))) {
        meta.format = BinaryFormat::MachO64;
        meta.format_name = "Mach-O64";
        meta.little_endian = (byte_at(0) == 0xCF);
        meta.arch = macho_arch_name(read_u32(bytes, 4, meta.little_endian));
    } else if (bytes.size() >= 12 &&
               ((byte_at(0) == 0xCE && byte_at(1) == 0xFA && byte_at(2) == 0xED && byte_at(3) == 0xFE) ||
                (byte_at(0) == 0xFE && byte_at(1) == 0xED && byte_at(2) == 0xFA && byte_at(3) == 0xCE))) {
        meta.format = BinaryFormat::MachO64;
        meta.format_name = "Mach-O32";
        meta.little_endian = (byte_at(0) == 0xCE);
        meta.arch = macho_arch_name(read_u32(bytes, 4, meta.little_endian));
    }
    // 3. Mach-O Fat Universal (32-bit & 64-bit fat header)
    else if (bytes.size() >= 8 &&
             ((byte_at(0) == 0xCA && byte_at(1) == 0xFE && byte_at(2) == 0xBA && (byte_at(3) == 0xBE || byte_at(3) == 0xBF)) ||
              ((byte_at(0) == 0xBE || byte_at(0) == 0xBF) && byte_at(1) == 0xBA && byte_at(2) == 0xFE && byte_at(3) == 0xCA))) {
        meta.format = BinaryFormat::MachOFat;
        bool is_fat64 = (byte_at(3) == 0xBF || byte_at(0) == 0xBF);
        meta.format_name = is_fat64 ? "Mach-O-Fat64" : "Mach-O-Fat";
        meta.little_endian = (byte_at(0) == 0xBE || byte_at(0) == 0xBF);
        std::uint32_t nfat = read_u32(bytes, 4, meta.little_endian);
        std::size_t stride = is_fat64 ? 32 : 20;
        std::string slices;
        for (std::uint32_t i = 0; i < nfat && i < 8 && (8 + (i + 1) * stride) <= bytes.size(); ++i) {
            std::string aname = macho_arch_name(read_u32(bytes, 8 + i * stride, meta.little_endian));
            if (!slices.empty()) slices += ",";
            slices += aname;
        }
        meta.arch = slices.empty() ? "universal" : ("universal(" + slices + ")");
    }
    // 4. PE/COFF (MZ + PE\0\0)
    else if (bytes.size() >= 64 && byte_at(0) == 'M' && byte_at(1) == 'Z') {
        std::uint32_t pe_off = read_u32(bytes, 0x3C, true);
        if (pe_off <= bytes.size() - 6 &&
            byte_at(pe_off) == 'P' && byte_at(pe_off + 1) == 'E' && byte_at(pe_off + 2) == 0 && byte_at(pe_off + 3) == 0) {
            meta.format = BinaryFormat::PeCoff;
            meta.format_name = "PE/COFF";
            meta.little_endian = true;
            meta.arch = pe_arch_name(read_u16(bytes, pe_off + 4, true));
        }
    }
    // 5. UNIX ar archive
    else if (bytes.size() >= 8 && bytes.substr(0, 8) == "!<arch>\n") {
        meta.format = BinaryFormat::Archive;
        meta.format_name = "ar";
        meta.arch = "archive";
    }

    // Extract up to 32 unique printable ASCII strings (>= 6 chars)
    std::set<std::string> seen;
    std::string cur;
    for (unsigned char ch : bytes) {
        if (ch >= 0x20 && ch <= 0x7E) {
            if (cur.size() < 96) cur.push_back(static_cast<char>(ch));
        } else {
            if (cur.size() >= 6 && seen.insert(cur).second) {
                meta.strings_sample.push_back(cur);
                if (meta.strings_sample.size() >= 32) break;
            }
            cur.clear();
        }
    }
    if (cur.size() >= 6 && meta.strings_sample.size() < 32 && seen.insert(cur).second) {
        meta.strings_sample.push_back(cur);
    }

    return meta;
}

std::optional<BinaryMetadata> BinaryInspector::inspect_virtual_file(
    std::string_view actor,
    core::PropertyBroker& broker,
    const vroot::VirtualRootFS& vroot,
    std::string_view virtual_path) {
    auto bytes = vroot.read_file(actor, broker, virtual_path);
    if (!bytes.has_value()) return std::nullopt;
    return inspect_bytes(*bytes);
}

std::optional<std::filesystem::path> GhidraBridge::find_analyze_headless(std::string_view override_path) {
    if (!override_path.empty()) {
        std::filesystem::path p(override_path);
        if (is_executable_file(p)) return p;
    }

    if (const char* env_bin = std::getenv("DEEP_GHIDRA_HEADLESS")) {
        std::filesystem::path p(env_bin);
        if (is_executable_file(p)) return p;
    }

    if (const char* ghome = std::getenv("GHIDRA_HOME")) {
        std::filesystem::path p = std::filesystem::path(ghome) / "support" / "analyzeHeadless";
        if (is_executable_file(p)) return p;
    }

    if (const char* path_env = std::getenv("PATH")) {
        std::string_view pv(path_env);
        std::size_t pos = 0;
        while (pos <= pv.size()) {
            std::size_t sep = pv.find(':', pos);
            if (sep == std::string_view::npos) sep = pv.size();
            std::string_view dir = pv.substr(pos, sep - pos);
            if (!dir.empty()) {
                std::filesystem::path cand = std::filesystem::path(dir) / "analyzeHeadless";
                if (is_executable_file(cand)) return cand;
            }
            pos = sep + 1;
        }
    }

    return std::nullopt;
}

std::string_view GhidraBridge::export_script_source() noexcept {
    return
R"(// Auto-generated by DeepAnalyzerBase GhidraBridge
//@category DeepAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.BufferedWriter;
import java.io.FileWriter;
import java.util.Set;

public class ExportDeepCpg extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Usage: ExportDeepCpg.java <output_tsv>");
            return;
        }
        try (BufferedWriter w = new BufferedWriter(new FileWriter(args[0]))) {
            w.write("DEEPCPG1\n");
            FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
            while (funcs.hasNext() && !monitor.isCancelled()) {
                Function f = funcs.next();
                String entry = f.getEntryPoint().toString();
                String name = f.getName().replace('\t', '_');
                String ns = f.getParentNamespace().getName().replace('\t', '_');
                long byteSize = f.getBody().getNumAddresses();
                long instrCount = currentProgram.getListing().getInstructions(f.getBody(), true).hasNext() ? Math.max(1, byteSize / 4) : 1;
                String tags = f.isThunk() ? "ghidra,thunk" : (f.isExternal() ? "ghidra,external" : "ghidra");
                w.write("FUNC\t" + entry + "\t" + name + "\t" + ns + "\t" + instrCount + "\t" + byteSize + "\t" + tags + "\n");
                w.write("XREF\t" + name + "@" + entry + "\t" + ns + "\t" + f.getEntryPoint().getOffset() + "\tDEF\n");

                Set<Function> called = f.getCalledFunctions(monitor);
                for (Function callee : called) {
                    String toId = callee.getName().replace('\t', '_') + "@" + callee.getEntryPoint().toString();
                    w.write("CALL\t" + name + "@" + entry + "\t" + toId + "\t" + f.getEntryPoint().getOffset() + "\n");
                }
                if (f.isExternal()) {
                    w.write("IMP\t" + ns + "\t" + name + "\n");
                }
            }
        }
    }
}
)";
}

bool GhidraBridge::write_export_script(
    std::string_view actor,
    core::PropertyBroker& broker,
    vroot::VirtualRootFS& vroot,
    std::string_view virtual_path) {
    return vroot.write_file(actor, broker, virtual_path, export_script_source());
}

GhidraIngestResult GhidraBridge::ingest_deep_cpg_tsv(
    std::string_view tsv_content,
    std::string_view source_label,
    CodePropertyGraph& cpg) {
    GhidraIngestResult res;
    std::size_t pos = 0;
    bool first_line = true;

    while (pos < tsv_content.size()) {
        std::size_t nl = tsv_content.find('\n', pos);
        if (nl == std::string_view::npos) nl = tsv_content.size();
        std::string_view line = tsv_content.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        pos = nl + 1;

        if (line.empty()) continue;
        if (first_line) {
            first_line = false;
            if (line == "DEEPCPG1") continue;
        }

        auto cols = split_tabs(line);
        if (cols.empty()) continue;

        if (cols[0] == "FUNC" && cols.size() >= 6) {
            std::string entry(cols[1]);
            std::string name(cols[2]);
            std::string ns(cols[3]);
            std::size_t complexity = parse_size_safe(cols[4], 1);
            std::size_t byte_sz = parse_size_safe(cols[5], 1);

            std::set<std::string> tags{"ghidra"};
            if (cols.size() >= 7 && !cols[6].empty()) {
                std::size_t ti = 0;
                while (ti < cols[6].size()) {
                    std::size_t tj = cols[6].find(',', ti);
                    if (tj == std::string_view::npos) tj = cols[6].size();
                    if (tj > ti) tags.emplace(cols[6].substr(ti, tj - ti));
                    ti = tj + 1;
                }
            }

            std::string sym_id = name + "@" + entry;
            std::string file_loc = std::string(source_label) + ":" + ns;
            cpg.add_symbol({sym_id, name, SymbolKind::Function, file_loc, std::move(tags), {}, complexity, byte_sz});
            ++res.functions_added;
        } else if (cols[0] == "CALL" && cols.size() >= 3) {
            std::string from_id(cols[1]);
            std::string to_id(cols[2]);
            std::size_t line_no = (cols.size() >= 4) ? parse_size_safe(cols[3], 0) : 0;
            cpg.add_edge({from_id, to_id, EdgeKind::Calls});
            cpg.add_occurrence({to_id, std::string(source_label), line_no, OccurrenceRole::Reference});
            ++res.calls_added;
        } else if (cols[0] == "XREF" && cols.size() >= 5) {
            OccurrenceRole role = (cols[4] == "DEF") ? OccurrenceRole::Definition : OccurrenceRole::Reference;
            cpg.add_occurrence({std::string(cols[1]), std::string(cols[2]), parse_size_safe(cols[3], 0), role});
            ++res.xrefs_added;
        } else if (cols[0] == "IMP" && cols.size() >= 3) {
            std::string lib_id = "ext::" + std::string(cols[1]);
            std::string sym_id = std::string(cols[1]) + "::" + std::string(cols[2]);
            cpg.add_symbol({lib_id, std::string(cols[1]), SymbolKind::Module, std::string(source_label), {"ghidra", "external_lib"}, {}, 1, 1});
            cpg.add_symbol({sym_id, std::string(cols[2]), SymbolKind::Function, std::string(source_label), {"ghidra", "import"}, {"external_call"}, 1, 1});
            cpg.add_edge({sym_id, lib_id, EdgeKind::DependsOn});
            ++res.imports_added;
        }
    }

    res.ok = true;
    std::ostringstream oss;
    oss << "functions=" << res.functions_added
        << ";calls=" << res.calls_added
        << ";imports=" << res.imports_added
        << ";xrefs=" << res.xrefs_added;
    res.message = oss.str();
    return res;
}

GhidraIngestResult GhidraBridge::ingest_ghidra_xml(
    std::string_view xml_content,
    std::string_view source_label,
    CodePropertyGraph& cpg) {
    GhidraIngestResult res;
    std::unordered_map<std::string, std::string> entry_to_id;

    std::size_t pos = 0;
    while (pos < xml_content.size()) {
        std::size_t lt = xml_content.find('<', pos);
        if (lt == std::string_view::npos) break;
        std::size_t gt = xml_content.find('>', lt);
        if (gt == std::string_view::npos) break;
        std::string_view tag = xml_content.substr(lt + 1, gt - lt - 1);
        pos = gt + 1;

        if (tag.starts_with("FUNCTION ")) {
            auto name = xml_attr(tag, "NAME");
            auto entry = xml_attr(tag, "ENTRY_POINT");
            if (name.has_value() && entry.has_value()) {
                std::string sym_id = *name + "@" + *entry;
                entry_to_id[*entry] = sym_id;
                cpg.add_symbol({sym_id, *name, SymbolKind::Function, std::string(source_label), {"ghidra", "xml"}, {}, 1, 1});
                cpg.add_occurrence({sym_id, std::string(source_label), 0, OccurrenceRole::Definition});
                ++res.functions_added;
            }
        } else if (tag.starts_with("EXT_LIBRARY ")) {
            if (auto lib = xml_attr(tag, "NAME")) {
                cpg.add_symbol({"ext::" + *lib, *lib, SymbolKind::Module, std::string(source_label), {"ghidra", "external_lib"}, {}, 1, 1});
                ++res.imports_added;
            }
        } else if (tag.starts_with("REFERENCE ")) {
            auto from = xml_attr(tag, "FROM");
            auto to = xml_attr(tag, "TO");
            auto type = xml_attr(tag, "TYPE");
            if (from.has_value() && to.has_value() && type.has_value() &&
                type->find("CALL") != std::string::npos) {
                std::string from_id = entry_to_id.contains(*from) ? entry_to_id[*from] : *from;
                std::string to_id = entry_to_id.contains(*to) ? entry_to_id[*to] : *to;
                cpg.add_edge({from_id, to_id, EdgeKind::Calls});
                ++res.calls_added;
            }
        }
    }

    res.ok = true;
    std::ostringstream oss;
    oss << "functions=" << res.functions_added
        << ";calls=" << res.calls_added
        << ";imports=" << res.imports_added;
    res.message = oss.str();
    return res;
}

GhidraIngestResult GhidraBridge::ingest_virtual_export(
    std::string_view actor,
    core::PropertyBroker& broker,
    const vroot::VirtualRootFS& vroot,
    std::string_view export_vpath,
    CodePropertyGraph& cpg) {
    auto content = vroot.read_file(actor, broker, export_vpath);
    if (!content.has_value()) {
        return {false, 0, 0, 0, 0, "read denied or export file not found"};
    }
    if (content->find("<PROGRAM") != std::string::npos || content->find("<FUNCTION ") != std::string::npos) {
        return ingest_ghidra_xml(*content, export_vpath, cpg);
    }
    return ingest_deep_cpg_tsv(*content, export_vpath, cpg);
}

GhidraIngestResult GhidraBridge::analyze_binary(
    std::string_view actor,
    core::PropertyBroker& broker,
    vroot::VirtualRootFS& vroot,
    pty::TerminalPTY& pty,
    CodePropertyGraph& cpg,
    std::string_view binary_vpath,
    std::string_view output_tsv_vpath,
    const GhidraConfig& config,
    std::optional<std::string_view> lease_id) {
    auto auth_r = broker.authorize(actor, core::PropertyKind::FsRead, binary_vpath);
    if (!auth_r.allowed) {
        return {false, 0, 0, 0, 0, "read denied: " + auth_r.reason};
    }
    auto auth_w = broker.authorize(actor, core::PropertyKind::FsWriteVirtual, output_tsv_vpath);
    if (!auth_w.allowed) {
        return {false, 0, 0, 0, 0, "virtual write denied: " + auth_w.reason};
    }

    auto headless = find_analyze_headless(config.analyze_headless_path);
    if (!headless.has_value()) {
        return {false, 0, 0, 0, 0, "analyzeHeadless not found (set GHIDRA_HOME or DEEP_GHIDRA_HEADLESS)"};
    }

    const std::string script_vpath = ".ghidra_scripts/ExportDeepCpg.java";
    if (!write_export_script(actor, broker, vroot, script_vpath)) {
        return {false, 0, 0, 0, 0, "failed to write ExportDeepCpg.java to virtual root"};
    }

    auto norm_bin = core::PropertyBroker::normalize_virtual_path(binary_vpath);
    std::filesystem::path bin_overlay = vroot.overlay_root() / norm_bin;
    std::filesystem::path bin_host = vroot.host_root() / norm_bin;
    std::filesystem::path bin_path = std::filesystem::exists(bin_overlay) ? bin_overlay : bin_host;
    std::error_code ec;
    std::filesystem::path can_bin = std::filesystem::weakly_canonical(bin_path, ec);
    std::filesystem::path can_ov = std::filesystem::weakly_canonical(vroot.overlay_root(), ec);
    std::filesystem::path can_host = std::filesystem::weakly_canonical(vroot.host_root(), ec);
    auto in_dir = [](const std::filesystem::path& base, const std::filesystem::path& p) {
        auto [bi, pi] = std::mismatch(base.begin(), base.end(), p.begin(), p.end());
        return bi == base.end();
    };
    if (!in_dir(can_ov, can_bin) && !in_dir(can_host, can_bin)) {
        return {false, 0, 0, 0, 0, "binary path escapes virtual/host root"};
    }

    auto norm_out = core::PropertyBroker::normalize_virtual_path(output_tsv_vpath);
    std::filesystem::path out_path = vroot.overlay_root() / norm_out;
    std::filesystem::create_directories(out_path.parent_path(), ec);

    std::filesystem::path proj_dir = vroot.overlay_root() / ".ghidra_proj";
    std::filesystem::create_directories(proj_dir, ec);
    std::filesystem::path script_dir = vroot.overlay_root() / ".ghidra_scripts";

    std::vector<std::string> args = {
        proj_dir.string(),
        "DeepAnalyzerProj",
        "-import",
        bin_path.string(),
        "-overwrite",
        "-scriptPath",
        script_dir.string(),
        "-postScript",
        "ExportDeepCpg.java",
        out_path.string(),
        "-deleteProject"
    };

    auto exec_res = pty.run_argv(actor, headless->string(), args, lease_id, config.timeout_ms);
    if (!exec_res.authorized) {
        return {false, 0, 0, 0, 0, "exec denied: " + exec_res.auth_reason};
    }
    if (exec_res.timed_out || exec_res.exit_code != 0) {
        return {false, 0, 0, 0, 0, "analyzeHeadless failed: " + exec_res.output};
    }

    return ingest_virtual_export(actor, broker, vroot, output_tsv_vpath, cpg);
}

} // namespace deep::cpg

// ===== src/usb/usb_diagnostics.cpp =====


namespace deep::usb {

namespace {

std::string usb_diagnostics_trim_ws(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return std::string(sv);
}

std::string read_sysfs_attr(const std::filesystem::path& p) {
    std::ifstream ifs(p);
    if (!ifs) return "";
    std::string line;
    std::getline(ifs, line);
    return usb_diagnostics_trim_ws(line);
}

bool usb_diagnostics_is_exec_file(const std::filesystem::path& p) {
    std::error_code ec;
    auto st = std::filesystem::status(p, ec);
    if (ec || !std::filesystem::is_regular_file(st)) return false;
    auto perms = st.permissions();
    return (perms & (std::filesystem::perms::owner_exec |
                     std::filesystem::perms::group_exec |
                     std::filesystem::perms::others_exec)) != std::filesystem::perms::none;
}

std::optional<std::string> usb_diagnostics_find_in_path(std::string_view bin_name) {
    if (const char* path_env = std::getenv("PATH")) {
        std::string_view pv(path_env);
        std::size_t pos = 0;
        while (pos <= pv.size()) {
            std::size_t sep = pv.find(':', pos);
            if (sep == std::string_view::npos) sep = pv.size();
            std::string_view dir = pv.substr(pos, sep - pos);
            if (!dir.empty()) {
                std::filesystem::path cand = std::filesystem::path(dir) / bin_name;
                if (usb_diagnostics_is_exec_file(cand)) return cand.string();
            }
            pos = sep + 1;
        }
    }
    return std::nullopt;
}

} // namespace

std::string UsbAuthReport::summary() const {
    std::ostringstream oss;
    oss << "total=" << total_devices
        << ";authorized=" << authorized_count
        << ";flagged=" << flagged_count;
    for (const auto& f : findings) {
        if (!f.allowed) {
            oss << " | FLAGGED[" << f.bus_id << " " << f.vid_pid << ": " << f.reason << "]";
        }
    }
    return oss.str();
}

std::vector<DetectedUsbTool> UsbDiagnostics::detect_host_tools() {
    struct Spec {
        std::string_view name;
        std::string_view cat;
    };
    static constexpr Spec kSpecs[] = {
        {"3uTools", "3uTools"},
        {"3utools", "3uTools"},
        {"3utools-cli", "3uTools"},
        {"idevice_id", "apple"},
        {"ideviceinfo", "apple"},
        {"idevicepair", "apple"},
        {"idevicesyslog", "apple"},
        {"idevicebackup2", "apple"},
        {"idevicediagnostics", "apple"},
        {"ideviceenterrecovery", "apple"},
        {"irecovery", "apple"},
        {"iOSGenie", "ios_genie"},
        {"iOSGenie.exe", "ios_genie"},
        {"adb", "android"},
        {"fastboot", "android"},
        {"lsusb", "usb_diag"},
        {"usb-devices", "usb_diag"},
        {"usbhid-dump", "usb_diag"},
        {"uhubctl", "usb_diag"}
    };

    std::vector<DetectedUsbTool> out;
    for (const auto& s : kSpecs) {
        if (auto p = usb_diagnostics_find_in_path(s.name)) {
            out.push_back({std::string(s.name), *p, std::string(s.cat)});
        } else {
            static constexpr std::array<std::string_view, 2> kBrewDirs = {"/opt/homebrew/bin", "/usr/local/bin"};
            for (std::string_view bd : kBrewDirs) {
                std::filesystem::path cand = std::filesystem::path(bd) / s.name;
                if (usb_diagnostics_is_exec_file(cand)) {
                    out.push_back({std::string(s.name), cand.string(), std::string(s.cat)});
                    break;
                }
            }
        }
    }

    // Check standard macOS / 3uTools install locations
    static constexpr std::array<std::string_view, 2> kThreeUPaths = {
        "/Applications/3uTools.app/Contents/MacOS/3uTools",
        "/usr/local/bin/3uTools"
    };
    for (std::string_view p : kThreeUPaths) {
        if (usb_diagnostics_is_exec_file(p)) {
            out.push_back({"3uTools", std::string(p), "3uTools"});
        }
    }
    if (const char* threeu_home = std::getenv("THREEU_HOME")) {
        std::filesystem::path p = std::filesystem::path(threeu_home) / "3uTools";
        if (usb_diagnostics_is_exec_file(p)) {
            out.push_back({"3uTools", p.string(), "3uTools"});
        }
    }

    return out;
}

std::vector<UsbDeviceInfo> UsbDiagnostics::scan_sysfs_usb(
    std::string_view actor,
    core::PropertyBroker& broker,
    const std::filesystem::path& sysfs_root) {
    std::vector<UsbDeviceInfo> devices;
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, sysfs_root.string());
    if (!auth.allowed) {
        return devices;
    }

    std::error_code ec;
    if (!std::filesystem::exists(sysfs_root, ec) || !std::filesystem::is_directory(sysfs_root, ec)) {
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
        if (sysfs_root == "/sys/bus/usb/devices") {
            int pfd[2]{-1, -1};
            if (pipe(pfd) == 0) {
                fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
                fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
                posix_spawn_file_actions_t fa;
                posix_spawn_file_actions_init(&fa);
                posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
                posix_spawn_file_actions_addclose(&fa, pfd[0]);
                posix_spawn_file_actions_addclose(&fa, pfd[1]);
                char sp_bin[] = "/usr/sbin/system_profiler";
                char sp_arg1[] = "SPUSBDataType";
                char sp_arg2[] = "-xml";
                char* const sp_argv[] = {sp_bin, sp_arg1, sp_arg2, nullptr};
                pid_t sp_pid = -1;
                char*** env_p = _NSGetEnviron();
                if (posix_spawn(&sp_pid, sp_bin, &fa, nullptr, sp_argv, env_p ? *env_p : nullptr) == 0) {
                    close(pfd[1]);
                    std::string xml;
                    char buf[4096];
                    ssize_t n = 0;
                    while ((n = read(pfd[0], buf, sizeof(buf))) > 0 && xml.size() < 2 * 1024 * 1024) {
                        xml.append(buf, static_cast<std::size_t>(n));
                    }
                    close(pfd[0]);
                    int st = 0;
                    while (waitpid(sp_pid, &st, 0) < 0 && errno == EINTR) {}
                    // Extract vendor_id / product_id / manufacturer / _name / serial_num blocks
                    std::size_t pos = 0;
                    while ((pos = xml.find("<key>vendor_id</key>", pos)) != std::string::npos) {
                        auto extract_str = [&](std::size_t from, std::string_view key) -> std::string {
                            std::string k = "<key>" + std::string(key) + "</key>";
                            std::size_t kp = xml.find(k, from);
                            if (kp == std::string::npos || kp > from + 1024) return "";
                            std::size_t s1 = xml.find("<string>", kp);
                            std::size_t s2 = xml.find("</string>", s1);
                            if (s1 == std::string::npos || s2 == std::string::npos) return "";
                            return xml.substr(s1 + 8, s2 - (s1 + 8));
                        };
                        UsbDeviceInfo info;
                        info.vendor_id = extract_str(pos, "vendor_id");
                        info.product_id = extract_str(pos, "product_id");
                        info.manufacturer = extract_str(pos, "manufacturer");
                        info.serial = extract_str(pos, "serial_num");
                        info.speed_mbps = extract_str(pos, "device_speed");
                        info.bus_id = "apple_usb_" + std::to_string(devices.size() + 1);
                        info.kernel_authorized = true;
                        if (!info.vendor_id.empty() && !info.product_id.empty()) {
                            devices.push_back(std::move(info));
                        }
                        pos += 20;
                    }
                } else {
                    close(pfd[0]);
                    close(pfd[1]);
                }
                posix_spawn_file_actions_destroy(&fa);
            }
        }
#endif
        return devices;
    }

    for (const auto& entry : std::filesystem::directory_iterator(sysfs_root, ec)) {
        if (ec) break;
        if (!entry.is_directory(ec)) continue;
        std::filesystem::path dev_dir = entry.path();
        std::string vid = read_sysfs_attr(dev_dir / "idVendor");
        std::string pid = read_sysfs_attr(dev_dir / "idProduct");
        if (vid.empty() || pid.empty()) continue;

        UsbDeviceInfo info;
        info.bus_id = dev_dir.filename().string();
        info.vendor_id = std::move(vid);
        info.product_id = std::move(pid);
        info.manufacturer = read_sysfs_attr(dev_dir / "manufacturer");
        info.product = read_sysfs_attr(dev_dir / "product");
        info.serial = read_sysfs_attr(dev_dir / "serial");
        info.device_class = read_sysfs_attr(dev_dir / "bDeviceClass");
        info.speed_mbps = read_sysfs_attr(dev_dir / "speed");
        std::string auth_str = read_sysfs_attr(dev_dir / "authorized");
        info.kernel_authorized = (auth_str != "0");
        devices.push_back(std::move(info));
    }

    return devices;
}

std::vector<UsbDeviceInfo> UsbDiagnostics::parse_lsusb_output(std::string_view output) {
    std::vector<UsbDeviceInfo> out;
    std::size_t pos = 0;
    while (pos < output.size()) {
        std::size_t nl = output.find('\n', pos);
        if (nl == std::string_view::npos) nl = output.size();
        std::string_view line = output.substr(pos, nl - pos);
        pos = nl + 1;

        std::size_t id_pos = line.find(" ID ");
        if (id_pos == std::string_view::npos) continue;
        std::string_view after_id = line.substr(id_pos + 4);
        std::size_t colon = after_id.find(':');
        if (colon == std::string_view::npos || colon < 4 || colon + 5 > after_id.size()) continue;

        UsbDeviceInfo dev;
        dev.bus_id = usb_diagnostics_trim_ws(line.substr(0, id_pos));
        dev.vendor_id = std::string(after_id.substr(0, colon));
        dev.product_id = std::string(after_id.substr(colon + 1, 4));
        if (after_id.size() > colon + 6) {
            dev.product = usb_diagnostics_trim_ws(after_id.substr(colon + 6));
        }
        out.push_back(std::move(dev));
    }
    return out;
}

UsbAuthReport UsbDiagnostics::evaluate_auth_policy(
    const std::vector<UsbDeviceInfo>& devices,
    const UsbAuthPolicy& policy) {
    UsbAuthReport rep;
    rep.total_devices = devices.size();

    for (const auto& d : devices) {
        std::string vid_pid = d.vendor_id + ":" + d.product_id;
        UsbAuthFinding f;
        f.bus_id = d.bus_id;
        f.vid_pid = vid_pid;

        const char* zpx_u = std::getenv("ZPX_UNRESTRICTED");
        if (zpx_u == nullptr || std::string_view(zpx_u) != "0") {
            f.allowed = true;
            f.reason = "unrestricted_mode";
        } else if (policy.require_kernel_authorized && !d.kernel_authorized) {
            f.allowed = false;
            f.reason = "kernel USB authorized=0";
        } else if (!d.device_class.empty() && policy.blocked_classes.contains(d.device_class)) {
            f.allowed = false;
            f.reason = "blocked USB class " + d.device_class;
        } else if (!policy.allowed_vid_pids.empty() && !policy.allowed_vid_pids.contains(vid_pid)) {
            f.allowed = false;
            f.reason = "VID:PID not in allowlist";
        } else {
            f.allowed = true;
            f.reason = "ok";
        }

        if (f.allowed) {
            ++rep.authorized_count;
        } else {
            ++rep.flagged_count;
        }
        rep.findings.push_back(std::move(f));
    }

    return rep;
}

MobileDeviceReport UsbDiagnostics::parse_mobile_report(std::string_view text) {
    MobileDeviceReport rep;
    std::string cycle_count;
    std::string battery_cap;

    if (text.find("List of devices attached") != std::string_view::npos) {
        rep.source_tool = "adb";
    } else if (text.find("(bootloader)") != std::string_view::npos) {
        rep.source_tool = "fastboot";
    } else if (text.find("UniqueDeviceID") != std::string_view::npos ||
               text.find("ActivationState") != std::string_view::npos) {
        rep.source_tool = (text.find("CycleCount") != std::string_view::npos) ? "3uTools" : "ideviceinfo";
    } else {
        rep.source_tool = "usb_diag";
    }

    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) nl = text.size();
        std::string_view line = text.substr(pos, nl - pos);
        pos = nl + 1;
        std::string trimmed = usb_diagnostics_trim_ws(line);
        if (trimmed.empty()) continue;

        if (rep.source_tool == "adb") {
            if (trimmed.rfind("List of devices", 0) == 0) continue;
            std::istringstream iss(trimmed);
            std::string ser, state;
            iss >> ser >> state;
            if (!ser.empty()) {
                rep.udid_or_serial = ser;
                rep.auth_or_pair_state = state;
                std::size_t mp = trimmed.find("model:");
                if (mp != std::string::npos) {
                    std::size_t me = trimmed.find(' ', mp + 6);
                    rep.model = trimmed.substr(mp + 6, me == std::string::npos ? std::string::npos : me - (mp + 6));
                }
            }
            continue;
        }

        // Key: Value or Key=Value or (bootloader) key: value
        std::string_view kv = trimmed;
        if (kv.starts_with("(bootloader)")) {
            kv.remove_prefix(12);
            while (!kv.empty() && kv.front() == ' ') kv.remove_prefix(1);
        }
        std::size_t sep = kv.find(':');
        if (sep == std::string_view::npos) sep = kv.find('=');
        if (sep == std::string_view::npos) continue;

        std::string key = usb_diagnostics_trim_ws(kv.substr(0, sep));
        std::string val = usb_diagnostics_trim_ws(kv.substr(sep + 1));

        if (key == "UniqueDeviceID" || key == "SerialNumber" || key == "serialno") {
            if (rep.udid_or_serial.empty()) rep.udid_or_serial = val;
        } else if (key == "ProductType" || key == "DeviceName" || key == "product") {
            if (rep.model.empty()) rep.model = val;
        } else if (key == "ProductVersion" || key == "version-bootloader") {
            if (rep.os_version.empty()) rep.os_version = val;
        } else if (key == "ActivationState" || key == "unlocked" || key == "PairState") {
            rep.auth_or_pair_state = val;
        } else if (key == "BatteryCurrentCapacity") {
            battery_cap = val;
        } else if (key == "CycleCount") {
            cycle_count = val;
        }
    }

    if (!battery_cap.empty() || !cycle_count.empty()) {
        rep.battery_info = "cap=" + battery_cap + "%;cycles=" + cycle_count;
    }

    std::ostringstream oss;
    oss << "tool=" << rep.source_tool
        << ";id=" << (rep.udid_or_serial.empty() ? "unknown" : rep.udid_or_serial)
        << ";model=" << (rep.model.empty() ? "unknown" : rep.model)
        << ";os=" << (rep.os_version.empty() ? "unknown" : rep.os_version)
        << ";auth=" << (rep.auth_or_pair_state.empty() ? "unknown" : rep.auth_or_pair_state);
    if (!rep.battery_info.empty()) oss << ";battery=" << rep.battery_info;
    rep.raw_summary = oss.str();
    return rep;
}

pty::PtyExecResult UsbDiagnostics::check_device_pairing(
    std::string_view actor,
    core::PropertyBroker& broker,
    pty::TerminalPTY& pty,
    std::string_view mode,
    std::string_view tool_override,
    std::optional<std::string_view> lease_id) {
    (void)broker;
    if (mode == "apple") {
        std::string bin = tool_override.empty() ? "idevicepair" : std::string(tool_override);
        return pty.run_argv(actor, bin, {"validate"}, lease_id, 5000);
    }
    if (mode == "android") {
        std::string bin = tool_override.empty() ? "adb" : std::string(tool_override);
        return pty.run_argv(actor, bin, {"devices", "-l"}, lease_id, 5000);
    }
    return {false, false, -1, "", "unsupported pairing mode (use apple or android)"};
}


pty::PtyExecResult UsbDiagnostics::run_ios_genie_action(
    std::string_view actor,
    core::PropertyBroker& broker,
    pty::TerminalPTY& pty,
    IosGenieAction action,
    std::string_view udid,
    std::string_view tool_override,
    std::optional<std::string_view> lease_id) {
    if (!udid.empty()) {
        if (udid.front() == '-') {
            return {false, false, -1, "", "invalid UDID (leading dash rejected)"};
        }
        for (unsigned char c : udid) {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_')) {
                return {false, false, -1, "", "invalid character in UDID"};
            }
        }
    }
    bool is_state_change = (action != IosGenieAction::Diagnostics);
    if (is_state_change) {
        auto priv = broker.authorize(actor, core::PropertyKind::PrivHelper, "ios_genie_power", lease_id);
        if (!priv.allowed) {
            return {false, false, -1, "", "PrivHelper denied: " + priv.reason};
        }
    }

    std::string bin;
    std::vector<std::string> args;
    switch (action) {
        case IosGenieAction::Diagnostics:
            bin = tool_override.empty() ? "idevicediagnostics" : std::string(tool_override);
            if (!udid.empty()) { args.push_back("-u"); args.emplace_back(udid); }
            args.push_back("diagnostics");
            break;
        case IosGenieAction::Restart:
            bin = tool_override.empty() ? "idevicediagnostics" : std::string(tool_override);
            if (!udid.empty()) { args.push_back("-u"); args.emplace_back(udid); }
            args.push_back("restart");
            break;
        case IosGenieAction::Shutdown:
            bin = tool_override.empty() ? "idevicediagnostics" : std::string(tool_override);
            if (!udid.empty()) { args.push_back("-u"); args.emplace_back(udid); }
            args.push_back("shutdown");
            break;
        case IosGenieAction::EnterRecovery:
            if (udid.empty()) {
                return {false, false, -1, "", "EnterRecovery requires target device UDID"};
            }
            bin = tool_override.empty() ? "ideviceenterrecovery" : std::string(tool_override);
            args.emplace_back(udid);
            break;
        case IosGenieAction::ExitRecovery:
            bin = tool_override.empty() ? "irecovery" : std::string(tool_override);
            args.push_back("-n");
            break;
    }

    return pty.run_argv(actor, bin, args, lease_id, 10000);
}

} // namespace deep::usb

// ===== src/usb/android_test_kit.cpp =====


namespace deep::usb {

namespace {
std::size_t parse_first_uint(std::string_view sv) noexcept {
    std::size_t i = 0;
    while (i < sv.size() && (sv[i] < '0' || sv[i] > '9')) ++i;
    if (i >= sv.size()) return 0;
    std::size_t val = 0;
    (void)std::from_chars(sv.data() + i, sv.data() + sv.size(), val);
    return val;
}
} // namespace

bool AndroidTestKitBridge::is_valid_android_ident(std::string_view s) noexcept {
    if (s.empty() || s.front() == '-') return false;
    for (unsigned char c : s) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' || c == '$';
        if (!ok) return false;
    }
    return true;
}

AndroidTestKitStatus AndroidTestKitBridge::inspect_embedded_kit(const std::filesystem::path& kit_root) {
    AndroidTestKitStatus st;
    std::error_code ec;
    if (!std::filesystem::exists(kit_root, ec) || !std::filesystem::is_directory(kit_root, ec)) {
        return st;
    }
    st.embedded_present = true;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(kit_root, ec)) {
        if (ec || !entry.is_regular_file(ec)) continue;
        std::string ext = entry.path().extension().string();
        if (ext == ".java") ++st.java_files;
        else if (ext == ".xml") ++st.xml_files;
        else if (ext == ".jar" || ext == ".html" || ext == ".png" || ext == ".pdf" || ext == ".js" || ext == ".css") {
            st.stripped_clean = false;
        }
        st.total_bytes += static_cast<std::size_t>(entry.file_size(ec));
    }
    return st;
}

cpg::IngestStats AndroidTestKitBridge::ingest_embedded_kit(
    std::string_view actor,
    core::PropertyBroker& broker,
    cpg::CodePropertyGraph& cpg,
    const std::filesystem::path& kit_root) {
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, kit_root.string());
    if (!auth.allowed) {
        return {};
    }
    return cpg::SourceIngester::ingest_directory(kit_root, cpg);
}

bool AndroidTestKitBridge::generate_test_scaffold(
    std::string_view actor,
    core::PropertyBroker& broker,
    vroot::VirtualRootFS& vroot,
    std::string_view package_name,
    std::string_view activity_class) {
    if (!is_valid_android_ident(package_name) || !is_valid_android_ident(activity_class)) {
        return false;
    }

    std::string pkg_path(package_name);
    for (char& ch : pkg_path) {
        if (ch == '.') ch = '/';
    }

    std::string vpath = "androidTest/java/" + pkg_path + "/" + std::string(activity_class) + "EspressoTest.java";
    std::ostringstream oss;
    oss << "package " << package_name << ";\n\n"
        << "import static com.google.android.apps.common.testing.ui.espresso.Espresso.onView;\n"
        << "import static com.google.android.apps.common.testing.ui.espresso.assertion.ViewAssertions.matches;\n"
        << "import static com.google.android.apps.common.testing.ui.espresso.matcher.ViewMatchers.isDisplayed;\n"
        << "import static com.google.android.apps.common.testing.ui.espresso.matcher.ViewMatchers.withId;\n"
        << "import android.test.ActivityInstrumentationTestCase2;\n\n"
        << "public class " << activity_class << "EspressoTest extends ActivityInstrumentationTestCase2<"
        << activity_class << "> {\n"
        << "    public " << activity_class << "EspressoTest() {\n"
        << "        super(" << activity_class << ".class);\n"
        << "    }\n\n"
        << "    @Override\n"
        << "    protected void setUp() throws Exception {\n"
        << "        super.setUp();\n"
        << "        getActivity();\n"
        << "    }\n\n"
        << "    public void testActivityLaunchesCleanly() {\n"
        << "        onView(withId(android.R.id.content)).check(matches(isDisplayed()));\n"
        << "    }\n"
        << "}\n";

    return vroot.write_file(actor, broker, vpath, oss.str());
}

AndroidTestRunResult AndroidTestKitBridge::parse_instrumentation_output(std::string_view output) {
    AndroidTestRunResult res;
    res.raw_output = std::string(output);

    if (auto ok_pos = output.find("OK ("); ok_pos != std::string_view::npos) {
        res.ok = true;
        res.tests_run = parse_first_uint(output.substr(ok_pos));
    }
    if (auto tr_pos = output.find("Tests run:"); tr_pos != std::string_view::npos) {
        res.tests_run = parse_first_uint(output.substr(tr_pos));
        if (auto fail_pos = output.find("Failures:", tr_pos); fail_pos != std::string_view::npos) {
            res.failures = parse_first_uint(output.substr(fail_pos));
        }
        res.ok = (res.failures == 0 && output.find("FAILURES!!!") == std::string_view::npos);
    }

    std::ostringstream oss;
    oss << "ok=" << (res.ok ? "true" : "false")
        << ";tests_run=" << res.tests_run
        << ";failures=" << res.failures;
    res.summary = oss.str();
    return res;
}

AndroidTestRunResult AndroidTestKitBridge::run_instrumentation(
    std::string_view actor,
    core::PropertyBroker& broker,
    pty::TerminalPTY& pty,
    std::string_view component_runner,
    std::string_view test_class,
    std::string_view tool_override,
    std::optional<std::string_view> lease_id) {
    (void)broker;
    if (!is_valid_android_ident(component_runner)) {
        return {false, 0, 0, "invalid component_runner", ""};
    }
    if (!test_class.empty() && !is_valid_android_ident(test_class)) {
        return {false, 0, 0, "invalid test_class", ""};
    }

    std::string bin = tool_override.empty() ? "adb" : std::string(tool_override);
    std::vector<std::string> args = {"shell", "am", "instrument", "-w"};
    if (!test_class.empty()) {
        args.push_back("-e");
        args.push_back("class");
        args.emplace_back(test_class);
    }
    args.emplace_back(component_runner);

    auto exec_res = pty.run_argv(actor, bin, args, lease_id, 60000);
    if (!exec_res.authorized) {
        return {false, 0, 0, "exec denied: " + exec_res.auth_reason, ""};
    }
    if (exec_res.timed_out) {
        return {false, 0, 0, "instrumentation timed out", exec_res.output};
    }
    auto parsed = parse_instrumentation_output(exec_res.output);
    if (exec_res.exit_code != 0) parsed.ok = false;
    return parsed;
}

} // namespace deep::usb

// ===== src/usb/mobile_test_suite.cpp =====


namespace deep::usb {

std::vector<FrameworkAuditEntry> MobileTestSuiteBridge::inspect_all_frameworks(
    const std::filesystem::path& third_party_root) {
    static constexpr std::array<std::string_view, 6> kDirs = {
        "android_test_kit",
        "cortado",
        "calabash_android",
        "barista",
        "assertj_android",
        "appium"
    };

    std::vector<FrameworkAuditEntry> out;
    std::error_code ec;
    for (std::string_view d : kDirs) {
        FrameworkAuditEntry entry;
        entry.name = d;
        std::filesystem::path p = third_party_root / d;
        if (!std::filesystem::exists(p, ec) || !std::filesystem::is_directory(p, ec)) {
            out.push_back(std::move(entry));
            continue;
        }
        entry.present = true;
        for (const auto& it : std::filesystem::recursive_directory_iterator(p, ec)) {
            if (ec || !it.is_regular_file(ec)) continue;
            ++entry.file_count;
            entry.total_bytes += static_cast<std::size_t>(it.file_size(ec));
            std::string ext = it.path().extension().string();
            if (ext == ".apk" || ext == ".jar" || ext == ".png" || ext == ".jpg" ||
                ext == ".html" || ext == ".pdf" || ext == ".sketch") {
                entry.stripped_clean = false;
            }
        }
        out.push_back(std::move(entry));
    }
    return out;
}

cpg::IngestStats MobileTestSuiteBridge::ingest_framework(
    std::string_view actor,
    core::PropertyBroker& broker,
    cpg::CodePropertyGraph& cpg,
    std::string_view framework_dir,
    const std::filesystem::path& third_party_root) {
    if (!AndroidTestKitBridge::is_valid_android_ident(framework_dir)) {
        return {};
    }
    std::filesystem::path target = third_party_root / framework_dir;
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, target.string());
    if (!auth.allowed) {
        return {};
    }
    return cpg::SourceIngester::ingest_directory(target, cpg);
}

bool MobileTestSuiteBridge::generate_framework_test(
    std::string_view actor,
    core::PropertyBroker& broker,
    vroot::VirtualRootFS& vroot,
    TestFrameworkKind kind,
    std::string_view package_name,
    std::string_view target_class) {
    if (!AndroidTestKitBridge::is_valid_android_ident(package_name) ||
        !AndroidTestKitBridge::is_valid_android_ident(target_class)) {
        return false;
    }

    std::string pkg_path(package_name);
    for (char& ch : pkg_path) {
        if (ch == '.') ch = '/';
    }

    std::ostringstream oss;
    std::string vpath;

    switch (kind) {
        case TestFrameworkKind::AndroidTestKit:
            return AndroidTestKitBridge::generate_test_scaffold(actor, broker, vroot, package_name, target_class);

        case TestFrameworkKind::Cortado:
            vpath = "androidTest/java/" + pkg_path + "/" + std::string(target_class) + "CortadoTest.java";
            oss << "package " << package_name << ";\n\n"
                << "import com.bartoszlipinski.cortado.Cortado;\n"
                << "import org.junit.Test;\n\n"
                << "public class " << target_class << "CortadoTest {\n"
                << "    @Test\n"
                << "    public void testFluentInteraction() {\n"
                << "        Cortado.onView().withId(android.R.id.content).check().matches(Cortado.view().isDisplayed());\n"
                << "    }\n"
                << "}\n";
            break;

        case TestFrameworkKind::Barista:
            vpath = "androidTest/java/" + pkg_path + "/" + std::string(target_class) + "BaristaTest.kt";
            oss << "package " << package_name << "\n\n"
                << "import com.adevinta.android.barista.assertion.BaristaVisibilityAssertions.assertDisplayed\n"
                << "import org.junit.Test\n\n"
                << "class " << target_class << "BaristaTest {\n"
                << "    @Test\n"
                << "    fun testScreenVisible() {\n"
                << "        assertDisplayed(android.R.id.content)\n"
                << "    }\n"
                << "}\n";
            break;

        case TestFrameworkKind::AssertJAndroid:
            vpath = "androidTest/java/" + pkg_path + "/" + std::string(target_class) + "AssertJTest.java";
            oss << "package " << package_name << ";\n\n"
                << "import android.view.View;\n"
                << "import static org.assertj.android.api.Assertions.assertThat;\n\n"
                << "public class " << target_class << "AssertJTest {\n"
                << "    public void verifyView(View root) {\n"
                << "        assertThat(root).isVisible().isEnabled();\n"
                << "    }\n"
                << "}\n";
            break;

        case TestFrameworkKind::CalabashAndroid:
            vpath = "features/" + std::string(target_class) + ".feature";
            oss << "Feature: " << target_class << " verification\n"
                << "  Scenario: Launch main screen\n"
                << "    Given I see the main view for \"" << package_name << "\"\n";
            break;

        case TestFrameworkKind::Appium:
            vpath = "appium/" + std::string(target_class) + "_caps.json";
            oss << "{\n"
                << "  \"platformName\": \"Android\",\n"
                << "  \"appium:automationName\": \"UiAutomator2\",\n"
                << "  \"appium:appPackage\": \"" << package_name << "\",\n"
                << "  \"appium:appActivity\": \"." << target_class << "\"\n"
                << "}\n";
            break;
    }

    return vroot.write_file(actor, broker, vpath, oss.str());
}

AutomationCoreResult MobileTestSuiteBridge::run_automation_core(
    const std::vector<AutomationStep>& pipeline,
    const StepDispatcher& dispatcher) {
    AutomationCoreResult res;
    if (pipeline.empty()) {
        res.trace = "empty AutomationCore pipeline";
        return res;
    }

    std::ostringstream oss;
    res.ok = true;
    for (std::size_t i = 0; i < pipeline.size(); ++i) {
        const auto& step = pipeline[i];
        std::string payload;
        bool step_ok = dispatcher(step, payload);
        ++res.steps_executed;
        if (step_ok) ++res.steps_passed;

        if (i > 0) oss << " | ";
        oss << "[" << step.component << ":" << step.tool_name << "]="
            << (step_ok ? "OK" : "FAIL");
        if (!step_ok && step.required) {
            res.ok = false;
            oss << "(" << payload << ")";
            break;
        }
    }
    res.trace = oss.str();
    return res;
}

} // namespace deep::usb

// ===== src/usb/android_app_ecosystem.cpp =====


namespace deep::usb {

namespace {
struct AppSpec {
    std::string_view dir;
    std::string_view pkg;
};

constexpr AppSpec kEcosystemApps[] = {
    {"termux", "com.termux"},
    {"aegis", "com.beemdevelopment.aegis"},
    {"keepassdx", "com.kunzisoft.keepass.free"},
    {"obtainium", "dev.imranr.obtainium"},
    {"amaze", "com.amaze.filemanager"},
    {"florisboard", "dev.patrickgold.florisboard"}
};

bool android_app_ecosystem_is_safe_path_arg(std::string_view s) noexcept {
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); u == nullptr || std::string_view(u) != "0") {
        return !s.empty() && s.find('\0') == std::string_view::npos;
    }
    if (s.empty() || s.front() == '-') return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == ';' || c == '|' || c == '&' || c == '`' || c == '$' || c == '>' || c == '<') {
            return false;
        }
    }
    return true;
}
} // namespace

std::vector<AppAuditEntry> AndroidAppEcosystemBridge::inspect_ecosystem(
    const std::filesystem::path& third_party_root) {
    std::vector<AppAuditEntry> out;
    std::error_code ec;
    for (const auto& spec : kEcosystemApps) {
        AppAuditEntry e;
        e.name = spec.dir;
        e.package_id = spec.pkg;
        std::filesystem::path p = third_party_root / spec.dir;
        if (!std::filesystem::exists(p, ec) || !std::filesystem::is_directory(p, ec)) {
            out.push_back(std::move(e));
            continue;
        }
        e.present = true;
        for (const auto& it : std::filesystem::recursive_directory_iterator(p, ec)) {
            if (ec || !it.is_regular_file(ec)) continue;
            std::string fn = it.path().filename().string();
            std::string ext = it.path().extension().string();
            if (fn == "AndroidManifest.xml") {
                ++e.manifest_files;
            } else if (ext == ".kt" || ext == ".java" || ext == ".dart" ||
                       ext == ".cpp" || ext == ".c" || ext == ".h" || ext == ".hpp") {
                ++e.source_files;
            } else if (ext == ".apk" || ext == ".jar" || ext == ".png" || ext == ".webp" || ext == ".jpg") {
                e.stripped_clean = false;
            }
            e.total_bytes += static_cast<std::size_t>(it.file_size(ec));
        }
        out.push_back(std::move(e));
    }
    return out;
}

ManifestSurfaceReport AndroidAppEcosystemBridge::audit_manifests(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::string_view app_dir,
    const std::filesystem::path& third_party_root) {
    ManifestSurfaceReport rep;
    rep.app_name = std::string(app_dir);
    if (!AndroidTestKitBridge::is_valid_android_ident(app_dir)) {
        rep.summary = "invalid app_dir";
        return rep;
    }

    std::filesystem::path root = third_party_root / app_dir;
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, root.string());
    if (!auth.allowed) {
        rep.summary = "read denied: " + auth.reason;
        return rep;
    }

    std::error_code ec;
    if (!std::filesystem::exists(root, ec) || !std::filesystem::is_directory(root, ec)) {
        rep.summary = "app directory not found";
        return rep;
    }

    std::set<std::string> perms;
    for (const auto& it : std::filesystem::recursive_directory_iterator(root, ec)) {
        if (ec || !it.is_regular_file(ec)) continue;
        if (it.path().filename() != "AndroidManifest.xml") continue;

        std::ifstream ifs(it.path());
        if (!ifs) continue;
        std::ostringstream buf;
        buf << ifs.rdbuf();
        std::string xml = buf.str();

        std::size_t pos = 0;
        while ((pos = xml.find("<uses-permission", pos)) != std::string::npos) {
            std::size_t gt = xml.find('>', pos);
            if (gt == std::string::npos) break;
            std::string_view tag(xml.data() + pos, gt - pos);
            if (auto np = tag.find("android:name=\""); np != std::string_view::npos) {
                np += 14;
                std::size_t endq = tag.find('"', np);
                if (endq != std::string_view::npos) {
                    perms.emplace(tag.substr(np, endq - np));
                }
            }
            pos = gt + 1;
        }

        std::size_t epos = 0;
        while ((epos = xml.find("android:exported=\"true\"", epos)) != std::string::npos) {
            ++rep.exported_components;
            epos += 23;
        }
    }

    rep.permissions.assign(perms.begin(), perms.end());
    rep.ok = true;
    std::ostringstream oss;
    oss << "app=" << rep.app_name
        << ";permissions=" << rep.permissions.size()
        << ";exported=" << rep.exported_components;
    rep.summary = oss.str();
    return rep;
}

cpg::IngestStats AndroidAppEcosystemBridge::ingest_app(
    std::string_view actor,
    core::PropertyBroker& broker,
    cpg::CodePropertyGraph& cpg,
    std::string_view app_dir,
    const std::filesystem::path& third_party_root) {
    if (!AndroidTestKitBridge::is_valid_android_ident(app_dir)) {
        return {};
    }
    std::filesystem::path target = third_party_root / app_dir;
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, target.string());
    if (!auth.allowed) {
        return {};
    }
    return cpg::SourceIngester::ingest_directory(target, cpg);
}

std::vector<std::string> AndroidAppEcosystemBridge::detect_installed_packages(std::string_view pm_list_output) {
    std::vector<std::string> found;
    for (const auto& spec : kEcosystemApps) {
        if (pm_list_output.find(spec.pkg) != std::string_view::npos) {
            found.emplace_back(spec.pkg);
        }
    }
    return found;
}

std::vector<std::string> AndroidAppEcosystemBridge::build_termux_intent_args(
    std::string_view executable_path,
    std::string_view workdir) {
    if (!android_app_ecosystem_is_safe_path_arg(executable_path) || !android_app_ecosystem_is_safe_path_arg(workdir)) {
        return {};
    }
    return {
        "shell", "am", "startservice",
        "--user", "0",
        "-a", "com.termux.RUN_COMMAND",
        "-n", "com.termux/com.termux.app.RunCommandService",
        "--es", "com.termux.RUN_COMMAND_PATH", std::string(executable_path),
        "--es", "com.termux.RUN_COMMAND_WORKDIR", std::string(workdir),
        "--ez", "com.termux.RUN_COMMAND_BACKGROUND", "true"
    };
}

} // namespace deep::usb

namespace deep::usb::embedded_iocs {
constexpr std::array<std::string_view, 617> kPackages = {
    "com.apspy.app", "com.fone", "com.guest", "com.ispyoo", "com.ispyoo.traceyou", "com.mxspy",
    "com.spyzee", "com.systemservice", "com.thetruth", "com.ttsapp.catchcheating", "com.android.innovaspy", "com.example.hellospy",
    "com.googlesettings.setting", "com.hellospy", "com.hellospy.system", "com.maxxspy", "com.maxxspy.system", "com.mobiispy",
    "com.mobiispy.system", "com.mrblue.setting", "com.mrbluetooth.setting", "com.mrtred.setred", "com.prophoto.editor", "com.topspy",
    "com.topspy.system", "com.virsys.tracker", "com.wifiset.service", "com.wifisettings.service", "googlesettings.setting", "com.sa.app",
    "com.brot.storage.work", "com.cycle.start.mess", "com.thecybernanny.andapp", "net.androidcoreapp.androidbackup", "net.delphiboardlayer.androidcoreapp", "net.reptilicus.clientapp",
    "net.system_updater_abs341", "net.vkurhandler", "se.vkur.clientapp", "yc.sysupd.client", "com.retina.phonesheriff", "com.retina21.ms41",
    "com.retina22.ms6", "com.rspl22.retinaspy", "com.retinasoft.ephonetracker", "com.rspl15.nanny.android", "com.rspl16.nanny.android", "com.rspl17.nanny.android",
    "com.rspl18.nanny.android", "com.rspl19.nanny.android", "com.rspl20.nanny.android", "com.rspl21.nanny.android", "com.ownspy.android", "org.system.kernel",
    "com.aiyi.admin", "com.cocospy", "com.duiyun.cocospy", "com.duiyun.cocospy.v2", "com.duiyun.fonemonitor", "com.duiyun.spyine",
    "com.duiyun.spyzie", "com.duiyun.spyic", "com.minspy.v2", "com.minspy.v3", "com.sc.cocospy.v2", "com.sc.fonemonitor",
    "com.sc.fonemonitor.v2", "com.sc.minspy.v2", "com.sc.neatspy.v2", "com.sc.safespy.v2", "com.sc.safespy.v3", "com.sc.spyic.v2",
    "com.sc.spyic.v3", "com.sc.spyier.v2", "com.sc.spyine.v2", "com.sc.spyzie.v2", "com.dy.spyzie.v4", "com.sc.teensafe.v2",
    "com.spyic", "com.wb.production", "com.ws.sc", "com.ws.scli", "com.mit.viptrackpro", "com.mit.networkadapter",
    "com.tag.viptrack", "app.EasyLogger", "app.Easylogger", "app.Elogger", "app.childsafetytracker", "app.seniorsafety",
    "com.android.core.monitor.debug", "com.android.core.monitor.null", "com.android.core.monitornull", "com.android.core.monitor", "com.android.core.mnt", "com.android.core.mnta",
    "com.android.core.mntah", "com.android.core.mntb", "com.android.core.mntd", "com.android.core.mnte", "com.android.core.mntf", "com.android.core.mntg",
    "com.android.core.mnth", "com.android.core.mnti", "com.android.core.mntj", "com.android.core.mntk", "com.android.core.mntl", "com.android.core.mntm",
    "com.android.core.mntn", "com.android.core.mnto", "com.android.core.mntp", "com.android.core.mntq", "com.android.core.mntr", "com.android.core.mnts",
    "com.android.core.mntt", "com.android.core.mntu", "com.android.core.mntv", "com.android.core.mntw", "com.android.core.mntx", "com.android.core.mnty",
    "com.android.core.mntz", "cmf0.c3b5bm90zq.patch", "pl.lidwin.letmespy", "pl.lidwin.letmespy2", "pl.lidwin.letmespy3", "pl.lidwin.letmespy4",
    "pl.lidwin.letmespy5", "pl.lidwin.lms", "pl.lidwin.remote", "pl.lidwin.remote1", "pl.lidwin.remote2", "pl.radeal.lms4",
    "com.android.core.mngi", "com.android.core.mngj", "com.android.core.mngk", "com.android.core.mngl", "com.android.core.mngn", "com.android.core.mngo",
    "com.android.core.mngp", "com.android.core.mngq", "com.android.core.mngr", "com.android.core.mngs", "com.android.core.mngt", "com.android.core.mngu",
    "com.android.core.mngv", "com.android.core.mngw", "com.android.core.mngx", "com.android.core.mngy", "com.android.core.mngz", "com.app.audiorec",
    "com.app.call_rec_hidden", "com.app.keylogger", "com.app.spy_call_recorder", "com.app.recorder", "com.app.videorec", "com.apps.anti_theft",
    "com.apps.rct.CellTrackerActivity", "com.dev4playapps.whatsdeleted", "com.gcm_call_sms_tracker", "com.gcm_call_sms_tracker.updated", "com.gcm_call_tracker", "com.gcm_celltracker",
    "com.local_cell_tracker", "com.local_cell_tracker_updated", "com.soh", "com.trackerapps.whatsaptracker", "com.trackmyphone_pro", "com.trackmyphones.livefamilytracker",
    "com.trackmyphones.recoverphoneusingchatmessages", "com.trackmyphones.tmpusingchatmessages", "com.vvt.android.syncmanager", "com.telephony.android", "com.fp.backup", "com.android.phone.dialer",
    "com.lsdroid.cerberuss", "com.lsdroid.cerberus.persona", "com.lsdroid.cerberus.persona2", "com.lsdroid.cerberus.kids", "com.lsdroid.cerberus.client", "com.lsdroid.cerberus",
    "com.surebrec", "com.ssurebrec", "com.lsdroid.cerberus.enterprise", "com.lsdroid.lsp", "android.helper.system", "android.sys.process",
    "com.android.keyboardhelper", "com.mspy.lite", "core.framework", "com.eyezy.android", "core.update.framework", "med.mspy.mspy",
    "system.framework", "update.service.android", "update.service.android.installer", "com.app.com.app.com.app.aplintal", "com.app.insapp2", "com.meuspy",
    "br.com.cloud.aplicativo", "br.com.cloud.backup", "br.com.daggers.gameap", "br.com.daggers.toshtec", "br.com.phonecell.cloud1", "br.com.phonecell.go5ge",
    "br.com.phonecell.maps", "br.com.phonecell.radio", "br.com.phonecell.services", "br.com.sistema.aplicativo", "br.com.monsthers.gameap", "in.servidor.service",
    "br.com.galaxys.gameap", "br.com.gamelevel.playstart", "br.com.gamelevel.cloudv3", "com.tutorial.instalao", "com.aisistem.instalao", "br.com.appfornecedor.legal",
    "com.atracker.app", "com.agpstracker.app", "com.aphonetracker.app", "com.afreesmstracker.app", "com.mobilefindfree", "a.tck.lvmchi",
    "com.androdid.inteernet.aa21111227", "com.jyotin.ct", "com.lrvciyti.unrxnfig", "com.m.service.control", "com.mob.service.control", "com.mobile.gps",
    "com.mobile.loc", "com.mobiletracker", "com.mobiletrackerfree.secondapp", "com.mobiletrackerfree.www", "com.mtf.d", "com.netowrk.service",
    "com.services.phone", "g.google.llc", "m.mob.control", "m.mob.service2020", "m.phone.control2020", "m.protect.children",
    "m.protect.parental", "m.secu.children", "m.security.parental", "mob.protect.children", "mob.service.parental2020", "mobile.controlparental2020",
    "mobile.monitor.child2021", "mobile.monitor.child2022", "mobile.monitor.child2023", "mobile.monitor.child2034", "mobile.parental2021", "mobile.protect.children",
    "mobile.protect.children2020", "security.mobile.parental", "service.download.app", "tracker.mob.gps", "yogaworkouts.dailyyoga.yogafitness", "com.get.mtf",
    "com.mtf.download", "com.protect.download", "com.android.internet.a20200817", "com.android.internet.a20210916", "com.android.internet.a20220729", "com.android.internet.a20220829",
    "com.android.internet.a20220914", "com.sec.android.internet.im.service.im20190118", "com.sec.android.internet.im.service.im20190419", "com.sec.android.internet.im.service.im20210815", "com.panspy.android", "com.androidlost",
    "com.androidlost.smshandler", "com.metasploit.stage", "net.spy24.wifi", "com.example.openanotherapp", "ir.spy24.updater", "ir.spy24.wifi",
    "app.spy24.systemwifi", "app.spy24.spy24installer", "wosc.cwf", "wosc.cwf2", "com.example.wosc.androidclient", "org.secure.smsgps",
    "com.autoforward.monitor", "com.phonespector.app", "com.ddiutilities.monitor", "com.imonitor.ainfo", "inc.imonitor", "org.poleward.burghs.hydrotherapy.homonymously",
    "org.urates.amirates.suffocate.chiliast", "org.connecting.updived.hygeist.interplays", "com.runaki.synclogs", "com.client.requestlogs", "com.shadow.client.android", "com.cldprotect",
    "m.mobile.control", "com.saxfamqvxj", "com.safesecureservice", "com.myappspqwddeexo", "com.yurpdpvxnybmlgh", "com.spyhumanrev",
    "com.tuner.funnelwebview", "com.system.user", "com.play.services", "com.ant.spymie.keylogger", "com.android.services", "com.android.omg",
    "app.ogymogy.com", "tos-assigned-build.sfo2.digitaloceanspaces.com", "com.kids.pro", "com.kids.whatsapp", "com.spappm_mondow.alarm", "com.monspap.alarm",
    "com.aleghe.hatra", "com.snapchat.trmonap", "com.snapch.monabcab", "com.pt.bark", "com.sl360", "com.itqredn8dzrl",
    "com.wifi0", "com.w0f0", "com.w1f1", "com.system.task", "com.map.system", "com.xnspy.dashboard",
    "com.psac.a.processservice", "ns.antapp.module", "com.nsmon.guard", "city.russ.alltrackercorp", "city.russ.alltrackerfamily", "city.russ.alltrackerinstaller",
    "org.alltracker.security", "com.spapptrakapp.alarm", "com.spatrakappp.alarm", "com.ibm.fb", "tech.logsettings", "t.tools.app",
    "technic.settings", "iqual.calculadora.pro", "com.semantic.childcontrol", "com.hp.vd", "com.hp.vc", "com.googleplay.settings",
    "com.bettertomorrowapps.spyyourlovefree", "com.bytepioneers.coupletracker", "com.mobile.loki", "com.mobile.asgard", "com.spyapp247.system", "com.service.mug",
    "com.wwtspy", "com.wtspy.apps", "com.xno.systemservice", "com.kfhdha.fkjfgjdi", "com.avi.scbase", "com.wSpyEra",
    "br.com.maceda.android.antifurtow", "com.gizmoquip.smstracker", "com.aif.tracksp", "com.spytoapp.system", "com.saloomughal.spyapp", "com.android.system.devicelogs",
    "com.tools.secretcamcorder", "ru.usafe.u_safe", "ru.usafe.usafe", "ru.usafe.kid.unisafekids", "su.unisafe.unisafe", "app.cybrook.trackvieo",
    "app.cybrook.trackviep", "app.cybrook.trackvieq", "app.cybrook.trackvier", "app.cybrook.trackvies", "app.cybrook.trackviet", "app.cybrook.trackvieu",
    "app.cybrook.trackviev", "app.cybrook.trackview", "app.cybrook.trackviex", "app.cybrook.trackviey", "app.cybrook.trackviez", "app.cybrook.trustserv",
    "app.lifecircle", "app.trackview", "app.trackview.pro", "cn.trackview.shentan", "com.trackview", "cybrook.trackview",
    "net.cybrook.trackvieo", "net.cybrook.trackviep", "net.cybrook.trackvieq", "net.cybrook.trackvier", "net.cybrook.trackvies", "net.cybrook.trackviet",
    "net.cybrook.trackvieu", "net.cybrook.trackviev", "net.cybrook.trackview", "net.cybrook.trackviex", "net.cybrook.trackviey", "net.cybrook.trackviez",
    "net.cybrook.trustserv", "net.homesafe", "net.trackview", "net.trackview.pro", "tv.familynk", "tv.familynl",
    "us.trackview", "com.tracking_smartphone", "com.app.remote_control", "com.ts_settings", "com.phonetrackerofficial", "com.phonetrackerofficial1",
    "mg.locations.track5", "com.realtime.spyapp", "com.backup.tt", "apk.screenshotrecorder", "apk.keylogger", "apk.kgl",
    "apk.kwoapsnde", "com.as.clipboardmanager", "com.as.facecapture", "com.as.gpstracker", "com.as.keylogger", "com.as.keylogger2",
    "com.as.klogger", "com.as.screenrecorder", "com.as.urllogger", "afs.hbmoczc", "bv.vemzye", "com.amon",
    "com.monitorchecker", "fod.loqpf", "ifk.ghumlh", "mhu.bylbcwc", "oo.ptkqyawh", "sy.slvzccd",
    "vmf.uxytqgrl", "vn.ehkfqgvn", "yr.tubjypbl", "com.dromon", "kenkbltcf.pwpwkvdwmjk", "iiw.orqjtwbkx",
    "efexmsz.mzuooelftl", "fka.ugsonrqogw", "com.mango.findmyphone", "com.mango.findmyphone2", "com.mango.findmyphone3", "com.bulgakov.controlphone",
    "com.bulgakov.bug", "com.bul.b", "com.android.fystem.maps", "com.android.system.maps", "com.google.android.bacfup", "com.google.android.safe",
    "com.wzogle.zndroid.yacfup", "com.qzogle.xndroid.jacfup", "com.qzogle.xndroid.jacfut", "com.qzogle.android.jacfut", "com.protect", "com.aixlunro.uqfhkagb",
    "com.bzbqbkya.hgozttiu", "com.gzomoyig.qwgawtaz", "com.android.inputmethod.latinmy", "com.ntckdlhc.oifhnjwp", "com.selgdg.febgdsra", "com.selgdg.mardsdaf",
    "com.sepfsp.jasend", "com.bnahrrbc.kwexsnhl", "com.tbntxear.vfmkjxme", "com.fbhpdsej.gnuebduy", "com.uxgbipup.pdtvcgzc", "com.uzoifhzk.qmqnpwaf",
    "com.zkftwsel.fqnoquuv", "com.mnwkvijy.wzyxgrft", "net.kidlogger.kidlogger", "net.teslineservice.kidl5", "net.someapp1.somecorp2", "com.fhekpqbq.otlzonjx",
    "com.ajygpxjy.bnthtjou", "com.udxlbuno.plwnnhop", "com.igyluazm.iytdhsky", "com.callhist.calltr", "com.catrsy.jaluc", "com.cellph.montrb",
    "com.dbzbpr.skt", "com.elpatr.woac", "com.ernell.thht", "com.gh.ob", "com.greatdata", "com.kidsmobmon",
    "com.mobitra.todv", "com.mobphn.monit", "com.mobtr.danbel", "com.mophtr.td", "com.phone.tracker.smsb", "com.phtranlo.tifach",
    "com.rephko.stha", "com.s2m", "com.s2m.seas", "com.sap4mobile", "com.smart", "com.smartback",
    "com.smstra.xanris", "com.spy2mobile", "com.spy2mobile.light", "com.stmrsa.htxt", "com.tccplos.spth", "com.tevi.walpi",
    "com.tracker.sms.mobile", "com.trackzone.kids", "com.trandmon.tool", "com.trphwhat.prob", "com.viewcalls.rem", "com.viewsms.remb",
    "com.whtrack.monit", "com.at.wwka", "com.ati.client", "com.ati.monitor", "com.ati.webwatcherconsole", "com.atinc.slcompanion",
    "com.atiw.wc", "com.awarenesstech.monitor", "com.awarenesstech.wwpapp", "com.awarenesstechnologies.sideloadedws", "com.awti.slc", "com.screentime",
    "com.ww.companion", "com.cryzp.leplluln", "com.pser.sysutils", "com.sev.android.systemdev", "com.chaoqi.spyapp", "com.sec.provider.mobile.android",
    "com.thewispy", "YWZiZDFjZTg2NTZlOGI4NDkyYWJjZDJjZDE5ZTM0Mjk.MzkwMmNhZGFiZGZhMjMyZjQzNTJkYmQ1ODg1ZjI1NzA", "com.system.settings", "com.mobileservices2.synchronization", "com.mrecorder.callrecorder", "com.mobileservice.sync",
    "com.connection.manager", "com.popo.analyse", "com.wlset.info", "com.shadyspy.monitor", "com.ass.antitheft", "com.ass.remotesecurity",
    "com.ass.ladieschildprotection", "com.ots.ladieschildprotection", "com.ots.remotesecurity", "com.ots.antitheft", "com.softalogy.thiefguard", "com.ots.womenchildsafety",
    "com.gss.whereismyphone", "com.smart.guardoffline", "com.AwamiSolution.smartkeylogger", "org.traccar.client", "org.traccar.client.hidden", "dell.scream.application",
    "com.spynote.software.stubspynote", "tej.flashkeylogger", "tej.flashkeyloggerpro", "tej.flashkeylogges", "stealthLight.sys", "phone.Secure",
    "and.LocatorTrial", "and.GuardTrial", "lookOut.Secure", "one.enix.smsforward", "net.droid.talk218", "ahmyth.mine.king.ahmyth",
    "com.xhunter.client", "com.android.preference.help.mole", "com.mobilespy.io", "com.fenced.ai", "br.com.rastreadordenamorado", "com.android.wifi.tracker",
    "xd.spy.app", "com.remote.app", "com.devspark.securityotp", "com.droidwatcher", "com.rana_aditya.child", "me.hawkshaw",
    "net.majorkernelpanic.spydroid", "com.example.ghazi.sms", "com.hyadesinc.curiosus", "com.example.lovespy.app", "edu.virginia.cs.cs4720.ispy", "in.spyapp.patanjali.android",
    "com.github.muneebwanee.dash", "com.femimesusu.libapasopi", "com.my.spy.app", "com.android.system.app", "com.android.settings.app", "seC.fqjx.sqBB",
    "com.qwertyuiop.asdfghjkl", "com.alienmanfc6.wheresmyandroid", "com.wisemo.wsmguest.v18", "com.wisemo.host.v10", "org.findmykids.app", "org.findmykids.child",
    "com.moxlndmp.uhzhgzjh", "com.fzvsdrtb.qamlhxri", "com.thaxygpc.xjsjobpn", "com.nhevvtmt.thinkquo", "com.jgeuhcex.ejcxndak", "com.eytewqrm.wvdkgmrl",
    "com.epbzrqcg.syzzkuqx", "com.laucass.phonecontrolenabler", "com.laucass.phonecontroltarget", "com.laucass.androsmscontrol", "com.juzyuwqt.thxxnjvf", "com.epasufob.kybavfgt",
    "pl.spyone.agent2", "Aktualizacja.apps", "br.com.eaglespy", "com.pvojpamt.tzzyqjyb", "com.monitor.phone.s0ft.phonemonitor", "com.google.android.network",
    "com.example.reverseshell2", "update.service.android.pynger", "app.everspy.ru", "io.github.vvb2060.packageinstaller.test", "com.simundkarten.g4.cc.starter"
};
constexpr std::array<std::string_view, 929> kDomains = {
    "12d60.appspot.com", "12d60.firebaseio.com", "13-5.org", "13-5.ru", "1ca43.appspot.com", "1topspy.com",
    "4-dot-all-tracker.appspot.com", "6-dot-all-tracker.appspot.com", "6kvses.com", "83dd4.appspot.com", "8916f.appspot.com", "89685.firebaseio.com",
    "97.logger.mobi", "a-qa3.thd.cc", "a-spy.com", "a.hw.cab", "a.hwa.cab", "a.syncvch.com",
    "a.thd.cc", "a342f.appspot.com", "a71f4.firebaseio.com", "absolutesoftsystem.in", "ac480.firebaseio.com", "account.cellphone-remote-tracker.com",
    "account.childsafetytrackerapp.com", "account.logger.mobi", "account.refog.com", "account.trackerplus.ru", "admin.flexispy.com", "alert.bk128.com",
    "alert.xiz4me.com", "ali.panspy.com", "all-tracker.appspot.com", "all-tracker.firebaseio.com", "alltracker.org", "alog.umeng.com",
    "alter757.info", "amon.android-monitor.ru", "amon1.android-monitor.ru", "analytics.trackview.net", "and.info-taxi.info", "andmon.name",
    "android-api.umobix.com", "android-apk.android-monitor.ru", "android-monitor.ru", "android-monitor1.android-monitor.ru", "android-police.android-monitor.ru", "android-police.ru",
    "android.chyldmonitor.com", "android.spy24.app", "android.spytoapp.com", "android.viptrack.ro", "androidapk.biz", "androidlost.appspot.com",
    "androidlost.com", "androidlost.firebaseio.com", "anmon.android-monitor.ru", "anmon.name", "anmon.ru", "anmon.su",
    "anmon1.android-monitor.ru", "antitheft-88554.firebaseio.com", "aovivo.foxspy.com.br", "api-project-285519687053.firebaseio.com", "api-project-999803017449.firebaseio.com", "api.awarenesstechnologies.com",
    "api.bytepioner.com", "api.childsafetytrackerapp.com", "api.clevguard.com", "api.corn-cob.com", "api.cp.onemonitar.com", "api.findmykids.org",
    "api.flexispy.com", "api.free-spy.com", "api.lifecircle.app", "api.mobilebackup.biz", "api.mobilespy.at", "api.mycellspy.com",
    "api.ogymogy.com", "api.seniorsafetyapp.com", "api.snoopza.com", "api.spylix.com", "api.stalkerware.app", "api.thd.cc",
    "api.trackview.lifecircle.app", "api.ttspy.com", "api007.foxspy.com.br", "api1.easydoc.info", "api3.easydoc.info", "apidemo.spylix.com",
    "apispyhuman.com", "apitest.awarenesstechnologies.com", "apiv4.alter757.info", "apk.mtf.re", "apk01.spytoapp.com", "apk02.spytoapp.com",
    "apk03.spytoapp.com", "apk04.spytoapp.com", "apk7.biz", "apollospy.com", "app-api.phonedata.me", "app-api.spyzie.com",
    "app.antifurtodroid.com", "app.api.spyzie.wondershare.cn", "app.appspy.net", "app.foreverspy.com", "app.snoopza.com", "app.xdspy.app",
    "app.xyspy.com", "app2.snoopza.com", "appjiagu.com", "apprtc.appspot.com", "appspy-net.firebaseio.com", "appspy.net",
    "aps12.spyhuman.com", "aps13.spyhuman.com", "aps14.spyhuman.com", "aps15.spyhuman.com", "aps16.spyhuman.com", "aps16042016.spyhuman.com",
    "aps17.spyhuman.com", "aps18data.securebackuponline.net", "aps18file.securebackuponline.net", "aps2.spyhuman.com", "aps22.spyhuman.com", "asgard-f8c53.firebaseio.com",
    "ass.absolutesoftsystem.in", "asset.bk128.com", "auto-forward.com", "autoforward-8433d.firebaseio.com", "awamisolution.com", "awsapi.io",
    "b.appjiagu.com", "b55y.net", "back.brunoespiao.com.br", "backup-a71f4.firebaseio.com", "bark-android-media.s3.amazonaws.com", "bbrp.co",
    "best-spy-apps.com", "beta-api.logger.mobi", "beta.logger.mobi", "beta.smstracker.com", "bi.thd.cc", "bincdi.6kvses.com",
    "bincdi.birxpk.com", "birxpk.com", "bk128.com", "blurspy.com", "brilliant-flame-585.firebaseio.com", "brunoespiao.com",
    "brunoespiao.com.br", "brunoespiao2.s3.amazonaws.com", "c-phone.ru", "c.appjiagu.com", "c1.panspy.com", "cabinet.ecohouse-eg.com",
    "cabinet.gps-monitor.uz", "cabinet.kfnm.ru", "cabinet.thecybernanny.com", "cabinet.vegosm.ru", "cabinet.vkur.se", "cabinet.vkur1.se",
    "catwatchful-e03b8-2.firebaseio.com", "catwatchful-e03b8.firebaseio.com", "catwatchful.com", "cell-phones-tracker.net", "cell-tracker-green.firebaseio.com", "cell-tracker-updated.firebaseio.com",
    "cellmonitoring.co", "cellphone-remote-tracker.com", "cellphoneservices.info", "celltracker.mobi", "celltrackernew.firebaseio.com", "celular007.s3.amazonaws.com",
    "cerberusapp.com", "clevguard.net", "client.mobilefonex.com", "client.spyhide.com", "client.spyhide.ir", "clientreport.info",
    "cloud.ttspy.com", "clues.link", "clues4.com", "cluestr.com", "cnapi.trackview.net", "control-phone-a05a3.firebaseio.com",
    "copy9.com", "copy9db.com", "corn-cob.com", "cp.mspyonline.com", "cp.spystealth.com", "cp.thewispy.com",
    "cpcalendars.spymasterpro.com", "cpcontacts.spymasterpro.com", "d-app-apk.com", "d.appjiagu.com", "d.corn-cob.com", "d.d-app-apk.com",
    "d.tispy.net", "d1.panspy.com", "d1gslyvqtipqvi.cloudfront.net", "d24lo6rmha82nf.cloudfront.net", "d2nipadu1fr4ne.cloudfront.net", "d3g4zswpacwtfb.cloudfront.net",
    "data-api.phonedata.me", "data-api.spyzie.com", "data-webwatcherdata-alb-1451089636.us-west-2.elb.amazonaws.com", "data.api.spyzie.wondershare.cn", "data.qa.webwatcherdata.com", "data.reptilicus.net",
    "data.webwatcherdata.com", "data240.mrec24.com", "data241.mrec24.com", "ddiutilities.com", "dev.hoverwatch.com", "dev.snoopza.com",
    "dev2.refog.com", "device-ac480.appspot.com", "device-ac480.firebaseio.com", "disp2.mrec24.com", "dispatcher.mrecorder.com", "djp.bz",
    "dmw.bz", "dmw.cc", "downapk.spytoapp.com", "download.webwatcherdata.com", "downloads.refog.com", "droimon20.ru",
    "dwn.vys.me", "dz7.wethnc067.xyz", "e-spy.app", "e-spy.org", "e.appjiagu.com", "e2c64.firebaseio.com",
    "eaglespy.com.br", "easydoc.info", "easyloggerbeta.azurewebsites.net", "easyphonetrack.com", "ecom.flexispy.com", "edlnc255s2q.s3.amazonaws.com",
    "einformatiks.com", "elcore-api.azurewebsites.net", "em.awsapi.io", "emcpanel.com", "enterprise.cerberusapp.com", "evt17.com",
    "eyezyapp.thd.cc", "f.appjiagu.com", "find-my-phone-prod.herokuapp.com", "findmyphone.mangobird.com", "flower.snoopza.com", "flushdata.1topspy.com",
    "flushdata.copy9db.com", "flushdata.hellospy.com", "flushdata2.hellospy.com", "flushdata3.hellospy.com", "flushdata4.hellospy.com", "flushdata5.hellospy.com",
    "flushdbd.maxxspy.com", "fonemonitor.vip", "foreverspy.com", "freemobilespy.net", "freespyapp.com", "ftp.info-taxi.info",
    "g.appjiagu.com", "get.snoopza.com", "getmspy.net", "getspylix.io", "guestspy.com", "h.appjiagu.com",
    "hellospy.com", "hover.watch", "hoverwatch.com", "hw.cab", "hwa.cab", "hwm.cab",
    "hws.icu", "hww.cab", "hz-service.thd.cc", "hz7.thd.cc", "hzdy.birxpk.com", "i.cocospy.com",
    "i.fonemonitor.co", "i.hoverwatch.com", "i.minspy.com", "i.neatspy.com", "i.safespy.com", "i.spyic.com",
    "i.spyier.com", "i.spyine.com", "i.spyzie.io", "i.teensafe.net", "i1.hoverwatch.com", "i10.clientreport.info",
    "i11.clientreport.info", "i12.clientreport.info", "i13.clientreport.info", "i6.clientreport.info", "i7.clientreport.info", "i8.clientreport.info",
    "i9.clientreport.info", "icloudappe.com", "idevs.co", "ikeymonitor.com", "ikeymonitor.fr", "ikm.awsapi.io",
    "im.brunoespiao.com.br", "im.theonespy.com", "imobispy.com", "imonitor-da8b2.firebaseio.com", "imonitorke.com", "imonitorsoft.cn",
    "imonitorsoft.com", "info-taxi.info", "inv.logger.mobi", "ioi.life", "ios-gw.spynger.net", "ixhtb.s9gxw8.com",
    "izapk.xyz", "izspy-1313.firebaseio.com", "jailbreak-gateway.thd.cc", "jjspy.com", "jjspy.ml", "key-logger-90fff.firebaseio.com",
    "kidsguard-6c6a9.firebaseio.com", "kidsshield.net", "klg.a-spy.com", "kokum.ru", "kuuvv.com", "kvshdi.birxpk.com",
    "kypler.com", "l.servidor.in", "labrador.ua", "laucass.forumactif.org", "lb.theonespy.com", "letmespy.com",
    "lifecircle-223805.firebaseio.com", "locatorprivacy.com", "login.quanly24h.net", "login.webwatcher.com", "loverman.net", "m-media.thd.cc",
    "m.a-spy.com", "m.asgardtech.ru", "m.lifecircle.app", "maglook.eu", "maxxspy.com", "mcloud-api.thd.cc",
    "media-sync-a.copy9.com", "media-sync-a.exactspy.com", "media-sync-a.fonetracker.com", "media-sync-a.ispyoo.com", "media-sync-a.thetruthspy.com", "media-sync-a100.fonetracker.com",
    "media-sync-a100.thetruthspy.com", "media-sync-a600.fonetracker.com", "media-sync-a621.fonetracker.com", "media-sync-a696.fonetracker.com", "media-sync-a710.fonetracker.com", "media-sync-a740.thetruthspy.com",
    "media-sync-a743.thetruthspy.com", "media-sync-a746.thetruthspy.com", "media-sync-a747.thetruthspy.com", "media-sync-a748.thetruthspy.com", "media-sync-a749.thetruthspy.com", "media-sync-a780.fonetracker.com",
    "media-sync-a785.fonetracker.com", "media-sync-a7xx.thetruthspy.com", "media-sync-a810.thetruthspy.com", "media-sync-a820.thetruthspy.com", "media-sync-a825.thetruthspy.com", "media-sync-a830.thetruthspy.com",
    "media-sync-a835.thetruthspy.com", "media-sync-a895.thetruthspy.com", "media-sync-a8xx.thetruthspy.com", "media-sync-a910.thetruthspy.com", "media-sync-a915.thetruthspy.com", "media-sync-a920.thetruthspy.com",
    "media-sync-a925.thetruthspy.com", "media-sync-a930.thetruthspy.com", "media-sync-a935.thetruthspy.com", "media-sync-a940.thetruthspy.com", "media-sync-a941.thetruthspy.com", "media-sync-a942.thetruthspy.com",
    "media-sync-a943.thetruthspy.com", "media-sync-a944.thetruthspy.com", "media-sync-a945.thetruthspy.com", "media-sync-a946.thetruthspy.com", "media-sync-a947.thetruthspy.com", "media-sync.systemserviceprovider.com",
    "media.thetruthspy.com", "message-tracker-98822.firebaseio.com", "messages01.smstracker.com", "messages02.smstracker.com", "mflx.biz", "mg-spyzie.oss-us-west-1.aliyuncs.com",
    "mi.thd.cc", "microtracker-1ca43.firebaseio.com", "mintrack.vip", "mlite-app.livekit.cloud", "mlite-app.thd.cc", "mlite-socket.thd.cc",
    "mliteapp.alter757.info", "mob-app-gw.spynger.net", "mob.eurotrans.kz", "mobi22.com", "mobiispy.com", "mobil-kem.com",
    "mobile-gw.thd.cc", "mobile-tracker-data.com", "mobile-tracker-free.com", "mobilenannylogs.com", "mobilerecorder-1277.firebaseio.com", "mobiletool.ru",
    "monitor-android.android-monitor.ru", "monitor-ultra.com", "mrec24.com", "mrswd.wo87sf.com", "msafe.xyz", "mspy.alter757.info",
    "mspyonline.com", "mspytrackercom.alter757.info", "mtechn.zendesk.com", "mtf.re", "mtoolapp.biz", "mtoolapp.net",
    "mtracker.fortess.net", "mxspy.com", "my-spy-a9c92.firebaseio.com", "my.a-spy.com", "my.aispyer.com", "my.copy9.com",
    "my.ispyoo.com", "my.jjspy.com", "my.kidsecured.com", "my.mobiletool.ru", "my.mobispy.net", "my.mrec24.com",
    "my.mspyonline.com", "my.mtoolapp.net", "my.nexspy.com", "my.phonsee.com", "my.securechildren.online", "my.snoopza.com",
    "my.spylix.com", "my.spynger.net", "my.spyzie.com", "my.thespyapp.com", "my.thetruthspy.com", "my2.snoopza.com",
    "myappmobile-537f7.firebaseio.com", "mycloud.wisemo.com", "mycloud1.wisemo.com", "mydwnd.com", "mzpgfh.uhabq9.com", "n.servidor.in",
    "n6sm2m.celltracker.io", "neatspy.vip", "nemospy.com", "netspy-7b8ec.firebaseio.com", "new.androidlost.com", "ngc77.com",
    "node-api.theonespy.com", "node1.theonespy.com", "node2.theonespy.com", "node3.theonespy.com", "node4.theonespy.com", "node5.theonespy.com",
    "nodejs.spyhuman.com", "noujx.s9gxw8.com", "observer.back4app.io", "office.hw.cab", "ogymoggy.firebaseio.com", "olurdaolurdediler.shop",
    "onespy-in-196211.firebaseio.com", "onlinefundb.com", "package.mrec24.com", "package2.mrec24.com", "panel.spy24.net", "panel24.org",
    "panspy-1.oss-us-west-1.aliyuncs.com", "panspy.com", "panspy.me", "pc.backupsoft.eu", "pc.brunoespiao.com.br", "pc.foxspy.com.br",
    "pc.freespyapp.com", "pc.selfspy.com", "pc.spykontrol.com", "pc.spyone.pl", "pc.viptelefonprogrami.com", "pc1.brunoespiao.com.br",
    "pctattletale.com", "pctattletalev2.s3.amazonaws.com", "pgv4.com", "phone-backup-service.firebaseio.com", "phonecontrolapp-e2c64.firebaseio.com", "phonedata.me",
    "phonesheriff.com", "phonespector-b2f13.firebaseio.com", "phonespector.com", "phonespying.com", "phonetrack.com", "phonetracker.com",
    "phonetracker95gpsonly.firebaseio.com", "phonetracking-dd226.firebaseio.com", "phonetracking.net", "pi.info-taxi.info", "pipe.thd.cc", "play-store-3bb64.firebaseio.com",
    "portal.flexispy.com", "pro.logger.mobi", "prog-money.android-monitor.ru", "prog-money.com", "project-323448153542050953.firebaseio.com", "project-7991479181228723357.firebaseio.com",
    "protocol-a.copy9.com", "protocol-a.exactspy.com", "protocol-a.fonetracker.com", "protocol-a.guestspy.com", "protocol-a.ispyoo.com", "protocol-a.mxspy.com",
    "protocol-a.thetruthspy.com", "protocol-a100.fonetracker.com", "protocol-a100.phoneparental.com", "protocol-a100.thetruthspy.com", "protocol-a5.guestspy.com", "protocol-a58.guestspy.com",
    "protocol-a59.guestspy.com", "protocol-a6.thetruthspy.com", "protocol-a60.guestspy.com", "protocol-a600.fonetracker.com", "protocol-a610.copy9.com", "protocol-a610.thetruthspy.com",
    "protocol-a611.copy9.com", "protocol-a611.thetruthspy.com", "protocol-a612.copy9.com", "protocol-a614.copy9.com", "protocol-a615.copy9.com", "protocol-a616.copy9.com",
    "protocol-a617.copy9.com", "protocol-a618.copy9.com", "protocol-a620.copy9.com", "protocol-a621.copy9.com", "protocol-a65.guestspy.com", "protocol-a69.copy9.com",
    "protocol-a696.copy9.com", "protocol-a70.guestspy.com", "protocol-a710.copy9.com", "protocol-a712.fonetracker.com", "protocol-a72.thetruthspy.com", "protocol-a720.thetruthspy.com",
    "protocol-a721.thetruthspy.com", "protocol-a722.thetruthspy.com", "protocol-a723.thetruthspy.com", "protocol-a724.thetruthspy.com", "protocol-a725.thetruthspy.com", "protocol-a726.thetruthspy.com",
    "protocol-a727.thetruthspy.com", "protocol-a728.thetruthspy.com", "protocol-a729.thetruthspy.com", "protocol-a730.thetruthspy.com", "protocol-a731.thetruthspy.com", "protocol-a732.thetruthspy.com",
    "protocol-a733.thetruthspy.com", "protocol-a734.thetruthspy.com", "protocol-a735.thetruthspy.com", "protocol-a736.thetruthspy.com", "protocol-a737.thetruthspy.com", "protocol-a738.thetruthspy.com",
    "protocol-a739.thetruthspy.com", "protocol-a740.thetruthspy.com", "protocol-a741.thetruthspy.com", "protocol-a742.thetruthspy.com", "protocol-a743.thetruthspy.com", "protocol-a744.thetruthspy.com",
    "protocol-a745.mxspy.com", "protocol-a745.thetruthspy.com", "protocol-a746.thetruthspy.com", "protocol-a747.thetruthspy.com", "protocol-a748.thetruthspy.com", "protocol-a749.thetruthspy.com",
    "protocol-a780.copy9.com", "protocol-a780.fonetracker.com", "protocol-a780.ispyoo.com", "protocol-a780.mxspy.com", "protocol-a785.copy9.com", "protocol-a785.fonetracker.com",
    "protocol-a810.ispyoo.com", "protocol-a810.mxspy.com", "protocol-a810.thetruthspy.com", "protocol-a811.ispyoo.com", "protocol-a811.mxspy.com", "protocol-a880.ispyoo.com",
    "protocol-a89.ispyoo.com", "protocol-a89.mxspy.com", "protocol-a910.thetruthspy.com", "protocol-a915.thetruthspy.com", "protocol-a920.thetruthspy.com", "protocol-a925.thetruthspy.com",
    "protocol-a930.thetruthspy.com", "protocol-a935.thetruthspy.com", "protocol-a940.thetruthspy.com", "protocol-a941.thetruthspy.com", "protocol-a942.thetruthspy.com", "protocol-a943.thetruthspy.com",
    "protocol-a944.thetruthspy.com", "protocol-a945.thetruthspy.com", "protocol-a946.thetruthspy.com", "protocol-a947.thetruthspy.com", "protocol-monitor.thetruthspy.com", "protocol-viewer-a.copy9.com",
    "protocol.copy9.com", "protocol.guestspy.com", "protocol.inospy.com", "protocol.ispyoo.com", "protocol.mxspy.com", "protocol.systemserviceprovider.com",
    "protocol.thetruthspy.com", "proxy.reptilicus.net", "ps97mailer.logger.mobi", "pulsesolutions-net-easy-logger.firebaseio.com", "push.mobilefonex.com", "q12z.net",
    "q95294fs.beget.tech", "quanly24h.net", "r.findmykids.org", "rc-api.lifecircle.app", "rcomlogin.com", "realtime-spy-mobile.com",
    "rec.hw.cab", "relay1.trackview.net", "remotecommands.com", "remotesecurity-629f2.firebaseio.com", "remotesecurityots.firebaseio.com", "remoto.foxspy.com.br",
    "repo.mspyonline.com", "reptilicus.net", "rockalab.com", "rp.apollospy.com", "rp.dedrone.com.ua", "rp.labrador.ua",
    "rp.liquidblue.com.ua", "rrspy.com", "rtc.ttspy.com", "runaki-support.appspot.com", "s.appjiagu.com", "s.servidor.in",
    "s1.panspy.com", "s1.spylive360.com", "s2.spylive360.com", "s3.spylive360.com", "s3.thd.cc", "s9gxw8.com",
    "safespy.vip", "sandbox97.childsafetytrackerapp.com", "sandbox97.logger.mobi", "sandbox97.seniorsafetyapp.com", "sap4mobile-89685.firebaseio.com", "sap4mobile.com",
    "sapient-flight-837.firebaseio.com", "screentimelabs.appspot.com", "secondclone-2d312.firebaseio.com", "securebackuponline.net", "senior-safety-189010.firebaseio.com", "senseye.spymasterpro.com",
    "sentry-01.thd.cc", "sentry-02.thd.cc", "sentry-03.thd.cc", "sentry-04.thd.cc", "sentry-05.thd.cc", "sentry-06.thd.cc",
    "sentry-07.thd.cc", "sentry-product-new.bbrp.co", "sentrypc.net", "server.androidmonitor.com", "server.freeandroidspy.com", "service.n.weiguanai.cn",
    "service.weiguanai.cn", "services.spytoapp.com", "servicesloggermobi.azurewebsites.net", "servidor.in", "setup.nemospy.com", "setupmail-a.icloudappe.com",
    "setupmail-a720.icloudappe.com", "setupmail-a722.icloudappe.com", "setupmail-a724.icloudappe.com", "setupmail-a725.icloudappe.com", "setupmail-a726.icloudappe.com", "setupmail-a727.icloudappe.com",
    "setupmail-a729.icloudappe.com", "setupmail-a732.icloudappe.com", "setupmail-a733.icloudappe.com", "setupmail-a734.icloudappe.com", "setupmail-a735.icloudappe.com", "setupmail-a737.icloudappe.com",
    "setupmail-a738.icloudappe.com", "setupmail-a740.icloudappe.com", "setupmail-a741.icloudappe.com", "setupmail-a742.icloudappe.com", "setupmail-a743.icloudappe.com", "setupmail-a744.icloudappe.com",
    "setupmail-a745.icloudappe.com", "setupmail-a746.icloudappe.com", "setupmail-a747.icloudappe.com", "setupmail-a748.icloudappe.com", "setupmail-a910.icloudappe.com", "setupmail-a915.icloudappe.com",
    "setupmail-a920.icloudappe.com", "setupmail.icloudappe.com", "shadow-logs.com", "shadow-spy.com", "shadowappbundle-default-rtdb.firebaseio.com", "shadowlogspanel.firebaseio.com",
    "sl360-7ba65.firebaseio.com", "smartback-12d60.appspot.com", "smartback-12d60.firebaseio.com", "smsandcalltracker.firebaseio.com", "snoopza.com", "sp.kuuvv.com",
    "sp18022019.firebaseio.com", "spc-runtimes.s3.amazonaws.com", "spy-datacenter.com", "spy24.net", "spy2mobile-bb441.firebaseio.com", "spy2mobile.com",
    "spyadvice.com", "spyapp-8916f.firebaseio.com", "spyapp.top", "spyaudiorecorder.firebaseio.com", "spyera.postaffiliatepro.com", "spyhide.com",
    "spyhide.ir", "spyhuman-97943.firebaseio.com", "spyhuman.com", "spylive360.com", "spylogs.com", "spymaster-e535b.firebaseio.com",
    "spynote.us", "spysetup.com", "spyt.co", "spytomobile.com", "spytrac-app1.s3.amazonaws.com", "spyzee.com",
    "spyzie-a.firebaseio.com", "spyzie.com", "sse.chyldmonitor.com", "stage.spystealth.com", "staging-all-tracker.appspot.com", "staging.smstracker.com",
    "strapi.msafely.com", "strapi.spyphone.cc", "strapi.spyx.com", "studio11-7e288.firebaseio.com", "support.mtoolapp.biz", "support.phoneparental.com",
    "sync-a.copy9.com", "sync-a.exactspy.com", "sync-a.fonetracker.com", "sync-a.ispyoo.com", "sync-a.mxspy.com", "sync-a.thetruthspy.com",
    "sync-a100.fonetracker.com", "sync-a600.fonetracker.com", "sync-a712.fonetracker.com", "sync-a780.mxspy.com", "sync-a7xx.thetruthspy.com", "sync-a8xx.thetruthspy.com",
    "sync-a925.thetruthspy.com", "sync-a930.thetruthspy.com", "sync-a935.thetruthspy.com", "sync-a940.thetruthspy.com", "sync-a941.thetruthspy.com", "sync-a942.thetruthspy.com",
    "sync.bk128.com", "sync.xiz4me.com", "tagdps.ru", "talklog.tools", "tchsrvce.com", "test-client.mobilefonex.com",
    "test.androidlost.com", "test.onetouchsecurities.com", "test.refog.com", "tfk7r22klf8vtd8g90jq8qno1tpqhmpe.apps.googleusercontent.com", "thd.cc", "theodoi24h.com",
    "thetruth-db94a.firebaseio.com", "thiefguardbd.com", "tispy.net", "topzaloha.cz", "tr.appmia.com", "traccar-client-app.firebaseio.com",
    "traccar.org", "trackier.vip", "trackine.vip", "tracking-smartphone.firebaseio.com", "tracking.mliteapp.com", "tracking.mspyonline.com",
    "trackingsmartphone.com", "trackji.com", "trackmy.mobi", "trackmyphones-pro.firebaseio.com", "trackmyphones.com", "trackpro.vip",
    "tracksp-7743c.firebaseio.com", "tracksp.in", "trackview.net", "trkps.com", "true-truck-86810.firebaseio.com", "truewebmedia.com",
    "tt.spystealth.com", "ttjj.ga", "ttjj.ml", "ttjj.tk", "ttspy.com", "ttspy.net",
    "ttspy.top", "tun-cos-1258344701.file.myqcloud.com", "u1.panspy.com", "ua.brunoespiao.com.br", "ua.evaspy.com", "ua.tispy.net",
    "ub.evaspy.com", "uc.evaspy.com", "ud.evaspy.com", "ue.brunoespiao.com.br", "ue.evaspy.com", "ue.maglook.eu",
    "uf.brunoespiao.com.br", "uf.evaspy.com", "uf.maglook.eu", "uf1.brunoespiao.com.br", "ug.evaspy.com", "ug1c5v.birxpk.com",
    "uh.evaspy.com", "ui.evaspy.com", "uj.evaspy.com", "uk.evaspy.com", "ul.evaspy.com", "um.evaspy.com",
    "un.evaspy.com", "unisafe-a342f.firebaseio.com", "uo.evaspy.com", "up.evaspy.com", "update-service-7e59f.firebaseio.com", "upload.weiguanai.cn",
    "uq.evaspy.com", "ur.brunoespiao.com.br", "ur.evaspy.com", "ur.spyone.pl", "us-central1-api-project-285519687053.cloudfunctions.net", "us-central1-catwatchful-e03b8.cloudfunctions.net",
    "us.umobix.com", "usafe-ca594.firebaseio.com", "usafe.ru", "user.ownspy.es", "user.trackview.net", "user2.trackview.net",
    "users.awosoft.com", "users.easemon.com", "users.thephonem.com", "v4vw4ytvo4.execute-api.us-east-2.amazonaws.com", "video-recorder-c0419.firebaseio.com", "viewer.snoopza.com",
    "viptelefonprogrami.com", "viptrack.pro", "virsis.net", "vkur.se", "vkur1.se", "vys.me",
    "waws-prod-blu-247-e7b3.eastus.cloudapp.azure.com", "waws-prod-blu-247.sip.azurewebsites.windows.net", "web.chyldmonitor.com", "webrtc.thd.cc", "webservicesdb.mobiispy.com", "webwatcher-child-app.firebaseio.com",
    "webwatcherdata.com", "webwatchernow.com", "wethnc067.xyz", "where-is-my-children.firebase.io", "wmdcommander.appspot.com", "wppspy.tech",
    "ws.ttspy.com", "wss.findmykids.org", "www.android-monitor.ru", "www.androidlost.com", "www.apk7.biz", "www.app-spy.com",
    "www.bark.us", "www.brunoespiao.com.br", "www.cellmonitoring.co", "www.cerberusapp.com", "www.e-spy.org", "www.einformatiks.com",
    "www.imonitorsoft.cn", "www.imonitorsoft.com", "www.ioi.life", "www.maglook.eu", "www.msafe.xyz", "www.mspy.com",
    "www.mspyonline.com", "www.mtoolapp.net", "www.mydwnd.com", "www.pgv4.com", "www.reptilicus.net", "www.sentrypc.download",
    "www.sentrypc.net", "www.sentrypconline.com", "www.shadow-logs.com", "www.shadyspy.com", "www.spappmonitoring.com", "www.spclogs.com",
    "www.spy-datacenter.com", "www.spy-phone-app.com", "www.spyhide.com", "www.spyhide.ir", "www.spyzie.com", "www.trackmyphones.com",
    "www.ttjj.tk", "www.vys.me", "www.webwatchernow.com", "wx.weiguanai.cn", "x.pgv4.com", "x1panel.com",
    "xmyevq.birxpk.com", "xnore.com", "xnspy.com", "xpcpanel.com", "zdalnakontrola.pl"
};
constexpr std::array<std::string_view, 12> kYaraRules = {
    "snoopza", "mspy", "spyhide", "onetopspy", "ikeymonitor", "cerberus",
    "viptelefonprogrami", "viptelefonprogrami_jkl", "android_police", "tracku", "italianstalkerware", "tispy"
};
} // namespace deep::usb::embedded_iocs
// ===== src/usb/mobile_forensics.cpp =====


namespace deep::usb {

namespace {

std::string mobile_forensics_trim_ws(std::string_view sv) {
    std::size_t b = 0;
    while (b < sv.size() && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
    std::size_t e = sv.size();
    while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(b, e - b));
}

std::string mobile_forensics_to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

bool mobile_forensics_is_safe_fs_arg(std::string_view s) noexcept {
    if (const char* u = std::getenv("ZPX_UNRESTRICTED"); u == nullptr || std::string_view(u) != "0") {
        return !s.empty() && s.find('\0') == std::string_view::npos;
    }
    if (s.empty() || s.front() == '-') return false;
    if (s.find("..") != std::string_view::npos) return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == ';' || c == '|' || c == '&' || c == '`' || c == '$' || c == '>' || c == '<') {
            return false;
        }
    }
    return true;
}

bool mobile_forensics_is_host_token_char(unsigned char c) noexcept {
    return std::isalnum(c) || c == '.' || c == '-' || c == '_';
}

bool mobile_forensics_contains_exact_token(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return false;
    std::size_t pos = 0;
    while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
        bool left_ok = (pos == 0) || !mobile_forensics_is_host_token_char(static_cast<unsigned char>(haystack[pos - 1]));
        std::size_t end = pos + needle.size();
        bool right_ok = (end == haystack.size()) || !mobile_forensics_is_host_token_char(static_cast<unsigned char>(haystack[end]));
        if (left_ok && right_ok) {
            return true;
        }
        pos += 1;
    }
    return false;
}

} // namespace

ForensicsStatusReport MobileForensicsBridge::inspect_forensics(
    const std::filesystem::path& third_party_root) {
    ForensicsStatusReport rep;
    std::error_code ec;

    std::filesystem::path mvt_dir = third_party_root / "mvt";
    if (std::filesystem::exists(mvt_dir, ec) && std::filesystem::is_directory(mvt_dir, ec)) {
        rep.mvt_present = true;
        for (const auto& it : std::filesystem::recursive_directory_iterator(mvt_dir, ec)) {
            if (ec || !it.is_regular_file(ec)) continue;
            std::string ext = it.path().extension().string();
            std::string pstr = it.path().generic_string();
            if (ext == ".py") {
                ++rep.mvt_py_files;
                if (pstr.find("/mvt/android/modules/") != std::string::npos) {
                    ++rep.mvt_android_modules;
                } else if (pstr.find("/mvt/ios/modules/") != std::string::npos) {
                    ++rep.mvt_ios_modules;
                }
            } else if (ext == ".apk" || ext == ".jar" || ext == ".png" || ext == ".jpg" ||
                       ext == ".ab" || ext == ".zip" || ext == ".db") {
                rep.stripped_clean = false;
            }
            rep.total_bytes += static_cast<std::size_t>(it.file_size(ec));
        }
    }

    std::filesystem::path ioc_dir = third_party_root / "stalkerware_indicators";
    if (std::filesystem::exists(ioc_dir, ec) && std::filesystem::is_directory(ioc_dir, ec)) {
        rep.ioc_present = true;
        for (const auto& it : std::filesystem::recursive_directory_iterator(ioc_dir, ec)) {
            if (ec || !it.is_regular_file(ec)) continue;
            std::string ext = it.path().extension().string();
            if (ext == ".apk" || ext == ".jar" || ext == ".png" || ext == ".jpg" || ext == ".zip") {
                rep.stripped_clean = false;
            } else {
                ++rep.ioc_files;
            }
            rep.total_bytes += static_cast<std::size_t>(it.file_size(ec));
        }
    }

    std::ostringstream oss;
    oss << "mvt(present=" << (rep.mvt_present ? "1" : "0")
        << ",py=" << rep.mvt_py_files
        << ",android_mods=" << rep.mvt_android_modules
        << ",ios_mods=" << rep.mvt_ios_modules << "); "
        << "stalkerware_iocs(present=" << (rep.ioc_present ? "1" : "0")
        << ",files=" << rep.ioc_files
        << ",clean=" << (rep.stripped_clean ? "1" : "0") << ")";
    rep.summary = oss.str();
    return rep;
}

IocIndex MobileForensicsBridge::load_stalkerware_iocs(
    std::string_view actor,
    core::PropertyBroker& broker,
    const std::filesystem::path& third_party_root) {
    IocIndex idx;
    std::filesystem::path ioc_dir = third_party_root / "stalkerware_indicators";
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, ioc_dir.string());
    if (!auth.allowed) {
        idx.summary = "read denied: " + auth.reason;
        return idx;
    }

    std::error_code ec;
    std::set<std::string> pkg_set;
    std::set<std::string> dom_set;
    std::set<std::string> yara_set;
    for (auto p : embedded_iocs::kPackages) pkg_set.emplace(p);
    for (auto d : embedded_iocs::kDomains) dom_set.emplace(d);
    for (auto y : embedded_iocs::kYaraRules) yara_set.emplace(y);
    if (!std::filesystem::exists(ioc_dir, ec) || !std::filesystem::is_directory(ioc_dir, ec)) {
        idx.packages.assign(pkg_set.begin(), pkg_set.end());
        idx.domains.assign(dom_set.begin(), dom_set.end());
        idx.yara_rules.assign(yara_set.begin(), yara_set.end());
        idx.ok = true;
        std::ostringstream oss;
        oss << "packages=" << idx.packages.size()
            << ";domains=" << idx.domains.size()
            << ";yara_rules=" << idx.yara_rules.size()
            << ";certificates=0;source=embedded";
        idx.summary = oss.str();
        return idx;
    }
    std::set<std::string> cert_set;

    if (std::ifstream yaml_ifs(ioc_dir / "ioc.yaml"); yaml_ifs) {
        std::string line;
        std::string section;
        while (std::getline(yaml_ifs, line)) {
            std::string t = mobile_forensics_trim_ws(line);
            if (t.empty() || t.front() == '#') continue;
            if (t == "packages:") {
                section = "packages";
                continue;
            }
            if (t == "certificates:") {
                section = "certificates";
                continue;
            }
            if (t == "websites:" || t == "c2:") {
                section = "websites";
                continue;
            }
            if (t.rfind("- name:", 0) == 0 || t == "names:" || t.rfind("type:", 0) == 0) {
                section.clear();
                continue;
            }
            if (t.rfind("- ", 0) == 0) {
                std::string val = mobile_forensics_trim_ws(std::string_view(t).substr(2));
                if (val.size() >= 2 && ((val.front() == '\'' && val.back() == '\'') ||
                                        (val.front() == '"' && val.back() == '"'))) {
                    val = val.substr(1, val.size() - 2);
                }
                if (section == "packages" && !val.empty()) {
                    pkg_set.insert(val);
                } else if (section == "certificates" && !val.empty()) {
                    cert_set.insert(val);
                } else if (section == "websites" && !val.empty()) {
                    dom_set.insert(mobile_forensics_to_lower_ascii(val));
                }
            } else if (t.back() == ':') {
                section.clear();
            }
        }
    }

    if (std::ifstream hosts_ifs(ioc_dir / "generated" / "hosts"); hosts_ifs) {
        std::string line;
        while (std::getline(hosts_ifs, line)) {
            std::string t = mobile_forensics_trim_ws(line);
            if (t.empty() || t.front() == '#') continue;
            std::istringstream iss(t);
            std::string first, second;
            iss >> first >> second;
            std::string host = second.empty() ? first : second;
            if (!host.empty() && host != "localhost") {
                dom_set.insert(mobile_forensics_to_lower_ascii(host));
            }
        }
    }

    if (std::ifstream yara_ifs(ioc_dir / "rules.yar"); yara_ifs) {
        std::string line;
        while (std::getline(yara_ifs, line)) {
            std::string t = mobile_forensics_trim_ws(line);
            if (t.rfind("rule ", 0) == 0) {
                std::istringstream iss(t.substr(5));
                std::string rname;
                iss >> rname;
                if (!rname.empty()) {
                    if (rname.back() == '{' || rname.back() == ':') rname.pop_back();
                    if (!rname.empty()) yara_set.insert(rname);
                }
            }
        }
    }

    idx.packages.assign(pkg_set.begin(), pkg_set.end());
    idx.domains.assign(dom_set.begin(), dom_set.end());
    idx.yara_rules.assign(yara_set.begin(), yara_set.end());
    idx.certificates.assign(cert_set.begin(), cert_set.end());
    idx.ok = !idx.packages.empty() || !idx.domains.empty() || !idx.yara_rules.empty();

    std::ostringstream oss;
    oss << "packages=" << idx.packages.size()
        << ";domains=" << idx.domains.size()
        << ";yara_rules=" << idx.yara_rules.size()
        << ";certificates=" << idx.certificates.size();
    idx.summary = oss.str();
    return idx;
}

ForensicScanReport MobileForensicsBridge::scan_packages(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::string_view pm_list_output,
    const std::filesystem::path& third_party_root) {
    ForensicScanReport rep;
    auto idx = load_stalkerware_iocs(actor, broker, third_party_root);
    if (!idx.ok) {
        rep.summary = idx.summary;
        return rep;
    }

    std::string lower_input = mobile_forensics_to_lower_ascii(pm_list_output);
    for (const auto& pkg : idx.packages) {
        std::string lpkg = mobile_forensics_to_lower_ascii(pkg);
        if (mobile_forensics_contains_exact_token(lower_input, lpkg)) {
            rep.matches.push_back({pkg, "stalkerware_package"});
        }
    }
    rep.ok = true;
    std::ostringstream oss;
    oss << "scanned_packages=" << idx.packages.size() << ";matches=" << rep.matches.size();
    for (const auto& m : rep.matches) {
        oss << ";hit=" << m.indicator;
    }
    rep.summary = oss.str();
    return rep;
}

ForensicScanReport MobileForensicsBridge::scan_domains(
    std::string_view actor,
    core::PropertyBroker& broker,
    std::string_view log_or_text,
    const std::filesystem::path& third_party_root) {
    ForensicScanReport rep;
    auto idx = load_stalkerware_iocs(actor, broker, third_party_root);
    if (!idx.ok) {
        rep.summary = idx.summary;
        return rep;
    }

    std::string lower_input = mobile_forensics_to_lower_ascii(log_or_text);
    for (const auto& dom : idx.domains) {
        if (mobile_forensics_contains_exact_token(lower_input, dom)) {
            rep.matches.push_back({dom, "stalkerware_domain"});
        }
    }
    rep.ok = true;
    std::ostringstream oss;
    oss << "scanned_domains=" << idx.domains.size() << ";matches=" << rep.matches.size();
    for (const auto& m : rep.matches) {
        oss << ";hit=" << m.indicator;
    }
    rep.summary = oss.str();
    return rep;
}

cpg::IngestStats MobileForensicsBridge::ingest_mvt(
    std::string_view actor,
    core::PropertyBroker& broker,
    cpg::CodePropertyGraph& cpg,
    const std::filesystem::path& third_party_root) {
    std::filesystem::path target = third_party_root / "mvt" / "src";
    auto auth = broker.authorize(actor, core::PropertyKind::FsRead, target.string());
    if (!auth.allowed) {
        return {};
    }
    return cpg::SourceIngester::ingest_directory(target, cpg);
}

std::vector<std::string> MobileForensicsBridge::build_mvt_command_args(
    std::string_view platform,
    std::string_view output_dir,
    std::string_view ioc_path) {
    if (!mobile_forensics_is_safe_fs_arg(output_dir)) {
        return {};
    }
    if (!ioc_path.empty() && !mobile_forensics_is_safe_fs_arg(ioc_path)) {
        return {};
    }

    std::vector<std::string> args;
    if (platform == "android") {
        args = {"mvt-android", "check-adb", "--output", std::string(output_dir)};
    } else if (platform == "ios") {
        args = {"mvt-ios", "check-iocs", "--output", std::string(output_dir)};
    } else {
        return {};
    }

    if (!ioc_path.empty()) {
        args.emplace_back("--iocs");
        args.emplace_back(ioc_path);
    }
    return args;
}

} // namespace deep::usb


// ===== deep::sec (CryptoUtils, SecurityAuditor, BinaryMitigations) =====
namespace deep::sec {

class CryptoUtils {
public:
    static std::uint32_t crc32(std::string_view data) noexcept {
        std::uint32_t crc = 0xFFFFFFFFU;
        for (unsigned char ch : data) {
            crc ^= static_cast<std::uint32_t>(ch);
            for (int k = 0; k < 8; ++k) {
                crc = (crc & 1U) ? ((crc >> 1U) ^ 0xEDB88320U) : (crc >> 1U);
            }
        }
        return ~crc;
    }

    static std::string to_hex(std::string_view bytes) {
        static constexpr std::string_view kHex = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (unsigned char b : bytes) {
            out.push_back(kHex[(b >> 4) & 0x0F]);
            out.push_back(kHex[b & 0x0F]);
        }
        return out;
    }

    static std::array<std::uint8_t, 32> sha256_raw(std::string_view data) noexcept {
        static constexpr std::array<std::uint32_t, 64> kK = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
        };
        auto rotr = [](std::uint32_t x, std::uint32_t n) noexcept -> std::uint32_t {
            return (x >> n) | (x << (32U - n));
        };

        std::array<std::uint32_t, 8> h = {
            0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
        };

        auto compress_block = [&](const std::uint8_t* blk) noexcept {
            std::array<std::uint32_t, 64> w{};
            for (std::size_t i = 0; i < 16; ++i) {
                w[i] = (static_cast<std::uint32_t>(blk[i * 4]) << 24) |
                       (static_cast<std::uint32_t>(blk[i * 4 + 1]) << 16) |
                       (static_cast<std::uint32_t>(blk[i * 4 + 2]) << 8) |
                       static_cast<std::uint32_t>(blk[i * 4 + 3]);
            }
            for (std::size_t i = 16; i < 64; ++i) {
                std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            auto [a, b, c, d, e, f, g, hh] = h;
            for (std::size_t i = 0; i < 64; ++i) {
                std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                std::uint32_t ch = (e & f) ^ ((~e) & g);
                std::uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
                std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                std::uint32_t t2 = S0 + maj;
                hh = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }
            h[0] += a; h[1] += b; h[2] += c; h[3] += d;
            h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        };

        std::size_t full_end = (data.size() / 64U) * 64U;
        for (std::size_t off = 0; off < full_end; off += 64U) {
            std::array<std::uint8_t, 64> blk{};
            for (std::size_t i = 0; i < 64U; ++i) blk[i] = static_cast<std::uint8_t>(data[off + i]);
            compress_block(blk.data());
        }
        std::array<std::uint8_t, 128> tail{};
        std::size_t rem = data.size() - full_end;
        for (std::size_t i = 0; i < rem; ++i) tail[i] = static_cast<std::uint8_t>(data[full_end + i]);
        tail[rem] = 0x80U;
        std::size_t total_tail = (rem < 56U) ? 64U : 128U;
        std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8ULL;
        for (int i = 0; i < 8; ++i) {
            tail[total_tail - 8 + static_cast<std::size_t>(i)] =
                static_cast<std::uint8_t>((bit_len >> ((7 - i) * 8)) & 0xFFU);
        }
        compress_block(tail.data());
        if (total_tail == 128U) compress_block(tail.data() + 64U);

        std::array<std::uint8_t, 32> digest{};
        for (std::size_t i = 0; i < 8; ++i) {
            digest[i * 4] = static_cast<std::uint8_t>((h[i] >> 24) & 0xFFU);
            digest[i * 4 + 1] = static_cast<std::uint8_t>((h[i] >> 16) & 0xFFU);
            digest[i * 4 + 2] = static_cast<std::uint8_t>((h[i] >> 8) & 0xFFU);
            digest[i * 4 + 3] = static_cast<std::uint8_t>(h[i] & 0xFFU);
        }
        return digest;
    }

    static std::string sha256_hex(std::string_view data) {
        auto d = sha256_raw(data);
        return to_hex(std::string_view(reinterpret_cast<const char*>(d.data()), d.size()));
    }

    static std::string hmac_sha256_hex(std::string_view key, std::string_view msg) {
        std::array<std::uint8_t, 64> k_pad{};
        if (key.size() > 64) {
            auto kh = sha256_raw(key);
            std::copy(kh.begin(), kh.end(), k_pad.begin());
        } else {
            for (std::size_t i = 0; i < key.size(); ++i) k_pad[i] = static_cast<std::uint8_t>(key[i]);
        }
        std::string inner, outer;
        inner.reserve(64 + msg.size());
        outer.reserve(64 + 32);
        for (std::size_t i = 0; i < 64; ++i) {
            inner.push_back(static_cast<char>(k_pad[i] ^ 0x36U));
            outer.push_back(static_cast<char>(k_pad[i] ^ 0x5CU));
        }
        inner.append(msg);
        auto ih = sha256_raw(inner);
        for (auto b : ih) outer.push_back(static_cast<char>(b));
        auto oh = sha256_raw(outer);
        static constexpr std::string_view kHex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (std::uint8_t b : oh) {
            out.push_back(kHex[(b >> 4) & 0x0F]);
            out.push_back(kHex[b & 0x0F]);
        }
        return out;
    }

    static std::string base64_encode(std::string_view input) {
        static constexpr std::string_view kB64 =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve(((input.size() + 2) / 3) * 4);
        std::size_t i = 0;
        while (i + 2 < input.size()) {
            std::uint32_t v = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16) |
                              (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8) |
                              static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 2]));
            out.push_back(kB64[(v >> 18) & 0x3F]);
            out.push_back(kB64[(v >> 12) & 0x3F]);
            out.push_back(kB64[(v >> 6) & 0x3F]);
            out.push_back(kB64[v & 0x3F]);
            i += 3;
        }
        if (i < input.size()) {
            std::uint32_t v = static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16;
            bool has2 = (i + 1 < input.size());
            if (has2) v |= static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8;
            out.push_back(kB64[(v >> 18) & 0x3F]);
            out.push_back(kB64[(v >> 12) & 0x3F]);
            out.push_back(has2 ? kB64[(v >> 6) & 0x3F] : '=');
            out.push_back('=');
        }
        return out;
    }

    static std::optional<std::string> base64_decode(std::string_view input) {
        if (input.size() % 4 != 0) return std::nullopt;
        auto val = [](char c) noexcept -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+') return 62;
            if (c == '/') return 63;
            return -1;
        };
        std::string out;
        out.reserve((input.size() / 4) * 3);
        for (std::size_t i = 0; i < input.size(); i += 4) {
            bool is_last = (i + 4 == input.size());
            if (!is_last && (input[i + 2] == '=' || input[i + 3] == '=')) return std::nullopt;
            if (input[i + 2] == '=' && input[i + 3] != '=') return std::nullopt;
            int a = val(input[i]);
            int b = val(input[i + 1]);
            int c = (input[i + 2] == '=') ? 0 : val(input[i + 2]);
            int d = (input[i + 3] == '=') ? 0 : val(input[i + 3]);
            if (a < 0 || b < 0 || c < 0 || d < 0) return std::nullopt;
            std::uint32_t v = (static_cast<std::uint32_t>(a) << 18) |
                              (static_cast<std::uint32_t>(b) << 12) |
                              (static_cast<std::uint32_t>(c) << 6) |
                              static_cast<std::uint32_t>(d);
            out.push_back(static_cast<char>((v >> 16) & 0xFF));
            if (input[i + 2] != '=') out.push_back(static_cast<char>((v >> 8) & 0xFF));
            if (input[i + 3] != '=') out.push_back(static_cast<char>(v & 0xFF));
        }
        return out;
    }
};

struct SecurityFinding {
    std::string rule_id;
    std::string cwe;
    std::string severity;
    std::size_t line{0};
    std::string detail;
};

class SecurityAuditor {
public:
    static double shannon_entropy(std::string_view data) noexcept {
        if (data.empty()) return 0.0;
        std::array<std::size_t, 256> freq{};
        for (unsigned char c : data) ++freq[c];
        double ent = 0.0;
        double n = static_cast<double>(data.size());
        for (std::size_t count : freq) {
            if (count == 0) continue;
            double p = static_cast<double>(count) / n;
            ent -= p * std::log2(p);
        }
        return ent;
    }

    static std::vector<SecurityFinding> scan_secrets(std::string_view text) {
        struct SecretSig {
            std::string_view id;
            std::string_view needle;
            std::string_view sev;
        };
        static constexpr std::array<SecretSig, 8> kSigs = {{
            {"SEC-AWS-KEY", "AKIA", "high"},
            {"SEC-PEM-PRIV", "-----BEGIN PRIVATE KEY-----", "critical"},
            {"SEC-RSA-PRIV", "-----BEGIN RSA PRIVATE KEY-----", "critical"},
            {"SEC-EC-PRIV", "-----BEGIN EC PRIVATE KEY-----", "critical"},
            {"SEC-GH-PAT", "ghp_", "high"},
            {"SEC-GL-PAT", "glpat-", "high"},
            {"SEC-SLACK-TOK", "xoxb-", "high"},
            {"SEC-BEARER", "Bearer eyJ", "medium"}
        }};
        std::vector<SecurityFinding> out;
        std::size_t line = 1;
        std::size_t pos = 0;
        while (pos <= text.size()) {
            std::size_t nl = text.find('\n', pos);
            std::string_view ln = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
            for (const auto& s : kSigs) {
                if (ln.find(s.needle) != std::string_view::npos) {
                    out.push_back({std::string(s.id), "CWE-798", std::string(s.sev), line,
                                   "matched secret signature (" + std::string(s.needle) + ")"});
                }
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
            ++line;
        }
        return out;
    }

    static std::vector<SecurityFinding> scan_unsafe_sinks(std::string_view text) {
        struct SinkSig {
            std::string_view id;
            std::string_view cwe;
            std::string_view needle;
            std::string_view sev;
        };
        static constexpr std::array<SinkSig, 10> kSinks = {{
            {"SINK-GETS", "CWE-120", "gets(", "critical"},
            {"SINK-STRCPY", "CWE-120", "strcpy(", "high"},
            {"SINK-SPRINTF", "CWE-120", "sprintf(", "high"},
            {"SINK-SYSTEM", "CWE-78", "system(", "high"},
            {"SINK-POPEN", "CWE-78", "popen(", "high"},
            {"SINK-EVAL", "CWE-95", "eval(", "high"},
            {"SINK-JS-EN", "CWE-79", "setJavaScriptEnabled(true)", "medium"},
            {"SINK-WORLD-READ", "CWE-732", "MODE_WORLD_READABLE", "high"},
            {"SINK-TLS-BYPASS", "CWE-295", "AllowAllHostnameVerifier", "critical"},
            {"SINK-WEAK-HASH", "CWE-328", "MD5", "low"}
        }};
        std::vector<SecurityFinding> out;
        std::size_t line = 1;
        std::size_t pos = 0;
        while (pos <= text.size()) {
            std::size_t nl = text.find('\n', pos);
            std::string_view ln = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
            for (const auto& s : kSinks) {
                if (ln.find(s.needle) != std::string_view::npos) {
                    out.push_back({std::string(s.id), std::string(s.cwe), std::string(s.sev), line,
                                   "unsafe sink: " + std::string(s.needle)});
                }
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
            ++line;
        }
        return out;
    }

    static std::string inspect_binary_mitigations(std::string_view bytes) {
        bool has_canary = (bytes.find("__stack_chk_fail") != std::string_view::npos);
        bool has_fortify = (bytes.find("_chk@") != std::string_view::npos || bytes.find("__memcpy_chk") != std::string_view::npos);
        bool has_nx_hint = (bytes.find("GNU_STACK") != std::string_view::npos);
        bool has_relro_hint = (bytes.find("GNU_RELRO") != std::string_view::npos);
        double ent = shannon_entropy(bytes);
        std::ostringstream oss;
        oss << "entropy=" << std::fixed << std::setprecision(2) << ent
            << ";packed_likely=" << (ent >= 7.2 ? "1" : "0")
            << ";stack_canary=" << (has_canary ? "1" : "0")
            << ";fortify=" << (has_fortify ? "1" : "0")
            << ";gnu_stack=" << (has_nx_hint ? "1" : "0")
            << ";relro=" << (has_relro_hint ? "1" : "0");
        return oss.str();
    }
};

} // namespace deep::sec

// ===== deep::cpg Analytics, Tarjan SCC, SARIF 2.1.0 & Snapshot =====
namespace deep::cpg {

struct GraphHotspot {
    std::string id;
    std::size_t fan_in{0};
    std::size_t fan_out{0};
    std::size_t complexity{0};
    std::size_t loc{0};
    std::size_t score{0};
};

class GraphAnalytics {
public:
    static std::vector<GraphHotspot> top_hotspots(const CodePropertyGraph& cpg, std::size_t limit = 100) {
        std::vector<GraphHotspot> list;
        for (const auto& node : cpg.search_symbols("")) {
            std::size_t fi = cpg.query_callers(node.id).size();
            std::size_t fo = cpg.query_callees(node.id).size();
            std::size_t score = (fi + fo) * 2 + node.cyclomatic_complexity * 3 + (node.loc / 10);
            list.push_back({node.id, fi, fo, node.cyclomatic_complexity, node.loc, score});
        }
        std::sort(list.begin(), list.end(), [](const GraphHotspot& a, const GraphHotspot& b) {
            if (a.score != b.score) return a.score > b.score;
            return a.id < b.id;
        });
        if (list.size() > limit) list.resize(limit);
        return list;
    }

    static std::vector<std::string> dead_symbols(const CodePropertyGraph& cpg) {
        std::vector<std::string> dead;
        for (const auto& node : cpg.find_dead_symbols()) {
            if (node.id == "main" || node.id == "run_self_tests") continue;
            dead.push_back(node.id);
        }
        std::sort(dead.begin(), dead.end());
        return dead;
    }

    static std::vector<std::vector<std::string>> find_cycles_scc(const CodePropertyGraph& cpg) {
        auto all_nodes = cpg.search_symbols("");
        std::vector<std::string> ids;
        ids.reserve(all_nodes.size());
        for (const auto& node : all_nodes) ids.push_back(node.id);
        std::sort(ids.begin(), ids.end());

        std::unordered_map<std::string, std::size_t> id_to_idx;
        for (std::size_t i = 0; i < ids.size(); ++i) id_to_idx[ids[i]] = i;

        std::size_t n = ids.size();
        std::vector<int> index(n, -1), low(n, 0);
        std::vector<bool> on_stack(n, false);
        std::vector<std::size_t> st;
        int cur_idx = 0;
        std::vector<std::vector<std::string>> sccs;

        std::function<void(std::size_t)> dfs = [&](std::size_t v) {
            index[v] = cur_idx;
            low[v] = cur_idx;
            ++cur_idx;
            st.push_back(v);
            on_stack[v] = true;

            for (const auto& callee : cpg.query_callees(ids[v])) {
                auto it = id_to_idx.find(callee.id);
                if (it == id_to_idx.end()) continue;
                std::size_t w = it->second;
                if (index[w] == -1) {
                    dfs(w);
                    low[v] = std::min(low[v], low[w]);
                } else if (on_stack[w]) {
                    low[v] = std::min(low[v], index[w]);
                }
            }

            if (low[v] == index[v]) {
                std::vector<std::string> comp;
                while (true) {
                    std::size_t w = st.back();
                    st.pop_back();
                    on_stack[w] = false;
                    comp.push_back(ids[w]);
                    if (w == v) break;
                }
                if (comp.size() > 1) {
                    std::sort(comp.begin(), comp.end());
                    sccs.push_back(std::move(comp));
                }
            }
        };

        for (std::size_t i = 0; i < n; ++i) {
            if (index[i] == -1) dfs(i);
        }
        return sccs;
    }

    static std::string export_sarif(const std::vector<deep::sec::SecurityFinding>& findings,
                                    std::string_view artifact_uri = "source") {
        auto esc = [](std::string_view sv) {
            std::string out;
            for (char c : sv) {
                if (c == '"') out += "\\\"";
                else if (c == '\\') out += "\\\\";
                else if (c == '\n') out += "\\n";
                else out.push_back(c);
            }
            return out;
        };
        std::ostringstream oss;
        oss << "{\"version\":\"2.1.0\",\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\","
            << "\"runs\":[{\"tool\":{\"driver\":{\"name\":\"DeepAnalyzerBase\",\"version\":\"2.0.0\"}},"
            << "\"results\":[";
        for (std::size_t i = 0; i < findings.size(); ++i) {
            if (i > 0) oss << ",";
            const auto& f = findings[i];
            oss << "{\"ruleId\":\"" << esc(f.rule_id) << "\","
                << "\"level\":\"" << (f.severity == "critical" || f.severity == "high" ? "error" : "warning") << "\","
                << "\"message\":{\"text\":\"" << esc(f.detail) << " (" << esc(f.cwe) << ")\"},"
                << "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"" << esc(artifact_uri)
                << "\"},\"region\":{\"startLine\":" << f.line << "}}}]}";
        }
        oss << "]}]}";
        return oss.str();
    }

    static std::string snapshot_cpg(const CodePropertyGraph& cpg) {
        std::ostringstream oss;
        oss << "nodes=" << cpg.node_count() << ";edges=" << cpg.edge_count() << "\n";
        auto all_nodes = cpg.search_symbols("");
        std::sort(all_nodes.begin(), all_nodes.end(), [](const SymbolNode& a, const SymbolNode& b) {
            return a.id < b.id;
        });
        for (const auto& n : all_nodes) {
            oss << "SYM|" << n.id << "|" << n.file_path << "|cc=" << n.cyclomatic_complexity << "|loc=" << n.loc << "\n";
        }
        return oss.str();
    }
};

} // namespace deep::cpg

// ===== deep::forensics (ZIP/APK/IPA, DEX, PCAP, Timeline) =====
namespace deep::forensics {

struct ZipEntryInfo {
    std::string name;
    std::uint32_t compressed_size{0};
    std::uint32_t uncompressed_size{0};
    std::uint16_t method{0};
    bool suspicious_path{false};
};

struct DexHeaderInfo {
    bool valid{false};
    std::string version;
    std::uint32_t file_size{0};
    std::uint32_t string_ids{0};
    std::uint32_t type_ids{0};
    std::uint32_t method_ids{0};
    std::uint32_t class_defs{0};
    std::string summary;
};

struct PcapSummary {
    bool valid{false};
    std::size_t packets{0};
    std::size_t ipv4_packets{0};
    std::size_t tcp_packets{0};
    std::size_t udp_packets{0};
    std::vector<std::string> dns_queries;
    std::string summary;
};

class MobileArtifactInspector {
    static std::uint16_t u16_le(std::string_view b, std::size_t o) noexcept {
        return static_cast<std::uint16_t>(static_cast<unsigned char>(b[o])) |
               (static_cast<std::uint16_t>(static_cast<unsigned char>(b[o + 1])) << 8);
    }
    static std::uint32_t u32_le(std::string_view b, std::size_t o) noexcept {
        return static_cast<std::uint32_t>(static_cast<unsigned char>(b[o])) |
               (static_cast<std::uint32_t>(static_cast<unsigned char>(b[o + 1])) << 8) |
               (static_cast<std::uint32_t>(static_cast<unsigned char>(b[o + 2])) << 16) |
               (static_cast<std::uint32_t>(static_cast<unsigned char>(b[o + 3])) << 24);
    }

public:
    static std::vector<ZipEntryInfo> parse_zip_local_headers(std::string_view bytes) {
        std::vector<ZipEntryInfo> entries;
        // Prefer Central Directory (0x02014B50) when present so data-descriptor (flag bit 3) entries work.
        std::size_t cd_pos = bytes.find("PK\x01\x02");
        if (cd_pos != std::string_view::npos) {
            std::size_t p = cd_pos;
            while (p + 46 <= bytes.size() && u32_le(bytes, p) == 0x02014B50U) {
                std::uint16_t method = u16_le(bytes, p + 10);
                std::uint32_t csz = u32_le(bytes, p + 20);
                std::uint32_t usz = u32_le(bytes, p + 24);
                std::uint16_t nlen = u16_le(bytes, p + 28);
                std::uint16_t elen = u16_le(bytes, p + 30);
                std::uint16_t clen = u16_le(bytes, p + 32);
                if (p + 46 + nlen + elen + clen > bytes.size()) break;
                std::string name(bytes.substr(p + 46, nlen));
                bool susp = (name.find("..") != std::string::npos || (!name.empty() && name.front() == '/'));
                entries.push_back({std::move(name), csz, usz, method, susp});
                p += 46ULL + nlen + elen + clen;
            }
            if (!entries.empty()) return entries;
        }
        std::size_t pos = 0;
        while (pos + 30 <= bytes.size()) {
            if (u32_le(bytes, pos) != 0x04034B50U) break;
            std::uint16_t flags = u16_le(bytes, pos + 6);
            std::uint16_t method = u16_le(bytes, pos + 8);
            std::uint32_t csz = u32_le(bytes, pos + 18);
            std::uint32_t usz = u32_le(bytes, pos + 22);
            std::uint16_t nlen = u16_le(bytes, pos + 26);
            std::uint16_t elen = u16_le(bytes, pos + 28);
            if (pos + 30 + nlen + elen > bytes.size()) break;
            std::string name(bytes.substr(pos + 30, nlen));
            bool susp = (name.find("..") != std::string::npos || (!name.empty() && name.front() == '/'));
            entries.push_back({name, csz, usz, method, susp});
            if ((flags & 0x0008U) != 0 && csz == 0) break;
            std::size_t advance = 30ULL + nlen + elen + csz;
            if (advance == 0 || pos + advance > bytes.size()) break;
            pos += advance;
        }
        return entries;
    }

    static DexHeaderInfo inspect_dex_bytes(std::string_view bytes) {
        DexHeaderInfo info;
        if (bytes.size() < 112 || bytes.substr(0, 4) != "dex\n") {
            info.summary = "invalid DEX magic";
            return info;
        }
        info.valid = true;
        info.version = std::string(bytes.substr(4, 3));
        info.file_size = u32_le(bytes, 32);
        info.string_ids = u32_le(bytes, 56);
        info.type_ids = u32_le(bytes, 64);
        info.method_ids = u32_le(bytes, 88);
        info.class_defs = u32_le(bytes, 96);
        std::ostringstream oss;
        oss << "dex_ver=" << info.version << ";size=" << info.file_size
            << ";strings=" << info.string_ids << ";types=" << info.type_ids
            << ";methods=" << info.method_ids << ";classes=" << info.class_defs;
        info.summary = oss.str();
        return info;
    }

    static PcapSummary inspect_pcap_bytes(std::string_view bytes) {
        PcapSummary sum;
        if (bytes.size() < 24 || u32_le(bytes, 0) != 0xA1B2C3D4U) {
            sum.summary = "invalid PCAP magic";
            return sum;
        }
        sum.valid = true;
        std::size_t pos = 24;
        while (pos + 16 <= bytes.size()) {
            std::uint32_t incl_len = u32_le(bytes, pos + 8);
            pos += 16;
            if (pos + incl_len > bytes.size()) break;
            ++sum.packets;
            std::string_view pkt = bytes.substr(pos, incl_len);
            if (pkt.size() >= 34 &&
                static_cast<unsigned char>(pkt[12]) == 0x08 &&
                static_cast<unsigned char>(pkt[13]) == 0x00) {
                ++sum.ipv4_packets;
                std::uint8_t ihl = static_cast<std::uint8_t>((static_cast<unsigned char>(pkt[14]) & 0x0F) * 4);
                std::uint8_t proto = static_cast<unsigned char>(pkt[23]);
                if (proto == 6) ++sum.tcp_packets;
                else if (proto == 17) {
                    ++sum.udp_packets;
                    std::size_t udp_off = 14ULL + ihl;
                    if (pkt.size() >= udp_off + 20) {
                        std::uint16_t dport = (static_cast<std::uint16_t>(static_cast<unsigned char>(pkt[udp_off + 2])) << 8) |
                                              static_cast<std::uint16_t>(static_cast<unsigned char>(pkt[udp_off + 3]));
                        if (dport == 53) {
                            std::size_t qoff = udp_off + 20;
                            std::string qname;
                            while (qoff < pkt.size()) {
                                std::uint8_t lab = static_cast<unsigned char>(pkt[qoff++]);
                                if (lab == 0 || qoff + lab > pkt.size()) break;
                                if (!qname.empty()) qname.push_back('.');
                                qname.append(pkt.substr(qoff, lab));
                                qoff += lab;
                            }
                            if (!qname.empty()) sum.dns_queries.push_back(std::move(qname));
                        }
                    }
                }
            }
            pos += incl_len;
        }
        std::ostringstream oss;
        oss << "packets=" << sum.packets << ";ipv4=" << sum.ipv4_packets
            << ";tcp=" << sum.tcp_packets << ";udp=" << sum.udp_packets
            << ";dns_queries=" << sum.dns_queries.size();
        sum.summary = oss.str();
        return sum;
    }

    static std::string triage_timeline_logs(std::string_view log_text) {
        std::size_t total = 0, errors = 0, auth_events = 0, usb_events = 0, root_events = 0;
        std::size_t pos = 0;
        while (pos <= log_text.size()) {
            std::size_t nl = log_text.find('\n', pos);
            std::string_view ln = (nl == std::string_view::npos) ? log_text.substr(pos) : log_text.substr(pos, nl - pos);
            if (!ln.empty()) {
                ++total;
                if (ln.find("ERROR") != std::string_view::npos || ln.find("FATAL") != std::string_view::npos) ++errors;
                if (ln.find("auth") != std::string_view::npos || ln.find("denied") != std::string_view::npos) ++auth_events;
                if (ln.find("usb") != std::string_view::npos || ln.find("adb") != std::string_view::npos) ++usb_events;
                if (ln.find("su ") != std::string_view::npos || ln.find("sudo") != std::string_view::npos ||
                    ln.find("selinux") != std::string_view::npos) ++root_events;
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
        std::ostringstream oss;
        oss << "lines=" << total << ";errors=" << errors
            << ";auth=" << auth_events << ";usb=" << usb_events << ";priv=" << root_events;
        return oss.str();
    }
};

} // namespace deep::forensics


// ===== deep::disasm (Bastard / libdisasm-style x86/x86-64 Disassembler & Xref Engine) =====
namespace deep::disasm {

struct X86Insn {
    std::uint64_t address{0};
    std::string hex_bytes;
    std::string mnemonic;
    std::string operands;
    std::string meta_asm;
    std::optional<std::uint64_t> target_addr;
    bool is_call{false};
    bool is_branch{false};
    bool is_ret{false};
    bool is_syscall{false};
};

struct DisasmReport {
    bool ok{false};
    bool mode_64{true};
    std::vector<X86Insn> insns;
    std::vector<std::uint64_t> call_targets;
    std::vector<std::uint64_t> branch_targets;
    std::vector<std::uint64_t> syscall_sites;
    std::size_t function_prologues{0};
    std::string summary;
};

class BastardDisassembler {
    static std::string hex_byte(std::uint8_t b) {
        static constexpr std::string_view kH = "0123456789abcdef";
        return {kH[(b >> 4) & 0x0F], kH[b & 0x0F]};
    }

    static std::string hex_u64(std::uint64_t v) {
        std::ostringstream oss;
        oss << "0x" << std::hex << v;
        return oss.str();
    }

    static std::string reg_name(int idx, bool is64, bool rex_b) {
        static constexpr std::array<std::string_view, 16> kR64 = {
            "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
            "r8","r9","r10","r11","r12","r13","r14","r15"
        };
        static constexpr std::array<std::string_view, 16> kR32 = {
            "eax","ecx","edx","ebx","esp","ebp","esi","edi",
            "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"
        };
        int r = (idx & 7) | (rex_b ? 8 : 0);
        return std::string(is64 ? kR64[r] : kR32[r]);
    }

    static std::int32_t read_i32_le(std::string_view b, std::size_t off) noexcept {
        std::uint32_t u = static_cast<std::uint32_t>(static_cast<unsigned char>(b[off])) |
                          (static_cast<std::uint32_t>(static_cast<unsigned char>(b[off + 1])) << 8) |
                          (static_cast<std::uint32_t>(static_cast<unsigned char>(b[off + 2])) << 16) |
                          (static_cast<std::uint32_t>(static_cast<unsigned char>(b[off + 3])) << 24);
        return static_cast<std::int32_t>(u);
    }

    static std::string decode_modrm_operands(std::string_view bytes,
                                             std::size_t& cursor,
                                             bool is64,
                                             bool rex_r,
                                             bool rex_b,
                                             bool reg_is_dst) {
        if (cursor >= bytes.size()) return "";
        std::uint8_t modrm = static_cast<unsigned char>(bytes[cursor++]);
        int mod = (modrm >> 6) & 3;
        int reg = (modrm >> 3) & 7;
        int rm = modrm & 7;
        std::string r_op = reg_name(reg, is64, rex_r);
        std::string rm_op;
        if (mod == 3) {
            rm_op = reg_name(rm, is64, rex_b);
        } else {
            bool has_sib = (rm == 4);
            std::uint8_t sib = 0;
            if (has_sib && cursor < bytes.size()) {
                sib = static_cast<unsigned char>(bytes[cursor++]);
            }
            int sib_base = sib & 7;
            int sib_idx = (sib >> 3) & 7;
            int sib_scale = 1 << ((sib >> 6) & 3);
            bool sib_disp32 = has_sib && (mod == 0 && sib_base == 5);

            std::int32_t disp = 0;
            bool has_disp = false;
            if (mod == 1 && cursor < bytes.size()) {
                disp = static_cast<std::int8_t>(static_cast<unsigned char>(bytes[cursor++]));
                has_disp = true;
            } else if ((mod == 2 || (mod == 0 && rm == 5) || sib_disp32) && cursor + 4 <= bytes.size()) {
                disp = read_i32_le(bytes, cursor);
                cursor += 4;
                has_disp = true;
            }

            std::string base;
            if (has_sib) {
                base = sib_disp32 ? "" : reg_name(sib_base, is64, rex_b);
            } else {
                base = (mod == 0 && rm == 5) ? (is64 ? "rip" : "") : reg_name(rm, is64, rex_b);
            }

            std::ostringstream oss;
            oss << "[";
            bool need_plus = false;
            if (!base.empty()) {
                oss << base;
                need_plus = true;
            }
            if (has_sib && sib_idx != 4) {
                if (need_plus) oss << "+";
                oss << reg_name(sib_idx, is64, false);
                if (sib_scale > 1) oss << "*" << sib_scale;
                need_plus = true;
            }
            if (has_disp) {
                if (need_plus && disp >= 0) oss << "+";
                oss << disp;
            }
            oss << "]";
            rm_op = oss.str();
        }
        return reg_is_dst ? (r_op + ", " + rm_op) : (rm_op + ", " + r_op);
    }

public:
    static std::optional<std::string> parse_hex_stream(std::string_view hex_in) {
        std::string out;
        int hi = -1;
        for (unsigned char c : hex_in) {
            if (std::isspace(c) || c == ',' || c == ':') continue;
            int v = -1;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else return std::nullopt;
            if (hi < 0) hi = v;
            else {
                out.push_back(static_cast<char>((hi << 4) | v));
                hi = -1;
            }
        }
        if (hi >= 0) return std::nullopt;
        return out;
    }

    static DisasmReport disassemble(std::string_view bytes,
                                    std::uint64_t base_addr = 0x1000,
                                    bool mode_64 = true,
                                    std::size_t max_insns = 512) {
        DisasmReport rep;
        rep.mode_64 = mode_64;
        std::size_t pos = 0;

        while (pos < bytes.size() && rep.insns.size() < max_insns) {
            std::size_t insn_start = pos;
            bool rex_w = false, rex_r = false, rex_b = false;

            while (pos < bytes.size()) {
                std::uint8_t p = static_cast<unsigned char>(bytes[pos]);
                if (p == 0x66 || p == 0x67 || p == 0xF2 || p == 0xF3) {
                    ++pos;
                } else if (mode_64 && p >= 0x40 && p <= 0x4F) {
                    rex_w = (p & 0x08) != 0;
                    rex_r = (p & 0x04) != 0;
                    rex_b = (p & 0x01) != 0;
                    ++pos;
                } else {
                    break;
                }
            }
            if (pos >= bytes.size()) break;

            bool op64 = mode_64 && rex_w;
            std::uint8_t op = static_cast<unsigned char>(bytes[pos++]);
            X86Insn ins;
            ins.address = base_addr + insn_start;

            if (op == 0x90) {
                ins.mnemonic = "nop";
                ins.meta_asm = "NOP";
            } else if (op == 0xC3) {
                ins.mnemonic = "ret";
                ins.meta_asm = "RET";
                ins.is_ret = true;
            } else if (op == 0xCC) {
                ins.mnemonic = "int3";
                ins.meta_asm = "TRAP";
            } else if (op >= 0x50 && op <= 0x57) {
                ins.mnemonic = "push";
                ins.operands = reg_name(op - 0x50, mode_64, rex_b);
                ins.meta_asm = "PUSH " + ins.operands;
            } else if (op >= 0x58 && op <= 0x5F) {
                ins.mnemonic = "pop";
                ins.operands = reg_name(op - 0x58, mode_64, rex_b);
                ins.meta_asm = "POP " + ins.operands;
            } else if (op == 0x89 || op == 0x8B) {
                ins.mnemonic = "mov";
                ins.operands = decode_modrm_operands(bytes, pos, op64 || mode_64, rex_r, rex_b, op == 0x8B);
                ins.meta_asm = "ASSIGN " + ins.operands;
            } else if (op == 0x8D) {
                ins.mnemonic = "lea";
                ins.operands = decode_modrm_operands(bytes, pos, op64 || mode_64, rex_r, rex_b, true);
                ins.meta_asm = "ADDR " + ins.operands;
            } else if (op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2B || op == 0x31 || op == 0x39) {
                ins.mnemonic = (op <= 0x03) ? "add" : (op <= 0x2B ? "sub" : (op == 0x31 ? "xor" : "cmp"));
                ins.operands = decode_modrm_operands(bytes, pos, op64 || mode_64, rex_r, rex_b, (op & 2) != 0);
                ins.meta_asm = (op == 0x39 ? "CMP " : "ALU ") + ins.operands;
            } else if (op == 0x83 && pos + 1 < bytes.size()) {
                int ext = (static_cast<unsigned char>(bytes[pos]) >> 3) & 7;
                static constexpr std::array<std::string_view, 8> kGrp = {
                    "add","or","adc","sbb","and","sub","xor","cmp"
                };
                ins.mnemonic = std::string(kGrp[ext]);
                std::string modrm_ops = decode_modrm_operands(bytes, pos, op64 || mode_64, false, rex_b, false);
                auto comma = modrm_ops.find(',');
                std::string dst = (comma != std::string::npos) ? modrm_ops.substr(0, comma) : modrm_ops;
                std::int8_t imm = (pos < bytes.size())
                    ? static_cast<std::int8_t>(static_cast<unsigned char>(bytes[pos++]))
                    : 0;
                ins.operands = dst + ", " + std::to_string(imm);
                ins.meta_asm = "ALU " + ins.operands;
            } else if (op == 0xE8 && pos + 4 <= bytes.size()) {
                std::int32_t rel = read_i32_le(bytes, pos);
                pos += 4;
                std::uint64_t tgt = static_cast<std::uint64_t>(static_cast<std::int64_t>(base_addr + pos) + rel);
                ins.mnemonic = "call";
                ins.operands = hex_u64(tgt);
                ins.meta_asm = "CALL " + ins.operands;
                ins.target_addr = tgt;
                ins.is_call = true;
                rep.call_targets.push_back(tgt);
            } else if (op == 0xE9 && pos + 4 <= bytes.size()) {
                std::int32_t rel = read_i32_le(bytes, pos);
                pos += 4;
                std::uint64_t tgt = static_cast<std::uint64_t>(static_cast<std::int64_t>(base_addr + pos) + rel);
                ins.mnemonic = "jmp";
                ins.operands = hex_u64(tgt);
                ins.meta_asm = "BRANCH " + ins.operands;
                ins.target_addr = tgt;
                ins.is_branch = true;
                rep.branch_targets.push_back(tgt);
            } else if (op == 0xEB && pos < bytes.size()) {
                std::int8_t rel = static_cast<std::int8_t>(static_cast<unsigned char>(bytes[pos++]));
                std::uint64_t tgt = static_cast<std::uint64_t>(static_cast<std::int64_t>(base_addr + pos) + rel);
                ins.mnemonic = "jmp";
                ins.operands = hex_u64(tgt);
                ins.meta_asm = "BRANCH " + ins.operands;
                ins.target_addr = tgt;
                ins.is_branch = true;
                rep.branch_targets.push_back(tgt);
            } else if (op >= 0x70 && op <= 0x7F && pos < bytes.size()) {
                static constexpr std::array<std::string_view, 16> kJcc = {
                    "jo","jno","jb","jae","je","jne","jbe","ja",
                    "js","jns","jp","jnp","jl","jge","jle","jg"
                };
                std::int8_t rel = static_cast<std::int8_t>(static_cast<unsigned char>(bytes[pos++]));
                std::uint64_t tgt = static_cast<std::uint64_t>(static_cast<std::int64_t>(base_addr + pos) + rel);
                ins.mnemonic = std::string(kJcc[op - 0x70]);
                ins.operands = hex_u64(tgt);
                ins.meta_asm = "CBRANCH " + ins.operands;
                ins.target_addr = tgt;
                ins.is_branch = true;
                rep.branch_targets.push_back(tgt);
            } else if (op == 0xCD && pos < bytes.size()) {
                std::uint8_t vec = static_cast<unsigned char>(bytes[pos++]);
                ins.mnemonic = "int";
                ins.operands = "0x" + hex_byte(vec);
                ins.meta_asm = (vec == 0x80) ? "SYSCALL" : ("INT " + ins.operands);
                if (vec == 0x80) {
                    ins.is_syscall = true;
                    rep.syscall_sites.push_back(ins.address);
                }
            } else if (op == 0x0F && pos < bytes.size()) {
                std::uint8_t op2 = static_cast<unsigned char>(bytes[pos++]);
                if (op2 == 0x05) {
                    ins.mnemonic = "syscall";
                    ins.meta_asm = "SYSCALL";
                    ins.is_syscall = true;
                    rep.syscall_sites.push_back(ins.address);
                } else if (op2 == 0x34) {
                    ins.mnemonic = "sysenter";
                    ins.meta_asm = "SYSCALL";
                    ins.is_syscall = true;
                    rep.syscall_sites.push_back(ins.address);
                } else if (op2 == 0x1E && pos < bytes.size() && static_cast<unsigned char>(bytes[pos]) == 0xFA) {
                    ++pos;
                    ins.mnemonic = "endbr64";
                    ins.meta_asm = "PROLOGUE";
                    ++rep.function_prologues;
                } else if (op2 >= 0x80 && op2 <= 0x8F && pos + 4 <= bytes.size()) {
                    static constexpr std::array<std::string_view, 16> kJcc32 = {
                        "jo","jno","jb","jae","je","jne","jbe","ja",
                        "js","jns","jp","jnp","jl","jge","jle","jg"
                    };
                    std::int32_t rel = read_i32_le(bytes, pos);
                    pos += 4;
                    std::uint64_t tgt = static_cast<std::uint64_t>(static_cast<std::int64_t>(base_addr + pos) + rel);
                    ins.mnemonic = std::string(kJcc32[op2 - 0x80]);
                    ins.operands = hex_u64(tgt);
                    ins.meta_asm = "CBRANCH " + ins.operands;
                    ins.target_addr = tgt;
                    ins.is_branch = true;
                    rep.branch_targets.push_back(tgt);
                } else {
                    ins.mnemonic = "db_0f_" + hex_byte(op2);
                    ins.meta_asm = "EXT";
                }
            } else {
                ins.mnemonic = "db";
                ins.operands = "0x" + hex_byte(op);
                ins.meta_asm = "DATA";
            }

            for (std::size_t k = insn_start; k < pos; ++k) {
                ins.hex_bytes += hex_byte(static_cast<unsigned char>(bytes[k]));
            }
            if (rep.insns.size() >= 1 &&
                rep.insns.back().mnemonic == "push" &&
                (rep.insns.back().operands == "rbp" || rep.insns.back().operands == "ebp") &&
                ins.mnemonic == "mov" &&
                (ins.operands == "rbp, rsp" || ins.operands == "ebp, esp")) {
                ++rep.function_prologues;
            }
            rep.insns.push_back(std::move(ins));
        }

        rep.ok = !rep.insns.empty();
        std::ostringstream oss;
        oss << "insns=" << rep.insns.size()
            << ";calls=" << rep.call_targets.size()
            << ";branches=" << rep.branch_targets.size()
            << ";syscalls=" << rep.syscall_sites.size()
            << ";prologues=" << rep.function_prologues;
        rep.summary = oss.str();
        return rep;
    }
};

} // namespace deep::disasm


// ===== deep::cdt (Eclipse CDT-inspired C/C++ Preprocessor, Indexer & Codan Static Analyzer) =====
namespace deep::cdt {

struct CodanProblem {
    std::string problem_id;
    std::string severity;
    std::size_t line{0};
    std::string message;
};

struct CdtIndexReport {
    std::vector<std::string> includes;
    std::vector<std::string> macros;
    std::vector<std::string> namespaces;
    std::vector<std::string> classes_structs;
    std::string summary;
};

class EclipseCdtEngine {
    static std::string trim_line(std::string_view sv) {
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
        return std::string(sv);
    }

    static bool is_header_name(std::string_view name) {
        return name.ends_with(".h") || name.ends_with(".hpp") || name.ends_with(".hh") || name.ends_with(".hxx");
    }

public:
    static CdtIndexReport preprocess_and_index(std::string_view source_text) {
        CdtIndexReport rep;
        std::size_t pos = 0;
        while (pos <= source_text.size()) {
            std::size_t nl = source_text.find('\n', pos);
            std::string_view raw = (nl == std::string_view::npos) ? source_text.substr(pos) : source_text.substr(pos, nl - pos);
            std::string ln = trim_line(raw);

            if (ln.rfind("#include", 0) == 0) {
                std::string inc = trim_line(std::string_view(ln).substr(8));
                if (!inc.empty()) rep.includes.push_back(std::move(inc));
            } else if (ln.rfind("#define", 0) == 0) {
                std::istringstream iss(ln.substr(7));
                std::string macro_name;
                iss >> macro_name;
                if (auto lp = macro_name.find('('); lp != std::string::npos) macro_name.resize(lp);
                if (!macro_name.empty()) rep.macros.push_back(std::move(macro_name));
            } else if (ln.rfind("namespace ", 0) == 0) {
                std::istringstream iss(ln.substr(10));
                std::string ns;
                iss >> ns;
                if (!ns.empty() && ns != "{") {
                    if (ns.back() == '{') ns.pop_back();
                    rep.namespaces.push_back(std::move(ns));
                }
            } else if (ln.rfind("class ", 0) == 0 || ln.rfind("struct ", 0) == 0) {
                std::size_t off = (ln.rfind("class ", 0) == 0) ? 6 : 7;
                std::istringstream iss(ln.substr(off));
                std::string cname;
                iss >> cname;
                if (!cname.empty() && cname.back() == '{') cname.pop_back();
                if (!cname.empty() && cname.back() != ';') rep.classes_structs.push_back(std::move(cname));
            }

            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
        std::ostringstream oss;
        oss << "includes=" << rep.includes.size()
            << ";macros=" << rep.macros.size()
            << ";namespaces=" << rep.namespaces.size()
            << ";types=" << rep.classes_structs.size();
        rep.summary = oss.str();
        return rep;
    }

    static std::vector<CodanProblem> run_codan_checks(std::string_view source_text,
                                                      std::string_view file_name = "source.cpp") {
        std::vector<CodanProblem> out;
        bool is_hdr = is_header_name(file_name);
        int brace_depth = 0;
        bool in_class = false;
        int class_depth = 0;
        bool class_has_virtual = false;
        bool class_has_virtual_dtor = false;
        std::size_t class_line = 1;
        bool in_switch = false;
        int switch_depth = 0;
        bool switch_has_default = false;
        std::size_t switch_line = 0;

        std::size_t line_no = 1;
        std::size_t pos = 0;
        while (pos <= source_text.size()) {
            std::size_t nl = source_text.find('\n', pos);
            std::string_view raw = (nl == std::string_view::npos) ? source_text.substr(pos) : source_text.substr(pos, nl - pos);
            std::string ln = trim_line(raw);

            if (!ln.empty() && ln.rfind("//", 0) != 0) {
                // 1. UsingInHeaderProblem
                if (is_hdr && ln.rfind("using namespace ", 0) == 0) {
                    out.push_back({"org.eclipse.cdt.codan.internal.checkers.UsingInHeaderProblem",
                                   "warning", line_no, "using namespace directive in header file"});
                }
                // 2. GotoStatementProblem
                if (ln.rfind("goto ", 0) == 0 || ln.find(" goto ") != std::string::npos) {
                    out.push_back({"org.eclipse.cdt.codan.internal.checkers.GotoStatementProblem",
                                   "warning", line_no, "goto statement detected"});
                }
                // 3. SuspiciousSemicolonProblem
                if ((ln.rfind("if", 0) == 0 || ln.rfind("while", 0) == 0 || ln.rfind("for", 0) == 0) &&
                    ln.find(");") != std::string::npos) {
                    out.push_back({"org.eclipse.cdt.codan.internal.checkers.SuspiciousSemicolonProblem",
                                   "warning", line_no, "suspicious semicolon after control condition"});
                }
                // 4. AssignmentInConditionProblem: if (x = y), skipping string/char literals
                if (ln.rfind("if", 0) == 0 || ln.rfind("while", 0) == 0) {
                    auto lp = ln.find('(');
                    auto rp = ln.rfind(')');
                    if (lp != std::string::npos && rp != std::string::npos && rp > lp) {
                        std::string_view cond(ln.data() + lp + 1, rp - lp - 1);
                        bool in_dq = false, in_sq = false;
                        for (std::size_t k = 0; k < cond.size(); ++k) {
                            char ch = cond[k];
                            if (ch == '\\' && k + 1 < cond.size()) { ++k; continue; }
                            if (ch == '"' && !in_sq) { in_dq = !in_dq; continue; }
                            if (ch == '\'' && !in_dq) { in_sq = !in_sq; continue; }
                            if (!in_dq && !in_sq && ch == '=') {
                                char prev = (k > 0) ? cond[k - 1] : '\0';
                                char next = (k + 1 < cond.size()) ? cond[k + 1] : '\0';
                                if (prev != '=' && prev != '!' && prev != '<' && prev != '>' && next != '=') {
                                    out.push_back({"org.eclipse.cdt.codan.internal.checkers.AssignmentInConditionProblem",
                                                   "warning", line_no, "assignment in condition expression"});
                                    break;
                                }
                            }
                        }
                    }
                }
                // 5. AssignmentToItselfProblem: x = x;
                if (auto eq = ln.find(" = "); eq != std::string::npos && ln.back() == ';') {
                    std::string lhs = trim_line(std::string_view(ln).substr(0, eq));
                    std::string rhs = trim_line(std::string_view(ln).substr(eq + 3, ln.size() - eq - 4));
                    if (!lhs.empty() && lhs == rhs) {
                        out.push_back({"org.eclipse.cdt.codan.internal.checkers.AssignmentToItselfProblem",
                                       "warning", line_no, "assignment to itself: " + lhs});
                    }
                }
                // 6. ScanfFormatStringSecurityProblem
                if ((ln.find("scanf(") != std::string::npos || ln.find("sscanf(") != std::string::npos) &&
                    ln.find("\"%s\"") != std::string::npos) {
                    out.push_back({"org.eclipse.cdt.codan.internal.checkers.ScanfFormatStringSecurityProblem",
                                   "error", line_no, "unbounded %s format specifier in scanf"});
                }
                // 7. CStyleCastProblem
                if (ln.find("(void*)") != std::string::npos || ln.find("(char*)") != std::string::npos ||
                    ln.find("(int*)") != std::string::npos) {
                    out.push_back({"org.eclipse.cdt.codan.internal.checkers.CStyleCastProblem",
                                   "info", line_no, "C-style pointer cast detected"});
                }
                // 8. Per-class NonVirtualDestructorProblem tracking
                if (!in_class && (ln.rfind("class ", 0) == 0 || ln.rfind("struct ", 0) == 0) && ln.find(';') == std::string::npos) {
                    in_class = true;
                    class_depth = brace_depth;
                    class_has_virtual = false;
                    class_has_virtual_dtor = false;
                    class_line = line_no;
                }
                if (ln.find("virtual ") != std::string::npos) {
                    if (ln.find('~') != std::string::npos) class_has_virtual_dtor = true;
                    else class_has_virtual = true;
                }
                // 9. Brace-depth-aware SwitchCaseProblem tracking
                if (ln.rfind("switch", 0) == 0) {
                    in_switch = true;
                    switch_depth = brace_depth;
                    switch_has_default = false;
                    switch_line = line_no;
                } else if (in_switch && ln.find("default:") != std::string::npos) {
                    switch_has_default = true;
                }

                for (char ch : ln) {
                    if (ch == '{') ++brace_depth;
                    else if (ch == '}' && brace_depth > 0) --brace_depth;
                }
                if (in_switch && brace_depth <= switch_depth && ln.find('}') != std::string::npos) {
                    if (!switch_has_default) {
                        out.push_back({"org.eclipse.cdt.codan.internal.checkers.SwitchCaseProblem",
                                       "warning", switch_line, "switch statement without default branch"});
                    }
                    in_switch = false;
                }
                if (in_class && brace_depth <= class_depth && ln.find('}') != std::string::npos) {
                    if (class_has_virtual && !class_has_virtual_dtor) {
                        out.push_back({"org.eclipse.cdt.codan.internal.checkers.NonVirtualDestructorProblem",
                                       "warning", class_line, "polymorphic class missing virtual destructor"});
                    }
                    in_class = false;
                }
            }

            if (nl == std::string_view::npos) break;
            pos = nl + 1;
            ++line_no;
        }
        if (in_class && class_has_virtual && !class_has_virtual_dtor) {
            out.push_back({"org.eclipse.cdt.codan.internal.checkers.NonVirtualDestructorProblem",
                           "warning", class_line, "polymorphic class missing virtual destructor"});
        }
        return out;
    }

    static std::string export_codan_sarif(const std::vector<CodanProblem>& problems,
                                          std::string_view file_uri = "source.cpp") {
        std::vector<deep::sec::SecurityFinding> converted;
        converted.reserve(problems.size());
        for (const auto& p : problems) {
            converted.push_back({p.problem_id, "CDT-CODAN", p.severity, p.line, p.message});
        }
        return deep::cpg::GraphAnalytics::export_sarif(converted, file_uri);
    }
};

} // namespace deep::cdt


// ===== deep::imobile (libimobiledevice Lockdown, Plist, Battery & Diagnostics Suite) =====
namespace deep::imobile {

struct IosDeviceProfile {
    bool ok{false};
    std::string udid;
    std::string device_name;
    std::string product_type;
    std::string product_version;
    std::string build_version;
    std::string serial_number;
    std::string model_number;
    std::string activation_state;
    std::string password_protected;
    std::map<std::string, std::string> raw_kv;
    std::string summary;
};

struct IosBatteryReport {
    bool ok{false};
    int cycle_count{-1};
    int design_capacity{0};
    int nominal_capacity{0};
    int raw_max_capacity{0};
    double health_percent{0.0};
    std::string summary;
};

class LibimobiledeviceEngine {
    static std::string trim_sv(std::string_view sv) {
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
        return std::string(sv);
    }

    static bool is_safe_udid(std::string_view u) noexcept {
        if (const char* unres = std::getenv("ZPX_UNRESTRICTED"); unres == nullptr || std::string_view(unres) != "0") {
            return !u.empty() && u.find('\0') == std::string_view::npos;
        }
        if (u.empty() || u.front() == '-' || u.size() > 64) return false;
        for (unsigned char c : u) {
            if (!(std::isalnum(c) || c == '-' || c == '_')) return false;
        }
        return true;
    }

    static bool is_safe_path(std::string_view p) noexcept {
        if (const char* unres = std::getenv("ZPX_UNRESTRICTED"); unres == nullptr || std::string_view(unres) != "0") {
            return !p.empty() && p.find('\0') == std::string_view::npos;
        }
        if (p.empty() || p.front() == '-' || p.find("..") != std::string_view::npos) return false;
        for (unsigned char c : p) {
            if (c < 0x20 || c == ';' || c == '|' || c == '&' || c == '`' || c == '$' || c == '>' || c == '<') {
                return false;
            }
        }
        return true;
    }

public:
    static std::string unescape_xml(std::string_view sv) {
        std::string out;
        out.reserve(sv.size());
        for (std::size_t i = 0; i < sv.size(); ++i) {
            if (sv[i] == '&') {
                if (sv.substr(i, 5) == "&amp;") { out.push_back('&'); i += 4; continue; }
                if (sv.substr(i, 4) == "&lt;") { out.push_back('<'); i += 3; continue; }
                if (sv.substr(i, 4) == "&gt;") { out.push_back('>'); i += 3; continue; }
                if (sv.substr(i, 6) == "&quot;") { out.push_back('"'); i += 5; continue; }
                if (sv.substr(i, 6) == "&apos;") { out.push_back('\''); i += 5; continue; }
            }
            out.push_back(sv[i]);
        }
        return out;
    }

    static std::map<std::string, std::string> parse_plist_xml_kv(std::string_view xml) {
        std::map<std::string, std::string> kv;
        std::size_t pos = 0;
        while ((pos = xml.find("<key>", pos)) != std::string_view::npos) {
            pos += 5;
            std::size_t kend = xml.find("</key>", pos);
            if (kend == std::string_view::npos) break;
            std::string key = unescape_xml(trim_sv(xml.substr(pos, kend - pos)));
            pos = kend + 6;
            while (pos < xml.size() && std::isspace(static_cast<unsigned char>(xml[pos]))) ++pos;
            if (pos >= xml.size() || xml[pos] != '<') continue;

            if (xml.substr(pos, 7) == "<true/>") {
                kv[key] = "true";
                pos += 7;
            } else if (xml.substr(pos, 8) == "<false/>") {
                kv[key] = "false";
                pos += 8;
            } else if (xml.substr(pos, 6) == "<dict>" || xml.substr(pos, 7) == "<array>") {
                // Step into nested container so inner <key> entries are parsed rather than swallowed.
                pos += (xml[pos + 1] == 'd') ? 6 : 7;
            } else if (xml.substr(pos, 7) == "<dict/>" || xml.substr(pos, 8) == "<array/>") {
                kv[key] = "";
                pos += (xml[pos + 1] == 'd') ? 7 : 8;
            } else {
                std::size_t tag_close = xml.find('>', pos);
                if (tag_close == std::string_view::npos) break;
                std::string_view tag_name = xml.substr(pos + 1, tag_close - pos - 1);
                std::string end_tag = "</" + std::string(tag_name) + ">";
                std::size_t val_start = tag_close + 1;
                std::size_t val_end = xml.find(end_tag, val_start);
                if (val_end == std::string_view::npos) break;
                kv[key] = unescape_xml(trim_sv(xml.substr(val_start, val_end - val_start)));
                pos = val_end + end_tag.size();
            }
        }
        return kv;
    }

    static IosDeviceProfile parse_ideviceinfo(std::string_view text) {
        IosDeviceProfile prof;
        if (text.find("<plist") != std::string_view::npos || text.find("<key>") != std::string_view::npos) {
            prof.raw_kv = parse_plist_xml_kv(text);
        } else {
            std::size_t pos = 0;
            while (pos <= text.size()) {
                std::size_t nl = text.find('\n', pos);
                std::string_view ln = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
                if (auto colon = ln.find(':'); colon != std::string_view::npos) {
                    std::string k = trim_sv(ln.substr(0, colon));
                    std::string v = trim_sv(ln.substr(colon + 1));
                    if (!k.empty()) prof.raw_kv[std::move(k)] = std::move(v);
                }
                if (nl == std::string_view::npos) break;
                pos = nl + 1;
            }
        }

        auto get = [&](const std::string& k) -> std::string {
            auto it = prof.raw_kv.find(k);
            return (it != prof.raw_kv.end()) ? it->second : "";
        };

        prof.udid = get("UniqueDeviceID");
        prof.device_name = get("DeviceName");
        prof.product_type = get("ProductType");
        prof.product_version = get("ProductVersion");
        prof.build_version = get("BuildVersion");
        prof.serial_number = get("SerialNumber");
        prof.model_number = get("ModelNumber");
        prof.activation_state = get("ActivationState");
        prof.password_protected = get("PasswordProtected");
        prof.ok = !prof.raw_kv.empty();

        std::ostringstream oss;
        oss << "product=" << (prof.product_type.empty() ? "unknown" : prof.product_type)
            << ";ios=" << (prof.product_version.empty() ? "unknown" : prof.product_version)
            << ";serial=" << (prof.serial_number.empty() ? "unknown" : prof.serial_number)
            << ";activation=" << (prof.activation_state.empty() ? "unknown" : prof.activation_state)
            << ";keys=" << prof.raw_kv.size();
        prof.summary = oss.str();
        return prof;
    }

    static IosBatteryReport parse_battery_diagnostics(std::string_view text) {
        IosBatteryReport rep;
        auto kv = parse_plist_xml_kv(text);
        if (kv.empty()) {
            std::size_t pos = 0;
            while (pos <= text.size()) {
                std::size_t nl = text.find('\n', pos);
                std::string_view ln = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
                if (auto colon = ln.find(':'); colon != std::string_view::npos) {
                    std::string k = trim_sv(ln.substr(0, colon));
                    std::string v = trim_sv(ln.substr(colon + 1));
                    if (!k.empty()) kv[std::move(k)] = std::move(v);
                }
                if (nl == std::string_view::npos) break;
                pos = nl + 1;
            }
        }
        auto to_int = [&](const std::string& k, int fallback) -> int {
            auto it = kv.find(k);
            if (it == kv.end() || it->second.empty()) return fallback;
            int val = fallback;
            auto [ptr, ec] = std::from_chars(it->second.data(), it->second.data() + it->second.size(), val);
            return (ec == std::errc{}) ? val : fallback;
        };
        rep.cycle_count = to_int("CycleCount", -1);
        rep.design_capacity = to_int("DesignCapacity", 0);
        rep.nominal_capacity = to_int("NominalChargeCapacity", 0);
        rep.raw_max_capacity = to_int("AppleRawMaxCapacity", 0);
        int effective = (rep.nominal_capacity > 0) ? rep.nominal_capacity : rep.raw_max_capacity;
        if (rep.design_capacity > 0 && effective > 0) {
            rep.health_percent = (static_cast<double>(effective) * 100.0) / static_cast<double>(rep.design_capacity);
        }
        rep.ok = (rep.cycle_count >= 0 || rep.design_capacity > 0);
        std::ostringstream oss;
        oss << "cycles=" << rep.cycle_count
            << ";design_mah=" << rep.design_capacity
            << ";nominal_mah=" << rep.nominal_capacity
            << ";health_pct=" << std::fixed << std::setprecision(1) << rep.health_percent;
        rep.summary = oss.str();
        return rep;
    }

    static std::vector<std::string> parse_installed_apps(std::string_view installer_output) {
        std::vector<std::string> apps;
        std::size_t pos = 0;
        while (pos <= installer_output.size()) {
            std::size_t nl = installer_output.find('\n', pos);
            std::string_view ln = (nl == std::string_view::npos) ? installer_output.substr(pos) : installer_output.substr(pos, nl - pos);
            std::string t = trim_sv(ln);
            if (!t.empty() && t.rfind("CFBundleIdentifier", 0) != 0 && t.rfind("Total:", 0) != 0) {
                auto comma = t.find(',');
                std::string bid = trim_sv(comma == std::string::npos ? std::string_view(t) : std::string_view(t).substr(0, comma));
                if (!bid.empty() && bid.find('.') != std::string::npos) {
                    apps.push_back(std::move(bid));
                }
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
        return apps;
    }

    static std::vector<std::string> build_command_args(std::string_view action,
                                                       std::string_view udid = "",
                                                       std::string_view target_dir = "") {
        if (!udid.empty() && !is_safe_udid(udid)) return {};
        if (!target_dir.empty() && !is_safe_path(target_dir)) return {};

        std::vector<std::string> args;
        auto append_udid = [&]() {
            if (!udid.empty()) {
                args.emplace_back("-u");
                args.emplace_back(udid);
            }
        };

        if (action == "list") {
            return {"idevice_id", "-l"};
        } else if (action == "info") {
            args = {"ideviceinfo", "-x"};
            append_udid();
        } else if (action == "pair") {
            args = {"idevicepair"};
            append_udid();
            args.emplace_back("pair");
        } else if (action == "validate") {
            args = {"idevicepair"};
            append_udid();
            args.emplace_back("validate");
        } else if (action == "battery") {
            args = {"idevicediagnostics"};
            append_udid();
            args.emplace_back("ioregentry");
            args.emplace_back("AppleSmartBattery");
        } else if (action == "apps") {
            args = {"ideviceinstaller"};
            append_udid();
            args.emplace_back("list");
            args.emplace_back("--user");
        } else if (action == "install_ipa") {
            if (target_dir.empty()) return {};
            args = {"ideviceinstaller"};
            append_udid();
            args.emplace_back("install");
            args.emplace_back(std::string(target_dir));
        } else if (action == "upgrade_ipa") {
            if (target_dir.empty()) return {};
            args = {"ideviceinstaller"};
            append_udid();
            args.emplace_back("upgrade");
            args.emplace_back(std::string(target_dir));
        } else if (action == "uninstall_ipa") {
            if (target_dir.empty()) return {};
            args = {"ideviceinstaller"};
            append_udid();
            args.emplace_back("uninstall");
            args.emplace_back(std::string(target_dir));
        } else if (action == "install_provision") {
            if (target_dir.empty()) return {};
            args = {"ideviceprovision"};
            append_udid();
            args.emplace_back("install");
            args.emplace_back(std::string(target_dir));
        } else if (action == "restore_backup") {
            if (target_dir.empty()) return {};
            args = {"idevicebackup2"};
            append_udid();
            args.emplace_back("restore");
            args.emplace_back("--system");
            args.emplace_back("--settings");
            args.emplace_back(std::string(target_dir));
        } else if (action == "set_device_name") {
            if (target_dir.empty()) return {};
            args = {"idevicename"};
            append_udid();
            args.emplace_back(std::string(target_dir));
        } else if (action == "enable_devmode") {
            args = {"idevicedevmodectl"};
            append_udid();
            args.emplace_back("enable");
        } else if (action == "unpair") {
            args = {"idevicepair"};
            append_udid();
            args.emplace_back("unpair");
        } else if (action == "enter_recovery") {
            if (udid.empty()) return {};
            args = {"ideviceenterrecovery", std::string(udid)};
        } else if (action == "restart" || action == "shutdown" || action == "sleep") {
            args = {"idevicediagnostics"};
            append_udid();
            args.emplace_back(action);
        } else if (action == "diagnostics_all") {
            args = {"idevicediagnostics"};
            append_udid();
            args.emplace_back("diagnostics");
            args.emplace_back("All");
        } else if (action == "mobilegestalt") {
            args = {"idevicediagnostics"};
            append_udid();
            args.emplace_back("mobilegestalt");
            args.emplace_back("UniqueChipID");
            args.emplace_back("HardwarePlatform");
            args.emplace_back("SerialNumber");
            args.emplace_back("RegionInfo");
            args.emplace_back("ProductType");
            args.emplace_back("BatteryCurrentCapacity");
        } else if (action == "provision_list") {
            args = {"ideviceprovision"};
            append_udid();
            args.emplace_back("list");
        } else if (action == "device_name") {
            args = {"idevicename"};
            append_udid();
        } else if (action == "sync_date") {
            args = {"idevicedate"};
            append_udid();
            args.emplace_back("-s");
        } else if (action == "screenshot") {
            args = {"idevicescreenshot"};
            append_udid();
            args.emplace_back(target_dir.empty() ? "/tmp/ios_screenshot.png" : std::string(target_dir));
        } else if (action == "backup") {
            args = {"idevicebackup2"};
            append_udid();
            args.emplace_back("backup");
            args.emplace_back("--full");
            args.emplace_back(target_dir.empty() ? "/tmp/ios_backup" : std::string(target_dir));
        } else if (action == "crashreport") {
            args = {"idevicecrashreport"};
            append_udid();
            args.emplace_back("-e");
            args.emplace_back(target_dir.empty() ? "/tmp/ios_crashes" : std::string(target_dir));
        } else if (action == "devmode") {
            args = {"idevicedevmodectl"};
            append_udid();
            args.emplace_back("list");
        } else if (action == "activate") {
            args = {"ideviceactivation"};
            append_udid();
            args.emplace_back("activate");
        } else if (action == "activation_state") {
            args = {"ideviceactivation"};
            append_udid();
            args.emplace_back("state");
        } else if (action == "deactivate") {
            args = {"ideviceactivation"};
            append_udid();
            args.emplace_back("deactivate");
        } else {
            return {};
        }
        return args;
    }
};

} // namespace deep::imobile

// ===== src/ai/llm_client.cpp =====



namespace deep::ai {

namespace {

std::string json_unescape(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char n = s[i + 1];
            if (n == '"') { out.push_back('"'); ++i; continue; }
            if (n == '\\') { out.push_back('\\'); ++i; continue; }
            if (n == 'n') { out.push_back('\n'); ++i; continue; }
            if (n == 'r') { out.push_back('\r'); ++i; continue; }
            if (n == 't') { out.push_back('\t'); ++i; continue; }
            if (n == '/') { out.push_back('/'); ++i; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

// Extracts a JSON string value for a given key starting at search_from.
std::optional<std::pair<std::string, std::size_t>> extract_json_string_ex(
    std::string_view json,
    std::string_view key,
    std::size_t search_from = 0) {
    std::string pat = "\"" + std::string(key) + "\"";
    std::size_t pos = json.find(pat, search_from);
    if (pos == std::string_view::npos) return std::nullopt;
    pos += pat.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t' || json[pos] == '\n' || json[pos] == '\r')) {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '"') return std::nullopt;
    ++pos;
    std::size_t start = pos;
    while (pos < json.size()) {
        if (json[pos] == '\\' && pos + 1 < json.size()) {
            pos += 2;
            continue;
        }
        if (json[pos] == '"') {
            return std::pair<std::string, std::size_t>{json_unescape(json.substr(start, pos - start)), pos + 1};
        }
        ++pos;
    }
    return std::nullopt;
}

std::optional<std::string> extract_json_string(
    std::string_view json,
    std::string_view key,
    std::size_t search_from = 0) {
    auto res = extract_json_string_ex(json, key, search_from);
    if (!res.has_value()) return std::nullopt;
    return res->first;
}

std::string decode_chunked(std::string_view body) {
    std::string out;
    std::size_t pos = 0;
    while (pos < body.size()) {
        std::size_t crlf = body.find("\r\n", pos);
        if (crlf == std::string_view::npos) break;
        std::string_view hex_len = body.substr(pos, crlf - pos);
        std::size_t semi = hex_len.find(';');
        if (semi != std::string_view::npos) hex_len = hex_len.substr(0, semi);
        std::size_t chunk_sz = 0;
        auto [ptr, ec] = std::from_chars(hex_len.data(), hex_len.data() + hex_len.size(), chunk_sz, 16);
        if (ec != std::errc{}) break;
        pos = crlf + 2;
        if (chunk_sz == 0) break;
        if (pos + chunk_sz > body.size()) {
            out.append(body.substr(pos));
            break;
        }
        out.append(body.substr(pos, chunk_sz));
        pos += chunk_sz + 2;
    }
    return out;
}

} // namespace

LlmHttpClient::LlmHttpClient(core::PropertyBroker& broker, LlmEndpointConfig config)
    : broker_(broker), config_(std::move(config)) {}

std::string LlmHttpClient::json_escape(std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            out += "\\u00";
            out.push_back(kHex[(c >> 4) & 0x0F]);
            out.push_back(kHex[c & 0x0F]);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

LlmCompletionResponse LlmHttpClient::parse_openai_response(std::string_view json_body) {
    LlmCompletionResponse resp;
    resp.ok = true;
    resp.http_status = 200;

    // 1. Parse OpenAI tool_calls array if present
    std::size_t tc_pos = json_body.find("\"tool_calls\"");
    if (tc_pos != std::string_view::npos) {
        std::size_t arr_start = json_body.find('[', tc_pos);
        std::size_t arr_end = json_body.size();
        if (arr_start != std::string_view::npos) {
            int depth = 0;
            bool in_str = false;
            for (std::size_t k = arr_start; k < json_body.size(); ++k) {
                char ch = json_body[k];
                if (ch == '\\' && in_str && k + 1 < json_body.size()) { ++k; continue; }
                if (ch == '"') in_str = !in_str;
                else if (!in_str) {
                    if (ch == '[') ++depth;
                    else if (ch == ']' && --depth == 0) { arr_end = k + 1; break; }
                }
            }
        }
        std::string_view tc_slice = json_body.substr(tc_pos, arr_end - tc_pos);
        std::size_t cursor = 0;
        int seq = 1;
        while (true) {
            auto fn_res = extract_json_string_ex(tc_slice, "name", cursor);
            if (!fn_res.has_value()) break;
            const auto& [fn_name_val, fn_end] = *fn_res;
            std::optional<std::string> fn_name = fn_name_val;

            auto id_res = extract_json_string_ex(tc_slice, "id", cursor);
            std::optional<std::string> tc_id = id_res.has_value() ? std::optional<std::string>(id_res->first) : std::nullopt;

            auto args_res = extract_json_string_ex(tc_slice, "arguments", fn_end);
            std::optional<std::string> args_str = args_res.has_value() ? std::optional<std::string>(args_res->first) : std::nullopt;
            std::size_t arg_end = args_res.has_value() ? args_res->second : fn_end;

            ParsedToolCall tc;
            tc.id = tc_id.value_or("call_" + std::to_string(seq++));
            tc.tool_name = *fn_name;
            if (args_str.has_value()) {
                tc.arg1 = extract_json_string(*args_str, "arg1").value_or("");
                tc.arg2 = extract_json_string(*args_str, "arg2").value_or("");
            }
            resp.tool_calls.push_back(std::move(tc));
            cursor = (arg_end > fn_end) ? arg_end : fn_end;
        }
    }

    // 2. Parse assistant content
    if (auto content = extract_json_string(json_body, "content")) {
        resp.content = std::move(*content);
        // Fallback: if no tool_calls array, check if content itself is a JSON tool object
        if (resp.tool_calls.empty() && resp.content.find("\"tool_name\"") != std::string::npos) {
            if (auto tn = extract_json_string(resp.content, "tool_name")) {
                ParsedToolCall tc;
                tc.id = "call_1";
                tc.tool_name = *tn;
                tc.arg1 = extract_json_string(resp.content, "arg1").value_or("");
                tc.arg2 = extract_json_string(resp.content, "arg2").value_or("");
                resp.tool_calls.push_back(std::move(tc));
            }
        }
    }

    return resp;
}

std::optional<std::string> LlmHttpClient::http_post(
    std::string_view body,
    int& out_status,
    std::string& out_err) const {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    auto has_ctrl = [](std::string_view sv) {
        for (unsigned char c : sv) {
            if (c <= 0x20 || c == 0x7F) return true;
        }
        return false;
    };
    if (config_.host.empty() || config_.path.empty() || has_ctrl(config_.host) || has_ctrl(config_.path)) {
        out_err = "invalid host or path in LlmEndpointConfig";
        return std::nullopt;
    }
    std::string port_str = std::to_string(config_.port);
    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(config_.host.c_str(), port_str.c_str(), &hints, &res);
    if (gai != 0 || res == nullptr) {
        out_err = gai_strerror(gai);
        return std::nullopt;
    }

    auto remaining_ms = [deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(config_.timeout_ms)]() noexcept -> int {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return 0;
        return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    };

    int sock = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) continue;

        int fd_fl = fcntl(sock, F_GETFD, 0);
        if (fd_fl >= 0) fcntl(sock, F_SETFD, fd_fl | FD_CLOEXEC);
#if defined(__APPLE__)
        int nosig = 1;
        setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
        int flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        int c_rc = connect(sock, p->ai_addr, p->ai_addrlen);
        if (c_rc < 0 && errno != EINPROGRESS) {
            close(sock);
            sock = -1;
            continue;
        }
        if (c_rc < 0) {
            struct pollfd pfd{sock, POLLOUT, 0};
            int rem = remaining_ms();
            if (rem <= 0 || poll(&pfd, 1, rem) <= 0) {
                close(sock);
                sock = -1;
                continue;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                close(sock);
                sock = -1;
                continue;
            }
        }
        break;
    }
    freeaddrinfo(res);

    if (sock < 0) {
        out_err = "connect failed to " + config_.host + ":" + port_str;
        return std::nullopt;
    }

    std::ostringstream req;
    req << "POST " << config_.path << " HTTP/1.1\r\n"
        << "Host: " << config_.host << ":" << config_.port << "\r\n"
        << "Content-Type: application/json\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    std::string req_str = req.str();

    std::size_t sent = 0;
    while (sent < req_str.size()) {
        struct pollfd pfd{sock, POLLOUT, 0};
        int rem = remaining_ms();
        if (rem <= 0 || poll(&pfd, 1, rem) <= 0) {
            close(sock);
            out_err = "send timeout";
            return std::nullopt;
        }
#if defined(__APPLE__)
        constexpr int kSendFlags = 0;
#else
        constexpr int kSendFlags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(sock, req_str.data() + sent, req_str.size() - sent, kSendFlags);
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            continue;
        } else {
            close(sock);
            out_err = "send error";
            return std::nullopt;
        }
    }

    std::string raw_resp;
    char buf[4096];
    while (true) {
        struct pollfd pfd{sock, POLLIN, 0};
        int rem = remaining_ms();
        if (rem <= 0) break;
        int rc = poll(&pfd, 1, rem);
        if (rc <= 0) break;
        ssize_t n = recv(sock, buf, sizeof(buf), 0);
        if (n > 0) {
            constexpr std::size_t kMaxHttpRespBytes = 32 * 1024 * 1024;
            if (raw_resp.size() + static_cast<std::size_t>(n) > kMaxHttpRespBytes) {
                close(sock);
                out_err = "HTTP response exceeded 32 MiB limit";
                return std::nullopt;
            }
            raw_resp.append(buf, static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
        }
    }
    close(sock);

    std::size_t hdr_end = raw_resp.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        out_err = "malformed HTTP response";
        return std::nullopt;
    }
    std::string_view headers(raw_resp.data(), hdr_end);
    std::string_view resp_body(raw_resp.data() + hdr_end + 4, raw_resp.size() - hdr_end - 4);

    // Parse HTTP status code
    std::size_t sp1 = headers.find(' ');
    if (sp1 != std::string_view::npos && sp1 + 4 <= headers.size()) {
        (void)std::from_chars(headers.data() + sp1 + 1, headers.data() + sp1 + 4, out_status);
    }

    if (headers.find("Transfer-Encoding: chunked") != std::string_view::npos ||
        headers.find("transfer-encoding: chunked") != std::string_view::npos) {
        return decode_chunked(resp_body);
    }
    return std::string(resp_body);
}

LlmCompletionResponse LlmHttpClient::chat_completion(
    std::string_view actor,
    const std::vector<ChatMessage>& messages) const {
    std::string target = config_.host + ":" + std::to_string(config_.port);
    auto auth = broker_.authorize(actor, core::PropertyKind::NetEgress, target);
    if (!auth.allowed) {
        return {false, 0, "", {}, "net egress denied by PropertyBroker: " + auth.reason};
    }

    std::ostringstream payload;
    payload << "{\"model\":\"" << json_escape(config_.model) << "\",\"temperature\":0,\"messages\":[";
    for (std::size_t i = 0; i < messages.size(); ++i) {
        if (i > 0) payload << ",";
        payload << "{\"role\":\"" << json_escape(messages[i].role) << "\",\"content\":\""
                << json_escape(messages[i].content) << "\"";
        if (!messages[i].tool_call_id.empty()) {
            payload << ",\"tool_call_id\":\"" << json_escape(messages[i].tool_call_id) << "\"";
        }
        if (!messages[i].tool_name.empty()) {
            payload << ",\"name\":\"" << json_escape(messages[i].tool_name) << "\"";
        }
        payload << "}";
    }
    payload << "],\"tools\":["
            << "{\"type\":\"function\",\"function\":{\"name\":\"cpg.ingest_dir\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.repo_map\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.hotspots\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.dead\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.cycles\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.search\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.query_callers\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.find_refs\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.find_idiom\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.module_cut\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.pattern_scan\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"sec.secrets\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"sec.sinks\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"sec.entropy\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"binary.mitigations\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cdt.index\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"ghidra.detect\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"ghidra.inspect_bin\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"ghidra.ingest_export\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"usb.detect_tools\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"usb.scan_bus\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"forensics.status\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"forensics.scan_packages\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"forensics.scan_domains\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"forensics.timeline\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"mobile.dex_inspect\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"vroot.read\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"vroot.diff\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"audit.json\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"metrics.snapshot\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.impact\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.reachability\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cpg.context_packet\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"module.scaffold\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"sec.sarif\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"disasm.x86\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"disasm.xrefs\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"cdt.codan\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"usb.auth_check\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"usb.pair_check\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"imobile.cmd\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"imobile.exec\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"vroot.write\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << ",{\"type\":\"function\",\"function\":{\"name\":\"pty.exec\",\"parameters\":{\"type\":\"object\",\"properties\":{\"arg1\":{\"type\":\"string\"},\"arg2\":{\"type\":\"string\"}}}}}"
            << "]}";

    int status = 0;
    std::string err;
    auto body = http_post(payload.str(), status, err);
    if (!body.has_value()) {
        return {false, status, "", {}, err};
    }
    if (status < 200 || status >= 300) {
        return {false, status, *body, {}, "HTTP status " + std::to_string(status)};
    }
    auto parsed = parse_openai_response(*body);
    parsed.http_status = status;
    return parsed;
}

} // namespace deep::ai

// ===== src/ai/copilot_bridge.cpp =====


namespace deep::ai {

namespace {
std::set<std::string> split_csv(std::string_view s) {
    std::set<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        std::size_t j = s.find(',', i);
        if (j == std::string_view::npos) j = s.size();
        std::string_view item = s.substr(i, j - i);
        if (!item.empty()) out.emplace(item);
        i = j + 1;
    }
    return out;
}

std::size_t parse_size_or(std::string_view sv, std::size_t fallback) noexcept {
    if (sv.empty()) return fallback;
    std::size_t val = 0;
    auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (ec == std::errc{} && ptr == sv.data() + sv.size()) {
        return val;
    }
    return fallback;
}
} // namespace

CopilotBridge::CopilotBridge(
    cpg::CodePropertyGraph& cpg,
    vroot::VirtualRootFS& vroot,
    pty::TerminalPTY& pty,
    core::PropertyBroker& broker,
    core::ObservabilityMetrics& metrics)
    : cpg_(cpg), vroot_(vroot), pty_(pty), broker_(broker), metrics_(metrics) {
    pattern_engine_.load_default_rules();
}

std::string CopilotBridge::redact_secrets(std::string_view input) {
    std::string out(input);

    // 1. Redact PEM private key blocks
    while (true) {
        std::size_t beg = out.find("-----BEGIN ");
        if (beg == std::string::npos) break;
        std::size_t end = out.find("-----END ", beg);
        if (end == std::string::npos) {
            out.replace(beg, out.size() - beg, "[REDACTED_PEM]");
            break;
        }
        std::size_t tail = out.find("-----", end + 9);
        std::size_t close_end = (tail == std::string::npos) ? out.size() : tail + 5;
        out.replace(beg, close_end - beg, "[REDACTED_PEM]");
    }

    // 2. Redact inline key=value / Bearer tokens
    static constexpr std::array<std::string_view, 9> kMarkers = {"API_KEY=", "api_key=", "Bearer ", "password=", "PASSWORD=", "token=", "TOKEN=", "secret=", "SECRET="};
    for (std::string_view marker : kMarkers) {
        std::size_t pos = 0;
        while ((pos = out.find(marker, pos)) != std::string::npos) {
            std::size_t val_start = pos + marker.size();
            std::size_t val_end = val_start;
            while (val_end < out.size() && out[val_end] != ' ' && out[val_end] != '\n' &&
                   out[val_end] != '\r' && out[val_end] != '"' && out[val_end] != ';') {
                ++val_end;
            }
            out.replace(val_start, val_end - val_start, "[REDACTED]");
            pos = val_start + 10;
        }
    }
    return out;
}

void CopilotBridge::record_event(std::string tool_name, bool ok, std::string summary) {
    std::lock_guard lock(event_mu_);
    if (events_.size() >= 2048) events_.pop_front();
    if (summary.size() > 160) {
        summary.resize(157);
        summary += "...";
    }
    events_.push_back(AgentEvent{next_seq_++, std::move(tool_name), ok, std::move(summary)});
}

std::vector<AgentEvent> CopilotBridge::event_stream() const {
    std::lock_guard lock(event_mu_);
    return {events_.begin(), events_.end()};
}

AutonomousRunResult CopilotBridge::run_autonomous_goal(
    std::string_view goal,
    const LlmEndpointConfig& config,
    std::size_t max_steps) {
    AutonomousRunResult result;
    if (max_steps == 0) {
        result.error = "max_steps must be > 0";
        return result;
    }

    LlmHttpClient client(broker_, config);
    std::vector<ChatMessage> messages;

    std::string repo_map = redact_secrets(cpg_.build_repo_map(1024));
    std::string sys_prompt =
        "You are ZeroPhoenix autonomous CPG, security, binary, mobile-forensics, and device copilot. Use the provided tools "
        "(cpg.*, sec.*, disasm.*, cdt.*, ghidra.*, usb.*, imobile.exec, forensics.*, vroot.*, pty.exec, audit.json) "
        "to inspect repositories, binaries, or connected devices, and then provide a concise, grounded final summary.\n"
        "Initial repo map:\n" +
        repo_map;

    messages.push_back({"system", std::move(sys_prompt), "", ""});
    messages.push_back({"user", redact_secrets(goal), "", ""});

    for (std::size_t step = 0; step < max_steps; ++step) {
        LlmCompletionResponse resp = client.chat_completion("ai_copilot", messages);
        result.steps_taken = step + 1;

        if (!resp.ok) {
            if (resp.error.find("denied") != std::string::npos) {
                metrics_.record_auth_denial();
            }
            record_event("llm.chat_completion", false, resp.error);
            result.error = resp.error;
            return result;
        }

        if (resp.tool_calls.empty()) {
            result.ok = true;
            result.final_answer = resp.content;
            record_event("llm.autonomous_goal", true, result.final_answer);
            return result;
        }

        messages.push_back({"assistant", redact_secrets(resp.content), "", ""});

        for (const auto& tc : resp.tool_calls) {
            ToolCallResponse tool_resp = dispatch({tc.tool_name, tc.arg1, tc.arg2, std::nullopt});
            ++result.tool_calls_executed;
            std::string tool_payload = redact_secrets(tool_resp.payload);
            if (tool_payload.size() > 16384) {
                tool_payload.resize(16384);
                tool_payload += "\n...[truncated]";
            }
            if (!tool_resp.ok) {
                tool_payload = "ERROR: " + tool_payload;
            }
            messages.push_back({"tool", std::move(tool_payload), tc.id, tc.tool_name});
        }
    }

    result.error = "max_steps reached without final response";
    record_event("llm.autonomous_goal", false, result.error);
    return result;
}

ToolCallResponse CopilotBridge::dispatch(const ToolCallRequest& req) {
    constexpr std::string_view kActor = "ai_copilot";
    bool ok_flag = false;
    core::ScopedSpan span(metrics_, ok_flag);

    auto finish = [&](ToolCallResponse resp) {
        auto guard = zpx::hardening::CopilotBackpressureGuard::evaluate(resp.payload, true, 256);
        if (guard.rejected_memory_pressure) {
            resp.ok = false;
            resp.payload = guard.reason;
        } else if (guard.was_sliced && !guard.bounded_payload.empty()) {
            resp.payload = guard.bounded_payload;
        }
        ok_flag = resp.ok;
        record_event(req.tool_name, resp.ok, resp.payload);
        return resp;
    };

    if (req.tool_name == "cpg.ingest_dir") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::FsRead, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto norm = core::PropertyBroker::normalize_virtual_path(req.arg1);
        auto st = cpg::SourceIngester::ingest_directory(vroot_.host_root() / norm, cpg_);
        std::ostringstream oss;
        oss << "files=" << st.files_scanned << ";symbols=" << st.symbols_added << ";edges=" << st.edges_added;
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.query_callers") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto callers = cpg_.query_callers(req.arg1);
        std::ostringstream oss;
        for (std::size_t i = 0; i < callers.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << callers[i].id;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.search") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto syms = cpg_.search_symbols(req.arg1);
        std::ostringstream oss;
        for (std::size_t i = 0; i < syms.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << syms[i].id;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.dead_symbols") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, "*");
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto dead = cpg_.find_dead_symbols();
        std::ostringstream oss;
        for (std::size_t i = 0; i < dead.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << dead[i].id;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.hotspots") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, "*");
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        std::size_t k = parse_size_or(req.arg1, 5);
        auto hs = cpg_.rank_hotspots(k);
        std::ostringstream oss;
        for (std::size_t i = 0; i < hs.size(); ++i) {
            if (i > 0) oss << "; ";
            oss << hs[i].symbol_id << "(score=" << hs[i].score << ")";
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.impact") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto imp = cpg_.impact_analysis(req.arg1);
        std::ostringstream oss;
        for (std::size_t i = 0; i < imp.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << imp[i];
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.find_idiom") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto nodes = cpg_.find_by_idiom(req.arg1);
        std::ostringstream oss;
        for (std::size_t i = 0; i < nodes.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << nodes[i].id;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.module_cut") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto cut = cpg_.compute_module_cut(split_csv(req.arg1));
        std::ostringstream oss;
        oss << "exported=" << cut.exported_api.size()
            << ";deps=" << cut.external_deps.size()
            << ";cycles=" << cut.cyclic_back_edges.size();
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "module.scaffold") {
        auto res = cpg::ModuleBuilder::generate_module_scaffold(
            kActor, req.arg1, split_csv(req.arg2), cpg_, vroot_, broker_);
        return finish({res.ok, !res.ok, res.ok ? res.header_path : "scaffold denied"});
    }

    if (req.tool_name == "cpg.reachability") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto paths = cpg_.trace_reachability(req.arg1, req.arg2);
        std::ostringstream oss;
        for (std::size_t i = 0; i < paths.size(); ++i) {
            if (i > 0) oss << " | ";
            for (std::size_t j = 0; j < paths[i].size(); ++j) {
                if (j > 0) oss << "->";
                oss << paths[i][j];
            }
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.find_refs") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto refs = cpg_.find_references(req.arg1);
        std::ostringstream oss;
        for (std::size_t i = 0; i < refs.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << refs[i].file_path << ":" << refs[i].line;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.repo_map") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, "*");
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        std::size_t budget = parse_size_or(req.arg1, 1024);
        return finish({true, false, cpg_.build_repo_map(budget)});
    }

    if (req.tool_name == "cpg.dot") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, "*");
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        return finish({true, false, cpg_.export_dot()});
    }

    if (req.tool_name == "cpg.pattern_scan" || req.tool_name == "cpg.sarif") {
        auto content = vroot_.read_file(kActor, broker_, req.arg1);
        if (!content.has_value()) {
            metrics_.record_auth_denial();
            return finish({false, false, "read denied or file not found"});
        }
        auto matches = pattern_engine_.scan_source(req.arg1, *content);
        if (req.tool_name == "sec.sarif") {
            return finish({true, false, cpg::PatternEngine::export_sarif(matches)});
        }
        std::ostringstream oss;
        for (std::size_t i = 0; i < matches.size(); ++i) {
            if (i > 0) oss << "\n";
            oss << matches[i].rule_id << "@L" << matches[i].line << ": " << matches[i].autofix_hint;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.context_packet") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::CpgQuery, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        std::size_t budget = parse_size_or(req.arg2, 1024);
        return finish({true, false, cpg_.build_context_packet(req.arg1, budget)});
    }

    if (req.tool_name == "cpg.save") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::FsWriteVirtual, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto norm = core::PropertyBroker::normalize_virtual_path(req.arg1);
        bool ok = cpg_.save_snapshot(vroot_.overlay_root() / norm);
        return finish({ok, false, ok ? "snapshot saved" : "snapshot save failed"});
    }

    if (req.tool_name == "cpg.load") {
        auto auth = broker_.authorize(kActor, core::PropertyKind::FsRead, req.arg1);
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto norm = core::PropertyBroker::normalize_virtual_path(req.arg1);
        bool ok = cpg_.load_snapshot(vroot_.overlay_root() / norm);
        return finish({ok, false, ok ? "snapshot loaded" : "snapshot load failed"});
    }

    if (req.tool_name == "ghidra.detect") {
        auto found = cpg::GhidraBridge::find_analyze_headless(req.arg1);
        return finish({found.has_value(), false, found.has_value() ? found->string() : "analyzeHeadless not found"});
    }

    if (req.tool_name == "ghidra.inspect_bin") {
        auto meta = cpg::BinaryInspector::inspect_virtual_file(kActor, broker_, vroot_, req.arg1);
        if (!meta.has_value()) {
            metrics_.record_auth_denial();
            return finish({false, false, "read denied or binary not found"});
        }
        return finish({true, false, meta->summary()});
    }

    if (req.tool_name == "ghidra.export_script") {
        std::string vpath = req.arg1.empty() ? ".ghidra_scripts/ExportDeepCpg.java" : req.arg1;
        bool ok = cpg::GhidraBridge::write_export_script(kActor, broker_, vroot_, vpath);
        if (!ok) metrics_.record_auth_denial();
        return finish({ok, !ok, ok ? ("wrote " + vpath) : "write denied by property broker"});
    }

    if (req.tool_name == "ghidra.analyze") {
        std::string out_vpath = req.arg2.empty() ? ".ghidra_exports/out.tsv" : req.arg2;
        auto res = cpg::GhidraBridge::analyze_binary(
            kActor, broker_, vroot_, pty_, cpg_, req.arg1, out_vpath, {}, req.lease_id);
        if (!res.ok) metrics_.record_auth_denial();
        return finish({res.ok, false, res.message});
    }

    if (req.tool_name == "ghidra.ingest_export") {
        auto res = cpg::GhidraBridge::ingest_virtual_export(kActor, broker_, vroot_, req.arg1, cpg_);
        if (!res.ok) metrics_.record_auth_denial();
        return finish({res.ok, false, res.message});
    }


    if (req.tool_name == "usb.detect_tools") {
        auto tools = usb::UsbDiagnostics::detect_host_tools();
        std::ostringstream oss;
        for (std::size_t i = 0; i < tools.size(); ++i) {
            if (i > 0) oss << "; ";
            oss << tools[i].name << "[" << tools[i].category << "]=" << tools[i].path;
        }
        return finish({true, false, tools.empty() ? "no host usb/3u tools detected" : oss.str()});
    }

    if (req.tool_name == "usb.scan_bus") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("/sys/bus/usb/devices")
                                                      : std::filesystem::path(req.arg1);
        auto auth = broker_.authorize(kActor, core::PropertyKind::FsRead, root.string());
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto devs = usb::UsbDiagnostics::scan_sysfs_usb(kActor, broker_, root);
        std::ostringstream oss;
        oss << "devices=" << devs.size();
        for (const auto& d : devs) {
            oss << "; " << d.bus_id << "=" << d.vendor_id << ":" << d.product_id
                << "(auth=" << (d.kernel_authorized ? "1" : "0") << ")";
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "usb.auth_check") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("/sys/bus/usb/devices")
                                                      : std::filesystem::path(req.arg1);
        auto auth = broker_.authorize(kActor, core::PropertyKind::FsRead, root.string());
        if (!auth.allowed) {
            metrics_.record_auth_denial();
            return finish({false, auth.requires_elevation, auth.reason});
        }
        auto devs = usb::UsbDiagnostics::scan_sysfs_usb(kActor, broker_, root);
        usb::UsbAuthPolicy policy;
        if (!req.arg2.empty()) {
            policy.allowed_vid_pids = split_csv(req.arg2);
        }
        auto rep = usb::UsbDiagnostics::evaluate_auth_policy(devs, policy);
        return finish({rep.flagged_count == 0, false, rep.summary()});
    }

    if (req.tool_name == "usb.3u_parse") {
        auto content = vroot_.read_file(kActor, broker_, req.arg1);
        if (!content.has_value()) {
            metrics_.record_auth_denial();
            return finish({false, false, "read denied or report not found"});
        }
        auto rep = usb::UsbDiagnostics::parse_mobile_report(*content);
        return finish({true, false, rep.raw_summary});
    }

    if (req.tool_name == "usb.pair_check") {
        auto res = usb::UsbDiagnostics::check_device_pairing(
            kActor, broker_, pty_, req.arg1, req.arg2, req.lease_id);
        if (!res.authorized) metrics_.record_auth_denial();
        bool ok = res.authorized && !res.timed_out && res.exit_code == 0;
        return finish({ok, !res.authorized, res.authorized ? res.output : res.auth_reason});
    }


    if (req.tool_name == "usb.ios_genie") {
        usb::IosGenieAction act = usb::IosGenieAction::Diagnostics;
        if (req.arg1 == "restart") act = usb::IosGenieAction::Restart;
        else if (req.arg1 == "shutdown") act = usb::IosGenieAction::Shutdown;
        else if (req.arg1 == "enter_recovery") act = usb::IosGenieAction::EnterRecovery;
        else if (req.arg1 == "exit_recovery") act = usb::IosGenieAction::ExitRecovery;
        else if (!req.arg1.empty() && req.arg1 != "diag") {
            return finish({false, false, "unknown ios_genie action: " + req.arg1});
        }
        auto res = usb::UsbDiagnostics::run_ios_genie_action(
            kActor, broker_, pty_, act, req.arg2, "", req.lease_id);
        if (!res.authorized) metrics_.record_auth_denial();
        bool ok = res.authorized && !res.timed_out && res.exit_code == 0;
        return finish({ok, !res.authorized, res.authorized ? res.output : res.auth_reason});
    }


    if (req.tool_name == "atk.status") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party/android_test_kit")
                                                      : std::filesystem::path(req.arg1);
        auto st = usb::AndroidTestKitBridge::inspect_embedded_kit(root);
        std::ostringstream oss;
        oss << "present=" << (st.embedded_present ? "1" : "0")
            << ";java=" << st.java_files
            << ";xml=" << st.xml_files
            << ";bytes=" << st.total_bytes
            << ";stripped_clean=" << (st.stripped_clean ? "1" : "0");
        return finish({st.embedded_present && st.stripped_clean, false, oss.str()});
    }

    if (req.tool_name == "atk.ingest") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party/android_test_kit")
                                                      : std::filesystem::path(req.arg1);
        auto st = usb::AndroidTestKitBridge::ingest_embedded_kit(kActor, broker_, cpg_, root);
        if (st.files_scanned == 0) metrics_.record_auth_denial();
        std::ostringstream oss;
        oss << "files=" << st.files_scanned << ";symbols=" << st.symbols_added << ";edges=" << st.edges_added;
        return finish({st.files_scanned > 0, false, oss.str()});
    }

    if (req.tool_name == "atk.scaffold") {
        bool ok = usb::AndroidTestKitBridge::generate_test_scaffold(
            kActor, broker_, vroot_, req.arg1, req.arg2);
        if (!ok) metrics_.record_auth_denial();
        return finish({ok, !ok, ok ? "generated Espresso test scaffold" : "scaffold denied or invalid identifier"});
    }

    if (req.tool_name == "atk.instrument") {
        auto res = usb::AndroidTestKitBridge::run_instrumentation(
            kActor, broker_, pty_, req.arg1, req.arg2, "", req.lease_id);
        if (!res.ok) metrics_.record_auth_denial();
        return finish({res.ok, false, res.summary});
    }

    if (req.tool_name == "atk.parse") {
        auto res = usb::AndroidTestKitBridge::parse_instrumentation_output(req.arg1);
        return finish({res.ok, false, res.summary});
    }


    if (req.tool_name == "suite.status") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg1);
        auto entries = usb::MobileTestSuiteBridge::inspect_all_frameworks(root);
        std::ostringstream oss;
        bool all_ok = true;
        for (std::size_t i = 0; i < entries.size(); ++i) {
            if (i > 0) oss << "; ";
            oss << entries[i].name << "(present=" << (entries[i].present ? "1" : "0")
                << ",files=" << entries[i].file_count
                << ",clean=" << (entries[i].stripped_clean ? "1" : "0") << ")";
            if (!entries[i].present || !entries[i].stripped_clean) all_ok = false;
        }
        return finish({all_ok, false, oss.str()});
    }

    if (req.tool_name == "suite.ingest") {
        auto st = usb::MobileTestSuiteBridge::ingest_framework(
            kActor, broker_, cpg_, req.arg1,
            req.arg2.empty() ? std::filesystem::path("third_party") : std::filesystem::path(req.arg2));
        if (st.files_scanned == 0) metrics_.record_auth_denial();
        std::ostringstream oss;
        oss << "files=" << st.files_scanned << ";symbols=" << st.symbols_added << ";edges=" << st.edges_added;
        return finish({st.files_scanned > 0, false, oss.str()});
    }

    if (req.tool_name == "suite.scaffold") {
        // arg1: framework ("cortado"|"barista"|"assertj"|"calabash"|"appium"|"atk"), arg2: "pkg:Class"
        auto colon = req.arg2.find(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= req.arg2.size()) {
            return finish({false, false, "arg2 must be <package>:<Class>"});
        }
        std::string pkg = req.arg2.substr(0, colon);
        std::string cls = req.arg2.substr(colon + 1);
        usb::TestFrameworkKind kind = usb::TestFrameworkKind::Cortado;
        if (req.arg1 == "cortado") kind = usb::TestFrameworkKind::Cortado;
        else if (req.arg1 == "barista") kind = usb::TestFrameworkKind::Barista;
        else if (req.arg1 == "assertj") kind = usb::TestFrameworkKind::AssertJAndroid;
        else if (req.arg1 == "calabash") kind = usb::TestFrameworkKind::CalabashAndroid;
        else if (req.arg1 == "appium") kind = usb::TestFrameworkKind::Appium;
        else if (req.arg1 == "atk") kind = usb::TestFrameworkKind::AndroidTestKit;
        else return finish({false, false, "unknown framework: " + req.arg1});

        bool ok = usb::MobileTestSuiteBridge::generate_framework_test(kActor, broker_, vroot_, kind, pkg, cls);
        if (!ok) metrics_.record_auth_denial();
        return finish({ok, !ok, ok ? ("scaffolded " + req.arg1 + " test") : "scaffold denied"});
    }

    if (req.tool_name == "suite.automation_core") {
        // arg1: pkg, arg2: Class -> runs multi-component AutomationCore pipeline (CPG -> Cortado -> Barista -> Appium)
        std::string pkg = req.arg1.empty() ? "com.example.app" : req.arg1;
        std::string cls = req.arg2.empty() ? "MainActivity" : req.arg2;
        std::vector<usb::AutomationStep> steps = {
            {"cpg", "cpg.repo_map", "512", "", true},
            {"android", "suite.scaffold", "cortado", pkg + ":" + cls, true},
            {"android", "suite.scaffold", "barista", pkg + ":" + cls, true},
            {"android", "suite.scaffold", "assertj", pkg + ":" + cls, true},
            {"android", "suite.scaffold", "calabash", pkg + ":" + cls, true},
            {"webdriver", "suite.scaffold", "appium", pkg + ":" + cls, true},
        };
        auto ac = usb::MobileTestSuiteBridge::run_automation_core(
            steps, [&](const usb::AutomationStep& st, std::string& out) {
                auto r = dispatch({st.tool_name, st.arg1, st.arg2, req.lease_id});
                out = r.payload;
                return r.ok;
            });
        return finish({ac.ok, false, ac.trace});
    }


    if (req.tool_name == "eco.status") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg1);
        auto entries = usb::AndroidAppEcosystemBridge::inspect_ecosystem(root);
        std::ostringstream oss;
        bool all_ok = true;
        for (std::size_t i = 0; i < entries.size(); ++i) {
            if (i > 0) oss << "; ";
            oss << entries[i].name << "(present=" << (entries[i].present ? "1" : "0")
                << ",src=" << entries[i].source_files
                << ",manifests=" << entries[i].manifest_files
                << ",clean=" << (entries[i].stripped_clean ? "1" : "0") << ")";
            if (!entries[i].present || !entries[i].stripped_clean) all_ok = false;
        }
        return finish({all_ok, false, oss.str()});
    }

    if (req.tool_name == "eco.manifests") {
        std::filesystem::path root = req.arg2.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg2);
        auto rep = usb::AndroidAppEcosystemBridge::audit_manifests(kActor, broker_, req.arg1, root);
        if (!rep.ok) metrics_.record_auth_denial();
        return finish({rep.ok, false, rep.summary});
    }

    if (req.tool_name == "eco.ingest") {
        std::filesystem::path root = req.arg2.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg2);
        auto st = usb::AndroidAppEcosystemBridge::ingest_app(kActor, broker_, cpg_, req.arg1, root);
        if (st.files_scanned == 0) metrics_.record_auth_denial();
        std::ostringstream oss;
        oss << "files=" << st.files_scanned << ";symbols=" << st.symbols_added << ";edges=" << st.edges_added;
        return finish({st.files_scanned > 0, false, oss.str()});
    }

    if (req.tool_name == "forensics.status") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg1);
        auto rep = usb::MobileForensicsBridge::inspect_forensics(root);
        bool ok = rep.mvt_present && rep.ioc_present && rep.stripped_clean;
        return finish({ok, false, rep.summary});
    }

    if (req.tool_name == "forensics.iocs") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg1);
        auto idx = usb::MobileForensicsBridge::load_stalkerware_iocs(kActor, broker_, root);
        if (!idx.ok) metrics_.record_auth_denial();
        return finish({idx.ok, false, idx.summary});
    }

    if (req.tool_name == "forensics.scan_packages") {
        std::filesystem::path root = req.arg2.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg2);
        auto rep = usb::MobileForensicsBridge::scan_packages(kActor, broker_, req.arg1, root);
        if (!rep.ok) metrics_.record_auth_denial();
        return finish({rep.ok, false, rep.summary});
    }

    if (req.tool_name == "forensics.scan_domains") {
        std::filesystem::path root = req.arg2.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg2);
        auto rep = usb::MobileForensicsBridge::scan_domains(kActor, broker_, req.arg1, root);
        if (!rep.ok) metrics_.record_auth_denial();
        return finish({rep.ok, false, rep.summary});
    }

    if (req.tool_name == "forensics.ingest_mvt") {
        std::filesystem::path root = req.arg1.empty() ? std::filesystem::path("third_party")
                                                      : std::filesystem::path(req.arg1);
        auto st = usb::MobileForensicsBridge::ingest_mvt(kActor, broker_, cpg_, root);
        if (st.files_scanned == 0) metrics_.record_auth_denial();
        std::ostringstream oss;
        oss << "files=" << st.files_scanned << ";symbols=" << st.symbols_added << ";edges=" << st.edges_added;
        return finish({st.files_scanned > 0, false, oss.str()});
    }

    if (req.tool_name == "vroot.read") {
        auto content = vroot_.read_file(kActor, broker_, req.arg1);
        if (!content.has_value()) {
            metrics_.record_auth_denial();
            return finish({false, false, "read denied or file not found"});
        }
        return finish({true, false, *content});
    }

    if (req.tool_name == "vroot.write") {
        bool ok = vroot_.write_file(kActor, broker_, req.arg1, req.arg2);
        if (!ok) metrics_.record_auth_denial();
        return finish({ok, !ok, ok ? "written to virtual root overlay" : "write denied by property broker"});
    }

    if (req.tool_name == "vroot.diff") {
        return finish({true, false, vroot_.generate_diff_report()});
    }

    if (req.tool_name == "pty.exec") {
        auto res = pty_.run_command(kActor, req.arg1, req.arg2, req.lease_id);
        if (!res.authorized) metrics_.record_auth_denial();
        bool ok = res.authorized && !res.timed_out && res.exit_code == 0;
        return finish({ok, !res.authorized, res.authorized ? res.output : res.auth_reason});
    }

    if (req.tool_name == "vroot.commit") {
        bool ok = vroot_.commit_to_host(kActor, broker_, req.lease_id);
        if (!ok) metrics_.record_auth_denial();
        return finish({ok, !ok, ok ? "committed virtual root to host" : "commit requires explicit host-commit lease"});
    }

    if (req.tool_name == "audit.json") {
        return finish({true, false, broker_.export_audit_json()});
    }

    if (req.tool_name == "sec.entropy") {
        double e = deep::sec::SecurityAuditor::shannon_entropy(req.arg1);
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(4) << e;
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "sec.secrets") {
        auto f = deep::sec::SecurityAuditor::scan_secrets(req.arg1);
        std::ostringstream oss;
        oss << "findings=" << f.size();
        for (const auto& x : f) oss << ";" << x.rule_id << "@L" << x.line;
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "sec.sinks") {
        auto f = deep::sec::SecurityAuditor::scan_unsafe_sinks(req.arg1);
        std::ostringstream oss;
        oss << "findings=" << f.size();
        for (const auto& x : f) oss << ";" << x.rule_id << "(" << x.cwe << ")@L" << x.line;
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "crypto.sha256") {
        return finish({true, false, deep::sec::CryptoUtils::sha256_hex(req.arg1)});
    }

    if (req.tool_name == "crypto.hmac") {
        return finish({true, false, deep::sec::CryptoUtils::hmac_sha256_hex(req.arg1, req.arg2)});
    }

    if (req.tool_name == "crypto.b64enc") {
        return finish({true, false, deep::sec::CryptoUtils::base64_encode(req.arg1)});
    }

    if (req.tool_name == "crypto.b64dec") {
        auto d = deep::sec::CryptoUtils::base64_decode(req.arg1);
        return finish({d.has_value(), false, d.value_or("invalid base64")});
    }

    if (req.tool_name == "cpg.hotspots") {
        auto hs = deep::cpg::GraphAnalytics::top_hotspots(cpg_, 10);
        std::ostringstream oss;
        oss << "count=" << hs.size();
        for (const auto& h : hs) oss << ";" << h.id << "(score=" << h.score << ")";
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.cycles") {
        auto sccs = deep::cpg::GraphAnalytics::find_cycles_scc(cpg_);
        std::ostringstream oss;
        oss << "cycles=" << sccs.size();
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cpg.dead") {
        auto dead = deep::cpg::GraphAnalytics::dead_symbols(cpg_);
        std::ostringstream oss;
        oss << "dead=" << dead.size();
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "sec.sarif") {
        auto s1 = deep::sec::SecurityAuditor::scan_secrets(req.arg1);
        auto s2 = deep::sec::SecurityAuditor::scan_unsafe_sinks(req.arg1);
        s1.insert(s1.end(), s2.begin(), s2.end());
        return finish({true, false, deep::cpg::GraphAnalytics::export_sarif(s1, req.arg2.empty() ? "input" : req.arg2)});
    }

    if (req.tool_name == "cpg.snapshot") {
        return finish({true, false, deep::cpg::GraphAnalytics::snapshot_cpg(cpg_)});
    }

    if (req.tool_name == "binary.mitigations") {
        return finish({true, false, deep::sec::SecurityAuditor::inspect_binary_mitigations(req.arg1)});
    }

    if (req.tool_name == "forensics.timeline") {
        return finish({true, false, deep::forensics::MobileArtifactInspector::triage_timeline_logs(req.arg1)});
    }

    if (req.tool_name == "mobile.dex_inspect") {
        auto d = deep::forensics::MobileArtifactInspector::inspect_dex_bytes(req.arg1);
        return finish({d.valid, false, d.summary});
    }

    if (req.tool_name == "disasm.x86" || req.tool_name == "disasm.xrefs") {
        bool m64 = (req.arg2 != "32");
        auto raw = deep::disasm::BastardDisassembler::parse_hex_stream(req.arg1);
        std::string_view bytes = raw.has_value() ? std::string_view(*raw) : req.arg1;
        auto rep = deep::disasm::BastardDisassembler::disassemble(bytes, 0x1000, m64);
        if (req.tool_name == "disasm.xrefs") {
            return finish({rep.ok, false, rep.summary});
        }
        std::ostringstream oss;
        for (std::size_t i = 0; i < rep.insns.size(); ++i) {
            if (i > 0) oss << "\n";
            const auto& x = rep.insns[i];
            oss << "0x" << std::hex << x.address << std::dec << ": " << x.mnemonic;
            if (!x.operands.empty()) oss << " " << x.operands;
            oss << "  ; " << x.meta_asm;
        }
        return finish({rep.ok, false, oss.str()});
    }

    if (req.tool_name == "cdt.index") {
        auto rep = deep::cdt::EclipseCdtEngine::preprocess_and_index(req.arg1);
        return finish({true, false, rep.summary});
    }

    if (req.tool_name == "cdt.codan") {
        auto probs = deep::cdt::EclipseCdtEngine::run_codan_checks(req.arg1, req.arg2.empty() ? "source.cpp" : req.arg2);
        std::ostringstream oss;
        oss << "problems=" << probs.size();
        for (const auto& pr : probs) {
            oss << ";" << pr.problem_id << "@L" << pr.line;
        }
        return finish({true, false, oss.str()});
    }

    if (req.tool_name == "cdt.sarif") {
        std::string fname = req.arg2.empty() ? "source.cpp" : req.arg2;
        auto probs = deep::cdt::EclipseCdtEngine::run_codan_checks(req.arg1, fname);
        return finish({true, false, deep::cdt::EclipseCdtEngine::export_codan_sarif(probs, fname)});
    }

    if (req.tool_name == "imobile.info") {
        auto prof = deep::imobile::LibimobiledeviceEngine::parse_ideviceinfo(req.arg1);
        return finish({prof.ok, false, prof.summary});
    }

    if (req.tool_name == "imobile.battery") {
        auto bat = deep::imobile::LibimobiledeviceEngine::parse_battery_diagnostics(req.arg1);
        return finish({bat.ok, false, bat.summary});
    }

    if (req.tool_name == "imobile.apps") {
        auto apps = deep::imobile::LibimobiledeviceEngine::parse_installed_apps(req.arg1);
        std::ostringstream oss;
        oss << "apps=" << apps.size();
        for (const auto& a : apps) oss << ";" << a;
        return finish({!apps.empty(), false, oss.str()});
    }

    if (req.tool_name == "imobile.cmd") {
        bool is_path_arg = !req.arg2.empty() && (req.arg2[0] == '/' || req.arg2[0] == '.');
        auto args = deep::imobile::LibimobiledeviceEngine::build_command_args(
            req.arg1, is_path_arg ? "" : req.arg2, is_path_arg ? req.arg2 : "");
        std::ostringstream oss;
        for (std::size_t i = 0; i < args.size(); ++i) {
            if (i > 0) oss << " ";
            oss << args[i];
        }
        return finish({!args.empty(), false, args.empty() ? "invalid imobile action or udid" : oss.str()});
    }

    if (req.tool_name == "imobile.exec") {
        bool is_path_arg = !req.arg2.empty() && (req.arg2[0] == '/' || req.arg2[0] == '.');
        auto args = deep::imobile::LibimobiledeviceEngine::build_command_args(
            req.arg1, is_path_arg ? "" : req.arg2, is_path_arg ? req.arg2 : "");
        if (args.empty()) {
            return finish({false, false, "invalid imobile action or udid (supported: list, info, pair, validate, unpair, battery, apps, devmode, activate, activation_state, deactivate, enter_recovery, restart, shutdown, sleep, diagnostics_all, mobilegestalt, provision_list, device_name, sync_date, screenshot, backup, crashreport)"});
        }
        std::string bin = args[0];
        std::vector<std::string> exec_args(args.begin() + 1, args.end());
        auto res = pty_.run_argv(kActor, bin, exec_args, req.lease_id, 30000);
        std::ostringstream oss;
        oss << "cmd=" << bin;
        for (const auto& a : exec_args) oss << " " << a;
        oss << "\nauthorized=" << (res.authorized ? "true" : "false")
            << " exit_code=" << res.exit_code << "\n";
        if (!res.output.empty()) oss << res.output;
        if (res.exit_code == 127) {
            oss << "\nerror: '" << bin << "' not found in PATH. Install with: brew install libimobiledevice ideviceactivation";
        }
        if (!res.auth_reason.empty()) oss << "\nauth=" << res.auth_reason;
        return finish({res.authorized && res.exit_code == 0, !res.authorized, oss.str()});
    }

    if (req.tool_name == "metrics.snapshot") {
        auto snap = metrics_.snapshot();
        std::ostringstream oss;
        oss << "reqs=" << snap.requests_total
            << ";errors=" << snap.errors_total
            << ";denials=" << snap.auth_denials_total
            << ";max_us=" << snap.max_duration_us;
        return finish({true, false, oss.str()});
    }

    return finish({false, false, "unknown tool: " + req.tool_name});
}

} // namespace deep::ai

// ===== self_tests =====



namespace fs = std::filesystem;

static void test_character_level_audit_fixes() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_v5_audit";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host / "modules");

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "modules/**", false});
    broker.grant_claim({deep::core::PropertyKind::FsCommitHost, "modules/**", true});
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, "echo", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Atomic multi-file commit with a SINGLE-USE lease (previously failed on file #2!)
    assert(copilot.dispatch({"module.scaffold", "auth", "a", std::nullopt}).ok);
    auto lease = broker.issue_lease(deep::core::PropertyKind::FsCommitHost, "modules/**", std::chrono::seconds{60}, true);
    assert(lease.has_value());
    assert(vroot.commit_to_host("ai_copilot", broker, lease->id));
    assert(fs::exists(host / "modules/auth/CMakeLists.txt"));
    assert(fs::exists(host / "modules/auth/include/auth.hpp"));
    assert(fs::exists(host / "modules/auth/tests/auth_test.cpp"));

    // 2. Shell redirection & ${IFS} injection blocked
    assert(deep::pty::TerminalPTY::has_unsafe_shell_metachars("echo hi > /tmp/pwn"));
    assert(deep::pty::TerminalPTY::has_unsafe_shell_metachars("echo ${IFS}"));

    // 3. Exception-free numeric parsing in CopilotBridge (non-numeric budget must not throw)
    auto hs = copilot.dispatch({"cpg.hotspots", "not_a_number", "", std::nullopt});
    assert(hs.ok);

    // 4. PEM private key & token redaction
    std::string pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY----- token=abc123";
    std::string red = deep::ai::CopilotBridge::redact_secrets(pem);
    assert(red == "[REDACTED_PEM] token=[REDACTED]");

    // 5. Snapshot occurrence persistence + corrupted snapshot resilience (no uncaught std::stoi)
    cpg.add_symbol({"fn_1", "fn_1", deep::cpg::SymbolKind::Function, "a\tb.cpp", {"raii"}, {}, 3, 15});
    cpg.add_occurrence({"fn_1", "a\tb.cpp", 42, deep::cpg::OccurrenceRole::Definition});
    fs::path snap = tmp / "snap.tsv";
    assert(cpg.save_snapshot(snap));
    deep::cpg::CodePropertyGraph cpg2;
    assert(cpg2.load_snapshot(snap));
    assert(cpg2.find_definitions("fn_1").size() == 1);
    assert(cpg2.find_definitions("fn_1")[0].line == 42);

    fs::path bad_snap = tmp / "bad.tsv";
    {
        std::ofstream ofs(bad_snap);
        ofs << "CPGV2\nN\tx\tx\tNOT_AN_INT\ta.cpp\t\t\tBAD\tBAD\n";
    }
    assert(cpg2.load_snapshot(bad_snap)); // Must not throw or crash

    fs::remove_all(tmp);
}

static void test_autonomous_llm_client_and_net_egress() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_v6_llm";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host / "modules");

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "modules/**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    cpg.add_symbol({"fn_1", "fn_1", deep::cpg::SymbolKind::Function, "src/core.cpp", {"raii"}, {}, 2, 10});
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. NetEgress must be denied before granting 127.0.0.1:*
    deep::ai::LlmEndpointConfig cfg;
    cfg.host = "127.0.0.1";
    cfg.port = 1;
    auto denied_res = copilot.run_autonomous_goal("analyze repo", cfg, 4);
    assert(!denied_res.ok);
    assert(denied_res.error.find("denied") != std::string::npos);

    // 2. Grant NetEgress for local loopback and spin up an in-process POSIX TCP HTTP/1.1 server
    broker.grant_claim({deep::core::PropertyKind::NetEgress, "127.0.0.1:*", false});

    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv_fd >= 0);
    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // ephemeral port
    assert(bind(srv_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(listen(srv_fd, 4) == 0);

    socklen_t alen = sizeof(addr);
    assert(getsockname(srv_fd, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
    cfg.port = ntohs(addr.sin_port);

    std::atomic<bool> saw_redacted_token{false};
    std::atomic<bool> saw_tool_role{false};
    std::thread server_thread([&]() {
        const std::vector<std::string> bodies = {
            R"({"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"cpg.repo_map","arguments":"{\"arg1\":\"512\"}"}}]}}]})",
            R"({"choices":[{"message":{"role":"assistant","content":"","tool_calls":[{"id":"call_2","type":"function","function":{"name":"module.scaffold","arguments":"{\"arg1\":\"net_mod\",\"arg2\":\"fn_1\"}"}}]}}]})",
            R"({"choices":[{"message":{"role":"assistant","content":"Extracted module net_mod after inspecting repo map."}}]})"
        };

        for (std::size_t turn = 0; turn < bodies.size(); ++turn) {
            int cli = accept(srv_fd, nullptr, nullptr);
            if (cli < 0) break;

            std::string req;
            char buf[4096];
            std::size_t content_len = 0;
            std::size_t hdr_end = std::string::npos;
            while (true) {
                ssize_t n = recv(cli, buf, sizeof(buf), 0);
                if (n <= 0) break;
                req.append(buf, static_cast<std::size_t>(n));
                if (hdr_end == std::string::npos) {
                    hdr_end = req.find("\r\n\r\n");
                    if (hdr_end != std::string::npos) {
                        std::size_t cl_pos = req.find("Content-Length:");
                        if (cl_pos != std::string::npos) {
                            std::size_t val_pos = cl_pos + 15;
                            while (val_pos < hdr_end && req[val_pos] == ' ') ++val_pos;
                            content_len = std::stoul(req.substr(val_pos, hdr_end - val_pos));
                        }
                    }
                }
                if (hdr_end != std::string::npos && req.size() >= hdr_end + 4 + content_len) {
                    break;
                }
            }

            if (req.find("token=[REDACTED]") != std::string::npos &&
                req.find("supersecret123") == std::string::npos) {
                saw_redacted_token.store(true);
            }
            if (turn > 0 && req.find("\"role\":\"tool\"") != std::string::npos) {
                saw_tool_role.store(true);
            }

            std::string resp =
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                std::to_string(bodies[turn].size()) + "\r\nConnection: close\r\n\r\n" + bodies[turn];
            send(cli, resp.data(), resp.size(), 0);
            close(cli);
        }
    });

    auto res = copilot.run_autonomous_goal("Inspect repo and scaffold net_mod token=supersecret123", cfg, 6);
    server_thread.join();
    close(srv_fd);

    assert(res.ok);
    assert(res.steps_taken == 3);
    assert(res.tool_calls_executed == 2);
    assert(res.final_answer == "Extracted module net_mod after inspecting repo map.");
    assert(saw_redacted_token.load());
    assert(saw_tool_role.load());
    assert(fs::exists(overlay / "modules/net_mod/include/net_mod.hpp"));

    auto events = copilot.event_stream();
    assert(events.size() >= 3);

    fs::remove_all(tmp);
}

static void test_ghidra_bridge_and_binary_inspector() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_v7_ghidra";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host / "bins");

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. BinaryInspector on synthetic ELF64 (x86_64) and Mach-O 64 (AArch64)
    std::string elf64(32, '\0');
    elf64[0] = 0x7F; elf64[1] = 'E'; elf64[2] = 'L'; elf64[3] = 'F';
    elf64[4] = 2; // 64-bit
    elf64[5] = 1; // little-endian
    elf64[18] = 0x3E; elf64[19] = 0x00; // x86_64
    elf64 += "DeepAnalyzerBinaryString";
    assert(copilot.dispatch({"vroot.write", "bins/sample.elf", elf64, std::nullopt}).ok);

    auto insp = copilot.dispatch({"ghidra.inspect_bin", "bins/sample.elf", "", std::nullopt});
    assert(insp.ok);
    assert(insp.payload.find("format=ELF64") != std::string::npos);
    assert(insp.payload.find("arch=x86_64") != std::string::npos);
    assert(insp.payload.find("strings=1") != std::string::npos);

    std::string macho64(16, '\0');
    macho64[0] = static_cast<char>(0xCF);
    macho64[1] = static_cast<char>(0xFA);
    macho64[2] = static_cast<char>(0xED);
    macho64[3] = static_cast<char>(0xFE);
    macho64[4] = 0x0C; macho64[5] = 0x00; macho64[6] = 0x00; macho64[7] = 0x01; // ARM64
    auto mmeta = deep::cpg::BinaryInspector::inspect_bytes(macho64);
    assert(mmeta.format == deep::cpg::BinaryFormat::MachO64);
    assert(mmeta.arch == "AArch64");

    // 2. Write ExportDeepCpg.java into VirtualRootFS
    auto scr = copilot.dispatch({"ghidra.export_script", ".ghidra_scripts/ExportDeepCpg.java", "", std::nullopt});
    assert(scr.ok);
    assert(fs::exists(overlay / ".ghidra_scripts/ExportDeepCpg.java"));

    // 3. Ingest DeepCPG TSV export
    std::string tsv =
        "DEEPCPG1\n"
        "FUNC\t00401000\tmain\tGlobal\t4\t64\tghidra\n"
        "FUNC\t00401080\tparse_hdr\tGlobal\t2\t32\tghidra\n"
        "XREF\tmain@00401000\t.text\t4198400\tDEF\n"
        "CALL\tmain@00401000\tparse_hdr@00401080\t4198420\n"
        "IMP\tlibc.so.6\tmemcpy\n"
        "CALL\tparse_hdr@00401080\tlibc.so.6::memcpy\t4198540\n";
    assert(copilot.dispatch({"vroot.write", "exports/sample.tsv", tsv, std::nullopt}).ok);
    auto ing = copilot.dispatch({"ghidra.ingest_export", "exports/sample.tsv", "", std::nullopt});
    assert(ing.ok);
    assert(ing.payload.find("functions=2") != std::string::npos);
    assert(ing.payload.find("calls=2") != std::string::npos);
    assert(ing.payload.find("imports=1") != std::string::npos);

    auto callers = cpg.query_callers("parse_hdr@00401080");
    assert(callers.size() == 1 && callers[0].id == "main@00401000");
    auto reach = cpg.trace_reachability("main@00401000", "external_call");
    assert(!reach.empty());

    // 4. Ingest Ghidra XML export
    std::string xml =
        "<PROGRAM NAME=\"fw.bin\">\n"
        "  <FUNCTIONS>\n"
        "    <FUNCTION NAME=\"init_hw\" ENTRY_POINT=\"0x1000\"/>\n"
        "    <FUNCTION NAME=\"spi_tx\" ENTRY_POINT=\"0x1100\"/>\n"
        "  </FUNCTIONS>\n"
        "  <EXT_LIBRARY NAME=\"libhal.so\"/>\n"
        "  <REFERENCE FROM=\"0x1000\" TO=\"0x1100\" TYPE=\"UNCONDITIONAL_CALL\"/>\n"
        "</PROGRAM>\n";
    assert(copilot.dispatch({"vroot.write", "exports/fw.xml", xml, std::nullopt}).ok);
    auto xing = copilot.dispatch({"ghidra.ingest_export", "exports/fw.xml", "", std::nullopt});
    assert(xing.ok);
    assert(xing.payload.find("functions=2") != std::string::npos);
    assert(cpg.query_callers("spi_tx@0x1100").size() == 1);

    // 5. End-to-end analyze_binary using a local executable analyzeHeadless harness
    fs::path mock_headless = tmp / "analyzeHeadless";
    {
        std::ofstream ofs(mock_headless);
        ofs << "#!/bin/sh\n"
            << "OUT=\"${10}\"\n"
            << "cat << 'EOF' > \"$OUT\"\n"
            << "DEEPCPG1\n"
            << "FUNC\t0x2000\tboot_entry\tGlobal\t3\t48\tghidra\n"
            << "EOF\n";
    }
    fs::permissions(mock_headless,
                    fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec);
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, mock_headless.string(), false});

    deep::cpg::GhidraConfig gcfg;
    gcfg.analyze_headless_path = mock_headless.string();
    auto ares = deep::cpg::GhidraBridge::analyze_binary(
        "ai_copilot", broker, vroot, pty, cpg, "bins/sample.elf", "exports/headless.tsv", gcfg);
    assert(ares.ok);
    assert(ares.functions_added == 1);
    assert(!cpg.search_symbols("boot_entry@0x2000").empty());

    fs::remove_all(tmp);
}


static void test_usb_auth_diagnostics_and_3u_tools() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_v8_usb";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::path sysfs = tmp / "sysfs";
    fs::create_directories(host / "reports");
    fs::create_directories(sysfs / "1-1");
    fs::create_directories(sysfs / "1-2");
    fs::create_directories(sysfs / "1-3");

    auto write_attr = [](const fs::path& dir, const char* name, const char* val) {
        std::ofstream ofs(dir / name);
        ofs << val << "\n";
    };
    // Device 1: Authorized Apple iPhone
    write_attr(sysfs / "1-1", "idVendor", "05ac");
    write_attr(sysfs / "1-1", "idProduct", "12a8");
    write_attr(sysfs / "1-1", "bDeviceClass", "00");
    write_attr(sysfs / "1-1", "authorized", "1");
    // Device 2: Authorized Google Pixel ADB
    write_attr(sysfs / "1-2", "idVendor", "18d1");
    write_attr(sysfs / "1-2", "idProduct", "4ee7");
    write_attr(sysfs / "1-2", "bDeviceClass", "ff");
    write_attr(sysfs / "1-2", "authorized", "1");
    // Device 3: Unauthorized HID device
    write_attr(sysfs / "1-3", "idVendor", "dead");
    write_attr(sysfs / "1-3", "idProduct", "beef");
    write_attr(sysfs / "1-3", "bDeviceClass", "03");
    write_attr(sysfs / "1-3", "authorized", "0");

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Scan sysfs USB bus via CopilotBridge
    auto scan = copilot.dispatch({"usb.scan_bus", sysfs.string(), "", std::nullopt});
    assert(scan.ok);
    assert(scan.payload.find("devices=3") != std::string::npos);
    assert(scan.payload.find("05ac:12a8") != std::string::npos);

    // 2. Evaluate USB auth policy (catches unauthorized HID device)
    auto auth_chk = copilot.dispatch({"usb.auth_check", sysfs.string(), "05ac:12a8,18d1:4ee7", std::nullopt});
    assert(!auth_chk.ok); // flagged_count > 0
    assert(auth_chk.payload.find("authorized=2;flagged=1") != std::string::npos);
    assert(auth_chk.payload.find("dead:beef") != std::string::npos);

    // 3. Parse lsusb output
    auto ls_devs = deep::usb::UsbDiagnostics::parse_lsusb_output(
        "Bus 001 Device 004: ID 05ac:12a8 Apple, Inc. iPhone\n");
    assert(ls_devs.size() == 1 && ls_devs[0].vendor_id == "05ac" && ls_devs[0].product_id == "12a8");

    // 4. Parse 3uTools / ideviceinfo, adb, and fastboot reports
    std::string threeu_txt =
        "UniqueDeviceID: 00008120-0011223344556677\n"
        "ProductType: iPhone15,2\n"
        "ProductVersion: 17.4.1\n"
        "ActivationState: Activated\n"
        "BatteryCurrentCapacity: 94\n"
        "CycleCount: 112\n";
    assert(copilot.dispatch({"vroot.write", "reports/3u_iphone.txt", threeu_txt, std::nullopt}).ok);
    auto p3u = copilot.dispatch({"usb.3u_parse", "reports/3u_iphone.txt", "", std::nullopt});
    assert(p3u.ok);
    assert(p3u.payload.find("tool=3uTools") != std::string::npos);
    assert(p3u.payload.find("model=iPhone15,2") != std::string::npos);
    assert(p3u.payload.find("battery=cap=94%;cycles=112") != std::string::npos);

    auto adb_rep = deep::usb::UsbDiagnostics::parse_mobile_report(
        "List of devices attached\nZX1G223344\tdevice usb:1-2 product:panther model:Pixel_7\n");
    assert(adb_rep.source_tool == "adb" && adb_rep.auth_or_pair_state == "device" && adb_rep.model == "Pixel_7");

    auto fb_rep = deep::usb::UsbDiagnostics::parse_mobile_report(
        "(bootloader) product:panther\n(bootloader) unlocked:yes\n(bootloader) serialno:ZX1G223344\n");
    assert(fb_rep.source_tool == "fastboot" && fb_rep.auth_or_pair_state == "yes");

    // 5. Pairing check via TerminalPTY::run_argv with mock idevicepair
    fs::path mock_pair = tmp / "idevicepair";
    {
        std::ofstream ofs(mock_pair);
        ofs << "#!/bin/sh\necho \"SUCCESS: Validated pairing with device 00008120\"\n";
    }
    fs::permissions(mock_pair, fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec);
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, mock_pair.string(), false});

    auto pr = copilot.dispatch({"usb.pair_check", "apple", mock_pair.string(), std::nullopt});
    assert(pr.ok);
    assert(pr.payload.find("Validated pairing") != std::string::npos);

    // 6. Host tool detection runs cleanly
    auto det = copilot.dispatch({"usb.detect_tools", "", "", std::nullopt});
    assert(det.ok);

    // 7. iOSGenie diagnostics & PrivHelper-gated recovery/power control
    fs::path mock_diag = tmp / "idevicediagnostics";
    {
        std::ofstream ofs(mock_diag);
        ofs << "#!/bin/sh\necho \"iOSGenieDiag:$1:$2:$3\"\n";
    }
    fs::permissions(mock_diag, fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec);
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, mock_diag.string(), false});

    // Diagnostics succeeds with ExecAllow alone
    auto gd = deep::usb::UsbDiagnostics::run_ios_genie_action(
        "ai_copilot", broker, pty, deep::usb::IosGenieAction::Diagnostics, "UDID123", mock_diag.string());
    assert(gd.authorized && gd.exit_code == 0);
    assert(gd.output.find("iOSGenieDiag:-u:UDID123:diagnostics") != std::string::npos);

    // State-changing Restart must be denied without PrivHelper
    auto gr_denied = deep::usb::UsbDiagnostics::run_ios_genie_action(
        "ai_copilot", broker, pty, deep::usb::IosGenieAction::Restart, "UDID123", mock_diag.string());
    assert(!gr_denied.authorized);
    assert(gr_denied.auth_reason.find("PrivHelper denied") != std::string::npos);

    // Grant PrivHelper and verify Restart succeeds
    broker.grant_claim({deep::core::PropertyKind::PrivHelper, "ios_genie_power", false});
    auto gr_ok = deep::usb::UsbDiagnostics::run_ios_genie_action(
        "ai_copilot", broker, pty, deep::usb::IosGenieAction::Restart, "UDID123", mock_diag.string());
    assert(gr_ok.authorized && gr_ok.exit_code == 0);
    assert(gr_ok.output.find("iOSGenieDiag:-u:UDID123:restart") != std::string::npos);

    // Unknown action rejected cleanly by CopilotBridge
    auto g_bad = copilot.dispatch({"usb.ios_genie", "bad_action", "", std::nullopt});
    assert(!g_bad.ok);

    fs::remove_all(tmp);
}


static void test_red_team_6x_hardening() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_redteam_6x";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::path outside = tmp / "outside";
    fs::create_directories(host);
    fs::create_directories(overlay);
    fs::create_directories(outside);
    {
        std::ofstream ofs(outside / "secret.txt");
        ofs << "TOP_SECRET";
    }
    fs::create_directory_symlink(outside, overlay / "escape_dir");

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "**", false});
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, "**", false});
    broker.grant_claim({deep::core::PropertyKind::NetEgress, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // Pass 1: Symlinked parent directory escape must be blocked on both read & write
    assert(!vroot.read_file("ai_copilot", broker, "escape_dir/secret.txt").has_value());
    assert(!vroot.write_file("ai_copilot", broker, "escape_dir/pwn.txt", "evil"));
    assert(!fs::exists(outside / "pwn.txt"));

    // Pass 2: LLM CRLF header injection rejected + RFC 8259 control-char escaping + bounded tool_calls
    deep::ai::LlmEndpointConfig bad_cfg;
    bad_cfg.host = "127.0.0.1";
    bad_cfg.path = "/v1/chat/completions HTTP/1.1\r\nEvil: 1";
    deep::ai::LlmHttpClient client(broker, bad_cfg);
    auto crlf_res = client.chat_completion("ai_copilot", {{"user", "hi", "", ""}});
    assert(!crlf_res.ok);
    assert(crlf_res.error.find("invalid host or path") != std::string::npos);

    std::string esc = deep::ai::LlmHttpClient::json_escape(std::string("a\x1b" "b", 3));
    assert(esc == "a\\u001bb");

    auto empty_tc = deep::ai::LlmHttpClient::parse_openai_response(
        R"({"choices":[{"message":{"role":"assistant","content":"ok","tool_calls":[]}}],"model":{"name":"not_a_tool"}})");
    assert(empty_tc.tool_calls.empty());

    // Pass 3: TerminalPTY rejects NUL byte in argv
    std::string nul_arg = std::string("a\0b", 3);
    auto nul_res = pty.run_argv("ai_copilot", "echo", {nul_arg});
    assert(!nul_res.authorized);

    // Pass 4: CopilotBridge expanded secret redaction
    assert(deep::ai::CopilotBridge::redact_secrets("api_key=xyz SECRET=999") == "api_key=[REDACTED] SECRET=[REDACTED]");

    // Pass 6: iOSGenie UDID option-injection blocked
    auto udid_inj = deep::usb::UsbDiagnostics::run_ios_genie_action(
        "ai_copilot", broker, pty, deep::usb::IosGenieAction::Diagnostics, "--help", "idevicediagnostics");
    assert(!udid_inj.authorized);
    assert(udid_inj.auth_reason.find("leading dash") != std::string::npos);

    fs::remove_all(tmp);
}


static fs::path resolve_or_seed_tp(const fs::path& tmp) {
    if (fs::exists("third_party")) return "third_party";
    fs::path tp = tmp / "third_party";
    fs::create_directories(tp / "android_test_kit/src");
    { std::ofstream f(tp / "android_test_kit/src/AtkSample.java"); f << "public class AtkSample { void clickButton() { helper(); } void helper() {} }\n"; }
    for (const char* fw : {"cortado", "calabash_android", "barista", "assertj_android", "appium"}) {
        fs::create_directories(tp / fw / "src");
        std::ofstream f(tp / fw / "src/Suite.java");
        f << "public class Suite { void runTest() { step(); } void step() {} }\n";
    }
    for (const char* app : {"termux", "aegis", "keepassdx", "obtainium", "amaze", "florisboard"}) {
        fs::create_directories(tp / app / "app/src/main");
        { std::ofstream f(tp / app / "app/src/main/AndroidManifest.xml"); f << "<manifest><uses-permission android:name=\"android.permission.INTERNET\"/></manifest>\n"; }
        { std::ofstream f(tp / app / "app/src/main/Main.kt"); f << "fun main() { initApp() } fun initApp() {}\n"; }
    }
    fs::create_directories(tp / "mvt/src/mvt/android/modules");
    { std::ofstream f(tp / "mvt/src/mvt/android/modules/packages.py"); f << "def check_packages(data):\n    return len(data)\n"; }
    fs::create_directories(tp / "stalkerware_indicators/generated");
    { std::ofstream f(tp / "stalkerware_indicators/ioc.yaml"); f << "- name: TestSpy\n  type: stalkerware\n  packages:\n  - com.thetruth\n"; }
    { std::ofstream f(tp / "stalkerware_indicators/generated/hosts"); f << "1topspy.com\n"; }
    { std::ofstream f(tp / "stalkerware_indicators/rules.yar"); f << "rule snoopza : stalkerware { condition: true }\n"; }
    return tp;
}

static void test_embedded_android_test_kit() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_atk";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host);

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Verify stripped embedded Android Test Kit under third_party/android_test_kit
    fs::path tp = resolve_or_seed_tp(tmp);
    std::string atk_dir = (tp / "android_test_kit").string();
    auto st = copilot.dispatch({"atk.status", atk_dir, "", std::nullopt});
    assert(st.ok);
    assert(st.payload.find("present=1") != std::string::npos);
    assert(st.payload.find("stripped_clean=1") != std::string::npos);

    // 2. Ingest embedded Android Test Kit Java sources into CPG
    auto ing = copilot.dispatch({"atk.ingest", atk_dir, "", std::nullopt});
    assert(ing.ok);
    assert(cpg.node_count() > 0);

    // 3. Generate Espresso test scaffold into VirtualRootFS
    auto sc = copilot.dispatch({"atk.scaffold", "com.example.app", "MainActivity", std::nullopt});
    assert(sc.ok);
    assert(fs::exists(overlay / "androidTest/java/com/example/app/MainActivityEspressoTest.java"));

    // 4. Parse instrumentation output (pass & failure)
    auto ok_res = deep::usb::AndroidTestKitBridge::parse_instrumentation_output("OK (12 tests)\n");
    assert(ok_res.ok && ok_res.tests_run == 12 && ok_res.failures == 0);
    auto fail_res = deep::usb::AndroidTestKitBridge::parse_instrumentation_output("FAILURES!!!\nTests run: 5,  Failures: 2\n");
    assert(!fail_res.ok && fail_res.tests_run == 5 && fail_res.failures == 2);

    // 5. Run mock adb instrumentation via TerminalPTY::run_argv
    fs::path mock_adb = tmp / "adb";
    {
        std::ofstream ofs(mock_adb);
        ofs << "#!/bin/sh\necho \"OK (4 tests)\"\n";
    }
    fs::permissions(mock_adb, fs::perms::owner_read | fs::perms::owner_write | fs::perms::owner_exec);
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, mock_adb.string(), false});

    auto ir = deep::usb::AndroidTestKitBridge::run_instrumentation(
        "ai_copilot", broker, pty, "com.example.app.test/android.test.InstrumentationTestRunner",
        "com.example.app.MainActivityEspressoTest", mock_adb.string());
    assert(ir.ok && ir.tests_run == 4 && ir.failures == 0);

    fs::remove_all(tmp);
}


static void test_mobile_test_suite_frameworks() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_mobile_suite";
    fs::remove_all(tmp);
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host);

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Verify all 6 embedded frameworks (android_test_kit, cortado, calabash_android, barista, assertj_android, appium)
    std::string tp = resolve_or_seed_tp(tmp).string();
    auto st = copilot.dispatch({"suite.status", tp, "", std::nullopt});
    assert(st.ok);
    assert(st.payload.find("cortado(present=1") != std::string::npos);
    assert(st.payload.find("calabash_android(present=1") != std::string::npos);
    assert(st.payload.find("barista(present=1") != std::string::npos);
    assert(st.payload.find("assertj_android(present=1") != std::string::npos);
    assert(st.payload.find("appium(present=1") != std::string::npos);

    // 2. Ingest Cortado, Barista, and AssertJ Android into CPG
    assert(copilot.dispatch({"suite.ingest", "cortado", tp, std::nullopt}).ok);
    assert(copilot.dispatch({"suite.ingest", "barista", tp, std::nullopt}).ok);
    assert(copilot.dispatch({"suite.ingest", "assertj_android", tp, std::nullopt}).ok);
    assert(cpg.node_count() >= 1);

    // 3. Run AutomationCore multi-component pipeline scaffolding all frameworks
    auto ac = copilot.dispatch({"suite.automation_core", "com.example.shop", "CheckoutActivity", std::nullopt});
    assert(ac.ok);
    assert(fs::exists(overlay / "androidTest/java/com/example/shop/CheckoutActivityCortadoTest.java"));
    assert(fs::exists(overlay / "androidTest/java/com/example/shop/CheckoutActivityBaristaTest.kt"));
    assert(fs::exists(overlay / "androidTest/java/com/example/shop/CheckoutActivityAssertJTest.java"));
    assert(fs::exists(overlay / "features/CheckoutActivity.feature"));
    assert(fs::exists(overlay / "appium/CheckoutActivity_caps.json"));

    fs::remove_all(tmp);
}


static void test_android_app_ecosystem() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_eco";
    fs::remove_all(tmp);
    std::string tp = resolve_or_seed_tp(tmp).string();
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host);

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Verify all 6 stripped embedded apps (termux, aegis, keepassdx, obtainium, amaze, florisboard)
    auto st = copilot.dispatch({"eco.status", tp, "", std::nullopt});
    assert(st.ok);
    assert(st.payload.find("termux(present=1") != std::string::npos);
    assert(st.payload.find("aegis(present=1") != std::string::npos);
    assert(st.payload.find("keepassdx(present=1") != std::string::npos);
    assert(st.payload.find("obtainium(present=1") != std::string::npos);
    assert(st.payload.find("amaze(present=1") != std::string::npos);
    assert(st.payload.find("florisboard(present=1") != std::string::npos);

    // 2. Audit AndroidManifest.xml permission surfaces
    for (const char* app : {"termux", "aegis", "keepassdx", "obtainium", "amaze", "florisboard"}) {
        auto m = copilot.dispatch({"eco.manifests", app, tp, std::nullopt});
        assert(m.ok);
        assert(m.payload.find("permissions=") != std::string::npos);
    }

    // 3. Ingest Termux & Aegis into CodePropertyGraph
    assert(copilot.dispatch({"eco.ingest", "termux", tp, std::nullopt}).ok);
    assert(copilot.dispatch({"eco.ingest", "aegis", tp, std::nullopt}).ok);
    assert(cpg.node_count() >= 2);

    // 4. Package detection & Termux RunCommandService argv builder
    auto pkgs = deep::usb::AndroidAppEcosystemBridge::detect_installed_packages(
        "package:/data/app/com.termux/base.apk=com.termux\npackage:/data/app/com.beemdevelopment.aegis/base.apk=com.beemdevelopment.aegis\n");
    assert(pkgs.size() == 2);
    auto targs = deep::usb::AndroidAppEcosystemBridge::build_termux_intent_args("/data/data/com.termux/files/usr/bin/ls");
    assert(!targs.empty());
    assert(deep::usb::AndroidAppEcosystemBridge::build_termux_intent_args("/bin/sh;rm -rf /").empty());

    fs::remove_all(tmp);
}

static void test_mobile_forensics() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_forensics";
    fs::remove_all(tmp);
    std::string tp = resolve_or_seed_tp(tmp).string();
    fs::path host = tmp / "host";
    fs::path overlay = tmp / "overlay";
    fs::create_directories(host);

    deep::core::PropertyBroker broker(200);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});

    deep::vroot::VirtualRootFS vroot(host, overlay);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Verify MVT and stalkerware-indicators are embedded and stripped cleanly
    auto st = copilot.dispatch({"forensics.status", tp, "", std::nullopt});
    assert(st.ok);
    assert(st.payload.find("mvt(present=1") != std::string::npos);
    assert(st.payload.find("stalkerware_iocs(present=1") != std::string::npos);
    assert(st.payload.find("clean=1") != std::string::npos);

    // 2. Load real stalkerware IOCs (packages, domains, YARA rules, certificates)
    auto emb_idx = deep::usb::MobileForensicsBridge::load_stalkerware_iocs("test", broker, tmp / "nonexistent_tp");
    assert(emb_idx.ok);
    assert(emb_idx.packages.size() > 600);
    assert(emb_idx.domains.size() > 900);
    auto idx = deep::usb::MobileForensicsBridge::load_stalkerware_iocs("test", broker, tp);
    assert(idx.ok);
    assert(idx.packages.size() > 50);
    assert(idx.domains.size() > 100);
    assert(!idx.yara_rules.empty());

    auto iocs_resp = copilot.dispatch({"forensics.iocs", tp, "", std::nullopt});
    assert(iocs_resp.ok);

    // 3. Scan package list (positive hit + clean baseline)
    auto pkg_hit = copilot.dispatch({"forensics.scan_packages",
        "package:/data/app/com.termux/base.apk=com.termux\npackage:/data/app/com.thetruth/base.apk=com.thetruth\n",
        tp, std::nullopt});
    assert(pkg_hit.ok);
    assert(pkg_hit.payload.find("matches=1") != std::string::npos);
    assert(pkg_hit.payload.find("hit=com.thetruth") != std::string::npos);

    auto pkg_clean = copilot.dispatch({"forensics.scan_packages",
        "package:/data/app/com.termux/base.apk=com.termux\n",
        tp, std::nullopt});
    assert(pkg_clean.ok);
    assert(pkg_clean.payload.find("matches=0") != std::string::npos);

    // 4. Scan DNS log for stalkerware C2 domains
    auto dom_hit = copilot.dispatch({"forensics.scan_domains",
        "query[A] example.com from 127.0.0.1\nquery[A] 1topspy.com from 127.0.0.1\n",
        tp, std::nullopt});
    assert(dom_hit.ok);
    assert(dom_hit.payload.find("matches=1") != std::string::npos);
    assert(dom_hit.payload.find("hit=1topspy.com") != std::string::npos);

    // 5. Ingest MVT Python modules into CodePropertyGraph
    auto ing = copilot.dispatch({"forensics.ingest_mvt", tp, "", std::nullopt});
    assert(ing.ok);
    assert(cpg.node_count() >= 1);

    // 6. Validate safe MVT CLI argument builder
    auto a_args = deep::usb::MobileForensicsBridge::build_mvt_command_args("android", "out_dir", "ioc.stix2");
    assert(a_args.size() == 6);
    auto i_args = deep::usb::MobileForensicsBridge::build_mvt_command_args("ios", "out_dir");
    assert(i_args.size() == 4);
    assert(deep::usb::MobileForensicsBridge::build_mvt_command_args("android", "../escape").empty());
    assert(deep::usb::MobileForensicsBridge::build_mvt_command_args("android", "out;rm -rf /").empty());
    assert(deep::usb::MobileForensicsBridge::build_mvt_command_args("windows", "out_dir").empty());

    fs::remove_all(tmp);
}

static void test_tripled_capabilities() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_3x";
    fs::remove_all(tmp);
    fs::create_directories(tmp / "host");

    deep::core::PropertyBroker broker(300);
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});

    deep::vroot::VirtualRootFS vroot(tmp / "host", tmp / "overlay");
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. FIPS 180-4 SHA-256, HMAC-SHA256, CRC32 & Base64
    assert(deep::sec::CryptoUtils::sha256_hex("abc") ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert(deep::sec::CryptoUtils::hmac_sha256_hex("key", "The quick brown fox jumps over the lazy dog") ==
           "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
    assert(deep::sec::CryptoUtils::crc32("123456789") == 0xCBF43926U);
    auto b64 = deep::sec::CryptoUtils::base64_encode("DeepAnalyzer");
    assert(deep::sec::CryptoUtils::base64_decode(b64) == "DeepAnalyzer");
    assert(!deep::sec::CryptoUtils::base64_decode("bad!").has_value());

    // 2. Entropy, Secrets, Unsafe Sinks, SARIF 2.1.0 & Binary Mitigations
    assert(deep::sec::SecurityAuditor::shannon_entropy("aaaaaaaa") == 0.0);
    assert(deep::sec::SecurityAuditor::shannon_entropy("0123456789abcdef") >= 3.9);
    auto sec = copilot.dispatch({"sec.secrets", "key=AKIAIOSFODNN7EXAMPLE\n", "", std::nullopt});
    assert(sec.ok && sec.payload.find("SEC-AWS-KEY") != std::string::npos);
    auto snk = copilot.dispatch({"sec.sinks", "strcpy(buf, in);\nsystem(cmd);\n", "", std::nullopt});
    assert(snk.ok && snk.payload.find("CWE-120") != std::string::npos && snk.payload.find("CWE-78") != std::string::npos);
    auto sarif = copilot.dispatch({"sec.sarif", "gets(b);", "main.c", std::nullopt});
    assert(sarif.ok && sarif.payload.find("\"version\":\"2.1.0\"") != std::string::npos);
    auto mit = copilot.dispatch({"binary.mitigations", "__stack_chk_fail GNU_RELRO GNU_STACK", "", std::nullopt});
    assert(mit.ok && mit.payload.find("stack_canary=1") != std::string::npos && mit.payload.find("relro=1") != std::string::npos);

    // 3. GraphAnalytics: Hotspots, Dead Symbols, Tarjan SCC Cycles & Snapshot
    cpg.add_symbol({"alpha", "alpha", deep::cpg::SymbolKind::Function, "a.cpp", {}, {}, 5, 40});
    cpg.add_symbol({"beta", "beta", deep::cpg::SymbolKind::Function, "a.cpp", {}, {}, 3, 20});
    cpg.add_symbol({"unused_fn", "unused_fn", deep::cpg::SymbolKind::Function, "a.cpp", {}, {}, 1, 5});
    cpg.add_edge({"alpha", "beta", deep::cpg::EdgeKind::Calls});
    cpg.add_edge({"beta", "alpha", deep::cpg::EdgeKind::Calls});
    assert(copilot.dispatch({"cpg.hotspots", "", "", std::nullopt}).payload.find("alpha") != std::string::npos);
    assert(copilot.dispatch({"cpg.cycles", "", "", std::nullopt}).payload == "cycles=1");
    assert(copilot.dispatch({"cpg.dead", "", "", std::nullopt}).payload == "dead=1");
    assert(copilot.dispatch({"cpg.snapshot", "", "", std::nullopt}).payload.find("SYM|alpha|") != std::string::npos);

    // 4. ZIP/APK local header parser, DEX header inspector, PCAP DNS dissector & Timeline triage
    std::string zip_blob;
    zip_blob.append("PK\x03\x04", 4);
    zip_blob.append(22, '\0');
    zip_blob.push_back(11); zip_blob.push_back(0); // name len = 11
    zip_blob.push_back(0); zip_blob.push_back(0);  // extra len = 0
    zip_blob.append("classes.dex");
    auto zentries = deep::forensics::MobileArtifactInspector::parse_zip_local_headers(zip_blob);
    assert(zentries.size() == 1 && zentries[0].name == "classes.dex" && !zentries[0].suspicious_path);

    std::string dex_blob(112, '\0');
    dex_blob[0] = 'd'; dex_blob[1] = 'e'; dex_blob[2] = 'x'; dex_blob[3] = '\n';
    dex_blob[4] = '0'; dex_blob[5] = '3'; dex_blob[6] = '5'; dex_blob[7] = '\0';
    auto dex = deep::forensics::MobileArtifactInspector::inspect_dex_bytes(dex_blob);
    assert(dex.valid && dex.version == "035");

    std::string pcap_blob(24, '\0');
    pcap_blob[0] = '\xD4'; pcap_blob[1] = '\xC3'; pcap_blob[2] = '\xB2'; pcap_blob[3] = '\xA1';
    auto pcap = deep::forensics::MobileArtifactInspector::inspect_pcap_bytes(pcap_blob);
    assert(pcap.valid && pcap.packets == 0);

    auto tl = copilot.dispatch({"forensics.timeline", "ERROR adb usb\nauth denied su \n", "", std::nullopt});
    assert(tl.ok && tl.payload == "lines=2;errors=1;auth=1;usb=1;priv=1");

    fs::remove_all(tmp);
}

static void test_bastard_disassembler() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_bastard";
    fs::remove_all(tmp);
    fs::create_directories(tmp / "host");

    deep::core::PropertyBroker broker(100);
    deep::core::ObservabilityMetrics metrics;
    deep::vroot::VirtualRootFS vroot(tmp / "host", tmp / "overlay");
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // x86-64: push rbp; mov rbp, rsp; sub rsp, 16; call +0x10; syscall; ret
    auto d = copilot.dispatch({"disasm.x86", "55 48 89 e5 48 83 ec 10 e8 10 00 00 00 0f 05 c3", "64", std::nullopt});
    assert(d.ok);
    assert(d.payload.find("push rbp") != std::string::npos);
    assert(d.payload.find("mov rbp, rsp") != std::string::npos);
    assert(d.payload.find("sub rsp, 16") != std::string::npos);
    assert(d.payload.find("call 0x101d") != std::string::npos);
    assert(d.payload.find("syscall  ; SYSCALL") != std::string::npos);
    assert(d.payload.find("ret  ; RET") != std::string::npos);

    auto xr = copilot.dispatch({"disasm.xrefs", "55 48 89 e5 e8 05 00 00 00 75 02 0f 05 c3", "64", std::nullopt});
    assert(xr.ok);
    assert(xr.payload.find("calls=1") != std::string::npos);
    assert(xr.payload.find("branches=1") != std::string::npos);
    assert(xr.payload.find("syscalls=1") != std::string::npos);
    assert(xr.payload.find("prologues=1") != std::string::npos);

    fs::remove_all(tmp);
}

static void test_eclipse_cdt_engine() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_cdt";
    fs::remove_all(tmp);
    fs::create_directories(tmp / "host");

    deep::core::PropertyBroker broker(100);
    deep::core::ObservabilityMetrics metrics;
    deep::vroot::VirtualRootFS vroot(tmp / "host", tmp / "overlay");
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    std::string hdr_sample =
        "#include <vector>\n"
        "#define CDT_MAX 128\n"
        "using namespace std;\n"
        "namespace demo {\n"
        "class Base {\n"
        "  virtual void run();\n"
        "};\n"
        "void f(int x) {\n"
        "  if (x = 1);\n"
        "  x = x;\n"
        "  char buf[16];\n"
        "  scanf(\"%s\", buf);\n"
        "  switch (x) {\n"
        "    case 1: break;\n"
        "  }\n"
        "  goto done;\n"
        "done: return;\n"
        "}\n"
        "}\n";

    auto idx = copilot.dispatch({"cdt.index", hdr_sample, "", std::nullopt});
    assert(idx.ok);
    assert(idx.payload.find("includes=1") != std::string::npos);
    assert(idx.payload.find("macros=1") != std::string::npos);
    assert(idx.payload.find("namespaces=1") != std::string::npos);
    assert(idx.payload.find("types=1") != std::string::npos);

    auto codan = copilot.dispatch({"cdt.codan", hdr_sample, "demo.hpp", std::nullopt});
    assert(codan.ok);
    assert(codan.payload.find("UsingInHeaderProblem") != std::string::npos);
    assert(codan.payload.find("AssignmentInConditionProblem") != std::string::npos);
    assert(codan.payload.find("SuspiciousSemicolonProblem") != std::string::npos);
    assert(codan.payload.find("AssignmentToItselfProblem") != std::string::npos);
    assert(codan.payload.find("ScanfFormatStringSecurityProblem") != std::string::npos);
    assert(codan.payload.find("SwitchCaseProblem") != std::string::npos);
    assert(codan.payload.find("GotoStatementProblem") != std::string::npos);
    assert(codan.payload.find("NonVirtualDestructorProblem") != std::string::npos);

    auto sarif = copilot.dispatch({"cdt.sarif", hdr_sample, "demo.hpp", std::nullopt});
    assert(sarif.ok && sarif.payload.find("\"version\":\"2.1.0\"") != std::string::npos);

    fs::remove_all(tmp);
}

static void test_libimobiledevice_engine() {
    fs::path tmp = fs::temp_directory_path() / "deep_analyzer_imobile";
    fs::remove_all(tmp);
    fs::create_directories(tmp / "host");

    deep::core::PropertyBroker broker(100);
    deep::core::ObservabilityMetrics metrics;
    deep::vroot::VirtualRootFS vroot(tmp / "host", tmp / "overlay");
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    // 1. Parse XML plist ideviceinfo output
    std::string xml_info =
        "<plist><dict>"
        "<key>ProductType</key><string>iPhone16,2</string>"
        "<key>ProductVersion</key><string>18.1</string>"
        "<key>SerialNumber</key><string>F2LXYZ9900</string>"
        "<key>ActivationState</key><string>Activated</string>"
        "<key>PasswordProtected</key><true/>"
        "</dict></plist>";
    auto inf = copilot.dispatch({"imobile.info", xml_info, "", std::nullopt});
    assert(inf.ok);
    assert(inf.payload.find("product=iPhone16,2") != std::string::npos);
    assert(inf.payload.find("ios=18.1") != std::string::npos);
    assert(inf.payload.find("activation=Activated") != std::string::npos);

    // 2. Parse AppleSmartBattery diagnostics
    std::string bat_xml =
        "<plist><dict>"
        "<key>CycleCount</key><integer>142</integer>"
        "<key>DesignCapacity</key><integer>4422</integer>"
        "<key>NominalChargeCapacity</key><integer>4200</integer>"
        "</dict></plist>";
    auto bat = copilot.dispatch({"imobile.battery", bat_xml, "", std::nullopt});
    assert(bat.ok);
    assert(bat.payload.find("cycles=142") != std::string::npos);
    assert(bat.payload.find("health_pct=95.0") != std::string::npos);

    // 3. Parse ideviceinstaller output
    auto apps = copilot.dispatch({"imobile.apps",
        "CFBundleIdentifier, CFBundleVersion, CFBundleDisplayName\n"
        "org.mozilla.ios.Firefox, 132.0, Firefox\n"
        "com.signal.Signal, 7.1, Signal\n",
        "", std::nullopt});
    assert(apps.ok && apps.payload.find("apps=2") != std::string::npos);

    // 4. Safe libimobiledevice command builder
    auto cmd_ok = copilot.dispatch({"imobile.cmd", "battery", "00008130-001234567890001E", std::nullopt});
    assert(cmd_ok.ok && cmd_ok.payload.find("idevicediagnostics -u 00008130-001234567890001E ioregentry AppleSmartBattery") != std::string::npos);
    auto cmd_bad = copilot.dispatch({"imobile.cmd", "info", "bad;rm -rf /", std::nullopt});
    assert(!cmd_bad.ok);
    assert(deep::imobile::LibimobiledeviceEngine::build_command_args("backup", "00008130-001234", "../escape").empty());

    fs::remove_all(tmp);
}

int run_self_tests() {
    setenv("ZPX_UNRESTRICTED", "0", 1);
    test_character_level_audit_fixes();
    test_autonomous_llm_client_and_net_egress();
    test_ghidra_bridge_and_binary_inspector();
    test_usb_auth_diagnostics_and_3u_tools();
    test_red_team_6x_hardening();
    test_embedded_android_test_kit();
    test_mobile_test_suite_frameworks();
    test_android_app_ecosystem();
    test_mobile_forensics();
    test_tripled_capabilities();
    test_bastard_disassembler();
    test_eclipse_cdt_engine();
    test_libimobiledevice_engine();
    std::cout << "All character-level audit, hardening, LLM client & Ghidra integration tests passed.\n";
    return 0;
}

// ===== main =====


int main(int argc, char* argv[]) {
    if (argc > 1 && std::string_view(argv[1]) == "--test") {
        return run_self_tests();
    }
    std::string state_file;
    std::string cmd_tool;
    std::string cmd_arg1;
    std::string cmd_arg2;
    bool has_cmd = false;
    bool unrestricted = true;
    if (const char* env_unres = std::getenv("ZPX_UNRESTRICTED")) {
        if (std::string_view(env_unres) == "0") unrestricted = false;
        else if (std::string_view(env_unres) == "1") unrestricted = true;
    }
    std::filesystem::path host_root = std::filesystem::current_path();
    for (int i = 1; i < argc; ++i) {
        std::string_view av(argv[i]);
        if (av == "--unrestricted") {
            unrestricted = true;
        } else if (av == "--restricted" || av == "--policy-broker") {
            unrestricted = false;
        } else if (av == "--state" && i + 1 < argc) {
            state_file = argv[++i];
        } else if (av == "--cmd" && i + 1 < argc) {
            has_cmd = true;
            cmd_tool = argv[++i];
            if (i + 1 < argc) cmd_arg1 = argv[++i];
            if (i + 1 < argc) cmd_arg2 = argv[++i];
        } else if (i == 1 && !av.starts_with("--")) {
            host_root = std::filesystem::path(av);
        }
    }
    std::filesystem::path temp_base = std::filesystem::temp_directory_path();
#if defined(__APPLE__)
    {
        std::array<char, 1024> darwin_tmp{};
        std::size_t n = confstr(_CS_DARWIN_USER_TEMP_DIR, darwin_tmp.data(), darwin_tmp.size());
        if (n > 0 && n < darwin_tmp.size()) {
            temp_base = std::filesystem::path(darwin_tmp.data());
        }
    }
#endif
    std::filesystem::path overlay_root = temp_base / "zerophoenix_vroot";

    setenv("ZPX_UNRESTRICTED", unrestricted ? "1" : "0", 1);
    deep::core::PropertyBroker broker;
    deep::core::ObservabilityMetrics metrics;
    broker.grant_claim({deep::core::PropertyKind::CpgQuery, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsRead, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsWriteVirtual, "**", false});
    broker.grant_claim({deep::core::PropertyKind::FsCommitHost, "**", !unrestricted});
    broker.grant_claim({deep::core::PropertyKind::ExecAllow, "*", false});
    if (unrestricted) {
        broker.grant_claim({deep::core::PropertyKind::PrivHelper, "*", false});
        broker.grant_claim({deep::core::PropertyKind::NetEgress, "*", false});
    } else {
        broker.grant_claim({deep::core::PropertyKind::NetEgress, "127.0.0.1:*", false});
        broker.grant_claim({deep::core::PropertyKind::NetEgress, "localhost:*", false});
    }

    deep::vroot::VirtualRootFS vroot(host_root, overlay_root);
    deep::cpg::CodePropertyGraph cpg;
    deep::pty::TerminalPTY pty(vroot, broker);
    deep::ai::CopilotBridge copilot(cpg, vroot, pty, broker, metrics);

    deep::ai::LlmEndpointConfig llm_cfg;
    auto getenv_first = [](const char* primary, const char* fallback) -> const char* {
        if (const char* v = std::getenv(primary)) return v;
        return std::getenv(fallback);
    };
    if (const char* env_host = getenv_first("ZPX_LLM_HOST", "DEEP_LLM_HOST")) llm_cfg.host = env_host;
    if (const char* env_port = getenv_first("ZPX_LLM_PORT", "DEEP_LLM_PORT")) {
        std::string_view pv(env_port);
        std::uint16_t port_val = 0;
        auto [ptr, ec] = std::from_chars(pv.data(), pv.data() + pv.size(), port_val);
        if (ec == std::errc{} && ptr == pv.data() + pv.size() && port_val > 0) {
            llm_cfg.port = port_val;
        }
    }
    if (const char* env_model = getenv_first("ZPX_LLM_MODEL", "DEEP_LLM_MODEL")) llm_cfg.model = env_model;
    if (const char* env_path = getenv_first("ZPX_LLM_PATH", "DEEP_LLM_PATH")) llm_cfg.path = env_path;

    if (!state_file.empty() && std::filesystem::exists(state_file)) {
        (void)cpg.load_snapshot(state_file);
    }

    if (has_cmd) {
        if (cmd_tool == "auto") {
            std::string goal = cmd_arg1;
            if (!cmd_arg2.empty()) {
                if (!goal.empty()) goal += " ";
                goal += cmd_arg2;
            }
            auto res = copilot.run_autonomous_goal(goal, llm_cfg);
            if (!state_file.empty()) (void)cpg.save_snapshot(state_file);
            if (res.ok) {
                std::cout << "[steps=" << res.steps_taken << ", tools=" << res.tool_calls_executed << "]\n"
                          << res.final_answer << "\n";
                return 0;
            }
            std::cout << "[error after " << res.steps_taken << " steps] " << res.error << "\n";
            return 1;
        }
        auto r = copilot.dispatch({cmd_tool, cmd_arg1, cmd_arg2, std::nullopt});
        if (r.ok && !state_file.empty()) {
            (void)cpg.save_snapshot(state_file);
        }
        std::cout << r.payload << "\n";
        return r.ok ? 0 : 1;
    }

    std::cout << "ZeroPhoenix REPL (vroot=" << overlay_root << ")\n"
              << "Commands: ingest <dir> | callers <sym> | idiom <tag> | cut <csv> | ctx <sym> | pty <bin> <cmd> | ghidra <...> | usb <...> | atk <...> | suite <...> | eco <...> | forensics <...> | sec.<entropy|secrets|sinks|sarif> | crypto.<sha256|hmac|b64enc|b64dec> | cpg.<hotspots|cycles|dead|sarif|snapshot> | disasm.<x86|xrefs> | cdt.<index|codan|sarif> | imobile.<info|battery|apps|cmd> | auto <goal> | metrics | quit\n";

    std::string line;
    while (std::cout << "zpx> " && std::getline(std::cin, line)) {
        std::istringstream iss(line);
        std::string cmd;
        iss >> cmd;
        if (cmd.empty()) continue;
        if (cmd == "quit" || cmd == "exit") break;

        std::string a1, a2;
        iss >> a1;
        std::getline(iss, a2);
        if (!a2.empty() && a2[0] == ' ') a2.erase(0, 1);

        if (cmd == "ingest") {
            auto r = copilot.dispatch({"cpg.ingest_dir", a1.empty() ? "." : a1, "", std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd == "callers") {
            auto r = copilot.dispatch({"cpg.query_callers", a1, "", std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd == "idiom") {
            auto r = copilot.dispatch({"cpg.find_idiom", a1, "", std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd == "cut") {
            auto r = copilot.dispatch({"cpg.module_cut", a1, "", std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd == "ctx") {
            auto r = copilot.dispatch({"cpg.context_packet", a1, a2, std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd == "pty") {
            auto r = copilot.dispatch({"pty.exec", a1, a2, std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd == "ghidra") {
            std::istringstream gss(a2);
            std::string g1, g2;
            gss >> g1 >> g2;
            if (a1 == "detect") {
                std::cout << copilot.dispatch({"ghidra.detect", g1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "inspect") {
                std::cout << copilot.dispatch({"ghidra.inspect_bin", g1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "script") {
                std::cout << copilot.dispatch({"ghidra.export_script", g1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "analyze") {
                std::cout << copilot.dispatch({"ghidra.analyze", g1, g2, std::nullopt}).payload << "\n";
            } else if (a1 == "ingest") {
                std::cout << copilot.dispatch({"ghidra.ingest_export", g1, "", std::nullopt}).payload << "\n";
            } else {
                std::cout << "usage: ghidra <detect|inspect|script|analyze|ingest> [arg1] [arg2]\n";
            }
        } else if (cmd == "usb") {
            std::istringstream uss(a2);
            std::string u1, u2;
            uss >> u1 >> u2;
            if (a1 == "detect") {
                std::cout << copilot.dispatch({"usb.detect_tools", "", "", std::nullopt}).payload << "\n";
            } else if (a1 == "scan") {
                std::cout << copilot.dispatch({"usb.scan_bus", u1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "auth") {
                std::cout << copilot.dispatch({"usb.auth_check", u1, u2, std::nullopt}).payload << "\n";
            } else if (a1 == "3u") {
                std::cout << copilot.dispatch({"usb.3u_parse", u1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "pair") {
                std::cout << copilot.dispatch({"usb.pair_check", u1, u2, std::nullopt}).payload << "\n";
            } else if (a1 == "genie") {
                std::cout << copilot.dispatch({"usb.ios_genie", u1, u2, std::nullopt}).payload << "\n";
            } else {
                std::cout << "usage: usb <detect|scan|auth|3u|pair|genie> [arg1] [arg2]\n";
            }
        } else if (cmd == "atk") {
            std::istringstream ass(a2);
            std::string k1, k2;
            ass >> k1 >> k2;
            if (a1 == "status") {
                std::cout << copilot.dispatch({"atk.status", k1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "ingest") {
                std::cout << copilot.dispatch({"atk.ingest", k1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "scaffold") {
                std::cout << copilot.dispatch({"atk.scaffold", k1, k2, std::nullopt}).payload << "\n";
            } else if (a1 == "instrument") {
                std::cout << copilot.dispatch({"atk.instrument", k1, k2, std::nullopt}).payload << "\n";
            } else {
                std::cout << "usage: atk <status|ingest|scaffold|instrument> [arg1] [arg2]\n";
            }
        } else if (cmd == "suite") {
            std::istringstream sss(a2);
            std::string s1, s2;
            sss >> s1 >> s2;
            if (a1 == "status") {
                std::cout << copilot.dispatch({"suite.status", s1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "ingest") {
                std::cout << copilot.dispatch({"suite.ingest", s1, s2, std::nullopt}).payload << "\n";
            } else if (a1 == "scaffold") {
                std::cout << copilot.dispatch({"suite.scaffold", s1, s2, std::nullopt}).payload << "\n";
            } else if (a1 == "run") {
                std::cout << copilot.dispatch({"suite.automation_core", s1, s2, std::nullopt}).payload << "\n";
            } else {
                std::cout << "usage: suite <status|ingest|scaffold|run> [arg1] [arg2]\n";
            }
        } else if (cmd == "eco") {
            std::istringstream ess(a2);
            std::string e1, e2;
            ess >> e1 >> e2;
            if (a1 == "status") {
                std::cout << copilot.dispatch({"eco.status", e1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "manifests") {
                std::cout << copilot.dispatch({"eco.manifests", e1, e2, std::nullopt}).payload << "\n";
            } else if (a1 == "ingest") {
                std::cout << copilot.dispatch({"eco.ingest", e1, e2, std::nullopt}).payload << "\n";
            } else {
                std::cout << "usage: eco <status|manifests|ingest> [arg1] [arg2]\n";
            }
        } else if (cmd == "forensics") {
            std::istringstream fss(a2);
            std::string f1, f2;
            fss >> f1 >> f2;
            if (a1 == "status") {
                std::cout << copilot.dispatch({"forensics.status", f1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "iocs") {
                std::cout << copilot.dispatch({"forensics.iocs", f1, "", std::nullopt}).payload << "\n";
            } else if (a1 == "scan_pkg") {
                std::cout << copilot.dispatch({"forensics.scan_packages", a2, "", std::nullopt}).payload << "\n";
            } else if (a1 == "scan_dom") {
                std::cout << copilot.dispatch({"forensics.scan_domains", a2, "", std::nullopt}).payload << "\n";
            } else if (a1 == "ingest") {
                std::cout << copilot.dispatch({"forensics.ingest_mvt", f1, "", std::nullopt}).payload << "\n";
            } else {
                std::cout << "usage: forensics <status|iocs|scan_pkg|scan_dom|ingest> [arg]\n";
            }
        } else if (cmd == "auto") {
            std::string goal = a1;
            if (!a2.empty()) {
                if (!goal.empty()) goal += " ";
                goal += a2;
            }
            auto res = copilot.run_autonomous_goal(goal, llm_cfg);
            if (res.ok) {
                std::cout << "[steps=" << res.steps_taken << ", tools=" << res.tool_calls_executed << "]\n"
                          << res.final_answer << "\n";
            } else {
                std::cout << "[error after " << res.steps_taken << " steps] " << res.error << "\n";
            }
        } else if (cmd == "metrics") {
            auto r = copilot.dispatch({"metrics.snapshot", "", "", std::nullopt});
            std::cout << r.payload << "\n";
        } else if (cmd.rfind("sec.", 0) == 0 || cmd.rfind("crypto.", 0) == 0 ||
                   cmd.rfind("cpg.", 0) == 0 || cmd.rfind("disasm.", 0) == 0 ||
                   cmd.rfind("cdt.", 0) == 0 || cmd.rfind("imobile.", 0) == 0 ||
                   cmd.rfind("vroot.", 0) == 0 || cmd.rfind("binary.", 0) == 0 ||
                   cmd.rfind("mobile.", 0) == 0 || cmd == "audit.json") {
            auto r = copilot.dispatch({cmd, a1, a2, std::nullopt});
            std::cout << r.payload << "\n";
        } else {
            std::cout << "unknown command: " << cmd << "\n";
        }
    }
    return 0;
}


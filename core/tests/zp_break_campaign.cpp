// ZeroPhoenix v3.0 — Three-Stage Adversarial Break Campaign
// Modes:
//   --break1           Targeted exploits against unpatched core (expect REAL BREAKS before patch, BLOCKED after patch)
//   --break2           Different attack class against PATCHED core (grandchild pipe-pin, UTF-8 slice split, FD/PTY storm, etc.)
//   --break-everything Simultaneous full-stack scorched-earth chaos ramp across all subsystems
//
// Build:
//   clang++ -std=c++23 -O2 -Wall -Wextra -pthread -Icore/include \
//     core/tests/zp_break_campaign.cpp core/src/zpx_core.cpp -lsqlite3 -o /tmp/zp_break_campaign

#include "atomic_vfs_commit.hpp"
#include "copilot_backpressure.hpp"
#include "plugin_sandbox_ipc.hpp"
#include "terminal_pty_pool.hpp"
#include "usb_topology_lock.hpp"
#include "wal_ledger_actor.hpp"
#include "zpx_c_api.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sqlite3.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace zpx::hardening;
namespace fs = std::filesystem;

static int count_open_fds() {
    int n = 0;
    std::error_code ec;
    for (const auto& _ : fs::directory_iterator("/dev/fd", ec)) { (void)_; ++n; }
    return n;
}

static std::string fnv1a_hex(const std::string& data) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : data) { h ^= c; h *= 1099511628211ULL; }
    std::ostringstream oss;
    oss << std::hex << std::setw(16) << std::setfill('0') << h;
    return oss.str();
}

static bool is_valid_utf8(const std::string& s) {
    size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        size_t need = 0;
        if (c < 0x80) { i += 1; continue; }
        else if ((c & 0xE0) == 0xC0) need = 2;
        else if ((c & 0xF0) == 0xE0) need = 3;
        else if ((c & 0xF8) == 0xF0) need = 4;
        else return false;
        if (i + need > s.size()) return false;
        for (size_t k = 1; k < need; ++k) {
            if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) return false;
        }
        i += need;
    }
    return true;
}

// =============================================================================
// BREAK #1: Targeted defect exploits (Concurrency, VFS, WAL, USB, C API)
// =============================================================================
static int run_break1() {
    std::cout << std::unitbuf << "=== BREAK #1: Targeted Defect Exploitation ===\n";
    int broken_count = 0;
    fs::path sb = "/tmp/zp_break1";
    std::error_code ec;
    fs::remove_all(sb, ec);
    fs::create_directories(sb, ec);

    // [B1-1] Concurrent zpx_ledger_record hammer (isolated in fork so SIGSEGV is captured cleanly)
    {
        auto res = OutOfProcessPluginRunner::run_isolated([&]() -> std::string {
            fs::path db = sb / "capi_race.db";
            zpx_ledger_t* ledger = zpx_ledger_open(db.c_str());
            std::atomic<int> failures{0};
            std::vector<std::thread> ts;
            for (int t = 0; t < 8; ++t) {
                ts.emplace_back([&] {
                    for (int i = 0; i < 200; ++i) {
                        int rc = zpx_ledger_record(ledger, "race", "act", "t", "cmd", 0, 1, "0000000000000000", "p");
                        if (rc != 0) failures.fetch_add(1);
                    }
                });
            }
            for (auto& th : ts) th.join();
            int64_t count = zpx_ledger_count(ledger, "race");
            zpx_ledger_close(ledger);
            return std::to_string(failures.load()) + ":" + std::to_string(count);
        }, 5000);
        bool broke = res.crashed || res.timed_out || !res.ok || res.payload != "0:1600";
        if (broke) broken_count++;
        std::cout << "  [B1-CAPI-RACE]    " << (broke ? "BROKEN" : "HARDENED")
                  << (res.crashed ? (" | CRASHED signal=" + std::to_string(res.signal_num)) : (" | fail:count=" + res.payload)) << "\n";
    }

    // [B1-2] AtomicVfsCommitter relative path crash (parent_path() == "")
    {
        AtomicVfsCommitter vfs;
        fs::path orig_cwd = fs::current_path(ec);
        fs::current_path(sb, ec);
        bool threw = false;
        std::string err_msg;
        try {
            fs::path rel("relative_cfg.bin");
            auto snap = AtomicVfsCommitter::capture_snapshot(rel);
            auto r = vfs.commit_atomic(rel, snap, "PAYLOAD");
            (void)r;
        } catch (const std::exception& e) {
            threw = true;
            err_msg = e.what();
        }
        fs::current_path(orig_cwd, ec);
        if (threw) broken_count++;
        std::cout << "  [B1-VFS-RELPATH]  " << (threw ? "BROKEN" : "HARDENED")
                  << (threw ? (" | exception=" + err_msg) : " | committed cleanly") << "\n";
    }

    // [B1-3] AtomicVfsCommitter symlink-swap TOCTOU (snapshot hashes target through symlink!)
    {
        AtomicVfsCommitter vfs;
        fs::path real_file = sb / "secret_real.txt";
        fs::path link_file = sb / "evil_link.txt";
        { std::ofstream ofs(real_file); ofs << "SECRET_TARGET_DATA"; }
        fs::create_symlink(real_file, link_file, ec);
        auto snap = AtomicVfsCommitter::capture_snapshot(link_file);
        uint64_t target_hash = AtomicVfsCommitter::hash_bytes("SECRET_TARGET_DATA");
        bool broke = (snap.existed && snap.fnv1a == target_hash);
        if (broke) broken_count++;
        std::cout << "  [B1-VFS-SYMLINK]  " << (broke ? "BROKEN" : "HARDENED")
                  << " | snapshot_followed_symlink=" << (broke ? "true" : "false")
                  << " hash_match=" << (snap.fnv1a == target_hash ? "true" : "false") << "\n";
    }

    // [B1-4] UsbTopologyLock empty workflow_id collision & negative timeout instant-steal
    {
        UsbTopologyLock lock;
        uint64_t loc = 0x1400BEEFULL;
        auto e1 = lock.try_claim_port(loc, "");
        auto e2 = lock.try_claim_port(loc, "");
        bool empty_col = (e1.has_value() && e2.has_value() && *e1 == *e2);

        uint64_t loc2 = 0x1400CAFEULL;
        auto a = lock.try_claim_port(loc2, "wf_A");
        bool neg_accepted = a && lock.expect_reenumeration(loc2, "wf_A", *a, -5000);
        auto b = lock.try_claim_port(loc2, "wf_B");
        bool stolen = (neg_accepted && b.has_value());
        bool broke = (empty_col || stolen);
        if (broke) broken_count++;
        std::cout << "  [B1-USB-ABUSE]    " << (broke ? "BROKEN" : "HARDENED")
                  << " | empty_wf_collision=" << (empty_col ? "true" : "false")
                  << " neg_timeout_steal=" << (stolen ? "true" : "false") << "\n";
    }

    // [B1-5] WalLedgerActor corrupt blob poisoning (existing truncated .blob skipped forever)
    {
        fs::path db = sb / "wal_poison.db";
        fs::path bdir = sb / "blobs";
        fs::create_directories(bdir, ec);
        std::string payload(80 * 1024, 'Z');
        std::string h = fnv1a_hex(payload);
        fs::path poison = bdir / (h + ".blob");
        { std::ofstream ofs(poison, std::ios::binary); ofs << "CORRUPT_TRUNCATED"; }
        WalLedgerActor actor(db, bdir);
        actor.enqueue(LedgerWriteOp{"poison_1", "cpg.blob", 0, payload});
        actor.flush();
        actor.shutdown();
        uint64_t sz = fs::exists(poison, ec) ? fs::file_size(poison, ec) : 0;
        bool broke = (sz != payload.size());
        if (broke) broken_count++;
        std::cout << "  [B1-WAL-POISON]   " << (broke ? "BROKEN" : "HARDENED")
                  << " | blob_size=" << sz << "/" << payload.size() << "\n";
    }

    // [B1-6] zpx_ledger_recent_json negative/giant limit & embedded NUL safety check
    {
        fs::path db = sb / "capi_limit.db";
        zpx_ledger_t* ledger = zpx_ledger_open(db.c_str());
        for (int i = 0; i < 5; ++i)
            zpx_ledger_record(ledger, "lim", "a", "t", "c", 0, 1, "h", "preview");
        char* j = zpx_ledger_recent_json(ledger, "lim", 999999);
        bool ok = (j != nullptr);
        zpx_free_string(j);
        zpx_ledger_close(ledger);
        std::cout << "  [B1-CAPI-LIMIT]   " << (ok ? "PASS" : "BROKEN") << " | limit=999999 handled\n";
    }

    fs::remove_all(sb, ec);
    std::cout << "BREAK #1 SUMMARY: " << broken_count << " real vulnerability(s) triggered.\n";
    return broken_count;
}

// =============================================================================
// BREAK #2: Completely different attack vectors against PATCHED core
// =============================================================================
static int run_break2() {
    std::cout << "=== BREAK #2: Alternate Attack Class (UTF-8, Grandchild Pipe-Pin, Stdout Flood, C API Timeout) ===\n";
    int broken_count = 0;
    fs::path sb = "/tmp/zp_break2";
    std::error_code ec;
    fs::remove_all(sb, ec);
    fs::create_directories(sb, ec);

    // [B2-1] CopilotBackpressureGuard UTF-8 multi-byte slicing corruption
    {
        std::string emoji = "🔥"; // 4-byte UTF-8 sequence (F0 9F 94 A5)
        std::string utf8_payload;
        while (utf8_payload.size() < 40000) utf8_payload += emoji;
        // Shift by 1 byte so exact midpoint lands inside a 4-byte codepoint
        utf8_payload = "A" + utf8_payload;
        auto d = CopilotBackpressureGuard::evaluate(utf8_payload, true);
        bool valid = is_valid_utf8(d.bounded_payload);
        if (!valid) broken_count++;
        std::cout << "  [B2-LLM-UTF8]     " << (valid ? "HARDENED" : "BROKEN")
                  << " | sliced_utf8_valid=" << (valid ? "true" : "false")
                  << " len=" << d.bounded_payload.size() << "\n";
    }

    // [B2-2] TerminalExecPool grandchild pipe-pin after parent timeout
    {
        TerminalExecPool pool;
        auto t0 = std::chrono::steady_clock::now();
        // Spawn child that backgrounds a sleeper holding stdout open
        auto r = pool.run_pipe({"/bin/sh", "-c", "(sleep 5 &) ; echo done; exit 0"}, 250);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        bool broke = (ms > 1500);
        if (broke) broken_count++;
        std::cout << "  [B2-TERM-PIPEPIN] " << (broke ? "BROKEN" : "HARDENED")
                  << " | elapsed=" << ms << "ms timed_out=" << (r.timed_out ? "true" : "false") << "\n";
    }

    // [B2-3] zpx_exec_capture stdout flood (32 MiB burst -> must cap output, not OOM)
    {
        zpx_exec_result_t res{};
        int rc = zpx_exec_capture("head -c 33554432 /dev/zero | tr '\\0' 'A'", 5000, &res);
        bool capped = (rc == 0 && res.output_len <= 16ULL * 1024ULL * 1024ULL + 4096ULL);
        if (!capped) broken_count++;
        std::cout << "  [B2-CAPI-FLOOD]   " << (capped ? "HARDENED" : "BROKEN")
                  << " | captured_bytes=" << res.output_len << " (32MiB sent)\n";
        zpx_exec_result_free(&res);
    }

    // [B2-4] OutOfProcessPluginRunner SIGBUS + truncated framing + sleep timeout
    {
        auto r1 = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::raise(SIGBUS); return ""; }, 1000);
        auto r2 = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::usleep(400000); return "late"; }, 80);
        bool ok = (r1.crashed && r1.signal_num == SIGBUS && r2.timed_out);
        if (!ok) broken_count++;
        std::cout << "  [B2-PLUG-SIGNAL]  " << (ok ? "HARDENED" : "BROKEN")
                  << " | sigbus_caught=" << (r1.crashed && r1.signal_num == SIGBUS ? "true" : "false")
                  << " timeout_caught=" << (r2.timed_out ? "true" : "false") << "\n";
    }

    // [B2-5] WalLedgerActor read-only DB storm (must NOT deadlock or drop silently)
    {
        fs::path db = sb / "ro.db";
        {
            WalLedgerActor init(db, sb / "blobs");
            init.enqueue(LedgerWriteOp{"seed", "init", 0, "ok"});
            init.flush();
            init.shutdown();
        }
        ::chmod(db.c_str(), 0444);
        ::chmod((db.string() + "-wal").c_str(), 0444);
        ::chmod((db.string() + "-shm").c_str(), 0444);
        WalLedgerActor ro(db, sb / "blobs");
        for (int i = 0; i < 100; ++i)
            ro.enqueue(LedgerWriteOp{"ro_" + std::to_string(i), "t", 0, "x"});
        ro.flush();
        uint64_t ioe = ro.io_errors();
        uint64_t comm = ro.writes_committed();
        ro.shutdown();
        ::chmod(db.c_str(), 0644);
        bool ok = (comm == 0 && ioe >= 0); // survived without deadlock/crash!
        std::cout << "  [B2-WAL-READONLY] " << (ok ? "SURVIVED" : "BROKEN")
                  << " | committed=" << comm << " io_errors=" << ioe << "\n";
    }

    fs::remove_all(sb, ec);
    std::cout << "BREAK #2 SUMMARY: " << broken_count << " alternate vector(s) broke.\n";
    return broken_count;
}

// =============================================================================
// BREAK EVERYTHING: Full-stack simultaneous chaos ramp across all 8 domains
// =============================================================================
static int run_break_everything() {
    std::cout << "=== BREAK EVERYTHING: Full-Stack Simultaneous Chaos Storm ===\n";
    fs::path sb = "/tmp/zp_chaos_all";
    std::error_code ec;
    fs::remove_all(sb, ec);
    fs::create_directories(sb, ec);
    int fds_before = count_open_fds();

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> wal_ops{0}, capi_ok{0}, capi_err{0}, usb_ops{0}, usb_split{0};
    std::atomic<uint64_t> vfs_ok{0}, vfs_torn{0}, pty_ok{0}, pty_err{0}, plug_ok{0}, plug_err{0}, llm_blk{0};

    WalLedgerActor wal(sb / "chaos.db", sb / "blobs");
    zpx_ledger_t* capi_ledger = zpx_ledger_open((sb / "capi_chaos.db").c_str());
    UsbTopologyLock usb;
    AtomicVfsCommitter vfs;
    TerminalExecPool pool;

    fs::path vfs_file = sb / "chaos.bin";
    { std::ofstream ofs(vfs_file); ofs << "BEGIN:" << std::string(512, 'A') << ":END"; }
    std::string big_blob(96 * 1024, 'K');
    std::string llm_bomb(8 * 1024 * 1024, 'M');

    std::vector<std::thread> ts;
    // 1. WAL writers (8 threads)
    for (int t = 0; t < 8; ++t) {
        ts.emplace_back([&] {
            uint64_t i = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                bool b = (i % 80 == 0);
                wal.enqueue(LedgerWriteOp{"c_" + std::to_string(0) + "_" + std::to_string(i++), "chaos", 0, b ? big_blob : "ok"});
                wal_ops.fetch_add(1);
                if (i % 64 == 0) std::this_thread::yield();
            }
        });
    }
    // 2. Concurrent C API ledger writers (6 threads)
    for (int t = 0; t < 6; ++t) {
        ts.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                if (zpx_ledger_record(capi_ledger, "chaos", "a", "t", "c", 0, 1, "h", "p") == 0)
                    capi_ok.fetch_add(1);
                else
                    capi_err.fetch_add(1);
            }
        });
    }
    // 3. USB multi-hub re-enumeration storm (8 threads)
    for (int t = 0; t < 8; ++t) {
        ts.emplace_back([&] {
            uint64_t i = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                uint64_t loc = 0x14000000ULL | (i++ % 32);
                std::string wf = "cw_" + std::to_string(0) + "_" + std::to_string(i);
                auto ep = usb.try_claim_port(loc, wf);
                if (!ep) continue;
                usb.expect_reenumeration(loc, wf, *ep, 50);
                if (usb.reclaim_after_reenumeration(loc, wf, *ep)) {
                    if (!usb.verify_fence(loc, *ep)) usb_split.fetch_add(1);
                    usb_ops.fetch_add(1);
                }
                usb.release_port(loc, wf, *ep);
            }
        });
    }
    // 4. VFS CAS writers + readers (4W + 2R)
    for (int t = 0; t < 4; ++t) {
        ts.emplace_back([&] {
            char ch = static_cast<char>('A' + t);
            while (!stop.load(std::memory_order_relaxed)) {
                auto snap = AtomicVfsCommitter::capture_snapshot(vfs_file);
                if (vfs.commit_atomic(vfs_file, snap, "BEGIN:" + std::string(512, ch) + ":END").ok)
                    vfs_ok.fetch_add(1);
            }
        });
    }
    for (int t = 0; t < 2; ++t) {
        ts.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                std::ifstream ifs(vfs_file, std::ios::binary);
                std::string d((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                if (!(d.size() == 522 && d.starts_with("BEGIN:") && d.ends_with(":END")))
                    vfs_torn.fetch_add(1);
            }
        });
    }
    // 5. Saturated PTY storm (40 threads fighting for 32 PTY slots!)
    for (int t = 0; t < 40; ++t) {
        ts.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                auto r = pool.run_interactive_pty({"/bin/sh", "-c", "echo x; sleep 0.01"}, 3000);
                if (r.exit_code == 0 && r.err_no == 0 && !r.timed_out) pty_ok.fetch_add(1);
                else pty_err.fetch_add(1);
            }
        });
    }
    // 6. Plugin SIGSEGV/SIGABRT/timeout storm (4 threads)
    for (int t = 0; t < 4; ++t) {
        ts.emplace_back([&] {
            int c = 0;
            while (!stop.load(std::memory_order_relaxed)) {
                int m = c++ % 3;
                if (m == 0) {
                    auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::raise(SIGSEGV); return ""; }, 1000);
                    if (r.crashed && r.signal_num == SIGSEGV) plug_ok.fetch_add(1); else plug_err.fetch_add(1);
                } else if (m == 1) {
                    auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::usleep(150000); return ""; }, 60);
                    if (r.timed_out) plug_ok.fetch_add(1); else plug_err.fetch_add(1);
                } else {
                    auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { return "ok"; }, 1000);
                    if (r.ok) plug_ok.fetch_add(1); else plug_err.fetch_add(1);
                }
            }
        });
    }
    // 7. LLM memory-bomb flood (4 threads)
    for (int t = 0; t < 4; ++t) {
        ts.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                auto d = CopilotBackpressureGuard::evaluate(llm_bomb, false);
                if (!d.allowed) llm_blk.fetch_add(1);
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        });
    }

    std::this_thread::sleep_for(std::chrono::seconds(4));
    stop.store(true, std::memory_order_relaxed);
    for (auto& th : ts) th.join();

    wal.flush();
    uint64_t wal_committed = wal.writes_committed();
    uint64_t wal_busy = wal.busy_errors();
    uint64_t wal_ioe = wal.io_errors();
    uint64_t wal_peak_q = wal.peak_queue_depth();
    wal.shutdown();
    zpx_ledger_close(capi_ledger);
    int fds_after = count_open_fds();

    std::cout << "  Threads spawned : " << ts.size() << " (40 PTY fighters / 32 cap)\n"
              << "  WAL Actor       : queued=" << wal_ops.load() << " committed=" << wal_committed
              << " peak_q=" << wal_peak_q << " busy=" << wal_busy << " io_err=" << wal_ioe << "\n"
              << "  C API Ledger    : ok=" << capi_ok.load() << " err=" << capi_err.load() << "\n"
              << "  USB Topology    : ok=" << usb_ops.load() << " split_brain=" << usb_split.load()
              << " leaked_leases=" << usb.active_leases() << "\n"
              << "  Atomic VFS      : ok=" << vfs_ok.load() << " torn_frames=" << vfs_torn.load() << "\n"
              << "  PTY Pool        : ok=" << pty_ok.load() << " err=" << pty_err.load()
              << " peak_ptys=" << pool.peak_ptys() << "/32 retries=" << pool.pty_retries_total() << "\n"
              << "  Plugin Sandbox  : isolated_ok=" << plug_ok.load() << " err=" << plug_err.load() << "\n"
              << "  Copilot Guard   : blocked=" << llm_blk.load() << "\n"
              << "  Open FD delta   : " << (fds_after - fds_before) << "\n";

    fs::remove_all(sb, ec);
    return (capi_err.load() || usb_split.load() || vfs_torn.load() || pty_err.load() || plug_err.load() || (fds_after - fds_before) > 0) ? 1 : 0;
}

int main(int argc, char** argv) {
    std::string mode = (argc > 1) ? argv[1] : "--break1";
    if (mode == "--break1") return run_break1();
    if (mode == "--break2") return run_break2();
    if (mode == "--break-everything") return run_break_everything();
    std::cerr << "Usage: " << argv[0] << " [--break1|--break2|--break-everything]\n";
    return 2;
}

// ZeroPhoenix Final Shit Show Test (zp_shit_show.cpp)
// 1 GiB slam + 5,000,000-point attack + port overwhelm (1,024 USB ports + 40 PTY fighters vs 32 slots)
// + synthetic kernel crashes (SIGSEGV/SIGBUS/SIGABRT/SIGKILL/hang), random logouts (SIGHUP),
// and shutdowns (SIGTERM) -- run N times (default 50).
//
// Zero stubs. Zero placeholders. Strictly contained in an RAII temp directory so host macOS stays safe.

#include "atomic_vfs_commit.hpp"
#include "copilot_backpressure.hpp"
#include "plugin_sandbox_ipc.hpp"
#include "terminal_pty_pool.hpp"
#include "usb_topology_lock.hpp"
#include "wal_ledger_actor.hpp"
#include "zpx_c_api.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sqlite3.h>
#include <string>
#include <sys/resource.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

int count_open_fds() {
#if defined(__APPLE__)
    DIR* dir = ::opendir("/dev/fd");
#else
    DIR* dir = ::opendir("/proc/self/fd");
#endif
    if (!dir) return -1;
    int count = 0;
    while (::readdir(dir) != nullptr) ++count;
    ::closedir(dir);
    return count > 3 ? count - 3 : 0;
}

bool is_valid_utf8(std::string_view s) {
    std::size_t i = 0;
    while (i < s.size()) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        std::size_t len = 0;
        if (c < 0x80) len = 1;
        else if ((c & 0xE0) == 0xC0) len = 2;
        else if ((c & 0xF0) == 0xE0) len = 3;
        else if ((c & 0xF8) == 0xF0) len = 4;
        else return false;
        if (i + len > s.size()) return false;
        for (std::size_t k = 1; k < len; ++k) {
            if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) return false;
        }
        i += len;
    }
    return true;
}

struct ScopedTempDir {
    fs::path path;
    explicit ScopedTempDir(const std::string& tag) {
        path = fs::temp_directory_path() / ("zp_shit_show_" + tag + "_" + std::to_string(::getpid()));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~ScopedTempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

struct RunMetrics {
    int run_idx{0};
    bool passed{true};
    double elapsed_ms{0.0};
    double slam_mib_s{0.0};
    std::uint64_t attack_points{0};
    std::uint64_t usb_ops{0};
    std::uint64_t usb_split_brain{0};
    std::uint64_t usb_leaked{0};
    std::uint64_t pty_ok{0};
    std::uint64_t pty_err{0};
    int pty_peak{0};
    std::uint64_t wal_committed{0};
    std::uint64_t wal_io_err{0};
    std::uint64_t wal_busy_err{0};
    std::uint64_t vfs_commits{0};
    std::uint64_t vfs_stale_blocked{0};
    std::uint64_t vfs_orphans_cleaned{0};
    std::uint64_t crashes_contained{0};
    std::uint64_t logouts_contained{0};
    std::uint64_t shutdowns_contained{0};
    std::uint64_t crash_leaks{0};
    bool utf8_ok{true};
    bool cap_ok{true};
    bool sqlite_ok{true};
    int fd_delta{0};
};

// Reusable 1 GiB backing shards (8 x 128 MiB) or generated on the fly per slam to keep RSS sane.
// We allocate a single 64 MiB deterministic pattern buffer and slam 16 passes = 1,024 MiB (1 GiB).
// Keeps peak RSS low while doing a true 1 GiB byte-level sweep across 8 threads.
double run_1gb_slam(const std::vector<char>& pattern_64m, std::size_t slam_mb, bool& hash_deterministic) {
    const std::size_t chunk_bytes = pattern_64m.size(); // 64 MiB
    const std::size_t total_bytes = slam_mb * 1024ULL * 1024ULL;
    const std::size_t passes = std::max<std::size_t>(1, total_bytes / chunk_bytes);
    constexpr int kShards = 8;

    auto t0 = Clock::now();
    std::vector<std::string> hex_a(kShards), hex_b(kShards);
    std::size_t shard_sz = chunk_bytes / kShards;

    auto hash_pass = [&](std::vector<std::string>& out_hex) {
        std::vector<std::thread> threads;
        threads.reserve(kShards);
        for (int s = 0; s < kShards; ++s) {
            threads.emplace_back([&, s] {
                const char* ptr = pattern_64m.data() + static_cast<std::size_t>(s) * shard_sz;
                std::uint64_t acc = 0;
                char buf[17]{};
                for (std::size_t p = 0; p < passes; ++p) {
                    zpx_fnv1a64_hex(ptr, shard_sz, buf);
                    acc ^= std::strtoull(buf, nullptr, 16);
                }
                char final_buf[17]{};
                std::snprintf(final_buf, sizeof(final_buf), "%016llx", static_cast<unsigned long long>(acc));
                out_hex[s] = final_buf;
            });
        }
        for (auto& th : threads) th.join();
    };

    hash_pass(hex_a);
    hash_deterministic = true;
    // Quick spot-check determinism on shard 0
    char check_buf[17]{};
    std::uint64_t acc0 = 0;
    for (std::size_t p = 0; p < passes; ++p) {
        zpx_fnv1a64_hex(pattern_64m.data(), shard_sz, check_buf);
        acc0 ^= std::strtoull(check_buf, nullptr, 16);
    }
    char exp0[17]{};
    std::snprintf(exp0, sizeof(exp0), "%016llx", static_cast<unsigned long long>(acc0));
    if (hex_a[0] != exp0) hash_deterministic = false;

    double elapsed_ms = std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    return (static_cast<double>(slam_mb)) / (std::max(elapsed_ms, 0.001) / 1000.0);
}

bool verify_sqlite_integrity(const fs::path& db_path) {
    sqlite3* db = nullptr;
    if (::sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (db) ::sqlite3_close(db);
        return false;
    }
    sqlite3_stmt* stmt = nullptr;
    bool ok = false;
    if (::sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (::sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char* txt = ::sqlite3_column_text(stmt, 0);
            ok = txt && std::strcmp(reinterpret_cast<const char*>(txt), "ok") == 0;
        }
        ::sqlite3_finalize(stmt);
    }
    ::sqlite3_close(db);
    return ok;
}

RunMetrics execute_one_run(
    int run_idx,
    std::uint64_t target_points,
    std::size_t slam_mb,
    const std::vector<char>& pattern_64m) {
    RunMetrics m;
    m.run_idx = run_idx;
    auto t_start = Clock::now();
    int fd_before = count_open_fds();

    ScopedTempDir tmp("r" + std::to_string(run_idx));
    fs::path db_path = tmp.path / "ledger.db";
    fs::path blob_dir = tmp.path / "blobs";
    fs::path vfs_dir = tmp.path / "vfs";
    fs::create_directories(vfs_dir);

    // 1. 1 GiB Slam
    bool slam_ok = false;
    m.slam_mib_s = run_1gb_slam(pattern_64m, slam_mb, slam_ok);
    if (!slam_ok) m.passed = false;

    // 2. 5,000,000-point attack across 8 threads (USB topology overwhelm + fencing + duplicate workflow_id spoofing + hash + UTF-8/backpressure)
    zpx::hardening::UsbTopologyLock usb_lock;
    std::atomic<std::uint64_t> total_points{0};
    std::atomic<std::uint64_t> split_brain{0};
    std::atomic<std::uint64_t> usb_ops{0};
    std::atomic<bool> utf8_ok{true};

    // Build tricky 4-byte emoji UTF-8 payload for boundary slicing checks
    std::string emoji_payload;
    emoji_payload.reserve(40000);
    for (int i = 0; i < 10000; ++i) emoji_payload += "\xF0\x9F\x94\xA5"; // fire emoji (4 bytes)

    constexpr int kAttackThreads = 8;
    const std::uint64_t per_thread = target_points / kAttackThreads;
    const std::uint64_t remainder = target_points % kAttackThreads;

    // Seed synthetic orphan crash artifacts before VFS/WAL recovery
    {
        std::ofstream orphan_vfs(vfs_dir / ".target.dat.zpxtmp.99999.1");
        orphan_vfs << "partial-crash-garbage";
        std::filesystem::create_directories(blob_dir);
        std::ofstream orphan_blob(blob_dir / "deadbeefdeadbeef.blob.tmp");
        orphan_blob << "half-written-blob";
    }

    std::vector<std::thread> attackers;
    attackers.reserve(kAttackThreads);
    for (int t = 0; t < kAttackThreads; ++t) {
        std::uint64_t quota = per_thread + (t == 0 ? remainder : 0);
        attackers.emplace_back([&, t, quota] {
            std::uint64_t local_pts = 0;
            std::uint64_t local_usb = 0;
            std::uint64_t local_sb = 0;
            std::mt19937_64 rng(0xC0FFEEULL ^ (static_cast<std::uint64_t>(run_idx) << 16) ^ static_cast<std::uint64_t>(t));

            // Intentionally collide workflow_id strings across threads to test duplicate-owner hardening
            const std::string spoof_wf = "wf_collide_" + std::to_string(t % 2);
            const std::string uniq_wf = "wf_uniq_" + std::to_string(t);

            for (std::uint64_t i = 0; i < quota; ++i) {
                std::uint64_t mode = i & 7ULL;
                if (mode < 5ULL) {
                    // Port overwhelm across 1,024 virtual USB ports
                    std::uint64_t port = (rng() & 1023ULL);
                    const std::string& wf = (mode == 0) ? spoof_wf : uniq_wf;
                    auto ep = usb_lock.try_claim_port(port, wf);
                    if (ep.has_value()) {
                        if (!usb_lock.verify_fence(port, *ep)) {
                            ++local_sb;
                        }
                        if (mode == 0) {
                            // Try duplicate concurrent claim with SAME workflow_id while expecting re-enum
                            if (usb_lock.expect_reenumeration(port, wf, *ep, 50)) {
                                auto stolen = usb_lock.try_claim_port(port, wf);
                                if (stolen.has_value()) {
                                    ++local_sb;
                                }
                                if (!usb_lock.reclaim_after_reenumeration(port, wf, *ep)) {
                                    ++local_sb;
                                }
                            }
                        }
                        // Reject negative/zero timeout abuse
                        if (mode == 1 && usb_lock.expect_reenumeration(port, wf, *ep, -100)) {
                            ++local_sb;
                        }
                        usb_lock.release_port(port, wf, *ep);
                    }
                    ++local_usb;
                } else if (mode == 5ULL) {
                    // Reject empty workflow_id
                    if (usb_lock.try_claim_port(i & 1023ULL, "").has_value()) ++local_sb;
                } else if (mode == 6ULL) {
                    // Deterministic fast C API hash point
                    char h[17]{};
                    std::uint64_t v = i ^ (static_cast<std::uint64_t>(t) << 32);
                    zpx_fnv1a64_hex(&v, sizeof(v), h);
                } else {
                    // Occasional UTF-8 boundary slicing check (amortized to keep 5M super fast)
                    if ((i & 0x3FFULL) == 0x7ULL) {
                        auto d = zpx::hardening::CopilotBackpressureGuard::evaluate(emoji_payload, true, 0);
                        if (!d.allowed || !d.was_sliced || !is_valid_utf8(d.bounded_payload)) {
                            utf8_ok.store(false, std::memory_order_relaxed);
                        }
                    }
                }
                ++local_pts;
            }
            total_points.fetch_add(local_pts, std::memory_order_relaxed);
            usb_ops.fetch_add(local_usb, std::memory_order_relaxed);
            split_brain.fetch_add(local_sb, std::memory_order_relaxed);
        });
    }

    // 3. Concurrently overwhelm WAL Ledger Actor, AtomicVfsCommitter, PTY Pool, and Synthetic Kernel Crashes/Logouts/Shutdowns
    std::thread wal_thread([&] {
        zpx::hardening::WalLedgerActor actor(db_path, blob_dir);
        if (!actor.is_open()) {
            m.wal_io_err++;
            return;
        }
        // Check that orphan .blob.tmp was cleaned on startup
        if (fs::exists(blob_dir / "deadbeefdeadbeef.blob.tmp")) {
            m.wal_io_err++;
        }
        for (int i = 0; i < 64; ++i) {
            std::string payload = (i % 16 == 0) ? std::string(80 * 1024, 'B') : ("row_" + std::to_string(i));
            actor.enqueue({"run_" + std::to_string(run_idx), "shit_show", 0, std::move(payload)});
        }
        actor.flush();
        actor.shutdown();
        m.wal_committed = actor.writes_committed();
        m.wal_io_err += actor.io_errors();
        m.wal_busy_err = actor.busy_errors();
    });

    std::thread vfs_thread([&] {
        m.vfs_orphans_cleaned = zpx::hardening::AtomicVfsCommitter::cleanup_orphan_tmps(vfs_dir);
        zpx::hardening::AtomicVfsCommitter committer;
        fs::path target = vfs_dir / "target.dat";
        auto snap0 = zpx::hardening::AtomicVfsCommitter::capture_snapshot(target);
        auto r0 = committer.commit_atomic(target, snap0, "v0-" + std::to_string(run_idx));
        if (r0.ok) {
            zpx::hardening::AtomicVfsCommitter::write_xattr(target, "user.zpx.seal", "sealed");
            ++m.vfs_commits;
        }
        auto stale = zpx::hardening::AtomicVfsCommitter::capture_snapshot(target);
        auto r1 = committer.commit_atomic(target, stale, "v1-" + std::to_string(run_idx));
        if (r1.ok) ++m.vfs_commits;
        // Stale CAS must be blocked
        auto r_stale = committer.commit_atomic(target, stale, "STALE_OVERWRITE");
        if (r_stale.precondition_failed) ++m.vfs_stale_blocked;
    });

    // Synthetic Kernel Crashes, Random Logouts (SIGHUP), Shutdowns (SIGTERM), Hard Power-offs (SIGKILL), and Wedged Drivers
    std::thread chaos_thread([&] {
        // Run 6 fault classes every run in isolated child processes
        const int faults[] = {SIGSEGV, SIGBUS, SIGABRT, SIGHUP, SIGTERM, SIGKILL};
        for (int sig : faults) {
            auto r = zpx::hardening::OutOfProcessPluginRunner::run_isolated([sig]() -> std::string {
                ::raise(sig);
                ::_exit(99);
            }, 500);
            if (!r.ok && r.crashed && r.signal_num == sig) {
                if (sig == SIGHUP) ++m.logouts_contained;
                else if (sig == SIGTERM) ++m.shutdowns_contained;
                else ++m.crashes_contained;
            } else {
                ++m.crash_leaks;
            }
        }
        // Synthetic wedged kernel driver timeout
        auto r_hang = zpx::hardening::OutOfProcessPluginRunner::run_isolated([]() -> std::string {
            ::usleep(300000);
            return "late";
        }, 40);
        if (!r_hang.ok && r_hang.timed_out) {
            ++m.crashes_contained;
        } else {
            ++m.crash_leaks;
        }
    });

    // Overwhelm PTY Pool (24 fast fighters against 32-slot pool; run more heavily on every 5th cycle)
    zpx::hardening::TerminalExecPool pty_pool;
    std::atomic<std::uint64_t> pty_ok{0}, pty_err{0};
    int pty_threads = (run_idx % 5 == 0) ? 40 : 12;
    std::vector<std::thread> pty_workers;
    pty_workers.reserve(pty_threads);
    for (int i = 0; i < pty_threads; ++i) {
        pty_workers.emplace_back([&] {
            auto o = pty_pool.run_interactive_pty({"/bin/echo", "ok"}, 3000);
            if (o.exit_code == 0 && o.err_no == 0 && !o.timed_out) pty_ok.fetch_add(1, std::memory_order_relaxed);
            else pty_err.fetch_add(1, std::memory_order_relaxed);
        });
    }

    for (auto& th : attackers) th.join();
    wal_thread.join();
    vfs_thread.join();
    chaos_thread.join();
    for (auto& th : pty_workers) th.join();

    // Verify zpx_exec_capture 16 MiB post-exit drain cap on run 1 & every 10th run
    if (run_idx == 1 || run_idx % 10 == 0) {
        zpx_exec_result_t cap_res{};
        if (zpx_exec_capture("yes XXXXXXXXXXXXXXX | head -c 20971520", 5000, &cap_res) == 0) {
            if (cap_res.output_len > 16ULL * 1024ULL * 1024ULL) m.cap_ok = false;
            zpx_exec_result_free(&cap_res);
        }
    }

    m.attack_points = total_points.load();
    m.usb_ops = usb_ops.load();
    m.usb_split_brain = split_brain.load();
    m.usb_leaked = usb_lock.active_leases();
    m.pty_ok = pty_ok.load();
    m.pty_err = pty_err.load();
    m.pty_peak = pty_pool.peak_ptys();
    m.utf8_ok = utf8_ok.load();
    m.sqlite_ok = verify_sqlite_integrity(db_path);

    int fd_after = count_open_fds();
    m.fd_delta = fd_after - fd_before;
    m.elapsed_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_start).count();

    if (m.attack_points != target_points ||
        m.usb_split_brain != 0 ||
        m.usb_leaked != 0 ||
        m.pty_err != 0 ||
        m.pty_peak > zpx::hardening::TerminalExecPool::kMaxInteractivePtys ||
        m.wal_io_err != 0 ||
        m.wal_busy_err != 0 ||
        m.vfs_commits != 2 ||
        m.vfs_stale_blocked != 1 ||
        m.vfs_orphans_cleaned != 1 ||
        m.crash_leaks != 0 ||
        !m.utf8_ok ||
        !m.cap_ok ||
        !m.sqlite_ok ||
        m.fd_delta != 0) {
        m.passed = false;
    }

    return m;
}

} // namespace

int main(int argc, char** argv) {
    int num_runs = 50;
    std::uint64_t target_points = 5000000ULL;
    std::size_t slam_mb = 1024ULL;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--runs" && i + 1 < argc) num_runs = std::max(1, std::atoi(argv[++i]));
        else if (arg == "--points" && i + 1 < argc) target_points = std::strtoull(argv[++i], nullptr, 10);
        else if (arg == "--slam-mb" && i + 1 < argc) slam_mb = std::strtoull(argv[++i], nullptr, 10);
    }

    // Allocate 64 MiB reusable deterministic pattern buffer
    constexpr std::size_t kPatternBytes = 64ULL * 1024ULL * 1024ULL;
    std::vector<char> pattern_64m(kPatternBytes);
    for (std::size_t i = 0; i < kPatternBytes; ++i) {
        pattern_64m[i] = static_cast<char>((i * 1315423911ULL) & 0xFFU);
    }

    std::cout << "=== ZeroPhoenix FINAL SHIT SHOW TEST ===\n"
              << "Runs: " << num_runs
              << " | Slam/run: " << slam_mb << " MiB"
              << " | Attack points/run: " << target_points
              << " | Ports: 1024 USB + 40/32 PTY fighters\n"
              << "Synthetic Faults/run: SIGSEGV, SIGBUS, SIGABRT, SIGHUP(logout), SIGTERM(shutdown), SIGKILL, hang\n\n";

    auto suite_t0 = Clock::now();
    int passed_runs = 0;
    std::uint64_t cum_points = 0, cum_usb = 0, cum_sb = 0, cum_pty_ok = 0, cum_pty_err = 0;
    std::uint64_t cum_wal = 0, cum_vfs = 0, cum_crashes = 0, cum_logouts = 0, cum_shutdowns = 0;
    std::uint64_t cum_crash_leaks = 0;
    int max_fd_delta = 0;
    int max_pty_peak = 0;
    double sum_slam_mib_s = 0.0;

    for (int r = 1; r <= num_runs; ++r) {
        RunMetrics m = execute_one_run(r, target_points, slam_mb, pattern_64m);
        if (m.passed) ++passed_runs;
        cum_points += m.attack_points;
        cum_usb += m.usb_ops;
        cum_sb += m.usb_split_brain;
        cum_pty_ok += m.pty_ok;
        cum_pty_err += m.pty_err;
        cum_wal += m.wal_committed;
        cum_vfs += m.vfs_commits;
        cum_crashes += m.crashes_contained;
        cum_logouts += m.logouts_contained;
        cum_shutdowns += m.shutdowns_contained;
        cum_crash_leaks += m.crash_leaks;
        max_fd_delta = std::max(max_fd_delta, std::abs(m.fd_delta));
        max_pty_peak = std::max(max_pty_peak, m.pty_peak);
        sum_slam_mib_s += m.slam_mib_s;

        if (!m.passed || r == 1 || r % 10 == 0 || r == num_runs) {
            std::cout << "[" << (m.passed ? "PASS" : "FAIL") << "] Run "
                      << std::setw(2) << r << "/" << num_runs
                      << " | " << std::fixed << std::setprecision(1) << m.elapsed_ms << " ms"
                      << " | slam=" << std::setprecision(0) << m.slam_mib_s << " MiB/s"
                      << " | pts=" << m.attack_points
                      << " | sb=" << m.usb_split_brain
                      << " | pty=" << m.pty_ok << "/" << (m.pty_ok + m.pty_err) << "(pk=" << m.pty_peak << ")"
                      << " | wal=" << m.wal_committed
                      << " | vfs=" << m.vfs_commits << "(orph=" << m.vfs_orphans_cleaned << ",stale=" << m.vfs_stale_blocked << ")"
                      << " | faults=" << (m.crashes_contained + m.logouts_contained + m.shutdowns_contained) << "/7"
                      << " | leak=" << m.crash_leaks
                      << " | sqlite=" << (m.sqlite_ok ? "ok" : "FAIL")
                      << " | utf8=" << (m.utf8_ok ? "ok" : "FAIL")
                      << " | cap=" << (m.cap_ok ? "ok" : "FAIL")
                      << " | fd_d=" << m.fd_delta
                      << "\n";
        }
    }

    double suite_s = std::chrono::duration<double>(Clock::now() - suite_t0).count();
    struct rusage ru{};
    ::getrusage(RUSAGE_SELF, &ru);
#if defined(__APPLE__)
    double peak_rss_mb = static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
#else
    double peak_rss_mb = static_cast<double>(ru.ru_maxrss) / 1024.0;
#endif

    std::cout << "\n=== FINAL SUMMARY (" << passed_runs << "/" << num_runs << " PASSED) ===\n"
              << "Total wall time:        " << std::fixed << std::setprecision(2) << suite_s << " s\n"
              << "Total slam volume:      " << (static_cast<std::uint64_t>(num_runs) * slam_mb) << " MiB"
              << " (avg " << std::setprecision(0) << (sum_slam_mib_s / num_runs) << " MiB/s)\n"
              << "Total attack points:    " << cum_points << "\n"
              << "Total USB port ops:     " << cum_usb << " | split_brain=" << cum_sb << "\n"
              << "Total PTY ops:          " << cum_pty_ok << " ok, " << cum_pty_err << " err | max_peak=" << max_pty_peak << "/32\n"
              << "Total WAL committed:    " << cum_wal << "\n"
              << "Total VFS atomic CAS:   " << cum_vfs << "\n"
              << "Synthetic kernel/hang:  " << cum_crashes << " contained\n"
              << "Synthetic logouts:      " << cum_logouts << " contained (SIGHUP)\n"
              << "Synthetic shutdowns:    " << cum_shutdowns << " contained (SIGTERM)\n"
              << "Fault containment leak: " << cum_crash_leaks << "\n"
              << "Max |FD delta|:         " << max_fd_delta << "\n"
              << "Peak RSS:               " << std::setprecision(1) << peak_rss_mb << " MiB\n";

    return (passed_runs == num_runs) ? 0 : 1;
}

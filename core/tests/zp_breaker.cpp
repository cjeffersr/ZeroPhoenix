// ZeroPhoenix v3.0 — Escalating Ramp-to-Catastrophic-Failure Breaker (zp_breaker.cpp)
// Doubles concurrency, virtual USB+Aux hubs, WAL blob pressure, VFS contention, plugin forks,
// and LLM flood payloads every tier until a hard OS or architectural ceiling actually breaks.
// Exits cleanly on first catastrophic break and reports exact tier, errno, RSS, and root cause.
//
// Build (macOS):
//   clang++ -std=c++23 -O2 -Wall -Wextra -pthread -Icore/include core/tests/zp_breaker.cpp -lsqlite3 -o /tmp/zp_breaker

#include "atomic_vfs_commit.hpp"
#include "copilot_backpressure.hpp"
#include "plugin_sandbox_ipc.hpp"
#include "terminal_pty_pool.hpp"
#include "usb_topology_lock.hpp"
#include "wal_ledger_actor.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sqlite3.h>
#include <string>
#include <sys/resource.h>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

using namespace zpx::hardening;
namespace fs = std::filesystem;

static int count_open_fds() {
    int count = 0;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/dev/fd", ec)) {
        (void)entry;
        count++;
    }
    return count;
}

static uint64_t get_peak_rss_mb() {
    struct rusage ru{};
    if (::getrusage(RUSAGE_SELF, &ru) == 0) {
#if defined(__APPLE__)
        return static_cast<uint64_t>(ru.ru_maxrss) / (1024ULL * 1024ULL);
#else
        return static_cast<uint64_t>(ru.ru_maxrss) / 1024ULL;
#endif
    }
    return 0;
}

static void print_host_limits() {
    struct rlimit nofile{}, nproc{};
    ::getrlimit(RLIMIT_NOFILE, &nofile);
    ::getrlimit(RLIMIT_NPROC, &nproc);
    int ptmx_max = 0;
#if defined(__APPLE__)
    size_t sz = sizeof(ptmx_max);
    ::sysctlbyname("kern.tty.ptmx_max", &ptmx_max, &sz, nullptr, 0);
#endif
    std::cout << "Host Kernel Limits | kern.tty.ptmx_max=" << ptmx_max
              << " | RLIMIT_NOFILE=" << nofile.rlim_cur << "/" << nofile.rlim_max
              << " | RLIMIT_NPROC=" << nproc.rlim_cur << "/" << nproc.rlim_max
              << " | Avail RAM=" << CopilotBackpressureGuard::query_available_ram_mb() << " MiB\n\n"
              << std::flush;
}

static uint64_t encode_usb_loc(int hub, int port, bool aux) {
    return (aux ? 0x24000000ULL : 0x14000000ULL) |
           (static_cast<uint64_t>(hub & 0xFFFF) << 8) |
           static_cast<uint64_t>(port & 0xFF);
}

int main() {
    std::cout << "=== ZeroPhoenix v3.0 Ramp-to-Catastrophic-Failure Breaker ===\n";
    print_host_limits();

    fs::path root_sandbox = "/tmp/zp_breaker";
    std::error_code ec;
    fs::remove_all(root_sandbox, ec);

    // Escalation tiers: scale = 1, 2, 4, 8, 16, 32, 64
    for (int tier = 1, scale = 1; tier <= 7; ++tier, scale *= 2) {
        const int n_pipe   = 8  * scale;
        const int n_pty    = 16 * scale;
        const int n_wal    = 8  * scale;
        const int n_usb    = 16 * scale;
        const int n_vfs_w  = 4  * scale;
        const int n_vfs_r  = 2  * scale;
        const int n_plug   = 4  * scale;
        const int n_llm    = 4  * scale;
        const int n_total_threads = n_pipe + n_pty + n_wal + 2 + n_usb + n_vfs_w + n_vfs_r + n_plug + n_llm;

        const int n_usb_ports = 64 * scale;
        const int n_aux_ports = 64 * scale;
        const size_t blob_kb  = 256 * static_cast<size_t>(scale);   // 256 KB -> 16 MB
        const size_t llm_mb   = 10  * static_cast<size_t>(scale);   // 10 MB  -> 640 MB

        fs::path sandbox = root_sandbox / ("tier_" + std::to_string(tier));
        fs::create_directories(sandbox, ec);
        int fds_before = count_open_fds();

        std::cout << ">>> [TIER " << tier << " | " << scale << "x] Launching "
                  << n_total_threads << " threads | "
                  << (n_usb_ports + n_aux_ports) << " USB+Aux ports | "
                  << blob_kb << "KB WAL blobs | " << llm_mb << "MB LLM dumps..." << std::flush;

        std::atomic<bool> stop{false};
        std::atomic<uint64_t> pipe_ok{0}, pty_ok{0}, pty_err{0}, pty_timeouts{0};
        std::atomic<int> last_pty_errno{0};
        std::atomic<uint64_t> usb_ok{0}, aux_ok{0}, usb_split{0};
        std::atomic<uint64_t> vfs_ok{0}, vfs_torn{0}, vfs_xattr_lost{0};
        std::atomic<uint64_t> plug_ok{0}, plug_fail{0};
        std::atomic<int> last_plug_errno{0};
        std::atomic<uint64_t> llm_rej{0}, llm_acc{0};

        TerminalExecPool exec_pool;
        fs::path db_path = sandbox / "ledger.db";
        fs::path wal_path = sandbox / "ledger.db-wal";
        WalLedgerActor wal_actor(db_path, sandbox / "blobs");
        UsbTopologyLock usb_lock;
        AtomicVfsCommitter vfs_committer;

        fs::path vfs_target = sandbox / "host_cfg.bin";
        {
            std::ofstream ofs(vfs_target, std::ios::binary);
            ofs << "ZPX_FRAME_BEGIN:" << std::string(1024, 'A') << ":ZPX_FRAME_END";
        }
        bool xattr_ok = AtomicVfsCommitter::write_xattr(vfs_target, "com.zerophoenix.seal", "sha256:verified");

        std::vector<uint64_t> p_locs(n_usb_ports), a_locs(n_aux_ports);
        for (int i = 0; i < n_usb_ports; ++i) p_locs[i] = encode_usb_loc(i / 8, i % 8, false);
        for (int i = 0; i < n_aux_ports; ++i) a_locs[i] = encode_usb_loc(i / 8, i % 8, true);
        std::vector<std::mutex> silicon_mu(n_usb_ports + n_aux_ports);
        std::vector<uint64_t> last_epoch(n_usb_ports + n_aux_ports, 0);

        std::string big_blob(blob_kb * 1024, 'X');
        std::string huge_llm;
        bool alloc_failed = false;
        try {
            huge_llm.assign(llm_mb * 1024 * 1024, 'D');
        } catch (const std::exception& e) {
            alloc_failed = true;
            std::cout << "\n[CATASTROPHIC BREAK @ TIER " << tier << "] Allocation failed: " << e.what() << "\n";
            fs::remove_all(root_sandbox, ec);
            return 2;
        }

        std::vector<std::thread> threads;
        threads.reserve(n_total_threads);
        bool thread_spawn_failed = false;
        std::string spawn_err_msg;

        auto launch = [&](auto&& fn) {
            if (thread_spawn_failed) return;
            try {
                threads.emplace_back(std::forward<decltype(fn)>(fn));
            } catch (const std::system_error& e) {
                thread_spawn_failed = true;
                spawn_err_msg = e.what();
            }
        };

        // 1. Pipe & PTY threads
        for (int t = 0; t < n_pipe; ++t) {
            launch([&, t] {
                while (!stop.load(std::memory_order_relaxed)) {
                    auto r = exec_pool.run_pipe({"/bin/echo", "p" + std::to_string(t)}, 3000);
                    if (r.exit_code == 0 && r.err_no == 0 && !r.timed_out) pipe_ok.fetch_add(1);
                    else {
                        pty_err.fetch_add(1);
                        if (r.timed_out) pty_timeouts.fetch_add(1);
                        if (r.err_no != 0) last_pty_errno.store(r.err_no);
                    }
                }
            });
        }
        for (int t = 0; t < n_pty; ++t) {
            launch([&, t] {
                while (!stop.load(std::memory_order_relaxed)) {
                    auto r = exec_pool.run_interactive_pty({"/bin/sh", "-c", "echo t; sleep 0.01"}, 3000);
                    if (r.exit_code == 0 && r.err_no == 0 && !r.timed_out) pty_ok.fetch_add(1);
                    else {
                        pty_err.fetch_add(1);
                        if (r.timed_out) pty_timeouts.fetch_add(1);
                        if (r.err_no != 0) last_pty_errno.store(r.err_no);
                    }
                }
            });
        }

        // 2. Unthrottled WAL flood (no sleep -> tests unbounded queue backpressure & RSS!)
        for (int t = 0; t < n_wal; ++t) {
            launch([&, t] {
                uint64_t seq = 0;
                while (!stop.load(std::memory_order_relaxed)) {
                    bool big = (seq % 100 == 0);
                    wal_actor.enqueue(LedgerWriteOp{
                        "t" + std::to_string(t) + "_" + std::to_string(seq++),
                        big ? "cpg.blob" : "usb.ev",
                        0,
                        big ? big_blob : "payload"
                    });
                    if (seq % 32 == 0) std::this_thread::yield();
                }
            });
        }
        uint64_t wal_max_bytes = 0;
        launch([&] {
            sqlite3* rdb = nullptr;
            if (::sqlite3_open_v2(db_path.c_str(), &rdb, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
                ::sqlite3_busy_timeout(rdb, 2000);
                while (!stop.load(std::memory_order_relaxed)) {
                    sqlite3_stmt* st = nullptr;
                    if (::sqlite3_prepare_v2(rdb, "SELECT COUNT(*) FROM run_ledger;", -1, &st, nullptr) == SQLITE_OK) {
                        (void)::sqlite3_step(st);
                        ::sqlite3_finalize(st);
                    }
                    std::error_code wec;
                    if (fs::exists(wal_path, wec)) {
                        uint64_t sz = fs::file_size(wal_path, wec);
                        if (!wec && sz > wal_max_bytes) wal_max_bytes = sz;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(15));
                }
                ::sqlite3_close(rdb);
            }
        });
        launch([&] {
            sqlite3* rdb = nullptr;
            if (::sqlite3_open_v2(db_path.c_str(), &rdb, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
                ::sqlite3_busy_timeout(rdb, 2000);
                while (!stop.load(std::memory_order_relaxed)) {
                    ::sqlite3_exec(rdb, "BEGIN DEFERRED;", nullptr, nullptr, nullptr);
                    sqlite3_stmt* st = nullptr;
                    if (::sqlite3_prepare_v2(rdb, "SELECT MAX(id) FROM run_ledger;", -1, &st, nullptr) == SQLITE_OK) {
                        (void)::sqlite3_step(st);
                        ::sqlite3_finalize(st);
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(250));
                    ::sqlite3_exec(rdb, "COMMIT;", nullptr, nullptr, nullptr);
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                ::sqlite3_close(rdb);
            }
        });

        // 3. USB + Aux hub storm
        for (int t = 0; t < n_usb; ++t) {
            launch([&, t] {
                uint64_t seq = 0;
                while (!stop.load(std::memory_order_relaxed)) {
                    int pi = static_cast<int>((static_cast<uint64_t>(t) * 17 + seq++) % static_cast<uint64_t>(n_usb_ports));
                    std::string wf = "w" + std::to_string(t) + "_" + std::to_string(seq);
                    auto pe = usb_lock.try_claim_port(p_locs[pi], wf);
                    if (!pe) { std::this_thread::yield(); continue; }

                    int ai = static_cast<int>((static_cast<uint64_t>(pi) + seq) % static_cast<uint64_t>(n_aux_ports));
                    auto ae = usb_lock.try_claim_port(a_locs[ai], wf);
                    usb_lock.expect_reenumeration(p_locs[pi], wf, *pe, 2000);
                    if (ae) usb_lock.expect_reenumeration(a_locs[ai], wf, *ae, 2000);

                    if (usb_lock.reclaim_after_reenumeration(p_locs[pi], wf, *pe)) {
                        std::lock_guard sl(silicon_mu[pi]);
                        if (usb_lock.verify_fence(p_locs[pi], *pe)) {
                            if (*pe < last_epoch[pi]) usb_split.fetch_add(1);
                            else last_epoch[pi] = *pe;
                        }
                        usb_ok.fetch_add(1);
                    }
                    if (ae) {
                        if (usb_lock.reclaim_after_reenumeration(a_locs[ai], wf, *ae)) {
                            std::lock_guard sl(silicon_mu[n_usb_ports + ai]);
                            if (usb_lock.verify_fence(a_locs[ai], *ae)) {
                                if (*ae < last_epoch[n_usb_ports + ai]) usb_split.fetch_add(1);
                                else last_epoch[n_usb_ports + ai] = *ae;
                            }
                            aux_ok.fetch_add(1);
                        }
                        usb_lock.release_port(a_locs[ai], wf, *ae);
                    }
                    usb_lock.release_port(p_locs[pi], wf, *pe);
                }
            });
        }

        // 4. VFS writers & readers
        for (int t = 0; t < n_vfs_w; ++t) {
            launch([&, t] {
                char fill = static_cast<char>('B' + (t % 20));
                while (!stop.load(std::memory_order_relaxed)) {
                    auto snap = AtomicVfsCommitter::capture_snapshot(vfs_target);
                    auto r = vfs_committer.commit_atomic(vfs_target, snap, "ZPX_FRAME_BEGIN:" + std::string(1024, fill) + ":ZPX_FRAME_END");
                    if (r.ok) vfs_ok.fetch_add(1);
                }
            });
        }
        for (int t = 0; t < n_vfs_r; ++t) {
            launch([&] {
                while (!stop.load(std::memory_order_relaxed)) {
                    std::ifstream ifs(vfs_target, std::ios::binary);
                    std::string data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                    if (!(data.size() == 1054 && data.starts_with("ZPX_FRAME_BEGIN:") && data.ends_with(":ZPX_FRAME_END"))) {
                        vfs_torn.fetch_add(1);
                    }
                    if (xattr_ok) {
                        auto attrs = AtomicVfsCommitter::read_xattrs(vfs_target);
                        bool found = false;
                        for (const auto& [k, v] : attrs) if (k == "com.zerophoenix.seal") found = true;
                        if (!found) vfs_xattr_lost.fetch_add(1);
                    }
                }
            });
        }

        // 5. Plugin fork crash storm
        for (int t = 0; t < n_plug; ++t) {
            launch([&, t] {
                int c = t;
                while (!stop.load(std::memory_order_relaxed)) {
                    int m = c++ % 3;
                    if (m == 0) {
                        auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::raise(SIGSEGV); return ""; }, 1500);
                        if (r.crashed && r.signal_num == SIGSEGV) plug_ok.fetch_add(1);
                        else { plug_fail.fetch_add(1); if (r.err_no) last_plug_errno.store(r.err_no); }
                    } else if (m == 1) {
                        auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::usleep(200000); return ""; }, 80);
                        if (r.timed_out) plug_ok.fetch_add(1);
                        else { plug_fail.fetch_add(1); if (r.err_no) last_plug_errno.store(r.err_no); }
                    } else {
                        auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { return "{\"ok\":true}"; }, 1500);
                        if (r.ok) plug_ok.fetch_add(1);
                        else { plug_fail.fetch_add(1); if (r.err_no) last_plug_errno.store(r.err_no); }
                    }
                }
            });
        }

        // 6. LLM flood
        for (int t = 0; t < n_llm; ++t) {
            launch([&] {
                while (!stop.load(std::memory_order_relaxed)) {
                    auto d = CopilotBackpressureGuard::evaluate(huge_llm, false);
                    if (!d.allowed) llm_rej.fetch_add(1);
                    else llm_acc.fetch_add(1);
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));
                }
            });
        }

        // Run tier for 2 seconds
        std::this_thread::sleep_for(std::chrono::seconds(2));
        stop.store(true, std::memory_order_relaxed);
        for (auto& th : threads) th.join();

        uint64_t peak_q = wal_actor.peak_queue_depth();
        wal_actor.shutdown();
        int fds_after = count_open_fds();
        uint64_t rss_mb = get_peak_rss_mb();

        std::string break_reason;
        if (thread_spawn_failed) break_reason += " THREAD_SPAWN_FAIL(" + spawn_err_msg + ")";
        if (pty_err.load() > 0) break_reason += " PTY_OR_PIPE_FAIL(count=" + std::to_string(pty_err.load()) + ",timeouts=" + std::to_string(pty_timeouts.load()) + ",errno=" + std::to_string(last_pty_errno.load()) + ":" + std::strerror(last_pty_errno.load()) + ")";
        if (wal_actor.busy_errors() > 0) break_reason += " WAL_BUSY(" + std::to_string(wal_actor.busy_errors()) + ")";
        if (wal_max_bytes >= 32ULL * 1024ULL * 1024ULL) break_reason += " WAL_BLOAT(" + std::to_string(wal_max_bytes / (1024 * 1024)) + "MB)";
        if (usb_split.load() > 0) break_reason += " USB_SPLIT_BRAIN(" + std::to_string(usb_split.load()) + ")";
        if (vfs_torn.load() > 0 || vfs_xattr_lost.load() > 0) break_reason += " VFS_CORRUPT";
        if (plug_fail.load() > 0) break_reason += " PLUGIN_FAIL(count=" + std::to_string(plug_fail.load()) + ",errno=" + std::to_string(last_plug_errno.load()) + ":" + std::strerror(last_plug_errno.load()) + ")";
        if (llm_acc.load() > 0) break_reason += " LLM_LEAK";
        if (fds_after - fds_before > 0) break_reason += " FD_LEAK(" + std::to_string(fds_after - fds_before) + ")";
        if (rss_mb > 3072) break_reason += " RSS_CEILING(" + std::to_string(rss_mb) + "MB)";

        if (break_reason.empty()) {
            std::cout << " SURVIVED!\n"
                      << "    PTY=" << pty_ok.load() << "(peak " << exec_pool.peak_ptys() << "/32) Pipe=" << pipe_ok.load()
                      << " | WAL=" << wal_actor.writes_committed() << "(peak_q=" << peak_q << ",wal=" << (wal_max_bytes / 1024) << "KB)"
                      << " | USB=" << usb_ok.load() << "(aux=" << aux_ok.load() << ")"
                      << " | VFS=" << vfs_ok.load()
                      << " | Plug=" << plug_ok.load()
                      << " | RSS=" << rss_mb << "MB | FD_delta=0\n" << std::flush;
        } else {
            std::cout << "\n\n*** CATASTROPHIC BREAKING POINT HIT AT TIER " << tier << " (" << scale << "x) ***\n"
                      << "Threads launched : " << threads.size() << " / " << n_total_threads << "\n"
                      << "USB+Aux ports    : " << (n_usb_ports + n_aux_ports) << "\n"
                      << "Peak RSS         : " << rss_mb << " MiB\n"
                      << "Peak WAL Queue   : " << peak_q << " pending ops\n"
                      << "Peak PTYs        : " << exec_pool.peak_ptys() << "/32 (leaked=" << exec_pool.active_ptys() << ")\n"
                      << "Open FD delta    : " << (fds_after - fds_before) << "\n"
                      << "Failure Vector(s):" << break_reason << "\n" << std::flush;
            fs::remove_all(root_sandbox, ec);
            return 0;
        }
    }

    std::cout << "\nSurvived all 7 escalation tiers up to 64x!\n";
    fs::remove_all(root_sandbox, ec);
    return 0;
}

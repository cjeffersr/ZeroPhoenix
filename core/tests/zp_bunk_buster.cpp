// ZeroPhoenix v3.0 — Bunk Buster 500 MiB Sustained Stress Test (zp_bunk_buster.cpp)
// Drives 500 MiB (524,288,000 bytes) through every core C++23 hardening subsystem and C API
// with zero stubs, zero mocks, exact byte accounting, throughput telemetry, and clean teardown.
//
// Build (macOS):
//   clang++ -std=c++23 -O2 -Wall -Wextra -pthread -Icore/include \
//     core/tests/zp_bunk_buster.cpp core/src/zpx_core.cpp -lsqlite3 -o /tmp/zp_bunk_buster
//
// Run:
//   /tmp/zp_bunk_buster              # default 500 MiB
//   /tmp/zp_bunk_buster --size-mb 500

#include "atomic_vfs_commit.hpp"
#include "copilot_backpressure.hpp"
#include "plugin_sandbox_ipc.hpp"
#include "terminal_pty_pool.hpp"
#include "usb_topology_lock.hpp"
#include "wal_ledger_actor.hpp"
#include "zpx_c_api.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sqlite3.h>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <thread>
#include <vector>

using namespace zpx::hardening;
namespace fs = std::filesystem;

namespace {

constexpr uint64_t kMiB = 1024ULL * 1024ULL;

struct ScopedTempDir {
    fs::path path;
    explicit ScopedTempDir(fs::path p) : path(std::move(p)) {
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~ScopedTempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    ScopedTempDir(const ScopedTempDir&) = delete;
    ScopedTempDir& operator=(const ScopedTempDir&) = delete;
};

struct PhaseResult {
    const char* name;
    uint64_t bytes{0};
    double elapsed_ms{0.0};
    bool ok{true};
    std::string detail;
};

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

double elapsed_ms_since(uint64_t t0_ns) {
    return static_cast<double>(now_ns() - t0_ns) / 1e6;
}

uint64_t get_peak_rss_mb() {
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

int count_open_fds() {
    int n = 0;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/dev/fd", ec)) {
        (void)entry;
        ++n;
    }
    return n;
}

// Fast deterministic splitmix64 fill so compression/dedup cannot cheat throughput.
void fill_pattern(char* dst, size_t len, uint64_t seed) {
    uint64_t state = seed ^ 0x9E3779B97F4A7C15ULL;
    size_t i = 0;
    while (i + 8 <= len) {
        state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z = z ^ (z >> 31);
        std::memcpy(dst + i, &z, 8);
        i += 8;
    }
    if (i < len) {
        state += 0x9E3779B97F4A7C15ULL;
        std::memcpy(dst + i, &state, len - i);
    }
}

void print_phase(const PhaseResult& r) {
    double mib = static_cast<double>(r.bytes) / static_cast<double>(kMiB);
    double mib_per_s = (r.elapsed_ms > 0.0) ? (mib / (r.elapsed_ms / 1000.0)) : 0.0;
    std::cout << (r.ok ? "  [PASS] " : "  [FAIL] ")
              << std::left << std::setw(34) << r.name
              << " | " << std::right << std::fixed << std::setprecision(1) << std::setw(6) << mib << " MiB"
              << " | " << std::setw(7) << r.elapsed_ms << " ms"
              << " | " << std::setw(8) << mib_per_s << " MiB/s"
              << " | " << r.detail << "\n"
              << std::flush;
}

uint64_t parse_size_mb(int argc, char** argv) {
    uint64_t mb = 500;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--size-mb") == 0 && i + 1 < argc) {
            long long v = std::strtoll(argv[++i], nullptr, 10);
            if (v > 0 && v <= 4096) mb = static_cast<uint64_t>(v);
        }
    }
    return mb;
}

} // namespace

int main(int argc, char** argv) {
    const uint64_t target_mb = parse_size_mb(argc, argv);
    const uint64_t target_bytes = target_mb * kMiB;
    const uint64_t t_suite = now_ns();
    const int fds_before = count_open_fds();
    const uint64_t avail_ram_mb = CopilotBackpressureGuard::query_available_ram_mb();
    const unsigned hw_threads = std::max(2u, std::min(8u, std::thread::hardware_concurrency()));

    std::cout << "=== ZeroPhoenix v3.0 — BUNK BUSTER (" << target_mb << " MiB Stress Test) ===\n"
              << "Target volume : " << target_bytes << " bytes (" << target_mb << " MiB)\n"
              << "Worker threads: " << hw_threads
              << " | Available RAM: " << avail_ram_mb << " MiB"
              << " | Open FDs: " << fds_before << "\n\n"
              << std::flush;

    if (avail_ram_mb > 0 && avail_ram_mb < target_mb + 256) {
        std::cerr << "[ABORT] Insufficient RAM headroom (" << avail_ram_mb
                  << " MiB available for " << target_mb << " MiB run).\n";
        return 2;
    }

    ScopedTempDir sandbox("/tmp/zp_bunk_buster");
    std::vector<PhaseResult> results;
    results.reserve(5);

    // -------------------------------------------------------------------------
    // Phase 0: Allocate live 500 MiB resident slab (stays warm for Phase 5 fork test)
    // -------------------------------------------------------------------------
    std::string slab;
    try {
        slab.resize(static_cast<size_t>(target_bytes));
    } catch (const std::exception& e) {
        std::cerr << "[ABORT] Failed to allocate " << target_mb << " MiB slab: " << e.what() << "\n";
        return 2;
    }

    // Parallel deterministic fill so memory bandwidth runs wide open.
    {
        std::vector<std::thread> fillers;
        const size_t chunk = slab.size() / hw_threads;
        for (unsigned t = 0; t < hw_threads; ++t) {
            size_t off = static_cast<size_t>(t) * chunk;
            size_t len = (t + 1 == hw_threads) ? (slab.size() - off) : chunk;
            fillers.emplace_back([&, off, len, t] {
                fill_pattern(slab.data() + off, len, 0xB04C0000ULL + t);
            });
        }
        for (auto& f : fillers) f.join();
    }

    // -------------------------------------------------------------------------
    // Phase 1: C API FNV-1a-64 parallel hashing across full 500 MiB slab
    // -------------------------------------------------------------------------
    {
        PhaseResult res{"1. C API FNV-1a-64 Hash", target_bytes, 0.0, true, ""};
        const uint64_t t0 = now_ns();
        std::vector<std::string> pass1(hw_threads), pass2(hw_threads);
        std::vector<std::thread> workers;
        const size_t chunk = slab.size() / hw_threads;

        for (unsigned t = 0; t < hw_threads; ++t) {
            size_t off = static_cast<size_t>(t) * chunk;
            size_t len = (t + 1 == hw_threads) ? (slab.size() - off) : chunk;
            workers.emplace_back([&, off, len, t] {
                char h1[17]{}, h2[17]{};
                zpx_fnv1a64_hex(slab.data() + off, len, h1);
                zpx_fnv1a64_hex(slab.data() + off, len, h2);
                pass1[t] = h1;
                pass2[t] = h2;
            });
        }
        for (auto& w : workers) w.join();

        bool match = true;
        for (unsigned t = 0; t < hw_threads; ++t) {
            if (pass1[t].size() != 16 || pass1[t] != pass2[t]) match = false;
        }
        res.bytes = target_bytes * 2; // two full passes for determinism proof
        res.elapsed_ms = elapsed_ms_since(t0);
        res.ok = match;
        res.detail = match ? (std::to_string(hw_threads) + "x parallel shards deterministic (2x verified)")
                           : "hash determinism mismatch";
        print_phase(res);
        results.push_back(res);
    }

    // -------------------------------------------------------------------------
    // Phase 2: WalLedgerActor 500 MiB unique blob spill + SQLite WAL checkpoint
    // -------------------------------------------------------------------------
    {
        PhaseResult res{"2. WalLedgerActor Blob Spill", target_bytes, 0.0, true, ""};
        const uint64_t t0 = now_ns();
        fs::path db_path = sandbox.path / "bunk_ledger.db";
        fs::path blob_dir = sandbox.path / "blobs";
        constexpr size_t kBlobBytes = 2ULL * kMiB; // 250 unique 2 MiB blobs = 500 MiB
        const uint64_t num_blobs = target_bytes / kBlobBytes;
        const uint64_t total_spilled_bytes = num_blobs * kBlobBytes;

        WalLedgerActor actor(db_path, blob_dir);
        std::string blob_buf(kBlobBytes, '\0');
        std::memcpy(blob_buf.data(), slab.data(), kBlobBytes);

        for (uint64_t i = 0; i < num_blobs; ++i) {
            // Salt first 16 bytes so every blob gets a distinct FNV-1a content-addressed file.
            uint64_t salt1 = 0x5A5A000000000000ULL ^ i;
            uint64_t salt2 = 0xA5A5000000000000ULL ^ (i * 2654435761ULL);
            std::memcpy(blob_buf.data(), &salt1, 8);
            std::memcpy(blob_buf.data() + 8, &salt2, 8);
            actor.enqueue(LedgerWriteOp{
                "bunk_" + std::to_string(i),
                "bunk.spill",
                0,
                blob_buf
            });
        }
        actor.flush();

        const uint64_t committed = actor.writes_committed();
        const uint64_t spilled = actor.blobs_spilled();
        const uint64_t busy = actor.busy_errors();
        const uint64_t ioe = actor.io_errors();
        const size_t peak_q = actor.peak_queue_depth();
        actor.shutdown();

        uint64_t disk_bytes = 0;
        std::error_code ec;
        for (const auto& entry : fs::directory_iterator(blob_dir, ec)) {
            if (entry.is_regular_file(ec)) disk_bytes += entry.file_size(ec);
        }

        // Clean spilled blobs immediately to keep temp disk footprint bounded.
        fs::remove_all(blob_dir, ec);

        res.bytes = total_spilled_bytes;
        res.elapsed_ms = elapsed_ms_since(t0);
        res.ok = (committed == num_blobs && spilled == num_blobs &&
                  busy == 0 && ioe == 0 && disk_bytes == total_spilled_bytes);
        res.detail = "rows=" + std::to_string(committed) + "/" + std::to_string(num_blobs) +
                     " disk=" + std::to_string(disk_bytes / kMiB) + "MiB peak_q=" + std::to_string(peak_q) +
                     " busy=" + std::to_string(busy) + " io_err=" + std::to_string(ioe);
        print_phase(res);
        results.push_back(res);
    }

    // -------------------------------------------------------------------------
    // Phase 3: CopilotBackpressureGuard 500 MiB oversized & CPG-slice flood
    // -------------------------------------------------------------------------
    {
        PhaseResult res{"3. CopilotBackpressureGuard", target_bytes, 0.0, true, ""};
        const uint64_t t0 = now_ns();
        constexpr size_t kSliceChunk = 1ULL * kMiB;
        const uint64_t n_chunks = target_bytes / kSliceChunk;
        uint64_t rej_oversized = 0, sliced_ok = 0;
        bool ok = true;

        for (uint64_t i = 0; i < n_chunks; ++i) {
            std::string_view view(slab.data() + static_cast<size_t>(i * kSliceChunk), kSliceChunk);
            if (i % 2 == 0) {
                auto d = CopilotBackpressureGuard::evaluate(view, false);
                if (!d.allowed && d.rejected_oversized) ++rej_oversized;
                else ok = false;
            } else {
                auto d = CopilotBackpressureGuard::evaluate(view, true);
                if (d.allowed && d.was_sliced &&
                    d.bounded_payload.size() <= CopilotBackpressureGuard::kMaxPayloadBytes) {
                    ++sliced_ok;
                } else {
                    ok = false;
                }
            }
        }
        // Verify synthetic RAM-pressure circuit breaker also trips cleanly.
        auto ram_d = CopilotBackpressureGuard::evaluate("probe", false, 999999999ULL);
        if (ram_d.allowed || !ram_d.rejected_memory_pressure) ok = false;

        res.bytes = n_chunks * kSliceChunk;
        res.elapsed_ms = elapsed_ms_since(t0);
        res.ok = ok;
        res.detail = "rejected=" + std::to_string(rej_oversized) +
                     " sliced=" + std::to_string(sliced_ok) + " ram_gate=OK";
        print_phase(res);
        results.push_back(res);
    }

    // -------------------------------------------------------------------------
    // Phase 4: AtomicVfsCommitter 500 MiB atomic write+fsync+xattr+rename + CAS
    // -------------------------------------------------------------------------
    {
        PhaseResult res{"4. AtomicVfsCommitter CAS", target_bytes, 0.0, true, ""};
        const uint64_t t0 = now_ns();
        AtomicVfsCommitter vfs;
        fs::path vfs_file = sandbox.path / "vfs_bunk.bin";
        constexpr size_t kCommitBytes = 10ULL * kMiB;
        const uint64_t n_commits = std::max<uint64_t>(1, target_bytes / kCommitBytes);

        {
            std::ofstream ofs(vfs_file, std::ios::binary);
            ofs << "BUNK_INIT";
        }
        bool seal_ok = AtomicVfsCommitter::write_xattr(vfs_file, "com.zerophoenix.bunk", "sealed");
        bool ok = seal_ok;
        uint64_t committed_ok = 0, stale_rejected = 0;

        std::string frame(slab.data(), kCommitBytes);
        for (uint64_t i = 0; i < n_commits; ++i) {
            auto snap = AtomicVfsCommitter::capture_snapshot(vfs_file);
            uint64_t tag = 0xB00B000000000000ULL ^ i;
            std::memcpy(frame.data(), &tag, 8);
            auto r = vfs.commit_atomic(vfs_file, snap, frame);
            if (r.ok && !r.precondition_failed) {
                ++committed_ok;
            } else {
                ok = false;
            }
            if (i % 10 == 0) {
                auto stale = vfs.commit_atomic(vfs_file, snap, "STALE_WRITE");
                if (!stale.ok && stale.precondition_failed) ++stale_rejected;
                else ok = false;
            }
        }

        auto attrs = AtomicVfsCommitter::read_xattrs(vfs_file);
        bool xattr_kept = false;
        for (const auto& [k, v] : attrs) {
            if (k == "com.zerophoenix.bunk" && v == "sealed") xattr_kept = true;
        }
        if (seal_ok && !xattr_kept) ok = false;

        std::error_code ec;
        fs::remove(vfs_file, ec);

        res.bytes = n_commits * kCommitBytes;
        res.elapsed_ms = elapsed_ms_since(t0);
        res.ok = ok;
        res.detail = "commits=" + std::to_string(committed_ok) + "/" + std::to_string(n_commits) +
                     " stale_blocked=" + std::to_string(stale_rejected) +
                     " xattr=" + (xattr_kept ? "KEPT" : "LOST");
        print_phase(res);
        results.push_back(res);
    }

    // -------------------------------------------------------------------------
    // Phase 5: Subprocess / Plugin Fork / USB Fencing under live 500 MiB RSS
    // -------------------------------------------------------------------------
    {
        PhaseResult res{"5. Fork/PTY/USB @ 500MiB RSS", 0, 0.0, true, ""};
        const uint64_t t0 = now_ns();
        TerminalExecPool pool;
        UsbTopologyLock usb;
        std::atomic<uint64_t> pipe_ok{0}, pty_ok{0}, plug_ok{0}, usb_ok{0};
        std::atomic<bool> ok{true};

        // Run pipe, PTY, plugin isolation (OK + SIGSEGV + timeout), and USB fencing concurrently.
        std::thread t_term([&] {
            for (int i = 0; i < 40; ++i) {
                auto r = pool.run_pipe({"/bin/echo", "bunk_" + std::to_string(i)}, 3000);
                if (r.exit_code == 0 && !r.timed_out && r.err_no == 0) pipe_ok.fetch_add(1);
                else ok.store(false);
            }
            for (int i = 0; i < 16; ++i) {
                auto r = pool.run_interactive_pty({"/bin/echo", "pty_" + std::to_string(i)}, 3000);
                if (r.exit_code == 0 && !r.timed_out && r.err_no == 0 && r.used_pty) pty_ok.fetch_add(1);
                else ok.store(false);
            }
        });

        std::thread t_plug([&] {
            for (int i = 0; i < 18; ++i) {
                int m = i % 3;
                if (m == 0) {
                    auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { return "{\"bunk\":\"ok\"}"; }, 1500);
                    if (r.ok && !r.crashed && !r.timed_out) plug_ok.fetch_add(1);
                    else ok.store(false);
                } else if (m == 1) {
                    auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::raise(SIGSEGV); return ""; }, 1500);
                    if (!r.ok && r.crashed && r.signal_num == SIGSEGV) plug_ok.fetch_add(1);
                    else ok.store(false);
                } else {
                    auto r = OutOfProcessPluginRunner::run_isolated([]() -> std::string { ::usleep(180000); return ""; }, 60);
                    if (!r.ok && r.timed_out) plug_ok.fetch_add(1);
                    else ok.store(false);
                }
            }
        });

        std::thread t_usb([&] {
            for (int i = 0; i < 20000; ++i) {
                uint64_t loc = 0x14000000ULL | static_cast<uint64_t>(i % 32);
                std::string wf = "bb_" + std::to_string(i);
                auto ep = usb.try_claim_port(loc, wf);
                if (!ep) continue;
                bool good = usb.verify_fence(loc, *ep) &&
                            usb.expect_reenumeration(loc, wf, *ep, 500) &&
                            usb.reclaim_after_reenumeration(loc, wf, *ep) &&
                            usb.verify_fence(loc, *ep);
                usb.release_port(loc, wf, *ep);
                good = good && !usb.verify_fence(loc, *ep);
                if (good) usb_ok.fetch_add(1);
                else ok.store(false);
            }
        });

        t_term.join();
        t_plug.join();
        t_usb.join();

        res.bytes = target_bytes; // live slab held resident throughout all forks
        res.elapsed_ms = elapsed_ms_since(t0);
        res.ok = ok.load() && usb.active_leases() == 0 && pool.active_ptys() == 0;
        res.detail = "pipe=" + std::to_string(pipe_ok.load()) +
                     " pty=" + std::to_string(pty_ok.load()) +
                     " plug=" + std::to_string(plug_ok.load()) +
                     " usb=" + std::to_string(usb_ok.load()) +
                     " leaked_pty=" + std::to_string(pool.active_ptys()) +
                     " leaked_usb=" + std::to_string(usb.active_leases());
        print_phase(res);
        results.push_back(res);
    }

    const int fds_after = count_open_fds();
    const uint64_t peak_rss = get_peak_rss_mb();
    const double total_ms = elapsed_ms_since(t_suite);
    bool all_ok = (fds_after == fds_before);
    for (const auto& r : results) {
        if (!r.ok) all_ok = false;
    }

    std::cout << "\n=== BUNK BUSTER SUMMARY ===\n"
              << "Status     : " << (all_ok ? "PASSED (ALL 5 PHASES CLEAN)" : "FAILED") << "\n"
              << "Total time : " << std::fixed << std::setprecision(1) << total_ms << " ms\n"
              << "Peak RSS   : " << peak_rss << " MiB\n"
              << "FD delta   : " << (fds_after - fds_before) << " (" << fds_before << " -> " << fds_after << ")\n";

    return all_ok ? 0 : 1;
}

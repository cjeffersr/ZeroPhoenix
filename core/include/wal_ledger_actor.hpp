#pragma once
// Pass 2 Fix (Bounded Backpressure Hardened): Single-Writer SQLite3 WAL Ledger Actor
// - Single writer thread batching up to 256 inserts per BEGIN IMMEDIATE / COMMIT.
// - Bounded queue depth (kMaxQueueDepth = 8192) with producer backpressure so writer storms cannot OOM.
// - Spills blobs > 64 KB to content-addressed files on disk; handles ENOSPC/EROFS cleanly.

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sqlite3.h>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace zpx::hardening {

struct LedgerWriteOp {
    std::string run_id;
    std::string tool_name;
    int exit_code{0};
    std::string payload;
};

class WalLedgerActor {
public:
    static constexpr std::size_t kBatchSize = 256;
    static constexpr std::size_t kMaxQueueDepth = 8192;
    static constexpr std::size_t kCheckpointEveryWrites = 500;
    static constexpr std::size_t kInlineBlobLimitBytes = 64 * 1024;

    WalLedgerActor(std::filesystem::path db_path, std::filesystem::path blob_dir)
        : db_path_(std::move(db_path)), blob_dir_(std::move(blob_dir)) {
        std::error_code ec;
        if (!db_path_.parent_path().empty()) {
            std::filesystem::create_directories(db_path_.parent_path(), ec);
        }
        std::filesystem::create_directories(blob_dir_, ec);
        for (const auto& entry : std::filesystem::directory_iterator(blob_dir_, ec)) {
            if (ec) break;
            std::error_code fec;
            if (entry.is_regular_file(fec) && entry.path().extension() == ".tmp") {
                std::filesystem::remove(entry.path(), fec);
            }
        }
        int rc = ::sqlite3_open_v2(
            db_path_.c_str(), &db_,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
        if (rc != SQLITE_OK) {
            open_ok_ = false;
            return;
        }
        ::sqlite3_busy_timeout(db_, 5000);
        exec_sql("PRAGMA journal_mode=WAL;");
        exec_sql("PRAGMA synchronous=NORMAL;");
        exec_sql("PRAGMA wal_autocheckpoint=0;");
        exec_sql(
            "CREATE TABLE IF NOT EXISTS run_ledger ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  run_id TEXT NOT NULL,"
            "  tool_name TEXT NOT NULL,"
            "  exit_code INTEGER NOT NULL,"
            "  payload TEXT NOT NULL,"
            "  blob_ref TEXT NOT NULL DEFAULT ''"
            ");");
        open_ok_ = true;
        worker_ = std::thread([this] { writer_loop(); });
    }

    ~WalLedgerActor() { shutdown(); }

    WalLedgerActor(const WalLedgerActor&) = delete;
    WalLedgerActor& operator=(const WalLedgerActor&) = delete;

    bool is_open() const noexcept { return open_ok_; }

    // Blocks producer when queue hits kMaxQueueDepth (bounded memory backpressure).
    void enqueue(LedgerWriteOp op) {
        {
            std::unique_lock lock(mu_);
            space_cv_.wait(lock, [this] { return stopping_ || queue_.size() < kMaxQueueDepth; });
            if (stopping_) return;
            queue_.push_back(std::move(op));
            if (queue_.size() > peak_queue_depth_) peak_queue_depth_ = queue_.size();
        }
        cv_.notify_one();
    }

    void flush() {
        std::unique_lock lock(mu_);
        flushed_cv_.wait(lock, [this] { return queue_.empty() && !writing_batch_; });
    }

    void shutdown() {
        {
            std::lock_guard lock(mu_);
            if (stopping_) return;
            stopping_ = true;
        }
        cv_.notify_all();
        space_cv_.notify_all();
        if (worker_.joinable()) worker_.join();
        if (db_) {
            ::sqlite3_wal_checkpoint_v2(db_, nullptr, SQLITE_CHECKPOINT_TRUNCATE, nullptr, nullptr);
            ::sqlite3_close(db_);
            db_ = nullptr;
        }
    }

    std::uint64_t writes_committed() const noexcept { return writes_committed_.load(std::memory_order_relaxed); }
    std::uint64_t busy_errors() const noexcept { return busy_errors_.load(std::memory_order_relaxed); }
    std::uint64_t io_errors() const noexcept { return io_errors_.load(std::memory_order_relaxed); }
    std::uint64_t blobs_spilled() const noexcept { return blobs_spilled_.load(std::memory_order_relaxed); }
    std::uint64_t checkpoints_run() const noexcept { return checkpoints_run_.load(std::memory_order_relaxed); }
    std::size_t peak_queue_depth() const {
        std::lock_guard lock(mu_);
        return peak_queue_depth_;
    }

private:
    std::filesystem::path db_path_;
    std::filesystem::path blob_dir_;
    sqlite3* db_{nullptr};
    bool open_ok_{false};

    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable space_cv_;
    std::condition_variable flushed_cv_;
    std::deque<LedgerWriteOp> queue_;
    std::size_t peak_queue_depth_{0};
    bool stopping_{false};
    bool writing_batch_{false};
    std::thread worker_;

    std::atomic<std::uint64_t> writes_committed_{0};
    std::atomic<std::uint64_t> busy_errors_{0};
    std::atomic<std::uint64_t> io_errors_{0};
    std::atomic<std::uint64_t> blobs_spilled_{0};
    std::atomic<std::uint64_t> checkpoints_run_{0};

    static std::string fnv1a_hex(const std::string& data) {
        std::uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : data) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        std::ostringstream oss;
        oss << std::hex << std::setw(16) << std::setfill('0') << h;
        return oss.str();
    }

    int exec_sql(const char* sql) {
        char* err = nullptr;
        int rc = ::sqlite3_exec(db_, sql, nullptr, nullptr, &err);
        if (err) ::sqlite3_free(err);
        if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
            busy_errors_.fetch_add(1, std::memory_order_relaxed);
        } else if (rc == SQLITE_FULL || rc == SQLITE_IOERR || rc == SQLITE_READONLY) {
            io_errors_.fetch_add(1, std::memory_order_relaxed);
        }
        return rc;
    }

    void writer_loop() {
        sqlite3_stmt* stmt = nullptr;
        const char* insert_sql =
            "INSERT INTO run_ledger (run_id, tool_name, exit_code, payload, blob_ref) VALUES (?1, ?2, ?3, ?4, ?5);";
        if (::sqlite3_prepare_v2(db_, insert_sql, -1, &stmt, nullptr) != SQLITE_OK) {
            return;
        }

        std::uint64_t since_checkpoint = 0;
        std::vector<LedgerWriteOp> batch;
        batch.reserve(kBatchSize);

        for (;;) {
            batch.clear();
            {
                std::unique_lock lock(mu_);
                cv_.wait(lock, [this] { return stopping_ || !queue_.empty(); });
                if (stopping_ && queue_.empty()) break;
                writing_batch_ = true;
                while (!queue_.empty() && batch.size() < kBatchSize) {
                    batch.push_back(std::move(queue_.front()));
                    queue_.pop_front();
                }
            }
            space_cv_.notify_all();

            if (exec_sql("BEGIN IMMEDIATE;") == SQLITE_OK) {
                for (const auto& op : batch) {
                    std::string inline_payload = op.payload;
                    std::string blob_ref;
                    if (op.payload.size() > kInlineBlobLimitBytes) {
                        std::string hash = fnv1a_hex(op.payload);
                        auto blob_path = blob_dir_ / (hash + ".blob");
                        bool need_write = !std::filesystem::exists(blob_path);
                        if (!need_write) {
                            std::error_code szec;
                            auto existing_sz = std::filesystem::file_size(blob_path, szec);
                            if (szec || existing_sz != op.payload.size()) {
                                need_write = true; // Repair truncated/corrupt cached blob atomically
                            }
                        }
                        if (need_write) {
                            auto tmp_blob = blob_dir_ / (hash + ".blob.tmp");
                            int bfd = ::open(tmp_blob.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
                            if (bfd < 0) {
                                io_errors_.fetch_add(1, std::memory_order_relaxed);
                                continue;
                            }
                            const char* bp = op.payload.data();
                            std::size_t brem = op.payload.size();
                            bool write_ok = true;
                            while (brem > 0) {
                                ssize_t bw = ::write(bfd, bp, brem);
                                if (bw < 0) {
                                    if (errno == EINTR) continue;
                                    write_ok = false;
                                    break;
                                }
                                if (bw == 0) { write_ok = false; break; }
                                bp += bw;
                                brem -= static_cast<std::size_t>(bw);
                            }
                            if (write_ok) {
                                if (::fsync(bfd) != 0) write_ok = false;
                            }
                            ::close(bfd);
                            if (!write_ok) {
                                io_errors_.fetch_add(1, std::memory_order_relaxed);
                                std::error_code rmec;
                                std::filesystem::remove(tmp_blob, rmec);
                                continue;
                            }
                            std::error_code ren_ec;
                            std::filesystem::rename(tmp_blob, blob_path, ren_ec);
                            if (ren_ec) {
                                io_errors_.fetch_add(1, std::memory_order_relaxed);
                                std::error_code rmec;
                                std::filesystem::remove(tmp_blob, rmec);
                                continue;
                            }
                        }
                        inline_payload = op.payload.substr(0, 256) + "...[spilled:" + hash + "]";
                        blob_ref = blob_path.string();
                        blobs_spilled_.fetch_add(1, std::memory_order_relaxed);
                    }

                    ::sqlite3_reset(stmt);
                    ::sqlite3_clear_bindings(stmt);
                    ::sqlite3_bind_text(stmt, 1, op.run_id.c_str(), -1, SQLITE_TRANSIENT);
                    ::sqlite3_bind_text(stmt, 2, op.tool_name.c_str(), -1, SQLITE_TRANSIENT);
                    ::sqlite3_bind_int(stmt, 3, op.exit_code);
                    ::sqlite3_bind_text(stmt, 4, inline_payload.c_str(), -1, SQLITE_TRANSIENT);
                    ::sqlite3_bind_text(stmt, 5, blob_ref.c_str(), -1, SQLITE_TRANSIENT);

                    int rc = ::sqlite3_step(stmt);
                    if (rc == SQLITE_DONE) {
                        writes_committed_.fetch_add(1, std::memory_order_relaxed);
                        since_checkpoint++;
                    } else if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
                        busy_errors_.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        io_errors_.fetch_add(1, std::memory_order_relaxed);
                    }
                }
                exec_sql("COMMIT;");
            }

            if (since_checkpoint >= kCheckpointEveryWrites) {
                int log_frames = 0, ckpt_frames = 0;
                int rc = ::sqlite3_wal_checkpoint_v2(
                    db_, nullptr, SQLITE_CHECKPOINT_RESTART, &log_frames, &ckpt_frames);
                if (rc == SQLITE_OK) {
                    checkpoints_run_.fetch_add(1, std::memory_order_relaxed);
                    since_checkpoint = 0;
                }
            }

            {
                std::lock_guard lock(mu_);
                writing_batch_ = false;
            }
            flushed_cv_.notify_all();
        }

        ::sqlite3_finalize(stmt);
    }
};

} // namespace zpx::hardening

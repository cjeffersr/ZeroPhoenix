#include "zpx_c_api.h"

#include <sqlite3.h>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static constexpr size_t ZPX_MAX_CAPTURE_BYTES = 16ULL * 1024ULL * 1024ULL;

struct zpx_ledger {
    std::mutex mu;
    sqlite3 *db = nullptr;
};

static std::string json_escape(const char *s) {
    if (!s) return "";
    std::string out;
    for (const unsigned char *p = reinterpret_cast<const unsigned char *>(s); *p; ++p) {
        switch (*p) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (*p < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", *p);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(*p));
                }
        }
    }
    return out;
}

extern "C" {

const char *zpx_version(void) {
    return "3.0.0-core";
}

void zpx_free_string(char *ptr) {
    std::free(ptr);
}

void zpx_fnv1a64_hex(const void *data, size_t len, char out_hex[17]) {
    uint64_t h = 14695981039346656037ULL;
    const auto *bytes = static_cast<const uint8_t *>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(bytes[i]);
        h *= 1099511628211ULL;
    }
    std::snprintf(out_hex, 17, "%016llx", static_cast<unsigned long long>(h));
}

zpx_ledger_t *zpx_ledger_open(const char *db_path) {
    if (!db_path || !*db_path) return nullptr;
    auto *ledger = new zpx_ledger();
    if (sqlite3_open_v2(db_path, &ledger->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
        if (ledger->db) sqlite3_close(ledger->db);
        delete ledger;
        return nullptr;
    }
    sqlite3_busy_timeout(ledger->db, 5000);
    const char *init_sql =
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "CREATE TABLE IF NOT EXISTS runs ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts_ms INTEGER NOT NULL,"
        "  plane TEXT NOT NULL,"
        "  action_id TEXT NOT NULL,"
        "  target_id TEXT NOT NULL,"
        "  command TEXT NOT NULL,"
        "  exit_code INTEGER NOT NULL,"
        "  duration_ms INTEGER NOT NULL,"
        "  output_hash TEXT NOT NULL,"
        "  output_preview TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_runs_plane_ts ON runs(plane, ts_ms DESC);";
    char *err = nullptr;
    if (sqlite3_exec(ledger->db, init_sql, nullptr, nullptr, &err) != SQLITE_OK) {
        if (err) sqlite3_free(err);
        sqlite3_close(ledger->db);
        delete ledger;
        return nullptr;
    }
    return ledger;
}

void zpx_ledger_close(zpx_ledger_t *ledger) {
    if (!ledger) return;
    if (ledger->db) sqlite3_close(ledger->db);
    delete ledger;
}

int zpx_ledger_record(
    zpx_ledger_t *ledger,
    const char *plane,
    const char *action_id,
    const char *target_id,
    const char *command,
    int exit_code,
    int64_t duration_ms,
    const char *output_hash,
    const char *output_preview
) {
    if (!ledger || !ledger->db) return -1;
    std::lock_guard<std::mutex> lock(ledger->mu);
    const char *sql =
        "INSERT INTO runs (ts_ms, plane, action_id, target_id, command, exit_code, duration_ms, output_hash, output_preview) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(ledger->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return -2;

    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();

    sqlite3_bind_int64(stmt, 1, static_cast<sqlite3_int64>(now_ms));
    sqlite3_bind_text(stmt, 2, plane ? plane : "unknown", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, action_id ? action_id : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, target_id ? target_id : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, command ? command : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 6, exit_code);
    sqlite3_bind_int64(stmt, 7, static_cast<sqlite3_int64>(duration_ms));
    sqlite3_bind_text(stmt, 8, output_hash ? output_hash : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 9, output_preview ? output_preview : "", -1, SQLITE_TRANSIENT);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -3;
}

int64_t zpx_ledger_count(zpx_ledger_t *ledger, const char *plane_filter) {
    if (!ledger || !ledger->db) return -1;
    std::lock_guard<std::mutex> lock(ledger->mu);
    const bool has_filter = (plane_filter && *plane_filter);
    const char *sql = has_filter
        ? "SELECT COUNT(*) FROM runs WHERE plane = ?;"
        : "SELECT COUNT(*) FROM runs;";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(ledger->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return -2;
    if (has_filter) sqlite3_bind_text(stmt, 1, plane_filter, -1, SQLITE_TRANSIENT);
    int64_t count = -3;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int64(stmt, 0);
    }
    sqlite3_finalize(stmt);
    return count;
}

char *zpx_ledger_recent_json(zpx_ledger_t *ledger, const char *plane_filter, int limit) {
    if (!ledger || !ledger->db) return nullptr;
    std::lock_guard<std::mutex> lock(ledger->mu);
    if (limit <= 0) limit = 25;
    if (limit > 1000) limit = 1000;
    const bool has_filter = (plane_filter && *plane_filter);
    const char *sql = has_filter
        ? "SELECT id, ts_ms, plane, action_id, target_id, exit_code, duration_ms, output_hash, output_preview "
          "FROM runs WHERE plane = ? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, ts_ms, plane, action_id, target_id, exit_code, duration_ms, output_hash, output_preview "
          "FROM runs ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt *stmt = nullptr;
    if (sqlite3_prepare_v2(ledger->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return nullptr;
    if (has_filter) {
        sqlite3_bind_text(stmt, 1, plane_filter, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, limit);
    } else {
        sqlite3_bind_int(stmt, 1, limit);
    }

    std::ostringstream oss;
    oss << "[";
    bool first = true;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        if (!first) oss << ",";
        first = false;
        oss << "{"
            << "\"id\":" << sqlite3_column_int64(stmt, 0) << ","
            << "\"ts_ms\":" << sqlite3_column_int64(stmt, 1) << ","
            << "\"plane\":\"" << json_escape(reinterpret_cast<const char *>(sqlite3_column_text(stmt, 2))) << "\","
            << "\"action_id\":\"" << json_escape(reinterpret_cast<const char *>(sqlite3_column_text(stmt, 3))) << "\","
            << "\"target_id\":\"" << json_escape(reinterpret_cast<const char *>(sqlite3_column_text(stmt, 4))) << "\","
            << "\"exit_code\":" << sqlite3_column_int(stmt, 5) << ","
            << "\"duration_ms\":" << sqlite3_column_int64(stmt, 6) << ","
            << "\"output_hash\":\"" << json_escape(reinterpret_cast<const char *>(sqlite3_column_text(stmt, 7))) << "\","
            << "\"output_preview\":\"" << json_escape(reinterpret_cast<const char *>(sqlite3_column_text(stmt, 8))) << "\""
            << "}";
    }
    oss << "]";
    sqlite3_finalize(stmt);

    std::string str = oss.str();
    char *buf = static_cast<char *>(std::malloc(str.size() + 1));
    if (!buf) return nullptr;
    std::memcpy(buf, str.c_str(), str.size() + 1);
    return buf;
}

int zpx_exec_capture(const char *shell_cmd, int timeout_ms, zpx_exec_result_t *out) {
    if (!shell_cmd || !out) return -1;
    std::memset(out, 0, sizeof(*out));
    if (timeout_ms <= 0) timeout_ms = 15000;

    int pipefd[2];
    if (pipe(pipefd) != 0) return -2;
    fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

    const auto t0 = std::chrono::steady_clock::now();
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -3;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        setpgid(0, 0);
        execl("/bin/bash", "bash", "-c", shell_cmd, static_cast<char *>(nullptr));
        _exit(127);
    }

    close(pipefd[1]);
    fcntl(pipefd[0], F_SETFL, O_NONBLOCK);

    std::string acc;
    char chunk[4096];
    bool done = false;
    while (!done) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        int remaining = timeout_ms - static_cast<int>(elapsed);
        if (remaining <= 0) {
            out->timed_out = 1;
            kill(-pid, SIGKILL);
            break;
        }
        struct pollfd pfd { pipefd[0], POLLIN | POLLHUP, 0 };
        int pr = poll(&pfd, 1, remaining > 100 ? 100 : remaining);
        if (pr > 0) {
            ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
            if (n > 0) {
                if (acc.size() < ZPX_MAX_CAPTURE_BYTES) {
                    size_t take = std::min(static_cast<size_t>(n), ZPX_MAX_CAPTURE_BYTES - acc.size());
                    acc.append(chunk, take);
                }
            } else if (n == 0) {
                done = true;
            }
        }
        int status = 0;
        if (waitpid(pid, &status, WNOHANG) == pid) {
            for (;;) {
                ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
                if (n > 0) {
                    if (acc.size() < ZPX_MAX_CAPTURE_BYTES) {
                        size_t take = std::min(static_cast<size_t>(n), ZPX_MAX_CAPTURE_BYTES - acc.size());
                        acc.append(chunk, take);
                    }
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
            out->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            done = true;
        }
    }
    close(pipefd[0]);
    if (out->timed_out) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        out->exit_code = 124;
    }
    out->duration_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    out->output_len = acc.size();
    out->output = static_cast<char *>(std::malloc(acc.size() + 1));
    if (out->output) {
        std::memcpy(out->output, acc.c_str(), acc.size() + 1);
    }
    return 0;
}

void zpx_exec_result_free(zpx_exec_result_t *res) {
    if (!res) return;
    std::free(res->output);
    res->output = nullptr;
    res->output_len = 0;
}

} /* extern "C" */

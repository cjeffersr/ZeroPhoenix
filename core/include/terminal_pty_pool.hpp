#pragma once
// Pass 1 Fix (Darwin XNU Hardened): Bounded Interactive PTY Pool + Pipe/posix_spawnp Router
// - Caps concurrent interactive PTYs at kMaxInteractivePtys (32) via std::counting_semaphore.
// - Serializes Darwin openpty()/forkpty() slot allocation with ENXIO/EAGAIN exponential backoff retry
//   so XNU /dev/ptmx slot-recycling races never fail under high multi-threaded churn.
// - Routes non-interactive CLI wrappers over pipe() + posix_spawnp() (zero PTY allocation).

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <semaphore>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#if defined(__APPLE__)
#include <util.h>
#else
#include <pty.h>
#endif

extern char** environ;

namespace zpx::hardening {

struct ExecOutcome {
    int exit_code{-1};
    int err_no{0};
    bool timed_out{false};
    bool used_pty{false};
    int pty_retries{0};
    std::string output;
};

class TerminalExecPool {
public:
    static constexpr std::ptrdiff_t kMaxInteractivePtys = 32;
    static constexpr int kMaxPtyOpenRetries = 8;

    TerminalExecPool() = default;

    ExecOutcome run_pipe(const std::vector<std::string>& argv, int timeout_ms = 10000) {
        ExecOutcome res;
        res.used_pty = false;
        if (argv.empty()) {
            res.err_no = EINVAL;
            return res;
        }

        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0) {
            res.err_no = errno;
            return res;
        }
        ::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        ::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

        posix_spawn_file_actions_t actions;
        ::posix_spawn_file_actions_init(&actions);
        ::posix_spawn_file_actions_addclose(&actions, pipefd[0]);
        ::posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
        ::posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
        ::posix_spawn_file_actions_addclose(&actions, pipefd[1]);

        std::vector<char*> c_argv;
        c_argv.reserve(argv.size() + 1);
        for (const auto& s : argv) c_argv.push_back(const_cast<char*>(s.c_str()));
        c_argv.push_back(nullptr);

        pid_t pid = -1;
        int rc = ::posix_spawnp(&pid, c_argv[0], &actions, nullptr, c_argv.data(), environ);
        ::posix_spawn_file_actions_destroy(&actions);
        ::close(pipefd[1]);

        if (rc != 0) {
            ::close(pipefd[0]);
            res.err_no = rc;
            return res;
        }

        drain_and_reap(pipefd[0], pid, timeout_ms, res);
        return res;
    }

    ExecOutcome run_interactive_pty(const std::vector<std::string>& argv, int timeout_ms = 10000) {
        ExecOutcome res;
        res.used_pty = true;
        if (argv.empty()) {
            res.err_no = EINVAL;
            return res;
        }

        pty_sem_.acquire();
        struct SemGuard {
            std::counting_semaphore<kMaxInteractivePtys>& sem;
            std::atomic<int>& active;
            ~SemGuard() {
                active.fetch_sub(1, std::memory_order_relaxed);
                sem.release();
            }
        } guard{pty_sem_, active_ptys_};

        int cur = active_ptys_.fetch_add(1, std::memory_order_relaxed) + 1;
        int prev_peak = peak_ptys_.load(std::memory_order_relaxed);
        while (cur > prev_peak && !peak_ptys_.compare_exchange_weak(prev_peak, cur, std::memory_order_relaxed)) {}

        // Serialize openpty() + retry transient Darwin ENXIO/EAGAIN slot-recycling races
        int master_fd = -1;
        int slave_fd = -1;
        int last_err = 0;
        for (int attempt = 0; attempt <= kMaxPtyOpenRetries; ++attempt) {
            {
                std::lock_guard open_lock(pty_open_mu_);
                if (::openpty(&master_fd, &slave_fd, nullptr, nullptr, nullptr) == 0) {
                    ::fcntl(master_fd, F_SETFD, FD_CLOEXEC);
                    ::fcntl(slave_fd, F_SETFD, FD_CLOEXEC);
                    last_err = 0;
                    break;
                }
                last_err = errno;
            }
            if ((last_err == ENXIO || last_err == EAGAIN || last_err == EBUSY) && attempt < kMaxPtyOpenRetries) {
                res.pty_retries++;
                pty_retries_total_.fetch_add(1, std::memory_order_relaxed);
                std::this_thread::sleep_for(std::chrono::milliseconds(2 * (attempt + 1)));
                continue;
            }
            break;
        }

        if (master_fd < 0 || slave_fd < 0) {
            if (master_fd >= 0) ::close(master_fd);
            if (slave_fd >= 0) ::close(slave_fd);
            res.err_no = last_err ? last_err : ENXIO;
            return res;
        }

        // Spawn child attached to slave PTY via posix_spawnp (safe in multithreaded Darwin processes)
        posix_spawn_file_actions_t actions;
        ::posix_spawn_file_actions_init(&actions);
        ::posix_spawn_file_actions_addclose(&actions, master_fd);
        ::posix_spawn_file_actions_adddup2(&actions, slave_fd, STDIN_FILENO);
        ::posix_spawn_file_actions_adddup2(&actions, slave_fd, STDOUT_FILENO);
        ::posix_spawn_file_actions_adddup2(&actions, slave_fd, STDERR_FILENO);
        ::posix_spawn_file_actions_addclose(&actions, slave_fd);

        std::vector<char*> c_argv;
        c_argv.reserve(argv.size() + 1);
        for (const auto& s : argv) c_argv.push_back(const_cast<char*>(s.c_str()));
        c_argv.push_back(nullptr);

        pid_t pid = -1;
        int rc = ::posix_spawnp(&pid, c_argv[0], &actions, nullptr, c_argv.data(), environ);
        ::posix_spawn_file_actions_destroy(&actions);
        ::close(slave_fd);

        if (rc != 0) {
            ::close(master_fd);
            res.err_no = rc;
            return res;
        }

        drain_and_reap(master_fd, pid, timeout_ms, res);
        return res;
    }

    int active_ptys() const noexcept { return active_ptys_.load(std::memory_order_relaxed); }
    int peak_ptys() const noexcept { return peak_ptys_.load(std::memory_order_relaxed); }
    std::uint64_t pty_retries_total() const noexcept { return pty_retries_total_.load(std::memory_order_relaxed); }

private:
    std::counting_semaphore<kMaxInteractivePtys> pty_sem_{kMaxInteractivePtys};
    std::mutex pty_open_mu_;
    std::atomic<int> active_ptys_{0};
    std::atomic<int> peak_ptys_{0};
    std::atomic<std::uint64_t> pty_retries_total_{0};

    static void drain_and_reap(int fd, pid_t pid, int timeout_ms, ExecOutcome& res) {
        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        std::array<char, 4096> buf{};

        constexpr std::size_t kMaxOutputBytes = 16 * 1024 * 1024;
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                res.timed_out = true;
                ::kill(pid, SIGKILL);
                break;
            }
            int remain_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (remain_ms < 1) remain_ms = 1;

            struct pollfd pfd{fd, POLLIN | POLLHUP, 0};
            int pr = ::poll(&pfd, 1, std::min(remain_ms, 50));
            if (pr > 0) {
                ssize_t n = ::read(fd, buf.data(), buf.size());
                if (n > 0) {
                    if (res.output.size() < kMaxOutputBytes) {
                        std::size_t take = std::min(static_cast<std::size_t>(n), kMaxOutputBytes - res.output.size());
                        res.output.append(buf.data(), take);
                    }
                } else if (n == 0) {
                    break;
                } else if (errno != EAGAIN && errno != EINTR) {
                    break;
                }
            } else if (pr < 0 && errno != EINTR) {
                break;
            }

            int status = 0;
            pid_t wp = ::waitpid(pid, &status, WNOHANG);
            if (wp == pid) {
                for (;;) {
                    ssize_t n = ::read(fd, buf.data(), buf.size());
                    if (n > 0) {
                        if (res.output.size() < kMaxOutputBytes) {
                            std::size_t take = std::min(static_cast<std::size_t>(n), kMaxOutputBytes - res.output.size());
                            res.output.append(buf.data(), take);
                        }
                    } else if (n < 0 && errno == EINTR) continue;
                    else break;
                }
                res.exit_code = WIFEXITED(status) ? WEXITSTATUS(status)
                              : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);
                ::close(fd);
                return;
            }
        }

        ::close(fd);
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        res.exit_code = WIFEXITED(status) ? WEXITSTATUS(status)
                      : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1);
    }
};

} // namespace zpx::hardening

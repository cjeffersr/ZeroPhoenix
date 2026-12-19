#pragma once
// Pass 1 Fix: Out-of-Process Plugin Sandbox IPC (Hardened for Multi-Threaded Hosts)
// Isolates untrusted/faulting C ABI plugins in a short-lived worker process so SIGSEGV/SIGABRT/timeouts
// never crash the ZeroPhoenix host daemon. Closes all inherited FDs > 2 in child so concurrent forks
// never pin sibling pipe write ends.

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <functional>
#include <poll.h>
#include <semaphore>
#include <signal.h>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

namespace zpx::hardening {

struct PluginExecResult {
    bool ok{false};
    bool crashed{false};
    bool timed_out{false};
    int signal_num{0};
    int exit_code{-1};
    int err_no{0};
    std::string payload;
};

class OutOfProcessPluginRunner {
public:
    static constexpr std::ptrdiff_t kMaxConcurrentWorkers = 16;

    static PluginExecResult run_isolated(
        const std::function<std::string()>& plugin_fn,
        int timeout_ms = 2000) {
        static std::counting_semaphore<kMaxConcurrentWorkers> worker_sem(kMaxConcurrentWorkers);
        struct PermitGuard {
            std::counting_semaphore<kMaxConcurrentWorkers>& sem;
            explicit PermitGuard(std::counting_semaphore<kMaxConcurrentWorkers>& s) : sem(s) { sem.acquire(); }
            ~PermitGuard() { sem.release(); }
            PermitGuard(const PermitGuard&) = delete;
            PermitGuard& operator=(const PermitGuard&) = delete;
        } permit(worker_sem);

        PluginExecResult res;

        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0) {
            res.err_no = errno;
            return res;
        }
        ::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        ::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

        constexpr std::size_t kMaxPluginPayloadBytes = 16 * 1024 * 1024;
        pid_t pid = -1;
        for (int attempt = 0; attempt < 5; ++attempt) {
            pid = ::fork();
            if (pid >= 0) break;
            if (errno != EAGAIN || attempt == 4) {
                res.err_no = errno;
                ::close(pipefd[0]);
                ::close(pipefd[1]);
                return res;
            }
            ::usleep(static_cast<useconds_t>(2000 * (attempt + 1)));
        }

        if (pid == 0) {
            int out_fd = pipefd[1];
            if (out_fd != 3) {
                if (::dup2(out_fd, 3) >= 0) {
                    out_fd = 3;
                }
            }
            long max_fd = ::sysconf(_SC_OPEN_MAX);
            if (max_fd < 0 || max_fd > 4096) max_fd = 4096;
            for (int fd = 3; fd < static_cast<int>(max_fd); ++fd) {
                if (fd != out_fd) ::close(fd);
            }

            ::signal(SIGSEGV, SIG_DFL);
            ::signal(SIGABRT, SIG_DFL);
            ::signal(SIGBUS, SIG_DFL);
            ::signal(SIGFPE, SIG_DFL);
            ::signal(SIGILL, SIG_DFL);

            auto write_all = [out_fd](const void* data, std::size_t n) -> bool {
                const char* p = static_cast<const char*>(data);
                std::size_t rem = n;
                while (rem > 0) {
                    ssize_t w = ::write(out_fd, p, rem);
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        return false;
                    }
                    if (w == 0) return false;
                    p += w;
                    rem -= static_cast<std::size_t>(w);
                }
                return true;
            };

            std::string out = plugin_fn();
            if (out.size() > kMaxPluginPayloadBytes) out.resize(kMaxPluginPayloadBytes);
            uint32_t len = static_cast<uint32_t>(out.size());
            if (write_all(&len, sizeof(len))) {
                (void)write_all(out.data(), out.size());
            }
            ::close(out_fd);
            ::_exit(0);
        }

        ::close(pipefd[1]);
        int flags = ::fcntl(pipefd[0], F_GETFL, 0);
        if (flags >= 0) ::fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        std::string raw;
        std::array<char, 4096> buf{};

        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                res.timed_out = true;
                ::kill(pid, SIGKILL);
                break;
            }
            int remain = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            struct pollfd pfd{pipefd[0], POLLIN | POLLHUP, 0};
            int pr = ::poll(&pfd, 1, std::min(std::max(remain, 1), 25));
            if (pr > 0) {
                ssize_t n = ::read(pipefd[0], buf.data(), buf.size());
                if (n > 0) {
                    std::size_t max_raw = kMaxPluginPayloadBytes + sizeof(uint32_t);
                    if (raw.size() < max_raw) {
                        std::size_t take = std::min(static_cast<std::size_t>(n), max_raw - raw.size());
                        raw.append(buf.data(), take);
                    }
                } else if (n == 0) break;
                else if (errno != EAGAIN && errno != EINTR) break;
            }

            int status = 0;
            if (::waitpid(pid, &status, WNOHANG) == pid) {
                for (;;) {
                    ssize_t n = ::read(pipefd[0], buf.data(), buf.size());
                    if (n > 0) {
                        std::size_t max_raw = kMaxPluginPayloadBytes + sizeof(uint32_t);
                        if (raw.size() < max_raw) {
                            std::size_t take = std::min(static_cast<std::size_t>(n), max_raw - raw.size());
                            raw.append(buf.data(), take);
                        }
                    } else if (n < 0 && errno == EINTR) continue;
                    else break;
                }
                ::close(pipefd[0]);
                return finalize(status, raw, false);
            }
        }

        ::close(pipefd[0]);
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return finalize(status, raw, res.timed_out);
    }

private:
    static PluginExecResult finalize(int status, const std::string& raw, bool timed_out) {
        PluginExecResult res;
        res.timed_out = timed_out;
        if (WIFSIGNALED(status)) {
            res.crashed = !timed_out;
            res.signal_num = WTERMSIG(status);
            res.exit_code = 128 + res.signal_num;
            return res;
        }
        if (WIFEXITED(status)) {
            res.exit_code = WEXITSTATUS(status);
            if (res.exit_code == 0 && raw.size() >= sizeof(uint32_t)) {
                uint32_t len = 0;
                std::memcpy(&len, raw.data(), sizeof(len));
                if (raw.size() >= sizeof(uint32_t) + len) {
                    res.payload = raw.substr(sizeof(uint32_t), len);
                    res.ok = true;
                }
            }
        }
        return res;
    }
};

} // namespace zpx::hardening

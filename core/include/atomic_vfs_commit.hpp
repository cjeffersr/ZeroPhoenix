#pragma once
// Pass 2 Fix: Atomic VirtualRootFS Host Commit with Precondition Check + xattr/Permission Preservation

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

namespace zpx::hardening {

struct VfsCommitResult {
    bool ok{false};
    bool precondition_failed{false};
    int err_no{0};
};

class AtomicVfsCommitter {
public:
    struct FileSnapshot {
        bool existed{false};
        ino_t inode{0};
        std::uint64_t size{0};
        std::uint64_t fnv1a{0};
        mode_t mode{0644};
        std::vector<std::pair<std::string, std::string>> xattrs;
    };

    static std::uint64_t hash_bytes(const std::string& data) {
        std::uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : data) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        return h;
    }

    static FileSnapshot capture_snapshot(const std::filesystem::path& path) {
        FileSnapshot snap;
        struct stat st{};
        if (::lstat(path.c_str(), &st) != 0) return snap;
        snap.existed = true;
        snap.inode = st.st_ino;
        snap.size = static_cast<std::uint64_t>(st.st_size);
        snap.mode = st.st_mode & 07777;

        // Refuse to follow symlinks (prevents symlink-swap TOCTOU hashing target bytes)
        if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
            snap.xattrs = read_xattrs(path);
            return snap;
        }
        int rfd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (rfd >= 0) {
            std::uint64_t h = 14695981039346656037ULL;
            char rbuf[16384];
            for (;;) {
                ssize_t rn = ::read(rfd, rbuf, sizeof(rbuf));
                if (rn > 0) {
                    for (ssize_t i = 0; i < rn; ++i) {
                        h ^= static_cast<unsigned char>(rbuf[i]);
                        h *= 1099511628211ULL;
                    }
                } else if (rn == 0) break;
                else if (errno != EINTR) break;
            }
            ::close(rfd);
            snap.fnv1a = h;
        }
        snap.xattrs = read_xattrs(path);
        return snap;
    }

    VfsCommitResult commit_atomic(
        const std::filesystem::path& host_path,
        const FileSnapshot& expected,
        const std::string& new_bytes) {
        std::lock_guard lock(commit_mu_);
        VfsCommitResult res;

        FileSnapshot live = capture_snapshot(host_path);
        if (live.existed != expected.existed ||
            (expected.existed && (live.inode != expected.inode || live.fnv1a != expected.fnv1a))) {
            res.precondition_failed = true;
            return res;
        }

        auto parent_dir = host_path.parent_path();
        if (parent_dir.empty()) parent_dir = ".";
        std::error_code dir_ec;
        std::filesystem::create_directories(parent_dir, dir_ec);
        std::uint64_t seq = temp_seq_.fetch_add(1, std::memory_order_relaxed);
        auto tmp_path = parent_dir /
            ("." + host_path.filename().string() + ".zpxtmp." + std::to_string(::getpid()) + "." + std::to_string(seq));

        int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, expected.existed ? expected.mode : 0644);
        if (fd < 0) {
            res.err_no = errno;
            return res;
        }

        const char* p = new_bytes.data();
        size_t rem = new_bytes.size();
        while (rem > 0) {
            ssize_t w = ::write(fd, p, rem);
            if (w < 0) {
                if (errno == EINTR) continue;
                res.err_no = errno;
                ::close(fd);
                ::unlink(tmp_path.c_str());
                return res;
            }
            p += w;
            rem -= static_cast<size_t>(w);
        }

#if defined(__APPLE__) && defined(F_FULLFSYNC)
        if (::fcntl(fd, F_FULLFSYNC) != 0 && ::fsync(fd) != 0) {
#else
        if (::fsync(fd) != 0) {
#endif
            res.err_no = errno;
            ::close(fd);
            ::unlink(tmp_path.c_str());
            return res;
        }
        ::close(fd);

        for (const auto& [k, v] : expected.xattrs) {
            write_xattr(tmp_path, k, v);
        }

        if (::rename(tmp_path.c_str(), host_path.c_str()) != 0) {
            res.err_no = errno;
            ::unlink(tmp_path.c_str());
            return res;
        }

        int dir_fd = ::open(parent_dir.c_str(), O_RDONLY | O_CLOEXEC);
        if (dir_fd >= 0) {
            (void)::fsync(dir_fd);
            ::close(dir_fd);
        }

        res.ok = true;
        return res;
    }

    // Removes stale .zpxtmp.<pid>.<seq> files left behind by mid-write SIGKILL/power-loss crashes.
    static std::size_t cleanup_orphan_tmps(const std::filesystem::path& dir) {
        std::size_t removed = 0;
        std::error_code ec;
        if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) {
            return 0;
        }
        for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
            if (ec) break;
            if (!entry.is_regular_file(ec)) continue;
            const std::string name = entry.path().filename().string();
            if (name.starts_with('.') && name.find(".zpxtmp.") != std::string::npos) {
                std::error_code rec;
                if (std::filesystem::remove(entry.path(), rec) && !rec) {
                    ++removed;
                }
            }
        }
        return removed;
    }

    static bool write_xattr(const std::filesystem::path& path, const std::string& name, const std::string& value) {
#if defined(__APPLE__)
        return ::setxattr(path.c_str(), name.c_str(), value.data(), value.size(), 0, 0) == 0;
#else
        return ::setxattr(path.c_str(), name.c_str(), value.data(), value.size(), 0) == 0;
#endif
    }

    static std::vector<std::pair<std::string, std::string>> read_xattrs(const std::filesystem::path& path) {
        std::vector<std::pair<std::string, std::string>> out;
#if defined(__APPLE__)
        ssize_t list_sz = ::listxattr(path.c_str(), nullptr, 0, 0);
#else
        ssize_t list_sz = ::listxattr(path.c_str(), nullptr, 0);
#endif
        if (list_sz <= 0) return out;
        std::string names(static_cast<size_t>(list_sz), '\0');
#if defined(__APPLE__)
        list_sz = ::listxattr(path.c_str(), names.data(), names.size(), 0);
#else
        list_sz = ::listxattr(path.c_str(), names.data(), names.size());
#endif
        if (list_sz <= 0) return out;

        size_t pos = 0;
        while (pos < static_cast<size_t>(list_sz)) {
            std::string key(names.c_str() + pos);
            pos += key.size() + 1;
            if (key.empty()) continue;
#if defined(__APPLE__)
            ssize_t vsz = ::getxattr(path.c_str(), key.c_str(), nullptr, 0, 0, 0);
#else
            ssize_t vsz = ::getxattr(path.c_str(), key.c_str(), nullptr, 0);
#endif
            if (vsz < 0) continue;
            std::string val(static_cast<size_t>(vsz), '\0');
#if defined(__APPLE__)
            if (::getxattr(path.c_str(), key.c_str(), val.data(), val.size(), 0, 0) >= 0) {
                out.emplace_back(std::move(key), std::move(val));
            }
#else
            if (::getxattr(path.c_str(), key.c_str(), val.data(), val.size()) >= 0) {
                out.emplace_back(std::move(key), std::move(val));
            }
#endif
        }
        return out;
    }

private:
    std::mutex commit_mu_;
    std::atomic<std::uint64_t> temp_seq_{1};
};

} // namespace zpx::hardening

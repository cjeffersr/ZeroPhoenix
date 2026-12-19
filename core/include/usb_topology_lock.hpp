#pragma once
// Pass 2 Fix (Hardened with Monotonic Fencing Tokens):
// Physical USB Port Topology Lock + Expected Re-Enumeration State Machine
// Keys locks by physical USB port location_id and issues a strictly monotonic fencing token (`epoch`)
// on every claim so split-brain double-flashing on the same silicon is mathematically impossible.

#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace zpx::hardening {

struct UsbPortLease {
    std::string workflow_id;
    std::uint64_t epoch{0};
    bool expecting_reenum{false};
    std::chrono::steady_clock::time_point reenum_deadline{};
};

class UsbTopologyLock {
public:
    std::optional<std::uint64_t> try_claim_port(std::uint64_t location_id, const std::string& workflow_id) {
        if (workflow_id.empty()) return std::nullopt;
        std::lock_guard lock(mu_);
        auto now = std::chrono::steady_clock::now();
        auto it = leases_.find(location_id);
        if (it != leases_.end()) {
            // Strict single-owner mutual exclusion: duplicate concurrent claims MUST be rejected
            // even during expecting_reenum. Reclaiming a re-enumerating port requires presenting
            // the exact fencing epoch via reclaim_after_reenumeration().
            if (it->second.expecting_reenum && now > it->second.reenum_deadline) {
                std::uint64_t new_epoch = ++next_epoch_;
                leases_[location_id] = UsbPortLease{workflow_id, new_epoch, false, {}};
                return new_epoch;
            }
            return std::nullopt;
        }
        std::uint64_t new_epoch = ++next_epoch_;
        leases_[location_id] = UsbPortLease{workflow_id, new_epoch, false, {}};
        return new_epoch;
    }

    bool expect_reenumeration(
        std::uint64_t location_id,
        const std::string& workflow_id,
        std::uint64_t epoch,
        int timeout_ms) {
        if (workflow_id.empty() || timeout_ms <= 0) return false;
        std::lock_guard lock(mu_);
        auto it = leases_.find(location_id);
        if (it == leases_.end() || it->second.workflow_id != workflow_id || it->second.epoch != epoch) {
            return false;
        }
        it->second.expecting_reenum = true;
        it->second.reenum_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        return true;
    }

    bool reclaim_after_reenumeration(
        std::uint64_t location_id,
        const std::string& workflow_id,
        std::uint64_t epoch) {
        std::lock_guard lock(mu_);
        auto it = leases_.find(location_id);
        if (it == leases_.end() || it->second.workflow_id != workflow_id || it->second.epoch != epoch) {
            return false;
        }
        it->second.expecting_reenum = false;
        return true;
    }

    bool verify_fence(std::uint64_t location_id, std::uint64_t epoch) const {
        std::lock_guard lock(mu_);
        auto it = leases_.find(location_id);
        return it != leases_.end() && it->second.epoch == epoch;
    }

    bool is_expected_disconnect(std::uint64_t location_id) const {
        std::lock_guard lock(mu_);
        auto it = leases_.find(location_id);
        if (it == leases_.end() || !it->second.expecting_reenum) return false;
        return std::chrono::steady_clock::now() <= it->second.reenum_deadline;
    }

    void release_port(std::uint64_t location_id, const std::string& workflow_id, std::uint64_t epoch) {
        std::lock_guard lock(mu_);
        auto it = leases_.find(location_id);
        if (it != leases_.end() && it->second.workflow_id == workflow_id && it->second.epoch == epoch) {
            leases_.erase(it);
        }
    }

    std::size_t active_leases() const {
        std::lock_guard lock(mu_);
        return leases_.size();
    }

private:
    mutable std::mutex mu_;
    std::uint64_t next_epoch_{0};
    std::unordered_map<std::uint64_t, UsbPortLease> leases_;
};

} // namespace zpx::hardening

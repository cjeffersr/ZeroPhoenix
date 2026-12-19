#pragma once
// Pass 3 Fix: CopilotBridge Context Ceiling & Host Memory-Pressure Circuit Breaker

#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>

#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <sys/sysctl.h>
#endif

namespace zpx::hardening {

struct CopilotGuardDecision {
    bool allowed{false};
    bool was_sliced{false};
    bool rejected_memory_pressure{false};
    bool rejected_oversized{false};
    std::uint64_t host_available_mb{0};
    std::string bounded_payload;
    std::string reason;
};

class CopilotBackpressureGuard {
public:
    static constexpr std::size_t kMaxPayloadBytes = 24 * 1024;
    static constexpr std::uint64_t kMinAvailableRamMb = 1024;

    static std::uint64_t query_available_ram_mb() {
#if defined(__APPLE__)
        mach_port_t host = ::mach_host_self();
        vm_size_t page_size = 0;
        ::host_page_size(host, &page_size);
        vm_statistics64_data_t vm_stat{};
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        if (::host_statistics64(host, HOST_VM_INFO64, reinterpret_cast<host_info64_t>(&vm_stat), &count) == KERN_SUCCESS) {
            std::uint64_t avail_pages =
                static_cast<std::uint64_t>(vm_stat.free_count) +
                static_cast<std::uint64_t>(vm_stat.inactive_count) +
                static_cast<std::uint64_t>(vm_stat.speculative_count);
            return (avail_pages * static_cast<std::uint64_t>(page_size)) / (1024ULL * 1024ULL);
        }
        return 0;
#else
        std::ifstream ifs("/proc/meminfo");
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.rfind("MemAvailable:", 0) == 0) {
                std::istringstream iss(line.substr(13));
                std::uint64_t kb = 0;
                iss >> kb;
                return kb / 1024ULL;
            }
        }
        return 0;
#endif
    }

    static CopilotGuardDecision evaluate(
        std::string_view raw_payload,
        bool allow_slice = false,
        std::uint64_t min_avail_mb = kMinAvailableRamMb) {
        CopilotGuardDecision d;
        d.host_available_mb = query_available_ram_mb();

        if (d.host_available_mb > 0 && d.host_available_mb < min_avail_mb) {
            d.allowed = false;
            d.rejected_memory_pressure = true;
            d.reason = "Host available RAM (" + std::to_string(d.host_available_mb) +
                       " MiB) below safety threshold (" + std::to_string(min_avail_mb) + " MiB)";
            return d;
        }

        if (raw_payload.size() > kMaxPayloadBytes) {
            if (!allow_slice) {
                d.allowed = false;
                d.rejected_oversized = true;
                d.reason = "Payload (" + std::to_string(raw_payload.size()) +
                           " bytes) exceeds CopilotBridge ceiling (" + std::to_string(kMaxPayloadBytes) + " bytes)";
                return d;
            }
            const std::size_t max_half = (kMaxPayloadBytes - 128) / 2;
            // Walk head_end backward off any UTF-8 continuation bytes or incomplete lead byte
            std::size_t head_end = max_half;
            while (head_end > 0 && (static_cast<unsigned char>(raw_payload[head_end]) & 0xC0) == 0x80) {
                --head_end;
            }
            if (head_end > 0) {
                unsigned char lead = static_cast<unsigned char>(raw_payload[head_end - 1]);
                std::size_t seq_len = 1;
                if ((lead & 0xE0) == 0xC0) seq_len = 2;
                else if ((lead & 0xF0) == 0xE0) seq_len = 3;
                else if ((lead & 0xF8) == 0xF0) seq_len = 4;
                if (seq_len > 1) {
                    // Check if lead byte starts a sequence that would extend past head_end
                    --head_end;
                }
            }
            // Walk tail_start forward past any UTF-8 continuation bytes
            std::size_t tail_start = raw_payload.size() - max_half;
            while (tail_start < raw_payload.size() &&
                   (static_cast<unsigned char>(raw_payload[tail_start]) & 0xC0) == 0x80) {
                ++tail_start;
            }
            d.bounded_payload.reserve(kMaxPayloadBytes);
            d.bounded_payload.append(raw_payload.substr(0, head_end));
            d.bounded_payload.append("\n... [CPG-SLICED: omitted ");
            d.bounded_payload.append(std::to_string(tail_start > head_end ? (tail_start - head_end) : 0));
            d.bounded_payload.append(" bytes] ...\n");
            d.bounded_payload.append(raw_payload.substr(tail_start));
            d.allowed = true;
            d.was_sliced = true;
            d.reason = "Sliced to token budget (UTF-8 boundary-safe)";
            return d;
        }

        d.allowed = true;
        d.bounded_payload = std::string(raw_payload);
        d.reason = "OK";
        return d;
    }
};

} // namespace zpx::hardening

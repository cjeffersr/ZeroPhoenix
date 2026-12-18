#include "zpx_c_api.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>

int main() {
    assert(std::strcmp(zpx_version(), "3.0.0-core") == 0);

    char hex[17] = {0};
    zpx_fnv1a64_hex("zerophoenix", 11, hex);
    assert(std::strlen(hex) == 16);

    const char *db_path = "/tmp/zpx_v3_core_test.sqlite";
    std::remove(db_path);
    std::remove("/tmp/zpx_v3_core_test.sqlite-wal");
    std::remove("/tmp/zpx_v3_core_test.sqlite-shm");

    zpx_ledger_t *ledger = zpx_ledger_open(db_path);
    assert(ledger != nullptr);

    assert(zpx_ledger_record(ledger, "mobile", "ios.device_info", "00008110-TEST", "ideviceinfo", 0, 42, hex, "iPhone16,2") == 0);
    assert(zpx_ledger_record(ledger, "software", "host.uname", "localhost", "uname -a", 0, 5, hex, "Darwin arm64") == 0);

    assert(zpx_ledger_count(ledger, nullptr) == 2);
    assert(zpx_ledger_count(ledger, "mobile") == 1);
    assert(zpx_ledger_count(ledger, "software") == 1);

    char *json = zpx_ledger_recent_json(ledger, "mobile", 10);
    assert(json != nullptr);
    assert(std::strstr(json, "ios.device_info") != nullptr);
    assert(std::strstr(json, "host.uname") == nullptr);
    zpx_free_string(json);
    zpx_ledger_close(ledger);

    zpx_exec_result_t res{};
    assert(zpx_exec_capture("echo ZPX_CORE_EXEC_OK", 3000, &res) == 0);
    assert(res.exit_code == 0);
    assert(res.timed_out == 0);
    assert(res.output != nullptr && std::strstr(res.output, "ZPX_CORE_EXEC_OK") != nullptr);
    zpx_exec_result_free(&res);

    std::remove(db_path);
    std::remove("/tmp/zpx_v3_core_test.sqlite-wal");
    std::remove("/tmp/zpx_v3_core_test.sqlite-shm");

    std::printf("ZPX_CORE_TEST_OK (version=%s, hash=%s)\n", zpx_version(), hex);
    return 0;
}

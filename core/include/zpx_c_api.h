#ifndef ZPX_C_API_H
#define ZPX_C_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct zpx_ledger zpx_ledger_t;

typedef struct zpx_exec_result {
    int exit_code;
    int timed_out;
    int64_t duration_ms;
    char *output;
    size_t output_len;
} zpx_exec_result_t;

const char *zpx_version(void);
void zpx_free_string(char *ptr);

/* Deterministic FNV-1a 64-bit hex digest (16 hex chars + NUL) */
void zpx_fnv1a64_hex(const void *data, size_t len, char out_hex[17]);

/* SQLite3 WAL Run Ledger */
zpx_ledger_t *zpx_ledger_open(const char *db_path);
void zpx_ledger_close(zpx_ledger_t *ledger);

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
);

int64_t zpx_ledger_count(zpx_ledger_t *ledger, const char *plane_filter);
char *zpx_ledger_recent_json(zpx_ledger_t *ledger, const char *plane_filter, int limit);

/* POSIX process capture with timeout_ms */
int zpx_exec_capture(const char *shell_cmd, int timeout_ms, zpx_exec_result_t *out);
void zpx_exec_result_free(zpx_exec_result_t *res);

#ifdef __cplusplus
}
#endif

#endif /* ZPX_C_API_H */

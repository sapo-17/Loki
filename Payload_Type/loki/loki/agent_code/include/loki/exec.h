#ifndef LOKI_EXEC_H
#define LOKI_EXEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LOKI_EXEC_ERROR_NONE 0U
#define LOKI_EXEC_ERROR_UTF8 1U
#define LOKI_EXEC_ERROR_PROGRAM 2U
#define LOKI_EXEC_ERROR_COMMAND_LINE 3U
#define LOKI_EXEC_ERROR_PIPE 4U
#define LOKI_EXEC_ERROR_PROCESS 5U
#define LOKI_EXEC_ERROR_THREAD 6U
#define LOKI_EXEC_ERROR_OUTPUT 7U
#define LOKI_EXEC_ERROR_IO 8U
#define LOKI_EXEC_ERROR_PROTOCOL 9U

typedef struct loki_exec_result {
    uint8_t *output;
    size_t output_length;
    uint64_t raw_output_bytes;
    uint32_t exit_code;
    uint32_t error_code;
    bool truncated;
    bool timed_out;
} loki_exec_result;

bool loki_exec_run(const char *program_utf8,
                   size_t program_length,
                   const char *flags_utf8,
                   size_t flags_length,
                   const char *command_utf8,
                   size_t command_length,
                   uint32_t timeout_seconds,
                   uint32_t max_output_bytes,
                   loki_exec_result *result);

void loki_exec_result_free(loki_exec_result *result);

#endif
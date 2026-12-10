#ifndef EXEC_H
#define EXEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define EXEC_ERROR_NONE 0U
#define EXEC_ERROR_UTF8 1U
#define EXEC_ERROR_PROGRAM 2U
#define EXEC_ERROR_COMMAND_LINE 3U
#define EXEC_ERROR_PIPE 4U
#define EXEC_ERROR_PROCESS 5U
#define EXEC_ERROR_THREAD 6U
#define EXEC_ERROR_OUTPUT 7U
#define EXEC_ERROR_IO 8U
#define EXEC_ERROR_PROTOCOL 9U

typedef struct exec_result {
    uint8_t *output;
    size_t output_length;
    uint64_t raw_output_bytes;
    uint32_t exit_code;
    uint32_t error_code;
    bool truncated;
    bool timed_out;
} exec_result;

bool exec_run(const char *program_utf8,
                   size_t program_length,
                   const char *flags_utf8,
                   size_t flags_length,
                   const char *command_utf8,
                   size_t command_length,
                   uint32_t timeout_seconds,
                   uint32_t max_output_bytes,
                   exec_result *result);

void exec_result_free(exec_result *result);

#endif
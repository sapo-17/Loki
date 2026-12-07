#ifndef LOKI_TASK_H
#define LOKI_TASK_H

#include "loki/protocol.h"
#include "loki/transfer.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct loki_task {
    bool present;
    loki_command_id command;
    uint8_t uuid[LOKI_UUID_SIZE];
    uint8_t file_id[LOKI_UUID_SIZE];
    char filename[LOKI_FILENAME_CAPACITY];
    uint8_t filename_length;
    uint64_t expected_size;
    uint8_t expected_sha256[LOKI_SHA256_SIZE];
    uint8_t persist_action;
    char exec_program[LOKI_EXEC_PROGRAM_CAPACITY];
    uint16_t exec_program_length;
    char exec_flags[LOKI_EXEC_FLAGS_CAPACITY];
    uint16_t exec_flags_length;
    char exec_command[LOKI_EXEC_COMMAND_CAPACITY];
    uint16_t exec_command_length;
    uint32_t exec_timeout_seconds;
    uint32_t exec_max_output_bytes;
} loki_task;

#endif
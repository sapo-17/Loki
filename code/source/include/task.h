#ifndef TASK_H
#define TASK_H

#include "protocol.h"
#include "transfer.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct task {
    bool present;
    command_id command;
    uint8_t uuid[UUID_SIZE];
    uint8_t file_id[UUID_SIZE];
    char filename[FILENAME_CAPACITY];
    uint8_t filename_length;
    uint64_t expected_size;
    uint8_t expected_sha256[SHA256_SIZE];
    uint8_t persist_action;
    char exec_program[EXEC_PROGRAM_CAPACITY];
    uint16_t exec_program_length;
    char exec_flags[EXEC_FLAGS_CAPACITY];
    uint16_t exec_flags_length;
    char exec_command[EXEC_COMMAND_CAPACITY];
    uint16_t exec_command_length;
    uint32_t exec_timeout_seconds;
    uint32_t exec_max_output_bytes;
} agent_task;

#endif
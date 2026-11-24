#ifndef CONAN_TASK_H
#define CONAN_TASK_H

#include "conan/protocol.h"
#include "conan/transfer.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct conan_task {
    bool present;
    conan_command_id command;
    uint8_t uuid[CONAN_UUID_SIZE];
    uint8_t file_id[CONAN_UUID_SIZE];
    char filename[CONAN_TRANSFER_FILENAME_CAPACITY];
    uint8_t filename_length;
    uint64_t expected_size;
    uint8_t expected_sha256[CONAN_SHA256_SIZE];
} conan_task;

#endif

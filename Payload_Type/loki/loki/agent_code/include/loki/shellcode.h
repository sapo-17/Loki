#ifndef LOKI_SHELLCODE_H
#define LOKI_SHELLCODE_H

#include "loki/task.h"
#include "loki/transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool loki_shellcode_run_buffer(const uint8_t *code,
                                size_t length,
                                uint32_t *exit_code,
                                uint32_t *error_code);
bool loki_shellcode_fetch_and_run(loki_transport *transport,
                                   const uint8_t callback_uuid[LOKI_UUID_SIZE],
                                   const loki_task *task,
                                   uint8_t *frame,
                                   size_t frame_capacity,
                                   uint8_t *response,
                                   size_t response_capacity,
                                   uint8_t digest[LOKI_SHA256_SIZE],
                                   uint32_t *exit_code,
                                   uint32_t *error_code);

#endif
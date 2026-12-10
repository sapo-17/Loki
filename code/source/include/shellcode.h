#ifndef SHELLCODE_H
#define SHELLCODE_H

#include "task.h"
#include "transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool shellcode_run_buffer(const uint8_t *code,
                                size_t length,
                                uint32_t *exit_code,
                                uint32_t *error_code);
bool shellcode_fetch_and_run(agent_transport *transport,
                                   const uint8_t callback_uuid[UUID_SIZE],
                                   const agent_task *task,
                                   uint8_t *frame,
                                   size_t frame_capacity,
                                   uint8_t *response,
                                   size_t response_capacity,
                                   uint8_t digest[SHA256_SIZE],
                                   uint32_t *exit_code,
                                   uint32_t *error_code);

#endif
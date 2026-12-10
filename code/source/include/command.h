#ifndef COMMAND_H
#define COMMAND_H

#include "task.h"
#include "transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool command_dispatch(agent_transport *transport,
                            const uint8_t callback_uuid[UUID_SIZE],
                            const agent_task *task,
                            uint8_t *frame,
                            size_t frame_capacity,
                            uint8_t *response,
                            size_t response_capacity);
bool command_send_result(agent_transport *transport,
                               const uint8_t callback_uuid[UUID_SIZE],
                               const agent_task *task,
                               bool success,
                               uint64_t size,
                               const uint8_t digest[SHA256_SIZE],
                               uint32_t error_code,
                               const char *label,
                               uint8_t *frame,
                               size_t frame_capacity,
                               uint8_t *response,
                               size_t response_capacity);

bool command_probe(agent_transport *transport,
                         const uint8_t callback_uuid[UUID_SIZE],
                         const agent_task *task,
                         uint8_t *frame,
                         size_t frame_capacity,
                         uint8_t *response,
                         size_t response_capacity);
bool command_download(agent_transport *transport,
                            const uint8_t callback_uuid[UUID_SIZE],
                            const agent_task *task,
                            uint8_t *frame,
                            size_t frame_capacity,
                            uint8_t *response,
                            size_t response_capacity);
bool command_upload(agent_transport *transport,
                          const uint8_t callback_uuid[UUID_SIZE],
                          const agent_task *task,
                          uint8_t *frame,
                          size_t frame_capacity,
                          uint8_t *response,
                          size_t response_capacity);
bool command_shellcode(agent_transport *transport,
                             const uint8_t callback_uuid[UUID_SIZE],
                             const agent_task *task,
                             uint8_t *frame,
                             size_t frame_capacity,
                             uint8_t *response,
                             size_t response_capacity);
bool command_persist(agent_transport *transport,
                           const uint8_t callback_uuid[UUID_SIZE],
                           const agent_task *task,
                           uint8_t *frame,
                           size_t frame_capacity,
                           uint8_t *response,
                           size_t response_capacity);
bool command_exec(agent_transport *transport,
                       const uint8_t callback_uuid[UUID_SIZE],
                       const agent_task *task,
                       uint8_t *frame,
                       size_t frame_capacity,
                       uint8_t *response,
                       size_t response_capacity);

#endif
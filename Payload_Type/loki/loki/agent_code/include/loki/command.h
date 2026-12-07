#ifndef LOKI_COMMAND_H
#define LOKI_COMMAND_H

#include "loki/task.h"
#include "loki/transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool loki_command_dispatch(loki_transport *transport,
                            const uint8_t callback_uuid[LOKI_UUID_SIZE],
                            const loki_task *task,
                            uint8_t *frame,
                            size_t frame_capacity,
                            uint8_t *response,
                            size_t response_capacity);
bool loki_command_send_result(loki_transport *transport,
                               const uint8_t callback_uuid[LOKI_UUID_SIZE],
                               const loki_task *task,
                               bool success,
                               uint64_t size,
                               const uint8_t digest[LOKI_SHA256_SIZE],
                               uint32_t error_code,
                               const char *label,
                               uint8_t *frame,
                               size_t frame_capacity,
                               uint8_t *response,
                               size_t response_capacity);

bool loki_command_probe(loki_transport *transport,
                         const uint8_t callback_uuid[LOKI_UUID_SIZE],
                         const loki_task *task,
                         uint8_t *frame,
                         size_t frame_capacity,
                         uint8_t *response,
                         size_t response_capacity);
bool loki_command_download(loki_transport *transport,
                            const uint8_t callback_uuid[LOKI_UUID_SIZE],
                            const loki_task *task,
                            uint8_t *frame,
                            size_t frame_capacity,
                            uint8_t *response,
                            size_t response_capacity);
bool loki_command_upload(loki_transport *transport,
                          const uint8_t callback_uuid[LOKI_UUID_SIZE],
                          const loki_task *task,
                          uint8_t *frame,
                          size_t frame_capacity,
                          uint8_t *response,
                          size_t response_capacity);
bool loki_command_shellcode(loki_transport *transport,
                             const uint8_t callback_uuid[LOKI_UUID_SIZE],
                             const loki_task *task,
                             uint8_t *frame,
                             size_t frame_capacity,
                             uint8_t *response,
                             size_t response_capacity);
bool loki_command_persist(loki_transport *transport,
                           const uint8_t callback_uuid[LOKI_UUID_SIZE],
                           const loki_task *task,
                           uint8_t *frame,
                           size_t frame_capacity,
                           uint8_t *response,
                           size_t response_capacity);
bool loki_command_exec(loki_transport *transport,
                       const uint8_t callback_uuid[LOKI_UUID_SIZE],
                       const loki_task *task,
                       uint8_t *frame,
                       size_t frame_capacity,
                       uint8_t *response,
                       size_t response_capacity);

#endif
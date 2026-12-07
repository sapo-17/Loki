#ifndef LOKI_CHUNK_H
#define LOKI_CHUNK_H

#include "loki/task.h"
#include "loki/transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool loki_chunk_receive(loki_transport *transport,
                         const uint8_t callback_uuid[LOKI_UUID_SIZE],
                         const loki_task *task,
                         uint32_t chunk_number,
                         uint8_t *frame,
                         size_t frame_capacity,
                         uint8_t *response,
                         size_t response_capacity,
                         uint32_t *total_chunks,
                         const uint8_t **data,
                         uint16_t *data_length);

#endif
#ifndef CHUNK_H
#define CHUNK_H

#include "task.h"
#include "transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool chunk_receive(agent_transport *transport,
                         const uint8_t callback_uuid[UUID_SIZE],
                         const agent_task *task,
                         uint32_t chunk_number,
                         uint8_t *frame,
                         size_t frame_capacity,
                         uint8_t *response,
                         size_t response_capacity,
                         uint32_t *total_chunks,
                         const uint8_t **data,
                         uint16_t *data_length);

#endif
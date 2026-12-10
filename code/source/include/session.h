#ifndef SESSION_H
#define SESSION_H

#include "identity.h"
#include "task.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool session_build_checkin(const agent_identity *identity,
                                 uint8_t *frame,
                                 size_t frame_capacity,
                                 size_t *frame_length);
bool session_parse_checkin(const uint8_t *frame_data,
                                 size_t frame_length,
                                 uint8_t callback_uuid[UUID_SIZE]);
bool session_build_task_request(uint8_t *frame,
                                      size_t frame_capacity,
                                      size_t *frame_length);
bool session_parse_task_response(const uint8_t *frame_data,
                                       size_t frame_length,
                                       agent_task *tasks,
                                       size_t max_tasks,
                                       size_t *task_count);

#endif
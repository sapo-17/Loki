#ifndef LOKI_SESSION_H
#define LOKI_SESSION_H

#include "loki/identity.h"
#include "loki/task.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool loki_session_build_checkin(const loki_identity *identity,
                                 uint8_t *frame,
                                 size_t frame_capacity,
                                 size_t *frame_length);
bool loki_session_parse_checkin(const uint8_t *frame_data,
                                 size_t frame_length,
                                 uint8_t callback_uuid[LOKI_UUID_SIZE]);
bool loki_session_build_task_request(uint8_t *frame,
                                      size_t frame_capacity,
                                      size_t *frame_length);
bool loki_session_parse_task_response(const uint8_t *frame_data,
                                       size_t frame_length,
                                       loki_task *tasks,
                                       size_t max_tasks,
                                       size_t *task_count);

#endif
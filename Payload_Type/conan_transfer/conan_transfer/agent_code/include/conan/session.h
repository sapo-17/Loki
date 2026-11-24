#ifndef CONAN_SESSION_H
#define CONAN_SESSION_H

#include "conan/identity.h"
#include "conan/task.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool conan_session_build_checkin(const conan_identity *identity,
                                 uint8_t *frame,
                                 size_t frame_capacity,
                                 size_t *frame_length);
bool conan_session_parse_checkin(const uint8_t *frame_data,
                                 size_t frame_length,
                                 uint8_t callback_uuid[CONAN_UUID_SIZE]);
bool conan_session_build_task_request(uint8_t *frame,
                                      size_t frame_capacity,
                                      size_t *frame_length);
bool conan_session_parse_task_response(const uint8_t *frame_data,
                                       size_t frame_length,
                                       conan_task *task);

#endif

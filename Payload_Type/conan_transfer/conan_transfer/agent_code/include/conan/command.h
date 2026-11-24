#ifndef CONAN_COMMAND_H
#define CONAN_COMMAND_H

#include "conan/task.h"
#include "conan/transport.h"

#include <stdbool.h>
#include <stdint.h>

bool conan_command_execute_probe(
    conan_transport *transport,
    const uint8_t callback_uuid[CONAN_UUID_SIZE],
    const conan_task *task,
    uint8_t *frame,
    uint8_t *response);
bool conan_command_execute_download(
    conan_transport *transport,
    const uint8_t callback_uuid[CONAN_UUID_SIZE],
    const conan_task *task,
    uint8_t *frame,
    uint8_t *response);
bool conan_command_execute_upload(
    conan_transport *transport,
    const uint8_t callback_uuid[CONAN_UUID_SIZE],
    const conan_task *task,
    uint8_t *frame,
    uint8_t *response);

#endif

#include "conan/session.h"

#include "conan/protocol.h"
#include "conan_config.h"

#include <windows.h>

#include <string.h>

static bool write_identity_text(conan_writer *writer, const char *value)
{
    return conan_write_text8(writer, value, strlen(value));
}

bool conan_session_build_checkin(const conan_identity *identity,
                                 uint8_t *frame,
                                 size_t frame_capacity,
                                 size_t *frame_length)
{
    uint8_t body[CONAN_MAX_BODY];
    conan_writer writer;
    uint8_t index;
    bool success;

    conan_writer_init(&writer, body, sizeof(body));
    success = conan_write_bytes(&writer, CONAN_PAYLOAD_UUID, CONAN_UUID_SIZE) &&
              conan_write_u32(&writer, identity->pid) &&
              conan_write_u8(&writer, identity->integrity_level) &&
              conan_write_u8(&writer, 1U) &&
              conan_write_u8(&writer, identity->ip_count) &&
              conan_write_u8(&writer, 0U) &&
              conan_write_u32(&writer, identity->os_build) &&
              write_identity_text(&writer, identity->host) &&
              write_identity_text(&writer, identity->user) &&
              write_identity_text(&writer, identity->domain) &&
              write_identity_text(&writer, identity->process_name);
    for (index = 0U; success && index < identity->ip_count; ++index) {
        success = write_identity_text(&writer, identity->ips[index]);
    }
    if (success) {
        success = conan_frame_encode(CONAN_CHECKIN_REQUEST, body, writer.length,
                                     frame, frame_capacity, frame_length);
    }
    SecureZeroMemory(body, sizeof(body));
    return success;
}

bool conan_session_parse_checkin(const uint8_t *frame_data,
                                 size_t frame_length,
                                 uint8_t callback_uuid[CONAN_UUID_SIZE])
{
    conan_frame_view frame;
    conan_reader reader;
    uint8_t status = 0U;

    if (!conan_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != CONAN_CHECKIN_RESPONSE) {
        return false;
    }
    conan_reader_init(&reader, frame.body, frame.body_length);
    return conan_read_bytes(&reader, callback_uuid, CONAN_UUID_SIZE) &&
           conan_read_u8(&reader, &status) && status == 1U &&
           conan_reader_done(&reader);
}

bool conan_session_build_task_request(uint8_t *frame,
                                      size_t frame_capacity,
                                      size_t *frame_length)
{
    const uint8_t body[] = {1U};
    return conan_frame_encode(CONAN_TASK_REQUEST, body, sizeof(body),
                              frame, frame_capacity, frame_length);
}

static bool read_task_filename(conan_reader *reader, conan_task *task)
{
    const uint8_t *filename;
    uint8_t length;

    if (!conan_read_text8(reader, &filename, &length) || length == 0U ||
        length >= CONAN_TRANSFER_FILENAME_CAPACITY) {
        return false;
    }
    memcpy(task->filename, filename, length);
    task->filename[length] = '\0';
    task->filename_length = length;
    return true;
}

bool conan_session_parse_task_response(const uint8_t *frame_data,
                                       size_t frame_length,
                                       conan_task *task)
{
    conan_frame_view frame;
    conan_reader reader;
    uint8_t count;
    uint8_t command;

    if (task == NULL || !conan_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != CONAN_TASK_RESPONSE) {
        return false;
    }
    ZeroMemory(task, sizeof(*task));
    conan_reader_init(&reader, frame.body, frame.body_length);
    if (!conan_read_u8(&reader, &count) || count > 1U) {
        return false;
    }
    if (count == 0U) {
        return conan_reader_done(&reader);
    }
    if (!conan_read_bytes(&reader, task->uuid, CONAN_UUID_SIZE) ||
        !conan_read_u8(&reader, &command) ||
        command < CONAN_COMMAND_ENVIRONMENT_PROBE ||
        command > CONAN_COMMAND_LAB_UPLOAD) {
        return false;
    }
    task->command = (conan_command_id)command;
    if (task->command == CONAN_COMMAND_LAB_DOWNLOAD) {
        if (!read_task_filename(&reader, task)) {
            return false;
        }
    } else if (task->command == CONAN_COMMAND_LAB_UPLOAD) {
        if (!conan_read_bytes(&reader, task->file_id, CONAN_UUID_SIZE) ||
            !read_task_filename(&reader, task) ||
            !conan_read_u64(&reader, &task->expected_size) ||
            !conan_read_bytes(&reader, task->expected_sha256,
                              CONAN_SHA256_SIZE)) {
            return false;
        }
    }
    if (!conan_reader_done(&reader)) {
        return false;
    }
    task->present = true;
    return true;
}

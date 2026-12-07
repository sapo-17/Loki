#include "loki/command.h"

#include "loki/exec.h"
#include "loki/protocol.h"

#include <windows.h>

#include <string.h>

static bool parse_exec_ack(const uint8_t *frame_data,
                           size_t frame_length,
                           loki_message_kind expected_kind)
{
    loki_frame_view frame;
    loki_reader reader;
    uint8_t status = 0U;

    if (!loki_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != expected_kind) {
        return false;
    }
    loki_reader_init(&reader, frame.body, frame.body_length);
    return loki_read_u8(&reader, &status) && status == 1U &&
           loki_reader_done(&reader);
}

static bool send_exec_output(loki_transport *transport,
                             const uint8_t callback_uuid[LOKI_UUID_SIZE],
                             const loki_task *task,
                             uint32_t sequence,
                             const uint8_t *data,
                             uint16_t length,
                             uint8_t *frame,
                             size_t frame_capacity,
                             uint8_t *response,
                             size_t response_capacity)
{
    uint8_t body[LOKI_UUID_SIZE + 4U + 2U + LOKI_OUTPUT_CHUNK_SIZE];
    loki_writer writer;
    size_t frame_length = 0U;
    size_t response_length = 0U;

    if (length == 0U || length > LOKI_OUTPUT_CHUNK_SIZE) {
        return false;
    }
    loki_writer_init(&writer, body, sizeof(body));
    return loki_write_bytes(&writer, task->uuid, LOKI_UUID_SIZE) &&
           loki_write_u32(&writer, sequence) &&
           loki_write_u16(&writer, length) &&
           loki_write_bytes(&writer, data, length) &&
           loki_frame_encode(LOKI_EXEC_OUTPUT_REQUEST, body, writer.length,
                              frame, frame_capacity, &frame_length) &&
           loki_transport_exchange(transport, callback_uuid, frame,
                                   frame_length, response, response_capacity,
                                   &response_length) &&
           parse_exec_ack(response, response_length, LOKI_EXEC_OUTPUT_ACK);
}

static bool send_exec_result(loki_transport *transport,
                             const uint8_t callback_uuid[LOKI_UUID_SIZE],
                             const loki_task *task,
                             const loki_exec_result *result,
                             uint8_t *frame,
                             size_t frame_capacity,
                             uint8_t *response,
                             size_t response_capacity)
{
    uint8_t body[LOKI_UUID_SIZE + 4U + 8U + 1U + 1U + 4U];
    loki_writer writer;
    size_t frame_length = 0U;
    size_t response_length = 0U;

    loki_writer_init(&writer, body, sizeof(body));
    return loki_write_bytes(&writer, task->uuid, LOKI_UUID_SIZE) &&
           loki_write_u32(&writer, result->exit_code) &&
           loki_write_u64(&writer, result->raw_output_bytes) &&
           loki_write_u8(&writer, result->truncated ? 1U : 0U) &&
           loki_write_u8(&writer, result->timed_out ? 1U : 0U) &&
           loki_write_u32(&writer, result->error_code) &&
           loki_frame_encode(LOKI_EXEC_RESULT_REQUEST, body, writer.length,
                              frame, frame_capacity, &frame_length) &&
           loki_transport_exchange(transport, callback_uuid, frame,
                                   frame_length, response, response_capacity,
                                   &response_length) &&
           parse_exec_ack(response, response_length, LOKI_EXEC_RESULT_ACK);
}

static size_t output_chunk_length(const uint8_t *data, size_t remaining)
{
    size_t length = remaining > LOKI_OUTPUT_CHUNK_SIZE ?
                    LOKI_OUTPUT_CHUNK_SIZE : remaining;

    if (length < remaining) {
        while (length > 0U && (data[length] & 0xC0U) == 0x80U) {
            --length;
        }
        if (length == 0U) {
            length = remaining > LOKI_OUTPUT_CHUNK_SIZE ?
                     LOKI_OUTPUT_CHUNK_SIZE : remaining;
        }
    }
    return length;
}

bool loki_command_exec(loki_transport *transport,
                       const uint8_t callback_uuid[LOKI_UUID_SIZE],
                       const loki_task *task,
                       uint8_t *frame,
                       size_t frame_capacity,
                       uint8_t *response,
                       size_t response_capacity)
{
    loki_exec_result result;
    size_t offset = 0U;
    uint32_t sequence = 1U;
    bool sent;

    ZeroMemory(&result, sizeof(result));
    if (transport == NULL || callback_uuid == NULL || task == NULL ||
        frame == NULL || response == NULL) {
        return false;
    }
    if (!loki_exec_run(task->exec_program, task->exec_program_length,
                       task->exec_flags, task->exec_flags_length,
                       task->exec_command, task->exec_command_length,
                       task->exec_timeout_seconds,
                       task->exec_max_output_bytes, &result)) {
        result.error_code = result.error_code == LOKI_EXEC_ERROR_NONE ?
                            LOKI_EXEC_ERROR_PROCESS : result.error_code;
        sent = send_exec_result(transport, callback_uuid, task, &result,
                                frame, frame_capacity, response,
                                response_capacity);
        loki_exec_result_free(&result);
        return sent;
    }
    while (offset < result.output_length) {
        size_t length = output_chunk_length(result.output + offset,
                                            result.output_length - offset);
        if (length == 0U ||
            !send_exec_output(transport, callback_uuid, task, sequence,
                              result.output + offset, (uint16_t)length,
                              frame, frame_capacity, response,
                              response_capacity)) {
            result.error_code = LOKI_EXEC_ERROR_PROTOCOL;
            (void)send_exec_result(transport, callback_uuid, task, &result,
                                   frame, frame_capacity, response,
                                   response_capacity);
            loki_exec_result_free(&result);
            return false;
        }
        offset += length;
        ++sequence;
    }
    sent = send_exec_result(transport, callback_uuid, task, &result,
                            frame, frame_capacity, response,
                            response_capacity);
    loki_exec_result_free(&result);
    return sent;
}
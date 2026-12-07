#include "loki/chunk.h"

#include "loki/protocol.h"
#include "loki_config.h"

#include <string.h>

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
                         uint16_t *data_length)
{
    uint8_t body[LOKI_UUID_SIZE * 2U + 4U];
    loki_writer writer;
    loki_frame_view frame_view;
    loki_reader reader;
    uint8_t status = 0U;
    uint8_t file_id[LOKI_UUID_SIZE];
    uint32_t total = 0U;
    uint32_t number = 0U;
    uint16_t length = 0U;
    const uint8_t *view = NULL;
    size_t frame_length = 0U;
    size_t response_length = 0U;
    bool success;

    if (transport == NULL || callback_uuid == NULL || task == NULL ||
        frame == NULL || response == NULL || total_chunks == NULL ||
        data == NULL || data_length == NULL || chunk_number == 0U) {
        return false;
    }
    loki_writer_init(&writer, body, sizeof(body));
    if (!loki_write_bytes(&writer, task->uuid, LOKI_UUID_SIZE) ||
        !loki_write_bytes(&writer, task->file_id, LOKI_UUID_SIZE) ||
        !loki_write_u32(&writer, chunk_number) ||
        !loki_frame_encode(LOKI_UPLOAD_CHUNK_REQUEST, body, writer.length,
                            frame, frame_capacity, &frame_length) ||
        !loki_transport_exchange(transport, callback_uuid, frame, frame_length,
                                  response, response_capacity, &response_length) ||
        !loki_frame_decode(response, response_length, &frame_view) ||
        frame_view.kind != LOKI_UPLOAD_CHUNK_RESPONSE) {
        return false;
    }
    loki_reader_init(&reader, frame_view.body, frame_view.body_length);
    success = loki_read_u8(&reader, &status) && status == 1U &&
              loki_read_bytes(&reader, file_id, LOKI_UUID_SIZE) &&
              memcmp(file_id, task->file_id, LOKI_UUID_SIZE) == 0 &&
              loki_read_u32(&reader, &total) && total > 0U &&
              loki_read_u32(&reader, &number) && number == chunk_number &&
              number <= total &&
              loki_read_u16(&reader, &length) && length > 0U &&
              length <= LOKI_CHUNK_SIZE &&
              loki_read_view(&reader, &view, length) &&
              loki_reader_done(&reader);
    if (!success) {
        return false;
    }
    *total_chunks = total;
    *data = view;
    *data_length = length;
    return true;
}
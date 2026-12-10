#include "chunk.h"

#include "protocol.h"
#include "config.h"

#include <string.h>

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
                         uint16_t *data_length)
{
    uint8_t body[UUID_SIZE * 2U + 4U];
    wire_writer writer;
    wire_frame_view frame_view;
    wire_reader reader;
    uint8_t status = 0U;
    uint8_t file_id[UUID_SIZE];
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
    writer_init(&writer, body, sizeof(body));
    if (!write_bytes(&writer, task->uuid, UUID_SIZE) ||
        !write_bytes(&writer, task->file_id, UUID_SIZE) ||
        !write_u32(&writer, chunk_number) ||
        !frame_encode(UPLOAD_CHUNK_REQUEST, body, writer.length,
                            frame, frame_capacity, &frame_length) ||
        !transport_exchange(transport, callback_uuid, frame, frame_length,
                                  response, response_capacity, &response_length) ||
        !frame_decode(response, response_length, &frame_view) ||
        frame_view.kind != UPLOAD_CHUNK_RESPONSE) {
        return false;
    }
    reader_init(&reader, frame_view.body, frame_view.body_length);
    success = read_u8(&reader, &status) && status == 1U &&
              read_bytes(&reader, file_id, UUID_SIZE) &&
              memcmp(file_id, task->file_id, UUID_SIZE) == 0 &&
              read_u32(&reader, &total) && total > 0U &&
              read_u32(&reader, &number) && number == chunk_number &&
              number <= total &&
              read_u16(&reader, &length) && length > 0U &&
              length <= CHUNK_SIZE &&
              read_view(&reader, &view, length) &&
              reader_done(&reader);
    if (!success) {
        return false;
    }
    *total_chunks = total;
    *data = view;
    *data_length = length;
    return true;
}
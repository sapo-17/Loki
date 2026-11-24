#include "conan/protocol.h"

#include <string.h>

static const uint8_t CONAN_MAGIC[4] = {'C', 'N', 'A', 'N'};

static bool conan_kind_valid(uint8_t kind)
{
    switch (kind) {
    case CONAN_CHECKIN_REQUEST:
    case CONAN_TASK_REQUEST:
    case CONAN_RESPONSE_REQUEST:
    case CONAN_DOWNLOAD_REGISTER_REQUEST:
    case CONAN_DOWNLOAD_CHUNK_REQUEST:
    case CONAN_UPLOAD_CHUNK_REQUEST:
    case CONAN_COMMAND_RESULT_REQUEST:
    case CONAN_CHECKIN_RESPONSE:
    case CONAN_TASK_RESPONSE:
    case CONAN_RESPONSE_ACK:
    case CONAN_DOWNLOAD_REGISTER_ACK:
    case CONAN_DOWNLOAD_CHUNK_ACK:
    case CONAN_UPLOAD_CHUNK_RESPONSE:
    case CONAN_COMMAND_RESULT_ACK:
        return true;
    default:
        return false;
    }
}

static void store_u16(uint8_t *output, uint16_t value)
{
    output[0] = (uint8_t)(value >> 8U);
    output[1] = (uint8_t)value;
}

static void store_u32(uint8_t *output, uint32_t value)
{
    output[0] = (uint8_t)(value >> 24U);
    output[1] = (uint8_t)(value >> 16U);
    output[2] = (uint8_t)(value >> 8U);
    output[3] = (uint8_t)value;
}

static void store_u64(uint8_t *output, uint64_t value)
{
    output[0] = (uint8_t)(value >> 56U);
    output[1] = (uint8_t)(value >> 48U);
    output[2] = (uint8_t)(value >> 40U);
    output[3] = (uint8_t)(value >> 32U);
    output[4] = (uint8_t)(value >> 24U);
    output[5] = (uint8_t)(value >> 16U);
    output[6] = (uint8_t)(value >> 8U);
    output[7] = (uint8_t)value;
}

static uint16_t load_u16(const uint8_t *input)
{
    return (uint16_t)(((uint16_t)input[0] << 8U) | (uint16_t)input[1]);
}

static uint32_t load_u32(const uint8_t *input)
{
    return ((uint32_t)input[0] << 24U) |
           ((uint32_t)input[1] << 16U) |
           ((uint32_t)input[2] << 8U) |
           (uint32_t)input[3];
}

static uint64_t load_u64(const uint8_t *input)
{
    return ((uint64_t)input[0] << 56U) |
           ((uint64_t)input[1] << 48U) |
           ((uint64_t)input[2] << 40U) |
           ((uint64_t)input[3] << 32U) |
           ((uint64_t)input[4] << 24U) |
           ((uint64_t)input[5] << 16U) |
           ((uint64_t)input[6] << 8U) |
           (uint64_t)input[7];
}

bool conan_frame_encode(conan_message_kind kind,
                        const uint8_t *body,
                        size_t body_length,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length)
{
    if (output == NULL || output_length == NULL || !conan_kind_valid((uint8_t)kind) ||
        body_length > CONAN_MAX_BODY ||
        output_capacity < CONAN_FRAME_HEADER_SIZE + body_length ||
        (body_length != 0U && body == NULL)) {
        return false;
    }

    memcpy(output, CONAN_MAGIC, sizeof(CONAN_MAGIC));
    output[4] = CONAN_PROTOCOL_VERSION;
    output[5] = (uint8_t)kind;
    store_u16(output + 6U, 0U);
    store_u32(output + 8U, (uint32_t)body_length);
    if (body_length != 0U) {
        memcpy(output + CONAN_FRAME_HEADER_SIZE, body, body_length);
    }
    *output_length = CONAN_FRAME_HEADER_SIZE + body_length;
    return true;
}

bool conan_frame_decode(const uint8_t *data,
                        size_t data_length,
                        conan_frame_view *frame)
{
    uint32_t body_length;

    if (data == NULL || frame == NULL || data_length < CONAN_FRAME_HEADER_SIZE ||
        memcmp(data, CONAN_MAGIC, sizeof(CONAN_MAGIC)) != 0 ||
        data[4] != CONAN_PROTOCOL_VERSION || !conan_kind_valid(data[5]) ||
        load_u16(data + 6U) != 0U) {
        return false;
    }

    body_length = load_u32(data + 8U);
    if (body_length > CONAN_MAX_BODY ||
        data_length != CONAN_FRAME_HEADER_SIZE + (size_t)body_length) {
        return false;
    }

    frame->kind = (conan_message_kind)data[5];
    frame->body = data + CONAN_FRAME_HEADER_SIZE;
    frame->body_length = (size_t)body_length;
    return true;
}

void conan_writer_init(conan_writer *writer, uint8_t *data, size_t capacity)
{
    writer->data = data;
    writer->capacity = capacity;
    writer->length = 0U;
}

bool conan_write_bytes(conan_writer *writer, const uint8_t *value, size_t length)
{
    if (writer == NULL || writer->data == NULL ||
        writer->length > writer->capacity ||
        length > writer->capacity - writer->length ||
        (length != 0U && value == NULL)) {
        return false;
    }
    if (length != 0U) {
        memcpy(writer->data + writer->length, value, length);
    }
    writer->length += length;
    return true;
}

bool conan_write_u8(conan_writer *writer, uint8_t value)
{
    return conan_write_bytes(writer, &value, sizeof(value));
}

bool conan_write_u16(conan_writer *writer, uint16_t value)
{
    uint8_t encoded[2];
    store_u16(encoded, value);
    return conan_write_bytes(writer, encoded, sizeof(encoded));
}

bool conan_write_u32(conan_writer *writer, uint32_t value)
{
    uint8_t encoded[4];
    store_u32(encoded, value);
    return conan_write_bytes(writer, encoded, sizeof(encoded));
}

bool conan_write_u64(conan_writer *writer, uint64_t value)
{
    uint8_t encoded[8];
    store_u64(encoded, value);
    return conan_write_bytes(writer, encoded, sizeof(encoded));
}

bool conan_write_text8(conan_writer *writer, const char *value, size_t length)
{
    if (length > UINT8_MAX || (length != 0U && value == NULL)) {
        return false;
    }
    return conan_write_u8(writer, (uint8_t)length) &&
           conan_write_bytes(writer, (const uint8_t *)value, length);
}

void conan_reader_init(conan_reader *reader, const uint8_t *data, size_t length)
{
    reader->data = data;
    reader->length = length;
    reader->offset = 0U;
}

bool conan_read_view(conan_reader *reader, const uint8_t **value, size_t length)
{
    if (reader == NULL || value == NULL || reader->data == NULL ||
        reader->offset > reader->length ||
        length > reader->length - reader->offset) {
        return false;
    }
    *value = reader->data + reader->offset;
    reader->offset += length;
    return true;
}

bool conan_read_bytes(conan_reader *reader, uint8_t *value, size_t length)
{
    const uint8_t *view;
    if (value == NULL || !conan_read_view(reader, &view, length)) {
        return false;
    }
    if (length != 0U) {
        memcpy(value, view, length);
    }
    return true;
}

bool conan_read_u8(conan_reader *reader, uint8_t *value)
{
    return conan_read_bytes(reader, value, sizeof(*value));
}

bool conan_read_u16(conan_reader *reader, uint16_t *value)
{
    const uint8_t *view;
    if (value == NULL || !conan_read_view(reader, &view, 2U)) {
        return false;
    }
    *value = load_u16(view);
    return true;
}

bool conan_read_u32(conan_reader *reader, uint32_t *value)
{
    const uint8_t *view;
    if (value == NULL || !conan_read_view(reader, &view, 4U)) {
        return false;
    }
    *value = load_u32(view);
    return true;
}

bool conan_read_u64(conan_reader *reader, uint64_t *value)
{
    const uint8_t *view;
    if (value == NULL || !conan_read_view(reader, &view, 8U)) {
        return false;
    }
    *value = load_u64(view);
    return true;
}

bool conan_read_text8(conan_reader *reader, const uint8_t **value, uint8_t *length)
{
    if (length == NULL || !conan_read_u8(reader, length)) {
        return false;
    }
    return conan_read_view(reader, value, *length);
}

bool conan_reader_done(const conan_reader *reader)
{
    return reader != NULL && reader->offset == reader->length;
}

#ifndef CONAN_PROTOCOL_H
#define CONAN_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CONAN_PROTOCOL_VERSION 2U
#define CONAN_FRAME_HEADER_SIZE 12U
#define CONAN_MAX_BODY 4096U
#define CONAN_UUID_SIZE 16U
#define CONAN_PROBE_RESULT_SIZE 16U
#define CONAN_SHA256_SIZE 32U

typedef enum conan_message_kind {
    CONAN_CHECKIN_REQUEST = 0x01,
    CONAN_TASK_REQUEST = 0x02,
    CONAN_RESPONSE_REQUEST = 0x03,
    CONAN_DOWNLOAD_REGISTER_REQUEST = 0x04,
    CONAN_DOWNLOAD_CHUNK_REQUEST = 0x05,
    CONAN_UPLOAD_CHUNK_REQUEST = 0x06,
    CONAN_COMMAND_RESULT_REQUEST = 0x07,
    CONAN_CHECKIN_RESPONSE = 0x81,
    CONAN_TASK_RESPONSE = 0x82,
    CONAN_RESPONSE_ACK = 0x83,
    CONAN_DOWNLOAD_REGISTER_ACK = 0x84,
    CONAN_DOWNLOAD_CHUNK_ACK = 0x85,
    CONAN_UPLOAD_CHUNK_RESPONSE = 0x86,
    CONAN_COMMAND_RESULT_ACK = 0x87
} conan_message_kind;

typedef enum conan_command_id {
    CONAN_COMMAND_ENVIRONMENT_PROBE = 0x01,
    CONAN_COMMAND_LAB_DOWNLOAD = 0x02,
    CONAN_COMMAND_LAB_UPLOAD = 0x03
} conan_command_id;

typedef struct conan_frame_view {
    conan_message_kind kind;
    const uint8_t *body;
    size_t body_length;
} conan_frame_view;

typedef struct conan_writer {
    uint8_t *data;
    size_t capacity;
    size_t length;
} conan_writer;

typedef struct conan_reader {
    const uint8_t *data;
    size_t length;
    size_t offset;
} conan_reader;

bool conan_frame_encode(conan_message_kind kind,
                        const uint8_t *body,
                        size_t body_length,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length);
bool conan_frame_decode(const uint8_t *data,
                        size_t data_length,
                        conan_frame_view *frame);

void conan_writer_init(conan_writer *writer, uint8_t *data, size_t capacity);
bool conan_write_u8(conan_writer *writer, uint8_t value);
bool conan_write_u16(conan_writer *writer, uint16_t value);
bool conan_write_u32(conan_writer *writer, uint32_t value);
bool conan_write_u64(conan_writer *writer, uint64_t value);
bool conan_write_bytes(conan_writer *writer, const uint8_t *value, size_t length);
bool conan_write_text8(conan_writer *writer, const char *value, size_t length);

void conan_reader_init(conan_reader *reader, const uint8_t *data, size_t length);
bool conan_read_u8(conan_reader *reader, uint8_t *value);
bool conan_read_u16(conan_reader *reader, uint16_t *value);
bool conan_read_u32(conan_reader *reader, uint32_t *value);
bool conan_read_u64(conan_reader *reader, uint64_t *value);
bool conan_read_bytes(conan_reader *reader, uint8_t *value, size_t length);
bool conan_read_view(conan_reader *reader, const uint8_t **value, size_t length);
bool conan_read_text8(conan_reader *reader, const uint8_t **value, uint8_t *length);
bool conan_reader_done(const conan_reader *reader);

#endif

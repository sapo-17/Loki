#ifndef LOKI_PROTOCOL_H
#define LOKI_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LOKI_PROTOCOL_VERSION 4U
#define LOKI_FRAME_HEADER_SIZE 12U
#define LOKI_MAX_BODY 65536U
#define LOKI_MAX_TASKS 8U
#define LOKI_UUID_SIZE 16U
#define LOKI_PROBE_RESULT_SIZE 16U
#define LOKI_SHA256_SIZE 32U
#define LOKI_OUTPUT_CHUNK_SIZE 60000U
#define LOKI_EXEC_PROGRAM_CAPACITY 512U
#define LOKI_EXEC_FLAGS_CAPACITY 512U
#define LOKI_EXEC_COMMAND_CAPACITY 4096U
#define LOKI_EXEC_DEFAULT_TIMEOUT 30U
#define LOKI_EXEC_MAX_TIMEOUT 3600U
#define LOKI_EXEC_DEFAULT_MAX_OUTPUT (4U * 1024U * 1024U)
#define LOKI_EXEC_MAX_OUTPUT (16U * 1024U * 1024U)

#define LOKI_FRAME_CAPACITY (LOKI_FRAME_HEADER_SIZE + LOKI_MAX_BODY)
#define LOKI_WIRE_CAPACITY (LOKI_FRAME_CAPACITY + 128U)
#define LOKI_HTTP_TEXT_CAPACITY ((((LOKI_WIRE_CAPACITY + 2U) / 3U) * 4U) + 64U)

#define LOKI_PERSIST_INSTALL 1U
#define LOKI_PERSIST_REMOVE 2U

typedef enum loki_message_kind {
    LOKI_CHECKIN_REQUEST = 0x01,
    LOKI_TASK_REQUEST = 0x02,
    LOKI_RESPONSE_REQUEST = 0x03,
    LOKI_DOWNLOAD_REGISTER_REQUEST = 0x04,
    LOKI_DOWNLOAD_CHUNK_REQUEST = 0x05,
    LOKI_UPLOAD_CHUNK_REQUEST = 0x06,
    LOKI_COMMAND_RESULT_REQUEST = 0x07,
    LOKI_EXEC_OUTPUT_REQUEST = 0x08,
    LOKI_EXEC_RESULT_REQUEST = 0x09,
    LOKI_CHECKIN_RESPONSE = 0x81,
    LOKI_TASK_RESPONSE = 0x82,
    LOKI_RESPONSE_ACK = 0x83,
    LOKI_DOWNLOAD_REGISTER_ACK = 0x84,
    LOKI_DOWNLOAD_CHUNK_ACK = 0x85,
    LOKI_UPLOAD_CHUNK_RESPONSE = 0x86,
    LOKI_COMMAND_RESULT_ACK = 0x87,
    LOKI_EXEC_OUTPUT_ACK = 0x88,
    LOKI_EXEC_RESULT_ACK = 0x89
} loki_message_kind;

typedef enum loki_command_id {
    LOKI_COMMAND_ENVIRONMENT_PROBE = 0x01,
    LOKI_COMMAND_DOWNLOAD = 0x02,
    LOKI_COMMAND_UPLOAD = 0x03,
    LOKI_COMMAND_SHELLCODE_EXECUTE = 0x04,
    LOKI_COMMAND_PERSIST = 0x05,
    LOKI_COMMAND_EXEC = 0x06
} loki_command_id;

typedef struct loki_frame_view {
    loki_message_kind kind;
    const uint8_t *body;
    size_t body_length;
} loki_frame_view;

typedef struct loki_writer {
    uint8_t *data;
    size_t capacity;
    size_t length;
} loki_writer;

typedef struct loki_reader {
    const uint8_t *data;
    size_t length;
    size_t offset;
} loki_reader;

bool loki_frame_encode(loki_message_kind kind,
                        const uint8_t *body,
                        size_t body_length,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length);
bool loki_frame_decode(const uint8_t *data,
                        size_t data_length,
                        loki_frame_view *frame);

void loki_writer_init(loki_writer *writer, uint8_t *data, size_t capacity);
bool loki_write_u8(loki_writer *writer, uint8_t value);
bool loki_write_u16(loki_writer *writer, uint16_t value);
bool loki_write_u32(loki_writer *writer, uint32_t value);
bool loki_write_u64(loki_writer *writer, uint64_t value);
bool loki_write_bytes(loki_writer *writer, const uint8_t *value, size_t length);
bool loki_write_text8(loki_writer *writer, const char *value, size_t length);
bool loki_write_text16(loki_writer *writer, const char *value, size_t length);

void loki_reader_init(loki_reader *reader, const uint8_t *data, size_t length);
bool loki_read_u8(loki_reader *reader, uint8_t *value);
bool loki_read_u16(loki_reader *reader, uint16_t *value);
bool loki_read_u32(loki_reader *reader, uint32_t *value);
bool loki_read_u64(loki_reader *reader, uint64_t *value);
bool loki_read_bytes(loki_reader *reader, uint8_t *value, size_t length);
bool loki_read_view(loki_reader *reader, const uint8_t **value, size_t length);
bool loki_read_text8(loki_reader *reader, const uint8_t **value, uint8_t *length);
bool loki_read_text16(loki_reader *reader, const uint8_t **value, uint16_t *length);
bool loki_reader_done(const loki_reader *reader);

#endif
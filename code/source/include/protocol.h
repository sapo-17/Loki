#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PROTOCOL_VERSION 4U
#define FRAME_HEADER_SIZE 12U
#define MAX_BODY 65536U
#define MAX_TASKS 8U
#define UUID_SIZE 16U
#define PROBE_RESULT_SIZE 16U
#define SHA256_SIZE 32U
#define OUTPUT_CHUNK_SIZE 60000U
#define EXEC_PROGRAM_CAPACITY 512U
#define EXEC_FLAGS_CAPACITY 512U
#define EXEC_COMMAND_CAPACITY 4096U
#define EXEC_DEFAULT_TIMEOUT 30U
#define EXEC_MAX_TIMEOUT 3600U
#define EXEC_DEFAULT_MAX_OUTPUT (4U * 1024U * 1024U)
#define EXEC_MAX_OUTPUT (16U * 1024U * 1024U)

#define FRAME_CAPACITY (FRAME_HEADER_SIZE + MAX_BODY)
#define WIRE_CAPACITY (FRAME_CAPACITY + 128U)
#define HTTP_TEXT_CAPACITY ((((WIRE_CAPACITY + 2U) / 3U) * 4U) + 64U)

#define PERSIST_INSTALL 1U
#define PERSIST_REMOVE 2U

typedef enum message_kind {
    CHECKIN_REQUEST = 0x01,
    TASK_REQUEST = 0x02,
    RESPONSE_REQUEST = 0x03,
    DOWNLOAD_REGISTER_REQUEST = 0x04,
    DOWNLOAD_CHUNK_REQUEST = 0x05,
    UPLOAD_CHUNK_REQUEST = 0x06,
    COMMAND_RESULT_REQUEST = 0x07,
    EXEC_OUTPUT_REQUEST = 0x08,
    EXEC_RESULT_REQUEST = 0x09,
    CHECKIN_RESPONSE = 0x81,
    TASK_RESPONSE = 0x82,
    RESPONSE_ACK = 0x83,
    DOWNLOAD_REGISTER_ACK = 0x84,
    DOWNLOAD_CHUNK_ACK = 0x85,
    UPLOAD_CHUNK_RESPONSE = 0x86,
    COMMAND_RESULT_ACK = 0x87,
    EXEC_OUTPUT_ACK = 0x88,
    EXEC_RESULT_ACK = 0x89
} message_kind;

typedef enum command_id {
    COMMAND_ENVIRONMENT_PROBE = 0x01,
    COMMAND_DOWNLOAD = 0x02,
    COMMAND_UPLOAD = 0x03,
    COMMAND_SHELLCODE_EXECUTE = 0x04,
    COMMAND_PERSIST = 0x05,
    COMMAND_EXEC = 0x06
} command_id;

typedef struct frame_view {
    message_kind kind;
    const uint8_t *body;
    size_t body_length;
} wire_frame_view;

typedef struct writer {
    uint8_t *data;
    size_t capacity;
    size_t length;
} wire_writer;

typedef struct reader {
    const uint8_t *data;
    size_t length;
    size_t offset;
} wire_reader;

bool frame_encode(message_kind kind,
                        const uint8_t *body,
                        size_t body_length,
                        uint8_t *output,
                        size_t output_capacity,
                        size_t *output_length);
bool frame_decode(const uint8_t *data,
                        size_t data_length,
                        wire_frame_view *frame);

void writer_init(wire_writer *writer, uint8_t *data, size_t capacity);
bool write_u8(wire_writer *writer, uint8_t value);
bool write_u16(wire_writer *writer, uint16_t value);
bool write_u32(wire_writer *writer, uint32_t value);
bool write_u64(wire_writer *writer, uint64_t value);
bool write_bytes(wire_writer *writer, const uint8_t *value, size_t length);
bool write_text8(wire_writer *writer, const char *value, size_t length);
bool write_text16(wire_writer *writer, const char *value, size_t length);

void reader_init(wire_reader *reader, const uint8_t *data, size_t length);
bool read_u8(wire_reader *reader, uint8_t *value);
bool read_u16(wire_reader *reader, uint16_t *value);
bool read_u32(wire_reader *reader, uint32_t *value);
bool read_u64(wire_reader *reader, uint64_t *value);
bool read_bytes(wire_reader *reader, uint8_t *value, size_t length);
bool read_view(wire_reader *reader, const uint8_t **value, size_t length);
bool read_text8(wire_reader *reader, const uint8_t **value, uint8_t *length);
bool read_text16(wire_reader *reader, const uint8_t **value, uint16_t *length);
bool reader_done(const wire_reader *reader);

#endif
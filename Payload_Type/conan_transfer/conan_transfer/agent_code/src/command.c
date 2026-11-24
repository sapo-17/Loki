#include "conan/command.h"

#include "conan/probe.h"
#include "conan/protocol.h"
#include "conan/sha256.h"
#include "conan/transfer.h"
#include "conan_config.h"

#include <windows.h>

#include <string.h>

static bool build_probe_response(const uint8_t task_uuid[CONAN_UUID_SIZE],
                                 const conan_probe_result *probe,
                                 uint8_t *frame,
                                 size_t frame_capacity,
                                 size_t *frame_length)
{
    uint8_t result[CONAN_PROBE_RESULT_SIZE];
    uint8_t body[CONAN_UUID_SIZE + 1U + CONAN_PROBE_RESULT_SIZE];
    size_t result_length = 0U;
    conan_writer writer;
    bool success;

    if (!conan_probe_encode(probe, result, sizeof(result), &result_length)) {
        return false;
    }
    conan_writer_init(&writer, body, sizeof(body));
    success = conan_write_bytes(&writer, task_uuid, CONAN_UUID_SIZE) &&
              conan_write_u8(&writer, 0U) &&
              conan_write_bytes(&writer, result, result_length) &&
              conan_frame_encode(CONAN_RESPONSE_REQUEST, body, writer.length,
                                 frame, frame_capacity, frame_length);
    SecureZeroMemory(result, sizeof(result));
    SecureZeroMemory(body, sizeof(body));
    return success;
}

static bool parse_one_byte_ack(const uint8_t *frame_data,
                               size_t frame_length,
                               conan_message_kind expected_kind)
{
    conan_frame_view frame;
    conan_reader reader;
    uint8_t status = 0U;
    if (!conan_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != expected_kind) {
        return false;
    }
    conan_reader_init(&reader, frame.body, frame.body_length);
    return conan_read_u8(&reader, &status) && status == 1U &&
           conan_reader_done(&reader);
}

static bool build_download_register(const conan_task *task,
                                    uint32_t total_chunks,
                                    uint8_t *frame,
                                    size_t capacity,
                                    size_t *length)
{
    uint8_t body[CONAN_UUID_SIZE + 8U + CONAN_TRANSFER_FILENAME_CAPACITY];
    conan_writer writer;
    conan_writer_init(&writer, body, sizeof(body));
    return conan_write_bytes(&writer, task->uuid, CONAN_UUID_SIZE) &&
           conan_write_u32(&writer, total_chunks) &&
           conan_write_u32(&writer, CONAN_TRANSFER_CHUNK_SIZE) &&
           conan_write_text8(&writer, task->filename, task->filename_length) &&
           conan_frame_encode(CONAN_DOWNLOAD_REGISTER_REQUEST,
                              body, writer.length, frame, capacity, length);
}

static bool parse_download_register_ack(const uint8_t *frame_data,
                                        size_t frame_length,
                                        uint8_t file_id[CONAN_UUID_SIZE])
{
    conan_frame_view frame;
    conan_reader reader;
    uint8_t status = 0U;
    if (!conan_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != CONAN_DOWNLOAD_REGISTER_ACK) {
        return false;
    }
    conan_reader_init(&reader, frame.body, frame.body_length);
    return conan_read_u8(&reader, &status) && status == 1U &&
           conan_read_bytes(&reader, file_id, CONAN_UUID_SIZE) &&
           conan_reader_done(&reader);
}

static bool build_download_chunk(const conan_task *task,
                                 const uint8_t file_id[CONAN_UUID_SIZE],
                                 uint32_t chunk_number,
                                 const uint8_t *data,
                                 uint16_t data_length,
                                 uint8_t *frame,
                                 size_t capacity,
                                 size_t *length)
{
    uint8_t body[CONAN_UUID_SIZE * 2U + 4U + 2U + CONAN_TRANSFER_CHUNK_SIZE];
    conan_writer writer;
    conan_writer_init(&writer, body, sizeof(body));
    return data_length > 0U && data_length <= CONAN_TRANSFER_CHUNK_SIZE &&
           conan_write_bytes(&writer, task->uuid, CONAN_UUID_SIZE) &&
           conan_write_bytes(&writer, file_id, CONAN_UUID_SIZE) &&
           conan_write_u32(&writer, chunk_number) &&
           conan_write_u16(&writer, data_length) &&
           conan_write_bytes(&writer, data, data_length) &&
           conan_frame_encode(CONAN_DOWNLOAD_CHUNK_REQUEST,
                              body, writer.length, frame, capacity, length);
}

static bool parse_download_chunk_ack(const uint8_t *frame_data,
                                     size_t frame_length,
                                     uint32_t expected_chunk)
{
    conan_frame_view frame;
    conan_reader reader;
    uint8_t status = 0U;
    uint32_t chunk_number = 0U;
    if (!conan_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != CONAN_DOWNLOAD_CHUNK_ACK) {
        return false;
    }
    conan_reader_init(&reader, frame.body, frame.body_length);
    return conan_read_u8(&reader, &status) && status == 1U &&
           conan_read_u32(&reader, &chunk_number) &&
           chunk_number == expected_chunk && conan_reader_done(&reader);
}

static bool build_upload_chunk_request(const conan_task *task,
                                       uint32_t chunk_number,
                                       uint8_t *frame,
                                       size_t capacity,
                                       size_t *length)
{
    uint8_t body[CONAN_UUID_SIZE * 2U + 4U];
    conan_writer writer;
    conan_writer_init(&writer, body, sizeof(body));
    return conan_write_bytes(&writer, task->uuid, CONAN_UUID_SIZE) &&
           conan_write_bytes(&writer, task->file_id, CONAN_UUID_SIZE) &&
           conan_write_u32(&writer, chunk_number) &&
           conan_frame_encode(CONAN_UPLOAD_CHUNK_REQUEST,
                              body, writer.length, frame, capacity, length);
}

static bool parse_upload_chunk_response(const uint8_t *frame_data,
                                        size_t frame_length,
                                        const conan_task *task,
                                        uint32_t expected_chunk,
                                        uint32_t *total_chunks,
                                        const uint8_t **data,
                                        uint16_t *data_length)
{
    conan_frame_view frame;
    conan_reader reader;
    uint8_t status = 0U;
    uint8_t file_id[CONAN_UUID_SIZE];
    uint32_t chunk_number = 0U;
    bool success;

    if (total_chunks == NULL || data == NULL || data_length == NULL ||
        !conan_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != CONAN_UPLOAD_CHUNK_RESPONSE) {
        return false;
    }
    conan_reader_init(&reader, frame.body, frame.body_length);
    success = conan_read_u8(&reader, &status) && status == 1U &&
              conan_read_bytes(&reader, file_id, CONAN_UUID_SIZE) &&
              memcmp(file_id, task->file_id, CONAN_UUID_SIZE) == 0 &&
              conan_read_u32(&reader, total_chunks) &&
              conan_read_u32(&reader, &chunk_number) &&
              chunk_number == expected_chunk &&
              conan_read_u16(&reader, data_length) &&
              *data_length > 0U &&
              *data_length <= CONAN_TRANSFER_CHUNK_SIZE &&
              conan_read_view(&reader, data, *data_length) &&
              conan_reader_done(&reader);
    SecureZeroMemory(file_id, sizeof(file_id));
    return success;
}

static bool build_command_result(const conan_task *task,
                                 bool success,
                                 uint64_t size,
                                 const uint8_t digest[CONAN_SHA256_SIZE],
                                 uint32_t error_code,
                                 uint8_t *frame,
                                 size_t capacity,
                                 size_t *length)
{
    uint8_t body[CONAN_UUID_SIZE + 2U + 8U + CONAN_SHA256_SIZE + 4U +
                 CONAN_TRANSFER_FILENAME_CAPACITY];
    uint8_t zero_digest[CONAN_SHA256_SIZE] = {0U};
    conan_writer writer;
    const uint8_t *selected_digest = success ? digest : zero_digest;
    bool encoded;

    conan_writer_init(&writer, body, sizeof(body));
    encoded = conan_write_bytes(&writer, task->uuid, CONAN_UUID_SIZE) &&
              conan_write_u8(&writer, (uint8_t)task->command) &&
              conan_write_u8(&writer, success ? (uint8_t)0U : (uint8_t)1U) &&
              conan_write_u64(&writer, size) &&
              conan_write_bytes(&writer, selected_digest, CONAN_SHA256_SIZE) &&
              conan_write_u32(&writer, error_code) &&
              conan_write_text8(&writer, task->filename, task->filename_length) &&
              conan_frame_encode(CONAN_COMMAND_RESULT_REQUEST,
                                 body, writer.length, frame, capacity, length);
    SecureZeroMemory(zero_digest, sizeof(zero_digest));
    SecureZeroMemory(body, sizeof(body));
    return encoded;
}

static bool send_command_result(conan_transport *transport,
                                const uint8_t callback_uuid[CONAN_UUID_SIZE],
                                const conan_task *task,
                                bool success,
                                uint64_t size,
                                const uint8_t digest[CONAN_SHA256_SIZE],
                                uint32_t error_code,
                                uint8_t *frame,
                                uint8_t *response)
{
    size_t frame_length = 0U;
    size_t response_length = 0U;
    return build_command_result(task, success, size, digest, error_code,
                                frame, CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                &frame_length) &&
           conan_transport_exchange(transport, callback_uuid,
                                    frame, frame_length, response,
                                    CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                    &response_length) &&
           parse_one_byte_ack(response, response_length,
                              CONAN_COMMAND_RESULT_ACK);
}

static bool digest_equal(const uint8_t *left, const uint8_t *right, size_t length)
{
    uint8_t difference = 0U;
    size_t index;
    for (index = 0U; index < length; ++index) {
        difference |= (uint8_t)(left[index] ^ right[index]);
    }
    return difference == 0U;
}

bool conan_command_execute_download(
    conan_transport *transport,
    const uint8_t callback_uuid[CONAN_UUID_SIZE],
    const conan_task *task,
    uint8_t *frame,
    uint8_t *response)
{
    conan_download_file download;
    conan_sha256 hash;
    uint8_t digest[CONAN_SHA256_SIZE];
    uint8_t file_id[CONAN_UUID_SIZE];
    uint8_t chunk[CONAN_TRANSFER_CHUNK_SIZE];
    char audit_filename[CONAN_TRANSFER_FILENAME_CAPACITY];
    uint64_t transferred = 0U;
    uint32_t total_chunks = 0U;
    uint32_t chunk_number;
    uint32_t error_code = CONAN_TRANSFER_ERROR_NONE;
    size_t frame_length = 0U;
    size_t response_length = 0U;
    bool file_open = false;
    bool hash_ready = false;
    bool audit_started = false;
    bool success = false;

    ZeroMemory(&download, sizeof(download));
    download.handle = INVALID_HANDLE_VALUE;
    ZeroMemory(&hash, sizeof(hash));
    ZeroMemory(digest, sizeof(digest));
    ZeroMemory(file_id, sizeof(file_id));
    ZeroMemory(audit_filename, sizeof(audit_filename));

    if (!conan_transfer_validate_filename((const uint8_t *)task->filename,
                                          task->filename_length,
                                          audit_filename)) {
        error_code = CONAN_TRANSFER_ERROR_FILENAME;
        (void)conan_transfer_audit(
            CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
            "download", "rejected-name", "error", 0U, NULL, error_code);
        goto finish;
    }
    audit_started = conan_transfer_audit(
        CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
        "download", audit_filename, "started", 0U, NULL,
        CONAN_TRANSFER_ERROR_NONE);
    if (!audit_started) {
        error_code = CONAN_TRANSFER_ERROR_AUDIT;
        goto finish;
    }
    if (!conan_transfer_open_download(CONAN_TRANSFER_ROOT,
                                      (const uint8_t *)task->filename,
                                      task->filename_length,
                                      CONAN_TRANSFER_MAX_FILE_SIZE,
                                      &download, &error_code)) {
        goto finish;
    }
    file_open = true;
    if (!conan_sha256_init(&hash)) {
        error_code = CONAN_TRANSFER_ERROR_INTEGRITY;
        goto finish;
    }
    hash_ready = true;
    total_chunks = (uint32_t)((download.size + CONAN_TRANSFER_CHUNK_SIZE - 1U) /
                              CONAN_TRANSFER_CHUNK_SIZE);
    if (!build_download_register(task, total_chunks, frame,
                                 CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                 &frame_length) ||
        !conan_transport_exchange(transport, callback_uuid,
                                  frame, frame_length, response,
                                  CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                  &response_length) ||
        !parse_download_register_ack(response, response_length, file_id)) {
        error_code = CONAN_TRANSFER_ERROR_PROTOCOL;
        goto finish;
    }
    for (chunk_number = 1U; chunk_number <= total_chunks; ++chunk_number) {
        uint64_t remaining = download.size - transferred;
        DWORD requested = remaining > CONAN_TRANSFER_CHUNK_SIZE ?
                          CONAN_TRANSFER_CHUNK_SIZE : (DWORD)remaining;
        DWORD read = 0U;
        if (ReadFile(download.handle, chunk, requested, &read, NULL) == FALSE ||
            read != requested || read == 0U ||
            !conan_sha256_update(&hash, chunk, read) ||
            !build_download_chunk(task, file_id, chunk_number, chunk,
                                  (uint16_t)read, frame,
                                  CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                  &frame_length) ||
            !conan_transport_exchange(transport, callback_uuid,
                                      frame, frame_length, response,
                                      CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                      &response_length) ||
            !parse_download_chunk_ack(response, response_length, chunk_number)) {
            error_code = CONAN_TRANSFER_ERROR_IO;
            goto finish;
        }
        transferred += read;
        SecureZeroMemory(chunk, sizeof(chunk));
    }
    if (transferred != download.size || !conan_sha256_final(&hash, digest)) {
        error_code = CONAN_TRANSFER_ERROR_INTEGRITY;
        goto finish;
    }
    success = conan_transfer_audit(
        CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
        "download", audit_filename, "success", transferred, digest,
        CONAN_TRANSFER_ERROR_NONE);
    if (!success) {
        error_code = CONAN_TRANSFER_ERROR_AUDIT;
    }

finish:
    if (!success && audit_started) {
        (void)conan_transfer_audit(
            CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
            "download", audit_filename, "error", transferred, NULL, error_code);
    }
    if (file_open) {
        conan_transfer_close_download(&download);
    }
    if (hash_ready) {
        conan_sha256_destroy(&hash);
    }
    if (!send_command_result(transport, callback_uuid, task, success,
                             transferred, digest, error_code, frame, response)) {
        success = false;
    }
    SecureZeroMemory(&download, sizeof(download));
    SecureZeroMemory(digest, sizeof(digest));
    SecureZeroMemory(file_id, sizeof(file_id));
    SecureZeroMemory(chunk, sizeof(chunk));
    SecureZeroMemory(audit_filename, sizeof(audit_filename));
    return success;
}

bool conan_command_execute_upload(
    conan_transport *transport,
    const uint8_t callback_uuid[CONAN_UUID_SIZE],
    const conan_task *task,
    uint8_t *frame,
    uint8_t *response)
{
    conan_upload_file upload;
    conan_sha256 hash;
    uint8_t digest[CONAN_SHA256_SIZE];
    char audit_filename[CONAN_TRANSFER_FILENAME_CAPACITY];
    uint64_t transferred = 0U;
    uint32_t total_chunks = 0U;
    uint32_t chunk_number;
    uint32_t error_code = CONAN_TRANSFER_ERROR_NONE;
    size_t frame_length = 0U;
    size_t response_length = 0U;
    bool upload_started = false;
    bool hash_ready = false;
    bool audit_started = false;
    bool success = false;

    ZeroMemory(&upload, sizeof(upload));
    upload.handle = INVALID_HANDLE_VALUE;
    ZeroMemory(&hash, sizeof(hash));
    ZeroMemory(digest, sizeof(digest));
    ZeroMemory(audit_filename, sizeof(audit_filename));

    if (!conan_transfer_validate_filename((const uint8_t *)task->filename,
                                          task->filename_length,
                                          audit_filename)) {
        error_code = CONAN_TRANSFER_ERROR_FILENAME;
        (void)conan_transfer_audit(
            CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
            "upload", "rejected-name", "error", 0U, NULL, error_code);
        goto finish;
    }
    audit_started = conan_transfer_audit(
        CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
        "upload", audit_filename, "started", task->expected_size, NULL,
        CONAN_TRANSFER_ERROR_NONE);
    if (!audit_started) {
        error_code = CONAN_TRANSFER_ERROR_AUDIT;
        goto finish;
    }
    if (!conan_transfer_begin_upload(CONAN_TRANSFER_ROOT,
                                     (const uint8_t *)task->filename,
                                     task->filename_length, task->uuid,
                                     task->expected_size,
                                     CONAN_TRANSFER_MAX_FILE_SIZE,
                                     &upload, &error_code)) {
        goto finish;
    }
    upload_started = true;
    if (!conan_sha256_init(&hash)) {
        error_code = CONAN_TRANSFER_ERROR_INTEGRITY;
        goto finish;
    }
    hash_ready = true;
    for (chunk_number = 1U; ; ++chunk_number) {
        uint32_t response_total = 0U;
        const uint8_t *chunk_data = NULL;
        uint16_t chunk_length = 0U;
        if (!build_upload_chunk_request(task, chunk_number, frame,
                                        CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                        &frame_length) ||
            !conan_transport_exchange(transport, callback_uuid,
                                      frame, frame_length, response,
                                      CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                      &response_length) ||
            !parse_upload_chunk_response(response, response_length, task,
                                         chunk_number, &response_total,
                                         &chunk_data, &chunk_length)) {
            error_code = CONAN_TRANSFER_ERROR_PROTOCOL;
            goto finish;
        }
        if (response_total == 0U ||
            response_total > (CONAN_TRANSFER_MAX_FILE_SIZE +
                              CONAN_TRANSFER_CHUNK_SIZE - 1U) /
                             CONAN_TRANSFER_CHUNK_SIZE ||
            (total_chunks != 0U && response_total != total_chunks)) {
            error_code = CONAN_TRANSFER_ERROR_PROTOCOL;
            goto finish;
        }
        total_chunks = response_total;
        if ((chunk_number < total_chunks &&
             chunk_length != CONAN_TRANSFER_CHUNK_SIZE) ||
            !conan_sha256_update(&hash, chunk_data, chunk_length) ||
            !conan_transfer_write_upload(&upload, chunk_data, chunk_length,
                                         &error_code)) {
            if (error_code == CONAN_TRANSFER_ERROR_NONE) {
                error_code = CONAN_TRANSFER_ERROR_INTEGRITY;
            }
            goto finish;
        }
        transferred = upload.written;
        if (chunk_number == total_chunks) {
            break;
        }
    }
    if (upload.written != task->expected_size ||
        !conan_sha256_final(&hash, digest) ||
        !digest_equal(digest, task->expected_sha256, CONAN_SHA256_SIZE)) {
        error_code = CONAN_TRANSFER_ERROR_INTEGRITY;
        goto finish;
    }
    if (!conan_transfer_commit_upload(&upload, &error_code)) {
        goto finish;
    }
    success = conan_transfer_audit(
        CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
        "upload", audit_filename, "success", transferred, digest,
        CONAN_TRANSFER_ERROR_NONE);
    if (!success) {
        error_code = CONAN_TRANSFER_ERROR_AUDIT;
    }

finish:
    if (!success && upload_started) {
        conan_transfer_abort_upload(&upload);
    }
    if (!success && audit_started) {
        (void)conan_transfer_audit(
            CONAN_TRANSFER_ROOT, CONAN_TRANSFER_AUDIT_FILENAME, task->uuid,
            "upload", audit_filename, "error", transferred, NULL, error_code);
    }
    if (hash_ready) {
        conan_sha256_destroy(&hash);
    }
    if (!send_command_result(transport, callback_uuid, task, success,
                             transferred, digest, error_code,
                             frame, response)) {
        success = false;
    }
    SecureZeroMemory(&upload, sizeof(upload));
    SecureZeroMemory(digest, sizeof(digest));
    SecureZeroMemory(audit_filename, sizeof(audit_filename));
    return success;
}

bool conan_command_execute_probe(
    conan_transport *transport,
    const uint8_t callback_uuid[CONAN_UUID_SIZE],
    const conan_task *task,
    uint8_t *frame,
    uint8_t *response)
{
    conan_probe_result probe;
    size_t frame_length = 0U;
    size_t response_length = 0U;
    bool success;

    ZeroMemory(&probe, sizeof(probe));
    conan_probe_collect(&probe);
    success = build_probe_response(task->uuid, &probe, frame,
                                   CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                   &frame_length) &&
              conan_transport_exchange(transport, callback_uuid,
                                       frame, frame_length, response,
                                       CONAN_FRAME_HEADER_SIZE + CONAN_MAX_BODY,
                                       &response_length) &&
              parse_one_byte_ack(response, response_length, CONAN_RESPONSE_ACK);
    SecureZeroMemory(&probe, sizeof(probe));
    return success;
}

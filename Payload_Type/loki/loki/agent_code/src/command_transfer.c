#include "loki/command.h"

#include "loki/chunk.h"
#include "loki/protocol.h"
#include "loki/sha256.h"
#include "loki/transfer.h"
#include "loki_config.h"

#include <windows.h>

#include <string.h>

static bool build_download_register(const loki_task *task,
                                    uint32_t total_chunks,
                                    uint8_t *frame,
                                    size_t capacity,
                                    size_t *length)
{
    uint8_t body[LOKI_UUID_SIZE + 8U + LOKI_FILENAME_CAPACITY];
    loki_writer writer;
    loki_writer_init(&writer, body, sizeof(body));
    return loki_write_bytes(&writer, task->uuid, LOKI_UUID_SIZE) &&
           loki_write_u32(&writer, total_chunks) &&
           loki_write_u32(&writer, LOKI_CHUNK_SIZE) &&
           loki_write_text8(&writer, task->filename, task->filename_length) &&
           loki_frame_encode(LOKI_DOWNLOAD_REGISTER_REQUEST,
                              body, writer.length, frame, capacity, length);
}

static bool parse_download_register_ack(const uint8_t *frame_data,
                                        size_t frame_length,
                                        uint8_t file_id[LOKI_UUID_SIZE])
{
    loki_frame_view frame;
    loki_reader reader;
    uint8_t status = 0U;
    if (!loki_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != LOKI_DOWNLOAD_REGISTER_ACK) {
        return false;
    }
    loki_reader_init(&reader, frame.body, frame.body_length);
    return loki_read_u8(&reader, &status) && status == 1U &&
           loki_read_bytes(&reader, file_id, LOKI_UUID_SIZE) &&
           loki_reader_done(&reader);
}

static bool build_download_chunk(const loki_task *task,
                                 const uint8_t file_id[LOKI_UUID_SIZE],
                                 uint32_t chunk_number,
                                 const uint8_t *data,
                                 uint16_t data_length,
                                 uint8_t *frame,
                                 size_t capacity,
                                 size_t *length)
{
    uint8_t body[LOKI_UUID_SIZE * 2U + 4U + 2U + LOKI_CHUNK_SIZE];
    loki_writer writer;
    loki_writer_init(&writer, body, sizeof(body));
    return data_length > 0U && data_length <= LOKI_CHUNK_SIZE &&
           loki_write_bytes(&writer, task->uuid, LOKI_UUID_SIZE) &&
           loki_write_bytes(&writer, file_id, LOKI_UUID_SIZE) &&
           loki_write_u32(&writer, chunk_number) &&
           loki_write_u16(&writer, data_length) &&
           loki_write_bytes(&writer, data, data_length) &&
           loki_frame_encode(LOKI_DOWNLOAD_CHUNK_REQUEST,
                              body, writer.length, frame, capacity, length);
}

static bool parse_download_chunk_ack(const uint8_t *frame_data,
                                     size_t frame_length,
                                     uint32_t expected_chunk)
{
    loki_frame_view frame;
    loki_reader reader;
    uint8_t status = 0U;
    uint32_t chunk_number = 0U;
    if (!loki_frame_decode(frame_data, frame_length, &frame) ||
        frame.kind != LOKI_DOWNLOAD_CHUNK_ACK) {
        return false;
    }
    loki_reader_init(&reader, frame.body, frame.body_length);
    return loki_read_u8(&reader, &status) && status == 1U &&
           loki_read_u32(&reader, &chunk_number) &&
           chunk_number == expected_chunk && loki_reader_done(&reader);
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

bool loki_command_download(loki_transport *transport,
                            const uint8_t callback_uuid[LOKI_UUID_SIZE],
                            const loki_task *task,
                            uint8_t *frame,
                            size_t frame_capacity,
                            uint8_t *response,
                            size_t response_capacity)
{
    loki_download_file download;
    loki_sha256 hash;
    uint8_t digest[LOKI_SHA256_SIZE];
    uint8_t file_id[LOKI_UUID_SIZE];
    uint8_t chunk[LOKI_CHUNK_SIZE];
    char audit_filename[LOKI_FILENAME_CAPACITY];
    uint64_t transferred = 0U;
    uint64_t total_chunks64 = 0U;
    uint32_t total_chunks = 0U;
    uint32_t chunk_number;
    uint32_t error_code = LOKI_ERROR_NONE;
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

    if (!loki_validate_filename((const uint8_t *)task->filename,
                                          task->filename_length,
                                          audit_filename)) {
        error_code = LOKI_ERROR_FILENAME;
        (void)loki_audit(
            LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
            "download", "rejected-name", "error", 0U, NULL, error_code);
        goto finish;
    }
    audit_started = loki_audit(
        LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
        "download", audit_filename, "started", 0U, NULL,
        LOKI_ERROR_NONE);
    if (!audit_started) {
        error_code = LOKI_ERROR_AUDIT;
        goto finish;
    }
    if (!loki_open_download(LOKI_ROOT,
                                      (const uint8_t *)task->filename,
                                      task->filename_length,
                                      &download, &error_code)) {
        goto finish;
    }
    file_open = true;
    if (!loki_sha256_init(&hash)) {
        error_code = LOKI_ERROR_INTEGRITY;
        goto finish;
    }
    hash_ready = true;
    total_chunks64 = download.size / LOKI_CHUNK_SIZE +
                     (download.size % LOKI_CHUNK_SIZE != 0U ? 1U : 0U);
    if (total_chunks64 == 0U || total_chunks64 > 0xffffffffULL) {
        error_code = LOKI_ERROR_SIZE;
        goto finish;
    }
    total_chunks = (uint32_t)total_chunks64;
    if (!build_download_register(task, total_chunks, frame, frame_capacity,
                                 &frame_length) ||
        !loki_transport_exchange(transport, callback_uuid,
                                  frame, frame_length, response,
                                  response_capacity, &response_length) ||
        !parse_download_register_ack(response, response_length, file_id)) {
        error_code = LOKI_ERROR_PROTOCOL;
        goto finish;
    }
    for (chunk_number = 1U; ; ++chunk_number) {
        uint64_t remaining = download.size - transferred;
        DWORD requested = remaining > LOKI_CHUNK_SIZE ?
                          LOKI_CHUNK_SIZE : (DWORD)remaining;
        DWORD read = 0U;
        if (ReadFile(download.handle, chunk, requested, &read, NULL) == FALSE ||
            read != requested || read == 0U ||
            !loki_sha256_update(&hash, chunk, read) ||
            !build_download_chunk(task, file_id, chunk_number, chunk,
                                  (uint16_t)read, frame, frame_capacity,
                                  &frame_length) ||
            !loki_transport_exchange(transport, callback_uuid,
                                      frame, frame_length, response,
                                      response_capacity, &response_length) ||
            !parse_download_chunk_ack(response, response_length, chunk_number)) {
            error_code = LOKI_ERROR_IO;
            goto finish;
        }
        transferred += read;
        SecureZeroMemory(chunk, sizeof(chunk));
        if (chunk_number == total_chunks) {
            break;
        }
    }
    if (transferred != download.size || !loki_sha256_final(&hash, digest)) {
        error_code = LOKI_ERROR_INTEGRITY;
        goto finish;
    }
    success = loki_audit(
        LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
        "download", audit_filename, "success", transferred, digest,
        LOKI_ERROR_NONE);
    if (!success) {
        error_code = LOKI_ERROR_AUDIT;
    }

finish:
    if (!success && audit_started) {
        (void)loki_audit(
            LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
            "download", audit_filename, "error", transferred, NULL, error_code);
    }
    if (file_open) {
        loki_close_download(&download);
    }
    if (hash_ready) {
        loki_sha256_destroy(&hash);
    }
    {
        bool delivered = loki_command_send_result(
            transport, callback_uuid, task, success, transferred, digest,
            error_code, audit_filename, frame, frame_capacity, response,
            response_capacity);
        SecureZeroMemory(&download, sizeof(download));
        SecureZeroMemory(digest, sizeof(digest));
        SecureZeroMemory(file_id, sizeof(file_id));
        SecureZeroMemory(chunk, sizeof(chunk));
        SecureZeroMemory(audit_filename, sizeof(audit_filename));
        return delivered;
    }
}

bool loki_command_upload(loki_transport *transport,
                          const uint8_t callback_uuid[LOKI_UUID_SIZE],
                          const loki_task *task,
                          uint8_t *frame,
                          size_t frame_capacity,
                          uint8_t *response,
                          size_t response_capacity)
{
    loki_upload_file upload;
    loki_sha256 hash;
    uint8_t digest[LOKI_SHA256_SIZE];
    char audit_filename[LOKI_FILENAME_CAPACITY];
    uint64_t transferred = 0U;
    uint32_t total_chunks = 0U;
    uint32_t chunk_number;
    uint32_t error_code = LOKI_ERROR_NONE;
    bool upload_started = false;
    bool hash_ready = false;
    bool audit_started = false;
    bool success = false;

    ZeroMemory(&upload, sizeof(upload));
    upload.handle = INVALID_HANDLE_VALUE;
    ZeroMemory(&hash, sizeof(hash));
    ZeroMemory(digest, sizeof(digest));
    ZeroMemory(audit_filename, sizeof(audit_filename));

    if (!loki_validate_filename((const uint8_t *)task->filename,
                                          task->filename_length,
                                          audit_filename)) {
        error_code = LOKI_ERROR_FILENAME;
        (void)loki_audit(
            LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
            "upload", "rejected-name", "error", 0U, NULL, error_code);
        goto finish;
    }
    audit_started = loki_audit(
        LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
        "upload", audit_filename, "started", task->expected_size, NULL,
        LOKI_ERROR_NONE);
    if (!audit_started) {
        error_code = LOKI_ERROR_AUDIT;
        goto finish;
    }
    if (!loki_begin_upload(LOKI_ROOT,
                                     (const uint8_t *)task->filename,
                                     task->filename_length, task->uuid,
                                     task->expected_size, &upload,
                                     &error_code)) {
        goto finish;
    }
    upload_started = true;
    if (!loki_sha256_init(&hash)) {
        error_code = LOKI_ERROR_INTEGRITY;
        goto finish;
    }
    hash_ready = true;
    for (chunk_number = 1U; ; ++chunk_number) {
        uint32_t response_total = 0U;
        const uint8_t *chunk_data = NULL;
        uint16_t chunk_length = 0U;
        if (!loki_chunk_receive(transport, callback_uuid, task, chunk_number,
                                 frame, frame_capacity, response,
                                 response_capacity, &response_total,
                                 &chunk_data, &chunk_length)) {
            error_code = LOKI_ERROR_PROTOCOL;
            goto finish;
        }
        if (response_total == 0U ||
            (total_chunks != 0U && response_total != total_chunks)) {
            error_code = LOKI_ERROR_PROTOCOL;
            goto finish;
        }
        total_chunks = response_total;
        if ((chunk_number < total_chunks &&
             chunk_length != LOKI_CHUNK_SIZE) ||
            !loki_sha256_update(&hash, chunk_data, chunk_length) ||
            !loki_write_upload(&upload, chunk_data, chunk_length,
                                         &error_code)) {
            if (error_code == LOKI_ERROR_NONE) {
                error_code = LOKI_ERROR_INTEGRITY;
            }
            goto finish;
        }
        transferred = upload.written;
        if (chunk_number == total_chunks) {
            break;
        }
    }
    if (upload.written != task->expected_size ||
        !loki_sha256_final(&hash, digest) ||
        !digest_equal(digest, task->expected_sha256, LOKI_SHA256_SIZE)) {
        error_code = LOKI_ERROR_INTEGRITY;
        goto finish;
    }
    if (!loki_commit_upload(&upload, &error_code)) {
        goto finish;
    }
    success = loki_audit(
        LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
        "upload", audit_filename, "success", transferred, digest,
        LOKI_ERROR_NONE);
    if (!success) {
        error_code = LOKI_ERROR_AUDIT;
    }

finish:
    if (!success && upload_started) {
        loki_abort_upload(&upload);
    }
    if (!success && audit_started) {
        (void)loki_audit(
            LOKI_ROOT, LOKI_AUDIT_FILENAME, task->uuid,
            "upload", audit_filename, "error", transferred, NULL, error_code);
    }
    if (hash_ready) {
        loki_sha256_destroy(&hash);
    }
    {
        bool delivered = loki_command_send_result(
            transport, callback_uuid, task, success, transferred, digest,
            error_code, audit_filename, frame, frame_capacity, response,
            response_capacity);
        SecureZeroMemory(&upload, sizeof(upload));
        SecureZeroMemory(digest, sizeof(digest));
        SecureZeroMemory(audit_filename, sizeof(audit_filename));
        return delivered;
    }
}
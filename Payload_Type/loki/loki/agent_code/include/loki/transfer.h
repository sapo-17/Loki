#ifndef LOKI_H
#define LOKI_H

#include "loki/protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>

#define LOKI_FILENAME_CAPACITY 256U
#define LOKI_PATH_CAPACITY 512U

typedef enum loki_error {
    LOKI_ERROR_NONE = 0,
    LOKI_ERROR_FILENAME = 1,
    LOKI_ERROR_ROOT = 2,
    LOKI_ERROR_OPEN = 3,
    LOKI_ERROR_FILE_TYPE = 4,
    LOKI_ERROR_LINK = 5,
    LOKI_ERROR_SIZE = 6,
    LOKI_ERROR_IO = 7,
    LOKI_ERROR_INTEGRITY = 8,
    LOKI_ERROR_EXISTS = 9,
    LOKI_ERROR_AUDIT = 10,
    LOKI_ERROR_PROTOCOL = 11
} loki_error;

typedef struct loki_download_file {
    HANDLE handle;
    uint64_t size;
    char filename[LOKI_FILENAME_CAPACITY];
} loki_download_file;

typedef struct loki_upload_file {
    HANDLE handle;
    HANDLE root_handle;
    bool owns_temporary;
    uint64_t expected_size;
    uint64_t written;
    wchar_t final_path[LOKI_PATH_CAPACITY];
    wchar_t temporary_path[LOKI_PATH_CAPACITY];
    char filename[LOKI_FILENAME_CAPACITY];
} loki_upload_file;

bool loki_validate_filename(const uint8_t *value,
                                      size_t length,
                                      char output[LOKI_FILENAME_CAPACITY]);
bool loki_open_download(const wchar_t *root,
                                  const uint8_t *filename,
                                  size_t filename_length,
                                  loki_download_file *download,
                                  uint32_t *error_code);
void loki_close_download(loki_download_file *download);
bool loki_begin_upload(const wchar_t *root,
                                 const uint8_t *filename,
                                 size_t filename_length,
                                 const uint8_t task_uuid[LOKI_UUID_SIZE],
                                 uint64_t expected_size,
                                 loki_upload_file *upload,
                                 uint32_t *error_code);
bool loki_write_upload(loki_upload_file *upload,
                                 const uint8_t *data,
                                 size_t length,
                                 uint32_t *error_code);
bool loki_commit_upload(loki_upload_file *upload, uint32_t *error_code);
void loki_abort_upload(loki_upload_file *upload);
bool loki_audit(const wchar_t *root,
                          const wchar_t *audit_filename,
                          const uint8_t task_uuid[LOKI_UUID_SIZE],
                          const char *operation,
                          const char *filename,
                          const char *status,
                          uint64_t size,
                          const uint8_t digest[LOKI_SHA256_SIZE],
                          uint32_t error_code);

#endif
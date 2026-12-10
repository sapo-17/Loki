#ifndef TRANSFER_H
#define TRANSFER_H

#include "protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>

#define FILENAME_CAPACITY 256U
#define PATH_CAPACITY 512U

typedef enum error {
    TRANSFER_ERROR_NONE = 0,
    TRANSFER_ERROR_FILENAME = 1,
    TRANSFER_ERROR_ROOT = 2,
    TRANSFER_ERROR_OPEN = 3,
    TRANSFER_ERROR_FILE_TYPE = 4,
    TRANSFER_ERROR_LINK = 5,
    TRANSFER_ERROR_SIZE = 6,
    TRANSFER_ERROR_IO = 7,
    TRANSFER_ERROR_INTEGRITY = 8,
    TRANSFER_ERROR_EXISTS = 9,
    TRANSFER_ERROR_AUDIT = 10,
    TRANSFER_ERROR_PROTOCOL = 11
} error;

typedef struct download_file {
    HANDLE handle;
    uint64_t size;
    char filename[FILENAME_CAPACITY];
} download_file;

typedef struct upload_file {
    HANDLE handle;
    HANDLE root_handle;
    bool owns_temporary;
    uint64_t expected_size;
    uint64_t written;
    wchar_t final_path[PATH_CAPACITY];
    wchar_t temporary_path[PATH_CAPACITY];
    char filename[FILENAME_CAPACITY];
} upload_file;

bool validate_filename(const uint8_t *value,
                                      size_t length,
                                      char output[FILENAME_CAPACITY]);
bool open_download(const wchar_t *root,
                                  const uint8_t *filename,
                                  size_t filename_length,
                                  download_file *download,
                                  uint32_t *error_code);
void close_download(download_file *download);
bool begin_upload(const wchar_t *root,
                                 const uint8_t *filename,
                                 size_t filename_length,
                                 const uint8_t task_uuid[UUID_SIZE],
                                 uint64_t expected_size,
                                 upload_file *upload,
                                 uint32_t *error_code);
bool write_upload(upload_file *upload,
                                 const uint8_t *data,
                                 size_t length,
                                 uint32_t *error_code);
bool commit_upload(upload_file *upload, uint32_t *error_code);
void abort_upload(upload_file *upload);
bool audit(const wchar_t *root,
                          const wchar_t *audit_filename,
                          const uint8_t task_uuid[UUID_SIZE],
                          const char *operation,
                          const char *filename,
                          const char *status,
                          uint64_t size,
                          const uint8_t digest[SHA256_SIZE],
                          uint32_t error_code);

#endif
#ifndef CONAN_TRANSFER_H
#define CONAN_TRANSFER_H

#include "conan/protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>

#define CONAN_TRANSFER_FILENAME_CAPACITY 65U
#define CONAN_TRANSFER_PATH_CAPACITY 512U

typedef enum conan_transfer_error {
    CONAN_TRANSFER_ERROR_NONE = 0,
    CONAN_TRANSFER_ERROR_FILENAME = 1,
    CONAN_TRANSFER_ERROR_ROOT = 2,
    CONAN_TRANSFER_ERROR_OPEN = 3,
    CONAN_TRANSFER_ERROR_FILE_TYPE = 4,
    CONAN_TRANSFER_ERROR_LINK = 5,
    CONAN_TRANSFER_ERROR_SIZE = 6,
    CONAN_TRANSFER_ERROR_IO = 7,
    CONAN_TRANSFER_ERROR_INTEGRITY = 8,
    CONAN_TRANSFER_ERROR_EXISTS = 9,
    CONAN_TRANSFER_ERROR_AUDIT = 10,
    CONAN_TRANSFER_ERROR_PROTOCOL = 11
} conan_transfer_error;

typedef struct conan_download_file {
    HANDLE handle;
    uint64_t size;
    char filename[CONAN_TRANSFER_FILENAME_CAPACITY];
} conan_download_file;

typedef struct conan_upload_file {
    HANDLE handle;
    HANDLE root_handle;
    bool owns_temporary;
    uint64_t expected_size;
    uint64_t written;
    wchar_t final_path[CONAN_TRANSFER_PATH_CAPACITY];
    wchar_t temporary_path[CONAN_TRANSFER_PATH_CAPACITY];
    char filename[CONAN_TRANSFER_FILENAME_CAPACITY];
} conan_upload_file;

bool conan_transfer_validate_filename(const uint8_t *value,
                                      size_t length,
                                      char output[CONAN_TRANSFER_FILENAME_CAPACITY]);
bool conan_transfer_open_download(const wchar_t *root,
                                  const uint8_t *filename,
                                  size_t filename_length,
                                  uint64_t maximum_size,
                                  conan_download_file *download,
                                  uint32_t *error_code);
void conan_transfer_close_download(conan_download_file *download);
bool conan_transfer_begin_upload(const wchar_t *root,
                                 const uint8_t *filename,
                                 size_t filename_length,
                                 const uint8_t task_uuid[CONAN_UUID_SIZE],
                                 uint64_t expected_size,
                                 uint64_t maximum_size,
                                 conan_upload_file *upload,
                                 uint32_t *error_code);
bool conan_transfer_write_upload(conan_upload_file *upload,
                                 const uint8_t *data,
                                 size_t length,
                                 uint32_t *error_code);
bool conan_transfer_commit_upload(conan_upload_file *upload, uint32_t *error_code);
void conan_transfer_abort_upload(conan_upload_file *upload);
bool conan_transfer_audit(const wchar_t *root,
                          const wchar_t *audit_filename,
                          const uint8_t task_uuid[CONAN_UUID_SIZE],
                          const char *operation,
                          const char *filename,
                          const char *status,
                          uint64_t size,
                          const uint8_t digest[CONAN_SHA256_SIZE],
                          uint32_t error_code);

#endif

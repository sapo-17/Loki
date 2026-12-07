#include "loki/transfer.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define LOKI_UUID_TEXT_CAPACITY 37U
#define LOKI_AUDIT_LINE_CAPACITY 768U

static bool reserved_device_name(const char *value, size_t length)
{
    static const char *const devices[] = {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };
    size_t stem_length = 0U;
    size_t index;

    while (stem_length < length && value[stem_length] != '.') {
        ++stem_length;
    }
    for (index = 0U; index < sizeof(devices) / sizeof(devices[0]); ++index) {
        if (strlen(devices[index]) == stem_length &&
            _strnicmp(value, devices[index], stem_length) == 0) {
            return true;
        }
    }
    return false;
}

bool loki_validate_filename(const uint8_t *value,
                                      size_t length,
                                      char output[LOKI_FILENAME_CAPACITY])
{
    size_t index;

    if (value == NULL || output == NULL || length == 0U ||
        length >= LOKI_FILENAME_CAPACITY) {
        return false;
    }
    for (index = 0U; index < length; ++index) {
        uint8_t character = value[index];
        if (character < 0x20U || character > 0x7eU ||
            character == (uint8_t)'\\' || character == (uint8_t)'/' ||
            character == (uint8_t)':' || character == (uint8_t)'*' ||
            character == (uint8_t)'?' || character == (uint8_t)'"' ||
            character == (uint8_t)'<' || character == (uint8_t)'>' ||
            character == (uint8_t)'|') {
            return false;
        }
    }
    if ((length == 1U && value[0] == (uint8_t)'.') ||
        (length == 2U && value[0] == (uint8_t)'.' &&
         value[1] == (uint8_t)'.') ||
        value[length - 1U] == (uint8_t)' ' ||
        value[length - 1U] == (uint8_t)'.') {
        return false;
    }
    memcpy(output, value, length);
    output[length] = '\0';
    return !reserved_device_name(output, length);
}

static bool ascii_to_wide(const char *input, wchar_t *output, size_t capacity)
{
    size_t index;
    size_t length;

    if (input == NULL || output == NULL) {
        return false;
    }
    length = strlen(input);
    if (length + 1U > capacity) {
        return false;
    }
    for (index = 0U; index < length; ++index) {
        output[index] = (wchar_t)(uint8_t)input[index];
    }
    output[length] = L'\0';
    return true;
}

static bool join_path(const wchar_t *root,
                      const wchar_t *name,
                      wchar_t output[LOKI_PATH_CAPACITY])
{
    int written;
    if (root == NULL || name == NULL || output == NULL) {
        return false;
    }
    written = swprintf(output, LOKI_PATH_CAPACITY, L"%ls\\%ls", root, name);
    return written > 0 && (size_t)written < LOKI_PATH_CAPACITY;
}

static bool open_root(const wchar_t *root,
                      HANDLE *handle,
                      wchar_t canonical[LOKI_PATH_CAPACITY])
{
    FILE_ATTRIBUTE_TAG_INFO attributes;
    DWORD length;

    if (root == NULL || handle == NULL || canonical == NULL) {
        return false;
    }
    *handle = CreateFileW(root, FILE_READ_ATTRIBUTES,
                          FILE_SHARE_READ | FILE_SHARE_WRITE,
                          NULL, OPEN_EXISTING,
                          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                          NULL);
    if (*handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (GetFileInformationByHandleEx(*handle, FileAttributeTagInfo,
                                     &attributes, sizeof(attributes)) == FALSE ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        CloseHandle(*handle);
        *handle = INVALID_HANDLE_VALUE;
        return false;
    }
    length = GetFinalPathNameByHandleW(*handle, canonical,
                                       LOKI_PATH_CAPACITY,
                                       FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (length == 0U || length >= LOKI_PATH_CAPACITY) {
        CloseHandle(*handle);
        *handle = INVALID_HANDLE_VALUE;
        return false;
    }
    return true;
}

static bool verify_regular_child(HANDLE file,
                                 const wchar_t *canonical_root,
                                 const wchar_t *filename,
                                 uint64_t *size,
                                 uint32_t *error_code)
{
    FILE_ATTRIBUTE_TAG_INFO attributes;
    BY_HANDLE_FILE_INFORMATION information;
    wchar_t canonical_file[LOKI_PATH_CAPACITY];
    DWORD final_length;
    size_t root_length;
    ULARGE_INTEGER file_size;

    if (GetFileInformationByHandleEx(file, FileAttributeTagInfo,
                                     &attributes, sizeof(attributes)) == FALSE ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U ||
        (attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        *error_code = LOKI_ERROR_FILE_TYPE;
        return false;
    }
    if (GetFileInformationByHandle(file, &information) == FALSE) {
        *error_code = LOKI_ERROR_IO;
        return false;
    }
    if (information.nNumberOfLinks != 1U) {
        *error_code = LOKI_ERROR_LINK;
        return false;
    }
    final_length = GetFinalPathNameByHandleW(file, canonical_file,
                                             LOKI_PATH_CAPACITY,
                                             FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    root_length = wcslen(canonical_root);
    if (final_length == 0U || final_length >= LOKI_PATH_CAPACITY ||
        (size_t)final_length != root_length + 1U + wcslen(filename) ||
        _wcsnicmp(canonical_file, canonical_root, root_length) != 0 ||
        canonical_file[root_length] != L'\\' ||
        _wcsicmp(canonical_file + root_length + 1U, filename) != 0) {
        *error_code = LOKI_ERROR_LINK;
        return false;
    }
    file_size.LowPart = information.nFileSizeLow;
    file_size.HighPart = information.nFileSizeHigh;
    if (size != NULL) {
        *size = file_size.QuadPart;
    }
    return true;
}

bool loki_open_download(const wchar_t *root,
                                  const uint8_t *filename,
                                  size_t filename_length,
                                  loki_download_file *download,
                                  uint32_t *error_code)
{
    HANDLE root_handle = INVALID_HANDLE_VALUE;
    wchar_t canonical_root[LOKI_PATH_CAPACITY];
    wchar_t wide_filename[LOKI_FILENAME_CAPACITY];
    wchar_t path[LOKI_PATH_CAPACITY];
    bool success = false;

    if (download == NULL || error_code == NULL) {
        return false;
    }
    ZeroMemory(download, sizeof(*download));
    download->handle = INVALID_HANDLE_VALUE;
    *error_code = LOKI_ERROR_NONE;
    if (!loki_validate_filename(filename, filename_length,
                                          download->filename) ||
        !ascii_to_wide(download->filename, wide_filename,
                       LOKI_FILENAME_CAPACITY)) {
        *error_code = LOKI_ERROR_FILENAME;
        return false;
    }
    if (!open_root(root, &root_handle, canonical_root)) {
        *error_code = LOKI_ERROR_ROOT;
        return false;
    }
    if (!join_path(root, wide_filename, path)) {
        *error_code = LOKI_ERROR_ROOT;
        goto cleanup;
    }
    download->handle = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ,
                                    NULL, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL |
                                    FILE_FLAG_OPEN_REPARSE_POINT |
                                    FILE_FLAG_SEQUENTIAL_SCAN,
                                    NULL);
    if (download->handle == INVALID_HANDLE_VALUE) {
        *error_code = LOKI_ERROR_OPEN;
        goto cleanup;
    }
    if (!verify_regular_child(download->handle, canonical_root, wide_filename,
                              &download->size, error_code)) {
        goto cleanup;
    }
    if (download->size == 0U) {
        *error_code = LOKI_ERROR_SIZE;
        goto cleanup;
    }
    success = true;

cleanup:
    CloseHandle(root_handle);
    if (!success) {
        loki_close_download(download);
    }
    SecureZeroMemory(canonical_root, sizeof(canonical_root));
    SecureZeroMemory(wide_filename, sizeof(wide_filename));
    SecureZeroMemory(path, sizeof(path));
    return success;
}

void loki_close_download(loki_download_file *download)
{
    if (download == NULL) {
        return;
    }
    if (download->handle != NULL && download->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(download->handle);
    }
    SecureZeroMemory(download, sizeof(*download));
    download->handle = INVALID_HANDLE_VALUE;
}

static void uuid_compact(const uint8_t uuid[LOKI_UUID_SIZE],
                         wchar_t output[33])
{
    static const wchar_t hex[] = L"0123456789abcdef";
    size_t index;
    for (index = 0U; index < LOKI_UUID_SIZE; ++index) {
        output[index * 2U] = hex[uuid[index] >> 4U];
        output[index * 2U + 1U] = hex[uuid[index] & 0x0fU];
    }
    output[32] = L'\0';
}

bool loki_begin_upload(const wchar_t *root,
                                 const uint8_t *filename,
                                 size_t filename_length,
                                 const uint8_t task_uuid[LOKI_UUID_SIZE],
                                 uint64_t expected_size,
                                 loki_upload_file *upload,
                                 uint32_t *error_code)
{
    HANDLE root_handle = INVALID_HANDLE_VALUE;
    wchar_t canonical_root[LOKI_PATH_CAPACITY];
    wchar_t wide_filename[LOKI_FILENAME_CAPACITY];
    wchar_t compact_uuid[33];
    wchar_t temporary_name[LOKI_FILENAME_CAPACITY + 40U];
    int written;
    bool success = false;

    if (upload == NULL || error_code == NULL || task_uuid == NULL) {
        return false;
    }
    ZeroMemory(upload, sizeof(*upload));
    upload->handle = INVALID_HANDLE_VALUE;
    upload->root_handle = INVALID_HANDLE_VALUE;
    *error_code = LOKI_ERROR_NONE;
    if (expected_size == 0U) {
        *error_code = LOKI_ERROR_SIZE;
        return false;
    }
    if (!loki_validate_filename(filename, filename_length,
                                          upload->filename) ||
        !ascii_to_wide(upload->filename, wide_filename,
                       LOKI_FILENAME_CAPACITY)) {
        *error_code = LOKI_ERROR_FILENAME;
        return false;
    }
    if (!open_root(root, &root_handle, canonical_root)) {
        *error_code = LOKI_ERROR_ROOT;
        return false;
    }
    if (!join_path(root, wide_filename, upload->final_path)) {
        *error_code = LOKI_ERROR_ROOT;
        goto cleanup;
    }
    uuid_compact(task_uuid, compact_uuid);
    written = swprintf(temporary_name,
                       LOKI_FILENAME_CAPACITY + 40U,
                       L".%ls.part-%ls", wide_filename, compact_uuid);
    if (written <= 0 || (size_t)written >= LOKI_FILENAME_CAPACITY + 40U ||
        !join_path(root, temporary_name, upload->temporary_path)) {
        *error_code = LOKI_ERROR_ROOT;
        goto cleanup;
    }
    upload->handle = CreateFileW(upload->temporary_path,
                                  GENERIC_READ | GENERIC_WRITE,
                                  0U, NULL, CREATE_NEW,
                                  FILE_ATTRIBUTE_TEMPORARY |
                                  FILE_FLAG_WRITE_THROUGH |
                                  FILE_FLAG_OPEN_REPARSE_POINT,
                                  NULL);
    if (upload->handle == INVALID_HANDLE_VALUE) {
        *error_code = GetLastError() == ERROR_FILE_EXISTS ?
                      LOKI_ERROR_EXISTS : LOKI_ERROR_OPEN;
        goto cleanup;
    }
    upload->owns_temporary = true;
    if (!verify_regular_child(upload->handle, canonical_root, temporary_name,
                              NULL, error_code)) {
        goto cleanup;
    }
    upload->root_handle = root_handle;
    root_handle = INVALID_HANDLE_VALUE;
    upload->expected_size = expected_size;
    success = true;

cleanup:
    if (root_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(root_handle);
    }
    if (!success) {
        loki_abort_upload(upload);
    }
    SecureZeroMemory(canonical_root, sizeof(canonical_root));
    SecureZeroMemory(wide_filename, sizeof(wide_filename));
    SecureZeroMemory(compact_uuid, sizeof(compact_uuid));
    SecureZeroMemory(temporary_name, sizeof(temporary_name));
    return success;
}

bool loki_write_upload(loki_upload_file *upload,
                                 const uint8_t *data,
                                 size_t length,
                                 uint32_t *error_code)
{
    DWORD written = 0U;
    if (upload == NULL || upload->handle == INVALID_HANDLE_VALUE ||
        data == NULL || length == 0U || length > MAXDWORD ||
        upload->written > upload->expected_size ||
        length > upload->expected_size - upload->written) {
        if (error_code != NULL) {
            *error_code = LOKI_ERROR_SIZE;
        }
        return false;
    }
    if (WriteFile(upload->handle, data, (DWORD)length, &written, NULL) == FALSE ||
        written != (DWORD)length) {
        if (error_code != NULL) {
            *error_code = LOKI_ERROR_IO;
        }
        return false;
    }
    upload->written += (uint64_t)length;
    return true;
}

bool loki_commit_upload(loki_upload_file *upload, uint32_t *error_code)
{
    DWORD move_error;
    if (upload == NULL || error_code == NULL || upload->handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (upload->written != upload->expected_size) {
        *error_code = LOKI_ERROR_SIZE;
        return false;
    }
    if (FlushFileBuffers(upload->handle) == FALSE) {
        *error_code = LOKI_ERROR_IO;
        return false;
    }
    CloseHandle(upload->handle);
    upload->handle = INVALID_HANDLE_VALUE;
    if (MoveFileExW(upload->temporary_path, upload->final_path,
                    MOVEFILE_WRITE_THROUGH) == FALSE) {
        move_error = GetLastError();
        *error_code = move_error == ERROR_ALREADY_EXISTS ||
                      move_error == ERROR_FILE_EXISTS ?
                      LOKI_ERROR_EXISTS : LOKI_ERROR_IO;
        return false;
    }
    upload->owns_temporary = false;
    upload->temporary_path[0] = L'\0';
    CloseHandle(upload->root_handle);
    upload->root_handle = INVALID_HANDLE_VALUE;
    return true;
}

void loki_abort_upload(loki_upload_file *upload)
{
    if (upload == NULL) {
        return;
    }
    if (upload->handle != NULL && upload->handle != INVALID_HANDLE_VALUE) {
        CloseHandle(upload->handle);
    }
    if (upload->owns_temporary && upload->temporary_path[0] != L'\0') {
        DeleteFileW(upload->temporary_path);
    }
    if (upload->root_handle != NULL &&
        upload->root_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(upload->root_handle);
    }
    SecureZeroMemory(upload, sizeof(*upload));
    upload->handle = INVALID_HANDLE_VALUE;
    upload->root_handle = INVALID_HANDLE_VALUE;
}

static void uuid_text(const uint8_t uuid[LOKI_UUID_SIZE],
                      char output[LOKI_UUID_TEXT_CAPACITY])
{
    static const char hex[] = "0123456789abcdef";
    size_t input_index;
    size_t output_index = 0U;
    for (input_index = 0U; input_index < LOKI_UUID_SIZE; ++input_index) {
        if (input_index == 4U || input_index == 6U ||
            input_index == 8U || input_index == 10U) {
            output[output_index++] = '-';
        }
        output[output_index++] = hex[uuid[input_index] >> 4U];
        output[output_index++] = hex[uuid[input_index] & 0x0fU];
    }
    output[output_index] = '\0';
}

static void digest_text(const uint8_t digest[LOKI_SHA256_SIZE], char output[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t index;
    if (digest == NULL) {
        output[0] = '\0';
        return;
    }
    for (index = 0U; index < LOKI_SHA256_SIZE; ++index) {
        output[index * 2U] = hex[digest[index] >> 4U];
        output[index * 2U + 1U] = hex[digest[index] & 0x0fU];
    }
    output[64] = '\0';
}

bool loki_audit(const wchar_t *root,
                          const wchar_t *audit_filename,
                          const uint8_t task_uuid[LOKI_UUID_SIZE],
                          const char *operation,
                          const char *filename,
                          const char *status,
                          uint64_t size,
                          const uint8_t digest[LOKI_SHA256_SIZE],
                          uint32_t error_code)
{
    HANDLE root_handle = INVALID_HANDLE_VALUE;
    HANDLE audit = INVALID_HANDLE_VALUE;
    wchar_t canonical_root[LOKI_PATH_CAPACITY];
    wchar_t path[LOKI_PATH_CAPACITY];
    char task_text[LOKI_UUID_TEXT_CAPACITY];
    char hash_text[65];
    char line[LOKI_AUDIT_LINE_CAPACITY];
    SYSTEMTIME now;
    DWORD written = 0U;
    int line_length;
    uint32_t verification_error = LOKI_ERROR_NONE;
    bool success = false;

    if (root == NULL || audit_filename == NULL || task_uuid == NULL ||
        operation == NULL || filename == NULL || status == NULL ||
        !open_root(root, &root_handle, canonical_root) ||
        !join_path(root, audit_filename, path)) {
        goto cleanup;
    }
    audit = CreateFileW(path, FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ, NULL, OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH |
                        FILE_FLAG_OPEN_REPARSE_POINT,
                        NULL);
    if (audit == INVALID_HANDLE_VALUE ||
        !verify_regular_child(audit, canonical_root, audit_filename,
                              NULL, &verification_error)) {
        goto cleanup;
    }
    uuid_text(task_uuid, task_text);
    digest_text(digest, hash_text);
    GetSystemTime(&now);
    line_length = snprintf(
        line, sizeof(line),
        "{\"utc\":\"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ\","
        "\"task_id\":\"%s\",\"operation\":\"%s\","
        "\"filename\":\"%s\",\"status\":\"%s\","
        "\"bytes\":%llu,\"sha256\":%s%s%s,\"error_code\":%lu}\n",
        (unsigned int)now.wYear, (unsigned int)now.wMonth,
        (unsigned int)now.wDay, (unsigned int)now.wHour,
        (unsigned int)now.wMinute, (unsigned int)now.wSecond,
        (unsigned int)now.wMilliseconds, task_text, operation,
        filename, status, (unsigned long long)size,
        digest == NULL ? "" : "\"", digest == NULL ? "null" : hash_text,
        digest == NULL ? "" : "\"", (unsigned long)error_code);
    if (line_length <= 0 || (size_t)line_length >= sizeof(line) ||
        WriteFile(audit, line, (DWORD)line_length, &written, NULL) == FALSE ||
        written != (DWORD)line_length || FlushFileBuffers(audit) == FALSE) {
        goto cleanup;
    }
    success = true;

cleanup:
    if (audit != INVALID_HANDLE_VALUE) {
        CloseHandle(audit);
    }
    if (root_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(root_handle);
    }
    SecureZeroMemory(canonical_root, sizeof(canonical_root));
    SecureZeroMemory(path, sizeof(path));
    SecureZeroMemory(task_text, sizeof(task_text));
    SecureZeroMemory(hash_text, sizeof(hash_text));
    SecureZeroMemory(line, sizeof(line));
    return success;
}

#include "loki/sha256.h"
#include "loki/transfer.h"

#include <windows.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2U
#endif

static const uint8_t FIXTURE[] = "synthetic-transfer-fixture";
static const uint8_t FIXTURE_SHA256[LOKI_SHA256_SIZE] = {
    0x76U, 0x03U, 0xfdU, 0x20U, 0x88U, 0xc3U, 0xc5U, 0x8dU,
    0xc7U, 0x3aU, 0x01U, 0x9fU, 0x7fU, 0x0cU, 0xddU, 0x2eU,
    0x71U, 0x20U, 0x86U, 0x47U, 0xa4U, 0xf6U, 0xc0U, 0x01U,
    0x5dU, 0x85U, 0x4cU, 0x55U, 0xa3U, 0xbfU, 0x7dU, 0x3fU,
};

static void expect(bool condition, const wchar_t *name, int *failures)
{
    if (condition) {
        wprintf(L"PASS %ls\n", name);
    } else {
        fwprintf(stderr, L"FAIL %ls (win32=%lu)\n", name, GetLastError());
        *failures += 1;
    }
}

static bool make_path(const wchar_t *root, const wchar_t *name,
                      wchar_t output[LOKI_PATH_CAPACITY])
{
    int length = swprintf(output, LOKI_PATH_CAPACITY,
                          L"%ls\\%ls", root, name);
    return length > 0 && (size_t)length < LOKI_PATH_CAPACITY;
}

static bool write_fixture(const wchar_t *path)
{
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0U, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written = 0U;
    bool success;
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    success = WriteFile(file, FIXTURE, (DWORD)(sizeof(FIXTURE) - 1U),
                        &written, NULL) != FALSE &&
              written == (DWORD)(sizeof(FIXTURE) - 1U) &&
              FlushFileBuffers(file) != FALSE;
    CloseHandle(file);
    return success;
}

static bool fixture_matches(const wchar_t *path)
{
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    uint8_t buffer[sizeof(FIXTURE) - 1U];
    DWORD read = 0U;
    bool success;
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    success = ReadFile(file, buffer, (DWORD)sizeof(buffer), &read, NULL) != FALSE &&
              read == (DWORD)sizeof(buffer) &&
              memcmp(buffer, FIXTURE, sizeof(buffer)) == 0;
    CloseHandle(file);
    SecureZeroMemory(buffer, sizeof(buffer));
    return success;
}

static bool hash_fixture(uint8_t digest[LOKI_SHA256_SIZE])
{
    loki_sha256 hash;
    bool success;
    ZeroMemory(&hash, sizeof(hash));
    if (!loki_sha256_init(&hash)) {
        return false;
    }
    success = loki_sha256_update(&hash, FIXTURE, sizeof(FIXTURE) - 1U) &&
              loki_sha256_final(&hash, digest);
    loki_sha256_destroy(&hash);
    return success;
}

int wmain(int argc, wchar_t **argv)
{
    static const uint8_t source_name[] = "synthetic-source.txt";
    static const uint8_t missing_name[] = "synthetic-missing.txt";
    static const uint8_t hardlink_name[] = "synthetic-hardlink.txt";
    static const uint8_t symlink_name[] = "synthetic-symlink.txt";
    static const uint8_t upload_name[] = "synthetic-upload.bin";
    static const uint8_t incomplete_name[] = "synthetic-incomplete.bin";
    static const uint8_t traversal_name[] = "../synthetic-source.txt";
    uint8_t task_uuid[LOKI_UUID_SIZE] = {0U};
    uint8_t second_task_uuid[LOKI_UUID_SIZE] = {1U};
    uint8_t digest[LOKI_SHA256_SIZE];
    wchar_t temp[LOKI_PATH_CAPACITY];
    wchar_t root[LOKI_PATH_CAPACITY];
    wchar_t source_path[LOKI_PATH_CAPACITY];
    wchar_t hardlink_path[LOKI_PATH_CAPACITY];
    wchar_t symlink_path[LOKI_PATH_CAPACITY];
    wchar_t upload_path[LOKI_PATH_CAPACITY];
    wchar_t incomplete_path[LOKI_PATH_CAPACITY];
    wchar_t audit_path[LOKI_PATH_CAPACITY];
    wchar_t partial_path[LOKI_PATH_CAPACITY];
    loki_download_file download;
    loki_upload_file upload;
    DWORD temp_length = 0U;
    uint32_t error_code = LOKI_ERROR_NONE;
    int root_length;
    int failures = 0;
    bool symlink_created = false;

    ZeroMemory(digest, sizeof(digest));
    ZeroMemory(&download, sizeof(download));
    ZeroMemory(&upload, sizeof(upload));
    ZeroMemory(partial_path, sizeof(partial_path));
    if (argc > 2) {
        fwprintf(stderr, L"Usage: transfer_tests.exe [authorized-test-parent]\n");
        return EXIT_FAILURE;
    }
    if (argc == 2) {
        root_length = swprintf(root, LOKI_PATH_CAPACITY,
                               L"%ls\\LokiTests-%lu", argv[1],
                               GetCurrentProcessId());
    } else {
        temp_length = GetTempPathW(LOKI_PATH_CAPACITY, temp);
        if (temp_length == 0U || temp_length >= LOKI_PATH_CAPACITY) {
            fwprintf(stderr, L"Unable to resolve the temporary directory.\n");
            return EXIT_FAILURE;
        }
        root_length = swprintf(root, LOKI_PATH_CAPACITY,
                               L"%lsLokiTests-%lu", temp,
                               GetCurrentProcessId());
    }
    if (root_length <= 0 ||
        !make_path(root, L"synthetic-source.txt", source_path) ||
        !make_path(root, L"synthetic-hardlink.txt", hardlink_path) ||
        !make_path(root, L"synthetic-symlink.txt", symlink_path) ||
        !make_path(root, L"synthetic-upload.bin", upload_path) ||
        !make_path(root, L"synthetic-incomplete.bin", incomplete_path) ||
        !make_path(root, L"loki-audit.jsonl", audit_path)) {
        fwprintf(stderr, L"Unable to construct isolated test paths.\n");
        return EXIT_FAILURE;
    }
    expect(CreateDirectoryW(root, NULL) != FALSE, L"create isolated root", &failures);
    {
        static const uint8_t free_name[] = "quarterly report (final).pdf";
        static const uint8_t exe_name[] = "payload.exe";
        static const uint8_t reserved_name[] = "CON";
        static const uint8_t trailing_name[] = "report.";
        static const uint8_t stream_name[] = "report.txt:stream";
        char normalized[LOKI_FILENAME_CAPACITY];
        expect(loki_validate_filename(
                   free_name, sizeof(free_name) - 1U, normalized) &&
                   strcmp(normalized, (const char *)free_name) == 0,
               L"filename accepts spaces and arbitrary type", &failures);
        expect(loki_validate_filename(
                   exe_name, sizeof(exe_name) - 1U, normalized),
               L"filename accepts executable extension", &failures);
        expect(!loki_validate_filename(
                   reserved_name, sizeof(reserved_name) - 1U, normalized),
               L"filename rejects reserved device", &failures);
        expect(!loki_validate_filename(
                   trailing_name, sizeof(trailing_name) - 1U, normalized),
               L"filename rejects trailing dot", &failures);
        expect(!loki_validate_filename(
                   stream_name, sizeof(stream_name) - 1U, normalized),
               L"filename rejects alternate stream", &failures);
    }
    expect(write_fixture(source_path), L"create synthetic source", &failures);

    expect(loki_open_download(
               root, source_name, sizeof(source_name) - 1U,
               &download, &error_code),
           L"download accepts regular file", &failures);
    expect(download.size == sizeof(FIXTURE) - 1U,
           L"download reports exact size", &failures);
    loki_close_download(&download);

    expect(!loki_open_download(
               root, traversal_name, sizeof(traversal_name) - 1U,
               &download, &error_code) &&
               error_code == LOKI_ERROR_FILENAME,
           L"download rejects traversal", &failures);
    expect(!loki_open_download(
               root, missing_name, sizeof(missing_name) - 1U,
               &download, &error_code) &&
               error_code == LOKI_ERROR_OPEN,
           L"download reports missing file", &failures);
    expect(CreateHardLinkW(hardlink_path, source_path, NULL) != FALSE,
           L"create hardlink fixture", &failures);
    expect(!loki_open_download(
               root, hardlink_name, sizeof(hardlink_name) - 1U,
               &download, &error_code) &&
               error_code == LOKI_ERROR_LINK,
           L"download rejects hardlink", &failures);

    symlink_created = CreateSymbolicLinkW(
        symlink_path, source_path,
        SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != FALSE;
    if (symlink_created) {
        expect(!loki_open_download(
                   root, symlink_name, sizeof(symlink_name) - 1U,
                   &download, &error_code) &&
                   error_code == LOKI_ERROR_FILE_TYPE,
               L"download rejects reparse point", &failures);
    } else {
        wprintf(L"SKIP download rejects reparse point (symlink creation unavailable)\n");
    }

    expect(hash_fixture(digest) &&
               memcmp(digest, FIXTURE_SHA256, LOKI_SHA256_SIZE) == 0,
           L"CNG SHA-256 matches known digest", &failures);
    expect(loki_begin_upload(
               root, upload_name, sizeof(upload_name) - 1U, task_uuid,
               sizeof(FIXTURE) - 1U, &upload, &error_code),
           L"upload creates private temporary file", &failures);
    expect(loki_write_upload(
               &upload, FIXTURE, 9U, &error_code) &&
               loki_write_upload(
                   &upload, FIXTURE + 9U, sizeof(FIXTURE) - 1U - 9U,
                   &error_code),
           L"upload accepts streaming chunks", &failures);
    expect(loki_commit_upload(&upload, &error_code),
           L"upload atomically commits", &failures);
    expect(fixture_matches(upload_path), L"uploaded bytes match fixture", &failures);

    expect(loki_begin_upload(
               root, upload_name, sizeof(upload_name) - 1U, second_task_uuid,
               sizeof(FIXTURE) - 1U, &upload, &error_code) &&
               loki_write_upload(
                   &upload, FIXTURE, sizeof(FIXTURE) - 1U, &error_code),
           L"prepare no-overwrite attempt", &failures);
    expect(!loki_commit_upload(&upload, &error_code) &&
               error_code == LOKI_ERROR_EXISTS,
           L"upload refuses overwrite", &failures);
    loki_abort_upload(&upload);
    expect(fixture_matches(upload_path),
           L"failed overwrite preserves destination", &failures);

    expect(loki_begin_upload(
               root, incomplete_name, sizeof(incomplete_name) - 1U,
               second_task_uuid, sizeof(FIXTURE) - 1U,
               &upload, &error_code),
           L"prepare incomplete upload", &failures);
    (void)wcsncpy(partial_path, upload.temporary_path,
                  LOKI_PATH_CAPACITY - 1U);
    expect(loki_write_upload(
               &upload, FIXTURE, sizeof(FIXTURE) - 2U, &error_code) &&
               !loki_commit_upload(&upload, &error_code) &&
               error_code == LOKI_ERROR_SIZE,
           L"upload rejects incomplete content", &failures);
    loki_abort_upload(&upload);
    expect(GetFileAttributesW(partial_path) == INVALID_FILE_ATTRIBUTES,
           L"incomplete temporary file is removed", &failures);
    expect(loki_audit(
               root, L"loki-audit.jsonl", task_uuid, "download",
               "synthetic-source.txt", "success", sizeof(FIXTURE) - 1U,
               digest, LOKI_ERROR_NONE),
           L"append JSONL audit record", &failures);
    expect(GetFileAttributesW(audit_path) != INVALID_FILE_ATTRIBUTES,
           L"audit log exists", &failures);

    if (symlink_created) {
        (void)DeleteFileW(symlink_path);
    }
    (void)DeleteFileW(hardlink_path);
    (void)DeleteFileW(source_path);
    (void)DeleteFileW(upload_path);
    (void)DeleteFileW(incomplete_path);
    (void)DeleteFileW(audit_path);
    expect(RemoveDirectoryW(root) != FALSE, L"cleanup isolated root", &failures);
    SecureZeroMemory(digest, sizeof(digest));
    SecureZeroMemory(&upload, sizeof(upload));
    SecureZeroMemory(&download, sizeof(download));

    if (failures != 0) {
        fwprintf(stderr, L"transfer Windows tests: %d failure(s)\n", failures);
        return EXIT_FAILURE;
    }
    wprintf(L"transfer Windows tests: ok\n");
    return EXIT_SUCCESS;
}

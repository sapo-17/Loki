#include "conan/safety.h"

#include <windows.h>
#include <string.h>

#define CONAN_MARKER_CAPACITY 256U
#define CONAN_WINDOWS_TO_UNIX_EPOCH 116444736000000000ULL
#define CONAN_FILETIME_TICKS_PER_SECOND 10000000ULL

static bool current_unix_time(uint64_t *unix_time)
{
    FILETIME file_time;
    ULARGE_INTEGER value;

    if (unix_time == NULL) {
        return false;
    }
    GetSystemTimeAsFileTime(&file_time);
    value.LowPart = file_time.dwLowDateTime;
    value.HighPart = file_time.dwHighDateTime;
    if (value.QuadPart < CONAN_WINDOWS_TO_UNIX_EPOCH) {
        return false;
    }
    *unix_time = (value.QuadPart - CONAN_WINDOWS_TO_UNIX_EPOCH) /
                 CONAN_FILETIME_TICKS_PER_SECOND;
    return true;
}

static bool marker_matches(const wchar_t *path, const char *token)
{
    HANDLE file;
    uint8_t buffer[CONAN_MARKER_CAPACITY];
    DWORD bytes_read = 0U;
    size_t token_length;
    bool valid = false;

    if (path == NULL || token == NULL) {
        return false;
    }
    token_length = strlen(token);
    if (token_length == 0U || token_length > sizeof(buffer)) {
        return false;
    }

    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    if (ReadFile(file, buffer, (DWORD)sizeof(buffer), &bytes_read, NULL) != FALSE &&
        (size_t)bytes_read == token_length &&
        memcmp(buffer, token, token_length) == 0) {
        valid = true;
    }
    SecureZeroMemory(buffer, sizeof(buffer));
    CloseHandle(file);
    return valid;
}

bool conan_safety_validate(const wchar_t *marker_path,
                           const char *marker_token,
                           uint64_t built_unix,
                           uint64_t expires_unix)
{
    uint64_t now;

    if (built_unix == 0U || expires_unix <= built_unix ||
        !current_unix_time(&now) || now < built_unix || now > expires_unix) {
        return false;
    }
    return marker_matches(marker_path, marker_token);
}

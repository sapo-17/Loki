#include "loki/persist.h"

#include "loki/protocol.h"

#include <windows.h>

#include <string.h>
#include <wchar.h>

#define LOKI_PERSIST_RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define LOKI_PERSIST_VALUE L"Loki"
#define LOKI_PERSIST_PATH_CAPACITY 32768U

#define LOKI_PERSIST_ERROR_NONE 0U
#define LOKI_PERSIST_ERROR_PATH 1U
#define LOKI_PERSIST_ERROR_OPEN 2U
#define LOKI_PERSIST_ERROR_WRITE 3U

static bool current_executable(wchar_t *path, size_t capacity)
{
    DWORD length;
    if (path == NULL || capacity == 0U || capacity > MAXDWORD) {
        return false;
    }
    length = GetModuleFileNameW(NULL, path, (DWORD)capacity);
    return length != 0U && (size_t)length < capacity;
}

static bool write_run_value(const wchar_t *command, uint32_t *error_code)
{
    HKEY key = NULL;
    DWORD disposition = 0U;
    DWORD bytes;
    LSTATUS status;

    status = RegCreateKeyExW(HKEY_CURRENT_USER, LOKI_PERSIST_RUN_KEY, 0U,
                             NULL, 0U, KEY_SET_VALUE, NULL, &key,
                             &disposition);
    if (status != ERROR_SUCCESS) {
        *error_code = LOKI_PERSIST_ERROR_OPEN;
        return false;
    }
    bytes = (DWORD)((wcslen(command) + 1U) * sizeof(wchar_t));
    status = RegSetValueExW(key, LOKI_PERSIST_VALUE, 0U, REG_SZ,
                            (const BYTE *)command, bytes);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) {
        *error_code = LOKI_PERSIST_ERROR_WRITE;
        return false;
    }
    return true;
}

static bool remove_run_value(uint32_t *error_code)
{
    HKEY key = NULL;
    LSTATUS status;

    status = RegOpenKeyExW(HKEY_CURRENT_USER, LOKI_PERSIST_RUN_KEY, 0U,
                           KEY_SET_VALUE, &key);
    if (status == ERROR_FILE_NOT_FOUND) {
        return true;
    }
    if (status != ERROR_SUCCESS) {
        *error_code = LOKI_PERSIST_ERROR_OPEN;
        return false;
    }
    status = RegDeleteValueW(key, LOKI_PERSIST_VALUE);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND) {
        *error_code = LOKI_PERSIST_ERROR_WRITE;
        return false;
    }
    return true;
}

bool loki_persist_ensure(void)
{
    wchar_t path[LOKI_PERSIST_PATH_CAPACITY];
    wchar_t command[LOKI_PERSIST_PATH_CAPACITY + 2U];
    wchar_t existing[LOKI_PERSIST_PATH_CAPACITY + 2U];
    DWORD bytes = (DWORD)sizeof(existing);
    uint32_t error_code = LOKI_PERSIST_ERROR_NONE;
    int written;
    LSTATUS status;
    bool success;

    if (!current_executable(path, LOKI_PERSIST_PATH_CAPACITY)) {
        return false;
    }
    written = swprintf(command, LOKI_PERSIST_PATH_CAPACITY + 2U,
                       L"\"%ls\"", path);
    if (written <= 0 || (size_t)written >= LOKI_PERSIST_PATH_CAPACITY + 2U) {
        SecureZeroMemory(path, sizeof(path));
        SecureZeroMemory(command, sizeof(command));
        return false;
    }
    status = RegGetValueW(HKEY_CURRENT_USER, LOKI_PERSIST_RUN_KEY,
                          LOKI_PERSIST_VALUE, RRF_RT_REG_SZ, NULL,
                          existing, &bytes);
    if (status == ERROR_SUCCESS && wcscmp(existing, command) == 0) {
        SecureZeroMemory(path, sizeof(path));
        SecureZeroMemory(command, sizeof(command));
        SecureZeroMemory(existing, sizeof(existing));
        return true;
    }
    success = write_run_value(command, &error_code);
    SecureZeroMemory(path, sizeof(path));
    SecureZeroMemory(command, sizeof(command));
    SecureZeroMemory(existing, sizeof(existing));
    return success;
}

bool loki_persist_apply(uint8_t action, uint32_t *error_code)
{
    wchar_t path[LOKI_PERSIST_PATH_CAPACITY];
    wchar_t command[LOKI_PERSIST_PATH_CAPACITY + 2U];
    int written;
    bool success;

    if (error_code == NULL) {
        return false;
    }
    *error_code = LOKI_PERSIST_ERROR_NONE;
    if (action == LOKI_PERSIST_REMOVE) {
        return remove_run_value(error_code);
    }
    if (action != LOKI_PERSIST_INSTALL ||
        !current_executable(path, LOKI_PERSIST_PATH_CAPACITY)) {
        *error_code = LOKI_PERSIST_ERROR_PATH;
        return false;
    }
    written = swprintf(command, LOKI_PERSIST_PATH_CAPACITY + 2U,
                       L"\"%ls\"", path);
    if (written <= 0 || (size_t)written >= LOKI_PERSIST_PATH_CAPACITY + 2U) {
        *error_code = LOKI_PERSIST_ERROR_PATH;
        SecureZeroMemory(path, sizeof(path));
        SecureZeroMemory(command, sizeof(command));
        return false;
    }
    success = write_run_value(command, error_code);
    SecureZeroMemory(path, sizeof(path));
    SecureZeroMemory(command, sizeof(command));
    return success;
}
#include "persist.h"

#include "protocol.h"

#include <windows.h>

#include <string.h>
#include <wchar.h>

#define PERSIST_RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define PERSIST_VALUE L"Midra"
#define PERSIST_PATH_CAPACITY 32768U

#define PERSIST_ERROR_NONE 0U
#define PERSIST_ERROR_PATH 1U
#define PERSIST_ERROR_OPEN 2U
#define PERSIST_ERROR_WRITE 3U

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

    status = RegCreateKeyExW(HKEY_CURRENT_USER, PERSIST_RUN_KEY, 0U,
                             NULL, 0U, KEY_SET_VALUE, NULL, &key,
                             &disposition);
    if (status != ERROR_SUCCESS) {
        *error_code = PERSIST_ERROR_OPEN;
        return false;
    }
    bytes = (DWORD)((wcslen(command) + 1U) * sizeof(wchar_t));
    status = RegSetValueExW(key, PERSIST_VALUE, 0U, REG_SZ,
                            (const BYTE *)command, bytes);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) {
        *error_code = PERSIST_ERROR_WRITE;
        return false;
    }
    return true;
}

static bool remove_run_value(uint32_t *error_code)
{
    HKEY key = NULL;
    LSTATUS status;

    status = RegOpenKeyExW(HKEY_CURRENT_USER, PERSIST_RUN_KEY, 0U,
                           KEY_SET_VALUE, &key);
    if (status == ERROR_FILE_NOT_FOUND) {
        return true;
    }
    if (status != ERROR_SUCCESS) {
        *error_code = PERSIST_ERROR_OPEN;
        return false;
    }
    status = RegDeleteValueW(key, PERSIST_VALUE);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND) {
        *error_code = PERSIST_ERROR_WRITE;
        return false;
    }
    return true;
}

bool persist_ensure(void)
{
    wchar_t path[PERSIST_PATH_CAPACITY];
    wchar_t command[PERSIST_PATH_CAPACITY + 2U];
    wchar_t existing[PERSIST_PATH_CAPACITY + 2U];
    DWORD bytes = (DWORD)sizeof(existing);
    uint32_t error_code = PERSIST_ERROR_NONE;
    int written;
    LSTATUS status;
    bool success;

    if (!current_executable(path, PERSIST_PATH_CAPACITY)) {
        return false;
    }
    written = swprintf(command, PERSIST_PATH_CAPACITY + 2U,
                       L"\"%ls\"", path);
    if (written <= 0 || (size_t)written >= PERSIST_PATH_CAPACITY + 2U) {
        SecureZeroMemory(path, sizeof(path));
        SecureZeroMemory(command, sizeof(command));
        return false;
    }
    status = RegGetValueW(HKEY_CURRENT_USER, PERSIST_RUN_KEY,
                          PERSIST_VALUE, RRF_RT_REG_SZ, NULL,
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

bool persist_apply(uint8_t action, uint32_t *error_code)
{
    wchar_t path[PERSIST_PATH_CAPACITY];
    wchar_t command[PERSIST_PATH_CAPACITY + 2U];
    int written;
    bool success;

    if (error_code == NULL) {
        return false;
    }
    *error_code = PERSIST_ERROR_NONE;
    if (action == PERSIST_REMOVE) {
        return remove_run_value(error_code);
    }
    if (action != PERSIST_INSTALL ||
        !current_executable(path, PERSIST_PATH_CAPACITY)) {
        *error_code = PERSIST_ERROR_PATH;
        return false;
    }
    written = swprintf(command, PERSIST_PATH_CAPACITY + 2U,
                       L"\"%ls\"", path);
    if (written <= 0 || (size_t)written >= PERSIST_PATH_CAPACITY + 2U) {
        *error_code = PERSIST_ERROR_PATH;
        SecureZeroMemory(path, sizeof(path));
        SecureZeroMemory(command, sizeof(command));
        return false;
    }
    success = write_run_value(command, error_code);
    SecureZeroMemory(path, sizeof(path));
    SecureZeroMemory(command, sizeof(command));
    return success;
}
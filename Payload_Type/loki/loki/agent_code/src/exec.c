#include "loki/exec.h"

#include "loki/protocol.h"

#include <windows.h>

#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

#define LOKI_EXEC_READ_BUFFER 8192U
#define LOKI_EXEC_READER_GRACE_MS 5000U

typedef struct loki_exec_reader {
    HANDLE pipe;
    uint8_t *buffer;
    size_t capacity;
    size_t length;
    bool truncated;
    bool failed;
    volatile bool cancelled;
} loki_exec_reader;

static wchar_t *utf8_to_wide(const char *value, size_t length)
{
    wchar_t *output;
    int count;

    if (length == 0U) {
        return NULL;
    }
    if (length > (size_t)INT_MAX) {
        return NULL;
    }
    count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value,
                                (int)length, NULL, 0);
    if (count <= 0) {
        return NULL;
    }
    output = (wchar_t *)HeapAlloc(GetProcessHeap(), 0U,
                                  ((SIZE_T)count + 1U) * sizeof(wchar_t));
    if (output == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, 0, value, (int)length, output, count) !=
        count) {
        HeapFree(GetProcessHeap(), 0U, output);
        return NULL;
    }
    output[count] = L'\0';
    return output;
}

static bool has_path_separator(const wchar_t *value)
{
    return wcschr(value, L'\\') != NULL || wcschr(value, L'/') != NULL ||
           wcschr(value, L':') != NULL;
}

static bool has_extension(const wchar_t *value)
{
    const wchar_t *base = wcsrchr(value, L'\\');
    const wchar_t *dot;

    base = base == NULL ? value : base + 1;
    dot = wcsrchr(base, L'.');
    return dot != NULL && dot != base;
}

static wchar_t *resolve_program(const wchar_t *program)
{
    wchar_t *resolved;
    DWORD length;
    DWORD capacity = (DWORD)LOKI_EXEC_PROGRAM_CAPACITY;
    const wchar_t *extension = has_extension(program) ? NULL : L".exe";

    resolved = (wchar_t *)HeapAlloc(GetProcessHeap(), 0U,
                                    (SIZE_T)capacity * sizeof(wchar_t));
    if (resolved == NULL) {
        return NULL;
    }
    if (has_path_separator(program)) {
        if (wcslen(program) >= (size_t)capacity) {
            HeapFree(GetProcessHeap(), 0U, resolved);
            return NULL;
        }
        wcscpy(resolved, program);
        return resolved;
    }
    length = SearchPathW(NULL, program, extension, capacity, resolved, NULL);
    if (length == 0U || length >= capacity) {
        HeapFree(GetProcessHeap(), 0U, resolved);
        return NULL;
    }
    return resolved;
}

static const wchar_t *default_flags(const wchar_t *program)
{
    const wchar_t *base = wcsrchr(program, L'\\');

    base = base == NULL ? program : base + 1;
    if (_wcsicmp(base, L"cmd.exe") == 0 || _wcsicmp(base, L"cmd") == 0) {
        return L"/d /s /c";
    }
    if (_wcsicmp(base, L"powershell.exe") == 0 ||
        _wcsicmp(base, L"pwsh.exe") == 0) {
        return L"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass "
               L"-WindowStyle Hidden -Command";
    }
    return L"";
}

static wchar_t *build_command_line(const wchar_t *program,
                                   const wchar_t *flags,
                                   const wchar_t *command)
{
    size_t program_length = wcslen(program);
    size_t flags_length = wcslen(flags);
    size_t command_length = wcslen(command);
    size_t capacity = program_length + flags_length + command_length + 8U;
    wchar_t *line;
    wchar_t *cursor;

    line = (wchar_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                capacity * sizeof(wchar_t));
    if (line == NULL) {
        return NULL;
    }
    cursor = line;
    if (wcschr(program, L' ') != NULL) {
        *cursor++ = L'"';
    }
    memcpy(cursor, program, program_length * sizeof(wchar_t));
    cursor += program_length;
    if (wcschr(program, L' ') != NULL) {
        *cursor++ = L'"';
    }
    if (flags_length != 0U) {
        *cursor++ = L' ';
        memcpy(cursor, flags, flags_length * sizeof(wchar_t));
        cursor += flags_length;
    }
    if (command_length != 0U) {
        *cursor++ = L' ';
        memcpy(cursor, command, command_length * sizeof(wchar_t));
        cursor += command_length;
    }
    *cursor = L'\0';
    return line;
}

static DWORD WINAPI reader_thread(LPVOID parameter)
{
    loki_exec_reader *reader = (loki_exec_reader *)parameter;
    uint8_t temporary[LOKI_EXEC_READ_BUFFER];

    for (;;) {
        DWORD received = 0U;
        size_t available;
        size_t copied;

        if (ReadFile(reader->pipe, temporary, sizeof(temporary), &received,
                     NULL) == FALSE) {
            if (GetLastError() != ERROR_BROKEN_PIPE && !reader->cancelled) {
                reader->failed = true;
            }
            break;
        }
        if (received == 0U) {
            break;
        }
        available = reader->capacity - reader->length;
        copied = (size_t)received < available ? (size_t)received : available;
        if (copied != 0U) {
            memcpy(reader->buffer + reader->length, temporary, copied);
            reader->length += copied;
        }
        if (copied != (size_t)received) {
            reader->truncated = true;
        }
    }
    return 0U;
}

static bool raw_to_utf8(const uint8_t *raw,
                        size_t raw_length,
                        uint8_t **output,
                        size_t *output_length)
{
    UINT code_page = CP_UTF8;
    int wide_count;
    int utf8_count;
    wchar_t *wide;
    char *encoded;

    if (output == NULL || output_length == NULL) {
        return false;
    }
    *output = NULL;
    *output_length = 0U;
    if (raw_length == 0U) {
        encoded = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 1U);
        if (encoded == NULL) {
            return false;
        }
        *output = (uint8_t *)encoded;
        return true;
    }
    if (raw_length > (size_t)INT_MAX) {
        return false;
    }
    wide_count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                     (const char *)raw, (int)raw_length,
                                     NULL, 0);
    if (wide_count <= 0) {
        code_page = CP_OEMCP;
        wide_count = MultiByteToWideChar(CP_OEMCP, 0, (const char *)raw,
                                         (int)raw_length, NULL, 0);
    }
    if (wide_count <= 0) {
        return false;
    }
    wide = (wchar_t *)HeapAlloc(GetProcessHeap(), 0U,
                                ((SIZE_T)wide_count + 1U) * sizeof(wchar_t));
    if (wide == NULL) {
        return false;
    }
    if (MultiByteToWideChar(code_page, 0, (const char *)raw, (int)raw_length,
                            wide, wide_count) != wide_count) {
        HeapFree(GetProcessHeap(), 0U, wide);
        return false;
    }
    wide[wide_count] = L'\0';
    utf8_count = WideCharToMultiByte(CP_UTF8, 0, wide, wide_count, NULL, 0,
                                     NULL, NULL);
    if (utf8_count <= 0) {
        HeapFree(GetProcessHeap(), 0U, wide);
        return false;
    }
    encoded = (char *)HeapAlloc(GetProcessHeap(), 0U,
                                (SIZE_T)utf8_count + 1U);
    if (encoded == NULL) {
        HeapFree(GetProcessHeap(), 0U, wide);
        return false;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, wide, wide_count, encoded, utf8_count,
                            NULL, NULL) != utf8_count) {
        HeapFree(GetProcessHeap(), 0U, encoded);
        HeapFree(GetProcessHeap(), 0U, wide);
        return false;
    }
    encoded[utf8_count] = '\0';
    HeapFree(GetProcessHeap(), 0U, wide);
    *output = (uint8_t *)encoded;
    *output_length = (size_t)utf8_count;
    return true;
}

static void close_handle(HANDLE *handle)
{
    if (*handle != NULL && *handle != INVALID_HANDLE_VALUE) {
        CloseHandle(*handle);
    }
    *handle = NULL;
}

bool loki_exec_run(const char *program_utf8,
                   size_t program_length,
                   const char *flags_utf8,
                   size_t flags_length,
                   const char *command_utf8,
                   size_t command_length,
                   uint32_t timeout_seconds,
                   uint32_t max_output_bytes,
                   loki_exec_result *result)
{
    wchar_t *program = NULL;
    wchar_t *flags = NULL;
    wchar_t *command = NULL;
    wchar_t *resolved = NULL;
    wchar_t *command_line = NULL;
    const wchar_t *selected_flags;
    SECURITY_ATTRIBUTES security;
    STARTUPINFOEXW startup;
    PROCESS_INFORMATION process;
    loki_exec_reader reader;
    HANDLE read_pipe = NULL;
    HANDLE write_pipe = NULL;
    HANDLE null_input = NULL;
    HANDLE reader_handle = NULL;
    DWORD wait_result;
    DWORD timeout_ms;
    bool process_created = false;
    bool success = false;

    if (result == NULL || program_utf8 == NULL || program_length == 0U ||
        command_utf8 == NULL || command_length == 0U) {
        return false;
    }
    ZeroMemory(result, sizeof(*result));
    ZeroMemory(&process, sizeof(process));
    ZeroMemory(&reader, sizeof(reader));
    if (timeout_seconds == 0U) {
        timeout_seconds = LOKI_EXEC_DEFAULT_TIMEOUT;
    }
    if (timeout_seconds > LOKI_EXEC_MAX_TIMEOUT) {
        result->error_code = LOKI_EXEC_ERROR_COMMAND_LINE;
        return false;
    }
    if (max_output_bytes == 0U) {
        max_output_bytes = LOKI_EXEC_DEFAULT_MAX_OUTPUT;
    }
    if (max_output_bytes > LOKI_EXEC_MAX_OUTPUT) {
        result->error_code = LOKI_EXEC_ERROR_OUTPUT;
        return false;
    }
    program = utf8_to_wide(program_utf8, program_length);
    flags = flags_length == 0U ? NULL : utf8_to_wide(flags_utf8, flags_length);
    command = utf8_to_wide(command_utf8, command_length);
    if (program == NULL || (flags_length != 0U && flags == NULL) ||
        command == NULL) {
        result->error_code = LOKI_EXEC_ERROR_UTF8;
        goto cleanup;
    }
    resolved = resolve_program(program);
    if (resolved == NULL) {
        result->error_code = LOKI_EXEC_ERROR_PROGRAM;
        goto cleanup;
    }
    selected_flags = flags != NULL ? flags : default_flags(resolved);
    command_line = build_command_line(resolved, selected_flags, command);
    if (command_line == NULL) {
        result->error_code = LOKI_EXEC_ERROR_COMMAND_LINE;
        goto cleanup;
    }

    ZeroMemory(&security, sizeof(security));
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    if (CreatePipe(&read_pipe, &write_pipe, &security, 0U) == FALSE) {
        result->error_code = LOKI_EXEC_ERROR_PIPE;
        goto cleanup;
    }
    if (SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0U) == FALSE) {
        result->error_code = LOKI_EXEC_ERROR_PIPE;
        goto cleanup;
    }
    null_input = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &security,
                             OPEN_EXISTING, 0U, NULL);
    if (null_input == INVALID_HANDLE_VALUE) {
        null_input = NULL;
        result->error_code = LOKI_EXEC_ERROR_PIPE;
        goto cleanup;
    }

    ZeroMemory(&startup, sizeof(startup));
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.hStdInput = null_input;
    startup.StartupInfo.hStdOutput = write_pipe;
    startup.StartupInfo.hStdError = write_pipe;
    {
        SIZE_T attribute_size = 0U;
        HANDLE inherited[2];
        inherited[0] = write_pipe;
        inherited[1] = null_input;
        (void)InitializeProcThreadAttributeList(NULL, 1U, 0U, &attribute_size);
        if (attribute_size == 0U) {
            result->error_code = LOKI_EXEC_ERROR_PROCESS;
            goto cleanup;
        }
        startup.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(
            GetProcessHeap(), 0U, attribute_size);
        if (startup.lpAttributeList == NULL ||
            InitializeProcThreadAttributeList(startup.lpAttributeList, 1U, 0U,
                                              &attribute_size) == FALSE ||
            UpdateProcThreadAttribute(
                startup.lpAttributeList, 0U,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited,
                sizeof(inherited), NULL, NULL) == FALSE) {
            result->error_code = LOKI_EXEC_ERROR_PROCESS;
            goto cleanup;
        }
    }

    if (CreateProcessW(resolved, command_line, NULL, NULL, TRUE,
                       CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT |
                           EXTENDED_STARTUPINFO_PRESENT,
                       NULL, NULL, &startup.StartupInfo, &process) == FALSE) {
        result->error_code = LOKI_EXEC_ERROR_PROCESS;
        goto cleanup;
    }
    process_created = true;
    close_handle(&write_pipe);
    close_handle(&null_input);
    if (startup.lpAttributeList != NULL) {
        DeleteProcThreadAttributeList(startup.lpAttributeList);
        HeapFree(GetProcessHeap(), 0U, startup.lpAttributeList);
        startup.lpAttributeList = NULL;
    }

    reader.pipe = read_pipe;
    reader.capacity = (size_t)max_output_bytes;
    reader.buffer = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                         reader.capacity);
    if (reader.buffer == NULL) {
        result->error_code = LOKI_EXEC_ERROR_OUTPUT;
        goto cleanup;
    }
    reader_handle = CreateThread(NULL, 0U, reader_thread, &reader, 0U, NULL);
    if (reader_handle == NULL) {
        result->error_code = LOKI_EXEC_ERROR_THREAD;
        goto cleanup;
    }
    read_pipe = NULL;

    timeout_ms = (DWORD)(timeout_seconds * 1000U);
    wait_result = WaitForSingleObject(process.hProcess, timeout_ms);
    if (wait_result == WAIT_TIMEOUT) {
        result->timed_out = true;
        (void)TerminateProcess(process.hProcess, 1U);
        (void)WaitForSingleObject(process.hProcess, INFINITE);
    } else if (wait_result != WAIT_OBJECT_0) {
        result->error_code = LOKI_EXEC_ERROR_PROCESS;
        goto cleanup;
    }
    if (WaitForSingleObject(reader_handle, LOKI_EXEC_READER_GRACE_MS) !=
        WAIT_OBJECT_0) {
        reader.cancelled = true;
        close_handle(&reader.pipe);
        (void)WaitForSingleObject(reader_handle, INFINITE);
    }
    close_handle(&reader.pipe);
    if (reader.failed) {
        result->error_code = LOKI_EXEC_ERROR_IO;
        goto cleanup;
    }
    {
        DWORD exit_code = 0U;
        if (GetExitCodeProcess(process.hProcess, &exit_code) == FALSE) {
            result->error_code = LOKI_EXEC_ERROR_PROCESS;
            goto cleanup;
        }
        result->exit_code = (uint32_t)exit_code;
    }
    result->raw_output_bytes = (uint64_t)reader.length;
    result->truncated = reader.truncated;
    if (!raw_to_utf8(reader.buffer, reader.length, &result->output,
                     &result->output_length)) {
        result->error_code = LOKI_EXEC_ERROR_UTF8;
        goto cleanup;
    }
    success = true;

cleanup:
    if (process_created && !success) {
        (void)TerminateProcess(process.hProcess, 1U);
        (void)WaitForSingleObject(process.hProcess, INFINITE);
    }
    if (reader.pipe != NULL) {
        close_handle(&reader.pipe);
    }
    if (reader_handle != NULL) {
        (void)WaitForSingleObject(reader_handle, LOKI_EXEC_READER_GRACE_MS);
        close_handle(&reader_handle);
    }
    if (process_created) {
        close_handle(&process.hThread);
        close_handle(&process.hProcess);
    }
    close_handle(&read_pipe);
    close_handle(&write_pipe);
    close_handle(&null_input);
    if (startup.lpAttributeList != NULL) {
        DeleteProcThreadAttributeList(startup.lpAttributeList);
        HeapFree(GetProcessHeap(), 0U, startup.lpAttributeList);
    }
    if (reader.buffer != NULL) {
        SecureZeroMemory(reader.buffer, reader.capacity);
        HeapFree(GetProcessHeap(), 0U, reader.buffer);
    }
    if (program != NULL) {
        HeapFree(GetProcessHeap(), 0U, program);
    }
    if (flags != NULL) {
        SecureZeroMemory(flags, (wcslen(flags) + 1U) * sizeof(wchar_t));
        HeapFree(GetProcessHeap(), 0U, flags);
    }
    if (command != NULL) {
        SecureZeroMemory(command, (wcslen(command) + 1U) * sizeof(wchar_t));
        HeapFree(GetProcessHeap(), 0U, command);
    }
    if (resolved != NULL) {
        HeapFree(GetProcessHeap(), 0U, resolved);
    }
    if (command_line != NULL) {
        SecureZeroMemory(command_line,
                         (wcslen(command_line) + 1U) * sizeof(wchar_t));
        HeapFree(GetProcessHeap(), 0U, command_line);
    }
    return success;
}

void loki_exec_result_free(loki_exec_result *result)
{
    if (result == NULL) {
        return;
    }
    if (result->output != NULL) {
        SecureZeroMemory(result->output, result->output_length);
        HeapFree(GetProcessHeap(), 0U, result->output);
    }
    ZeroMemory(result, sizeof(*result));
}
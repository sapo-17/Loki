#include <windows.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

int wmain(int argc, wchar_t **argv)
{
    SECURITY_ATTRIBUTES security;
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    DEBUG_EVENT event;
    HANDLE output_read = INVALID_HANDLE_VALUE;
    HANDLE output_write = INVALID_HANDLE_VALUE;
    uint8_t output[512];
    DWORD output_length = 0U;
    DWORD exit_code = EXIT_FAILURE;
    bool running = true;

    if (argc != 2) {
        fwprintf(stderr, L"usage: debug_harness.exe <target.exe>\n");
        return EXIT_FAILURE;
    }
    ZeroMemory(&security, sizeof(security));
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    startup.cb = sizeof(startup);
    if (CreatePipe(&output_read, &output_write, &security, 0U) == FALSE ||
        SetHandleInformation(output_read, HANDLE_FLAG_INHERIT, 0U) == FALSE) {
        fwprintf(stderr, L"CreatePipe failed: %lu\n", GetLastError());
        goto cleanup;
    }
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = output_write;
    startup.hStdError = output_write;

    if (CreateProcessW(argv[1], NULL, NULL, NULL, TRUE,
                       DEBUG_ONLY_THIS_PROCESS, NULL, NULL,
                       &startup, &process) == FALSE) {
        fwprintf(stderr, L"CreateProcessW failed: %lu\n", GetLastError());
        goto cleanup;
    }
    CloseHandle(output_write);
    output_write = INVALID_HANDLE_VALUE;

    while (running && WaitForDebugEvent(&event, INFINITE) != FALSE) {
        DWORD continuation = DBG_CONTINUE;
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            exit_code = event.u.ExitProcess.dwExitCode;
            running = false;
        } else if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                   event.u.Exception.dwFirstChance == 0U) {
            continuation = DBG_EXCEPTION_NOT_HANDLED;
        }
        if (ContinueDebugEvent(event.dwProcessId, event.dwThreadId,
                               continuation) == FALSE) {
            exit_code = EXIT_FAILURE;
            break;
        }
    }
    while (ReadFile(output_read, output, sizeof(output), &output_length, NULL) != FALSE &&
           output_length > 0U) {
        (void)fwrite(output, 1U, (size_t)output_length, stdout);
    }

cleanup:
    if (process.hThread != NULL) {
        CloseHandle(process.hThread);
    }
    if (process.hProcess != NULL) {
        CloseHandle(process.hProcess);
    }
    if (output_write != INVALID_HANDLE_VALUE) {
        CloseHandle(output_write);
    }
    if (output_read != INVALID_HANDLE_VALUE) {
        CloseHandle(output_read);
    }
    SecureZeroMemory(output, sizeof(output));
    return (int)exit_code;
}

#include "loki/sleep_mask.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <windows.h>

static volatile unsigned char g_sentinel[64];

static int probe_parent(DWORD pid, unsigned long long address)
{
    HANDLE process;
    unsigned char buffer[sizeof(g_sentinel)];
    SIZE_T read = 0U;
    unsigned int index;

    Sleep(300U);
    process = OpenProcess(PROCESS_VM_READ, FALSE, pid);
    if (process == NULL) {
        return 2;
    }
    if (ReadProcessMemory(process, (LPCVOID)(uintptr_t)address,
                          buffer, sizeof(buffer), &read) == FALSE ||
        read != sizeof(buffer)) {
        CloseHandle(process);
        return 2;
    }
    CloseHandle(process);
    for (index = 0U; index < sizeof(buffer); ++index) {
        if (buffer[index] != (unsigned char)((index * 7U) + 3U)) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    loki_sleep_mask mask;
    unsigned char expected[64];
    unsigned int index;
    int restored = 1;
    int changed = 0;
    char path[MAX_PATH];
    char command[MAX_PATH + 96];
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    DWORD child_exit = 3U;
    DWORD length;

    if (argc == 4 && strcmp(argv[1], "--probe") == 0) {
        return probe_parent((DWORD)strtoul(argv[2], NULL, 10),
                            strtoull(argv[3], NULL, 10));
    }
    length = GetModuleFileNameA(NULL, path, (DWORD)sizeof(path));
    if (length == 0U || (size_t)length >= sizeof(path)) {
        printf("module path failed\n");
        return 1;
    }
    for (index = 0U; index < sizeof(expected); ++index) {
        expected[index] = (unsigned char)((index * 7U) + 3U);
        g_sentinel[index] = expected[index];
    }
    if (!loki_sleep_mask_init(&mask)) {
        printf("sleep mask init failed\n");
        return 1;
    }
    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    (void)snprintf(command, sizeof(command), "\"%s\" --probe %lu %llu",
                   path, (unsigned long)GetCurrentProcessId(),
                   (unsigned long long)(uintptr_t)&g_sentinel);
    if (CreateProcessA(NULL, command, NULL, NULL, FALSE, 0U, NULL, NULL,
                       &startup, &process) == FALSE) {
        printf("probe process failed\n");
        loki_sleep_mask_destroy(&mask);
        return 1;
    }
    printf("before masked sleep\n");
    fflush(stdout);
    loki_sleep_masked(&mask, 1200U);
    WaitForSingleObject(process.hProcess, 5000U);
    (void)GetExitCodeProcess(process.hProcess, &child_exit);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    for (index = 0U; index < sizeof(g_sentinel); ++index) {
        if (g_sentinel[index] != expected[index]) {
            restored = 0;
            break;
        }
    }
    changed = child_exit == 0U ? 1 : 0;
    printf("after masked sleep changed=%d restored=%d probe-exit=%lu\n",
           changed, restored, (unsigned long)child_exit);
    fflush(stdout);
    loki_sleep_mask_destroy(&mask);
    return changed && restored ? 0 : 1;
}

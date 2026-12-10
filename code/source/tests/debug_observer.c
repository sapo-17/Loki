#include <windows.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

int wmain(void)
{
    BOOL remote = FALSE;
    BOOL local = IsDebuggerPresent();
    BOOL query_ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);

    if (query_ok == FALSE) {
        fwprintf(stderr, L"CheckRemoteDebuggerPresent failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }
    wprintf(L"{\"schema_version\":1,\"behavior_changed\":false,"
            L"\"is_debugger_present\":%ls,\"remote_debugger_present\":%ls}\n",
            local != FALSE ? L"true" : L"false",
            remote != FALSE ? L"true" : L"false");
    return EXIT_SUCCESS;
}

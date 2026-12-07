#include "loki/exec.h"

#include <windows.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_default_cmd_flags(void)
{
    loki_exec_result result;
    const char *command = "echo loki-exec";

    ZeroMemory(&result, sizeof(result));
    assert(loki_exec_run("cmd.exe", 7U, "", 0U, command,
                         (size_t)strlen(command), 10U, 65536U, &result));
    assert(result.error_code == LOKI_EXEC_ERROR_NONE);
    assert(result.exit_code == 0U);
    assert(result.output != NULL);
    assert(strstr((const char *)result.output, "loki-exec") != NULL);
    assert(!result.timed_out);
    loki_exec_result_free(&result);
}

static void test_powershell_default_flags(void)
{
    loki_exec_result result;
    const char *command = "Write-Output loki-powershell";

    ZeroMemory(&result, sizeof(result));
    assert(loki_exec_run("powershell.exe", 14U, "", 0U, command,
                         (size_t)strlen(command), 30U, 65536U, &result));
    assert(result.error_code == LOKI_EXEC_ERROR_NONE);
    assert(result.output != NULL);
    assert(strstr((const char *)result.output, "loki-powershell") != NULL);
    assert(!result.timed_out);
    loki_exec_result_free(&result);
}

static void test_output_cap(void)
{
    loki_exec_result result;
    const char *command = "for /L %i in (1,1,2000) do @echo x";

    ZeroMemory(&result, sizeof(result));
    assert(loki_exec_run("cmd.exe", 7U, "", 0U, command,
                         (size_t)strlen(command), 10U, 1024U, &result));
    assert(result.error_code == LOKI_EXEC_ERROR_NONE);
    assert(result.truncated);
    assert(result.raw_output_bytes >= 1024U);
    loki_exec_result_free(&result);
}

static void test_timeout(void)
{
    loki_exec_result result;
    const char *command = "ping -n 10 127.0.0.1 >nul";

    ZeroMemory(&result, sizeof(result));
    assert(loki_exec_run("cmd.exe", 7U, "", 0U, command,
                         (size_t)strlen(command), 1U, 65536U, &result));
    assert(result.error_code == LOKI_EXEC_ERROR_NONE);
    assert(result.timed_out);
    loki_exec_result_free(&result);
}

int main(void)
{
    test_default_cmd_flags();
    test_powershell_default_flags();
    test_output_cap();
    test_timeout();
    puts("exec tests: ok");
    return EXIT_SUCCESS;
}
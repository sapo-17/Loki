#include "loki/persist.h"
#include "loki/protocol.h"

#include <stdio.h>
#include <windows.h>

#define RUN_KEY L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_VALUE L"Loki"

static bool value_present(void)
{
    wchar_t buffer[1024];
    DWORD bytes = sizeof(buffer);
    return RegGetValueW(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE,
                        RRF_RT_REG_SZ, NULL, buffer, &bytes) == ERROR_SUCCESS;
}

int main(void)
{
    uint32_t error_code = 0U;
    bool ensured = loki_persist_ensure();
    bool present_after_ensure = value_present();
    bool installed = loki_persist_apply(LOKI_PERSIST_INSTALL, &error_code);
    bool present_after_install = value_present();
    uint32_t remove_error = 0U;
    bool removed = loki_persist_apply(LOKI_PERSIST_REMOVE, &remove_error);
    bool absent_after_remove = !value_present();

    printf("persist ensure=%d present-after-ensure=%d install=%d present=%d remove=%d absent=%d errors=%u/%u\n",
           ensured ? 1 : 0, present_after_ensure ? 1 : 0,
           installed ? 1 : 0, present_after_install ? 1 : 0,
           removed ? 1 : 0, absent_after_remove ? 1 : 0,
           (unsigned int)error_code, (unsigned int)remove_error);
    return ensured && present_after_ensure && installed &&
           present_after_install && removed && absent_after_remove ? 0 : 1;
}
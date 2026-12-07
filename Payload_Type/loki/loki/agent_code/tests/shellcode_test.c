#include "loki/shellcode.h"

#include <stdio.h>
#include <stdint.h>

int main(void)
{
    static const uint8_t code[] = {0xB8U, 0x2AU, 0x00U, 0x00U, 0x00U, 0xC3U};
    uint32_t exit_code = 0U;
    uint32_t error_code = 0U;
    bool ran = loki_shellcode_run_buffer(code, sizeof(code),
                                          &exit_code, &error_code);

    printf("shellcode ran=%d exit=%u error=%u\n", ran ? 1 : 0,
           (unsigned int)exit_code, (unsigned int)error_code);
    return ran && exit_code == 42U ? 0 : 1;
}
#ifndef CONAN_IDENTITY_H
#define CONAN_IDENTITY_H

#include <stdbool.h>
#include <stdint.h>

#define CONAN_IDENTITY_TEXT 256U
#define CONAN_MAX_IPS 8U
#define CONAN_IP_TEXT 46U

typedef struct conan_identity {
    uint32_t pid;
    uint32_t os_build;
    uint8_t integrity_level;
    uint8_t ip_count;
    char host[CONAN_IDENTITY_TEXT];
    char user[CONAN_IDENTITY_TEXT];
    char domain[CONAN_IDENTITY_TEXT];
    char process_name[CONAN_IDENTITY_TEXT];
    char ips[CONAN_MAX_IPS][CONAN_IP_TEXT];
} conan_identity;

bool conan_identity_collect(conan_identity *identity);

#endif

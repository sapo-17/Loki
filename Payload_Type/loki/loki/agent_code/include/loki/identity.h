#ifndef LOKI_IDENTITY_H
#define LOKI_IDENTITY_H

#include <stdbool.h>
#include <stdint.h>

#define LOKI_IDENTITY_TEXT 256U
#define LOKI_MAX_IPS 8U
#define LOKI_IP_TEXT 46U

typedef struct loki_identity {
    uint32_t pid;
    uint32_t os_build;
    uint8_t integrity_level;
    uint8_t ip_count;
    char host[LOKI_IDENTITY_TEXT];
    char user[LOKI_IDENTITY_TEXT];
    char domain[LOKI_IDENTITY_TEXT];
    char process_name[LOKI_IDENTITY_TEXT];
    char ips[LOKI_MAX_IPS][LOKI_IP_TEXT];
} loki_identity;

bool loki_identity_collect(loki_identity *identity);

#endif

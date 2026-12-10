#ifndef IDENTITY_H
#define IDENTITY_H

#include <stdbool.h>
#include <stdint.h>

#define IDENTITY_TEXT 256U
#define MAX_IPS 8U
#define IP_TEXT 46U

typedef struct identity {
    uint32_t pid;
    uint32_t os_build;
    uint8_t integrity_level;
    uint8_t ip_count;
    char host[IDENTITY_TEXT];
    char user[IDENTITY_TEXT];
    char domain[IDENTITY_TEXT];
    char process_name[IDENTITY_TEXT];
    char ips[MAX_IPS][IP_TEXT];
} agent_identity;

bool identity_collect(agent_identity *identity);

#endif

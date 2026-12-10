#ifndef TRANSPORT_H
#define TRANSPORT_H

#include "crypto.h"
#include "protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <winhttp.h>

typedef struct transport {
    HINTERNET session;
    HINTERNET connection;
    const wchar_t *path;
    bool tls;
    agent_crypto *crypto;
    uint8_t *encrypted;
    uint8_t *wire;
    uint8_t *decoded;
    char *encoded;
    char *response_text;
} agent_transport;

bool transport_init(agent_transport *transport,
                          agent_crypto *crypto,
                          const wchar_t *host,
                          INTERNET_PORT port,
                          const wchar_t *path,
                          const wchar_t *user_agent,
                          bool tls);
void transport_destroy(agent_transport *transport);
bool transport_exchange(agent_transport *transport,
                              const uint8_t outer_uuid[16],
                              const uint8_t *frame,
                              size_t frame_length,
                              uint8_t *response_frame,
                              size_t response_capacity,
                              size_t *response_length);

#endif
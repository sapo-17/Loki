#ifndef LOKI_TRANSPORT_H
#define LOKI_TRANSPORT_H

#include "loki/crypto.h"
#include "loki/protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <winhttp.h>

typedef struct loki_transport {
    HINTERNET session;
    HINTERNET connection;
    const wchar_t *path;
    bool tls;
    loki_crypto *crypto;
    uint8_t *encrypted;
    uint8_t *wire;
    uint8_t *decoded;
    char *encoded;
    char *response_text;
} loki_transport;

bool loki_transport_init(loki_transport *transport,
                          loki_crypto *crypto,
                          const wchar_t *host,
                          INTERNET_PORT port,
                          const wchar_t *path,
                          const wchar_t *user_agent,
                          bool tls);
void loki_transport_destroy(loki_transport *transport);
bool loki_transport_exchange(loki_transport *transport,
                              const uint8_t outer_uuid[16],
                              const uint8_t *frame,
                              size_t frame_length,
                              uint8_t *response_frame,
                              size_t response_capacity,
                              size_t *response_length);

#endif
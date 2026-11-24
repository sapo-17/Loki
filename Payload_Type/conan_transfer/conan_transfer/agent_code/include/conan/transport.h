#ifndef CONAN_TRANSPORT_H
#define CONAN_TRANSPORT_H

#include "conan/crypto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <winhttp.h>

#define CONAN_HTTP_TEXT_CAPACITY 6144U
#define CONAN_WIRE_CAPACITY 4224U

typedef struct conan_transport {
    HINTERNET session;
    HINTERNET connection;
    const wchar_t *path;
    bool tls;
    conan_crypto *crypto;
} conan_transport;

bool conan_transport_init(conan_transport *transport,
                          conan_crypto *crypto,
                          const wchar_t *host,
                          INTERNET_PORT port,
                          const wchar_t *path,
                          const wchar_t *user_agent,
                          bool tls);
void conan_transport_destroy(conan_transport *transport);
bool conan_transport_exchange(conan_transport *transport,
                              const uint8_t outer_uuid[16],
                              const uint8_t *frame,
                              size_t frame_length,
                              uint8_t *response_frame,
                              size_t response_capacity,
                              size_t *response_length);

#endif

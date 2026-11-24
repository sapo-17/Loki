#include "conan/transport.h"
#include "conan/protocol.h"

#include <windows.h>
#include <wincrypt.h>

#include <string.h>

#define CONAN_CONTENT_TYPE L"Content-Type: text/plain\r\n"

static bool base64_encode(const uint8_t *input,
                          size_t input_length,
                          char *output,
                          size_t output_capacity,
                          DWORD *output_length)
{
    DWORD characters;
    if (input == NULL || output == NULL || output_length == NULL ||
        input_length > MAXDWORD || output_capacity > MAXDWORD) {
        return false;
    }
    characters = (DWORD)output_capacity;
    if (CryptBinaryToStringA(input, (DWORD)input_length,
                             CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                             output, &characters) == FALSE || characters == 0U) {
        return false;
    }
    *output_length = (DWORD)strlen(output);
    return true;
}

static bool base64_decode(const char *input,
                          size_t input_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length)
{
    DWORD bytes;
    if (input == NULL || output == NULL || output_length == NULL ||
        input_length > MAXDWORD || output_capacity > MAXDWORD) {
        return false;
    }
    bytes = (DWORD)output_capacity;
    if (CryptStringToBinaryA(input, (DWORD)input_length,
                             CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
                             output, &bytes, NULL, NULL) == FALSE) {
        return false;
    }
    *output_length = (size_t)bytes;
    return true;
}

bool conan_transport_init(conan_transport *transport,
                          conan_crypto *crypto,
                          const wchar_t *host,
                          INTERNET_PORT port,
                          const wchar_t *path,
                          const wchar_t *user_agent,
                          bool tls)
{
    DWORD redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (transport == NULL || crypto == NULL || host == NULL || path == NULL ||
        user_agent == NULL || port == 0U) {
        return false;
    }
    ZeroMemory(transport, sizeof(*transport));
    transport->session = WinHttpOpen(user_agent, WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0U);
    if (transport->session == NULL ||
        WinHttpSetOption(transport->session, WINHTTP_OPTION_REDIRECT_POLICY,
                         &redirect_policy, sizeof(redirect_policy)) == FALSE ||
        WinHttpSetTimeouts(transport->session, 5000, 5000, 5000, 5000) == FALSE) {
        conan_transport_destroy(transport);
        return false;
    }
    transport->connection = WinHttpConnect(transport->session, host, port, 0U);
    if (transport->connection == NULL) {
        conan_transport_destroy(transport);
        return false;
    }
    transport->path = path;
    transport->tls = tls;
    transport->crypto = crypto;
    return true;
}

void conan_transport_destroy(conan_transport *transport)
{
    if (transport == NULL) {
        return;
    }
    if (transport->connection != NULL) {
        WinHttpCloseHandle(transport->connection);
    }
    if (transport->session != NULL) {
        WinHttpCloseHandle(transport->session);
    }
    ZeroMemory(transport, sizeof(*transport));
}

static bool read_response(HINTERNET request, char *output, size_t capacity, size_t *length)
{
    size_t total = 0U;
    for (;;) {
        DWORD available = 0U;
        DWORD read = 0U;
        if (WinHttpQueryDataAvailable(request, &available) == FALSE) {
            return false;
        }
        if (available == 0U) {
            break;
        }
        if ((size_t)available > capacity - total ||
            WinHttpReadData(request, output + total, available, &read) == FALSE ||
            read == 0U) {
            return false;
        }
        total += (size_t)read;
    }
    *length = total;
    return total != 0U;
}

bool conan_transport_exchange(conan_transport *transport,
                              const uint8_t outer_uuid[16],
                              const uint8_t *frame,
                              size_t frame_length,
                              uint8_t *response_frame,
                              size_t response_capacity,
                              size_t *response_length)
{
    uint8_t encrypted[CONAN_WIRE_CAPACITY];
    uint8_t wire[CONAN_WIRE_CAPACITY];
    uint8_t decoded[CONAN_WIRE_CAPACITY];
    char encoded[CONAN_HTTP_TEXT_CAPACITY];
    char response_text[CONAN_HTTP_TEXT_CAPACITY];
    size_t encrypted_length = 0U;
    size_t wire_length;
    size_t response_text_length = 0U;
    size_t decoded_length = 0U;
    DWORD encoded_length = 0U;
    DWORD status_code = 0U;
    DWORD status_size = sizeof(status_code);
    DWORD request_flags = transport->tls ? WINHTTP_FLAG_SECURE : 0U;
    HINTERNET request = NULL;
    bool success = false;

    if (transport == NULL || transport->crypto == NULL || outer_uuid == NULL ||
        frame == NULL || response_frame == NULL || response_length == NULL ||
        frame_length > CONAN_MAX_BODY + CONAN_FRAME_HEADER_SIZE) {
        return false;
    }
    if (!conan_crypto_encrypt(transport->crypto, frame, frame_length,
                              encrypted, sizeof(encrypted), &encrypted_length) ||
        CONAN_UUID_SIZE + encrypted_length > sizeof(wire)) {
        goto cleanup;
    }
    memcpy(wire, outer_uuid, CONAN_UUID_SIZE);
    memcpy(wire + CONAN_UUID_SIZE, encrypted, encrypted_length);
    wire_length = CONAN_UUID_SIZE + encrypted_length;
    if (!base64_encode(wire, wire_length, encoded, sizeof(encoded), &encoded_length)) {
        goto cleanup;
    }

    request = WinHttpOpenRequest(transport->connection, L"POST", transport->path,
                                 NULL, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, request_flags);
    if (request == NULL ||
        WinHttpSendRequest(request, CONAN_CONTENT_TYPE, (DWORD)-1L,
                           encoded, encoded_length, encoded_length, 0U) == FALSE ||
        WinHttpReceiveResponse(request, NULL) == FALSE ||
        WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status_code,
                            &status_size, WINHTTP_NO_HEADER_INDEX) == FALSE ||
        status_code != 200U ||
        !read_response(request, response_text, sizeof(response_text),
                       &response_text_length) ||
        !base64_decode(response_text, response_text_length, decoded,
                       sizeof(decoded), &decoded_length) ||
        decoded_length <= CONAN_UUID_SIZE ||
        memcmp(decoded, outer_uuid, CONAN_UUID_SIZE) != 0 ||
        !conan_crypto_decrypt(transport->crypto, decoded + CONAN_UUID_SIZE,
                              decoded_length - CONAN_UUID_SIZE,
                              response_frame, response_capacity, response_length)) {
        goto cleanup;
    }
    success = true;

cleanup:
    if (request != NULL) {
        WinHttpCloseHandle(request);
    }
    SecureZeroMemory(encrypted, sizeof(encrypted));
    SecureZeroMemory(wire, sizeof(wire));
    SecureZeroMemory(decoded, sizeof(decoded));
    SecureZeroMemory(encoded, sizeof(encoded));
    SecureZeroMemory(response_text, sizeof(response_text));
    return success;
}

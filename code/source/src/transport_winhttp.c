#include "transport.h"
#include "protocol.h"

#include <windows.h>
#include <wincrypt.h>

#include <string.h>

#define CONTENT_TYPE L"Content-Type: text/plain\r\n"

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

static bool allocate_buffers(agent_transport *transport)
{
    transport->encrypted = (uint8_t *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, WIRE_CAPACITY);
    transport->wire = (uint8_t *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, WIRE_CAPACITY);
    transport->decoded = (uint8_t *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, WIRE_CAPACITY);
    transport->encoded = (char *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, HTTP_TEXT_CAPACITY);
    transport->response_text = (char *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, HTTP_TEXT_CAPACITY);
    return transport->encrypted != NULL && transport->wire != NULL &&
           transport->decoded != NULL && transport->encoded != NULL &&
           transport->response_text != NULL;
}

bool transport_init(agent_transport *transport,
                          agent_crypto *crypto,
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
    if (!allocate_buffers(transport)) {
        transport_destroy(transport);
        return false;
    }
    transport->session = WinHttpOpen(user_agent, WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0U);
    if (transport->session == NULL ||
        WinHttpSetOption(transport->session, WINHTTP_OPTION_REDIRECT_POLICY,
                         &redirect_policy, sizeof(redirect_policy)) == FALSE ||
        WinHttpSetTimeouts(transport->session, 10000, 10000, 10000, 10000) == FALSE) {
        transport_destroy(transport);
        return false;
    }
    transport->connection = WinHttpConnect(transport->session, host, port, 0U);
    if (transport->connection == NULL) {
        transport_destroy(transport);
        return false;
    }
    transport->path = path;
    transport->tls = tls;
    transport->crypto = crypto;
    return true;
}

void transport_destroy(agent_transport *transport)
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
    if (transport->encrypted != NULL) {
        SecureZeroMemory(transport->encrypted, WIRE_CAPACITY);
        HeapFree(GetProcessHeap(), 0U, transport->encrypted);
    }
    if (transport->wire != NULL) {
        SecureZeroMemory(transport->wire, WIRE_CAPACITY);
        HeapFree(GetProcessHeap(), 0U, transport->wire);
    }
    if (transport->decoded != NULL) {
        SecureZeroMemory(transport->decoded, WIRE_CAPACITY);
        HeapFree(GetProcessHeap(), 0U, transport->decoded);
    }
    if (transport->encoded != NULL) {
        SecureZeroMemory(transport->encoded, HTTP_TEXT_CAPACITY);
        HeapFree(GetProcessHeap(), 0U, transport->encoded);
    }
    if (transport->response_text != NULL) {
        SecureZeroMemory(transport->response_text, HTTP_TEXT_CAPACITY);
        HeapFree(GetProcessHeap(), 0U, transport->response_text);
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

bool transport_exchange(agent_transport *transport,
                              const uint8_t outer_uuid[16],
                              const uint8_t *frame,
                              size_t frame_length,
                              uint8_t *response_frame,
                              size_t response_capacity,
                              size_t *response_length)
{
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
        transport->encrypted == NULL || transport->wire == NULL ||
        transport->decoded == NULL || transport->encoded == NULL ||
        transport->response_text == NULL ||
        frame_length > FRAME_CAPACITY) {
        return false;
    }
    if (!crypto_encrypt(transport->crypto, frame, frame_length,
                              transport->encrypted, WIRE_CAPACITY,
                              &encrypted_length) ||
        UUID_SIZE + encrypted_length > WIRE_CAPACITY) {
        goto cleanup;
    }
    memcpy(transport->wire, outer_uuid, UUID_SIZE);
    memcpy(transport->wire + UUID_SIZE, transport->encrypted,
           encrypted_length);
    wire_length = UUID_SIZE + encrypted_length;
    if (!base64_encode(transport->wire, wire_length, transport->encoded,
                       HTTP_TEXT_CAPACITY, &encoded_length)) {
        goto cleanup;
    }

    request = WinHttpOpenRequest(transport->connection, L"POST", transport->path,
                                 NULL, WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, request_flags);
    if (request == NULL ||
        WinHttpSendRequest(request, CONTENT_TYPE, (DWORD)-1L,
                           transport->encoded, encoded_length, encoded_length,
                           0U) == FALSE ||
        WinHttpReceiveResponse(request, NULL) == FALSE ||
        WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status_code,
                            &status_size, WINHTTP_NO_HEADER_INDEX) == FALSE ||
        status_code != 200U ||
        !read_response(request, transport->response_text,
                       HTTP_TEXT_CAPACITY, &response_text_length) ||
        !base64_decode(transport->response_text, response_text_length,
                       transport->decoded, WIRE_CAPACITY,
                       &decoded_length) ||
        decoded_length <= UUID_SIZE ||
        memcmp(transport->decoded, outer_uuid, UUID_SIZE) != 0 ||
        !crypto_decrypt(transport->crypto,
                              transport->decoded + UUID_SIZE,
                              decoded_length - UUID_SIZE,
                              response_frame, response_capacity,
                              response_length)) {
        goto cleanup;
    }
    success = true;

cleanup:
    if (request != NULL) {
        WinHttpCloseHandle(request);
    }
    if (transport->encrypted != NULL) {
        SecureZeroMemory(transport->encrypted, WIRE_CAPACITY);
    }
    if (transport->wire != NULL) {
        SecureZeroMemory(transport->wire, WIRE_CAPACITY);
    }
    if (transport->decoded != NULL) {
        SecureZeroMemory(transport->decoded, WIRE_CAPACITY);
    }
    if (transport->encoded != NULL) {
        SecureZeroMemory(transport->encoded, HTTP_TEXT_CAPACITY);
    }
    if (transport->response_text != NULL) {
        SecureZeroMemory(transport->response_text, HTTP_TEXT_CAPACITY);
    }
    return success;
}
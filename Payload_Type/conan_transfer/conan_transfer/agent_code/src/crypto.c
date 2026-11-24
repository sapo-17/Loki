#include "conan/crypto.h"

#include <limits.h>
#include <string.h>

static bool status_ok(NTSTATUS status)
{
    return status >= 0;
}

static bool get_object_size(BCRYPT_ALG_HANDLE algorithm, DWORD *size)
{
    DWORD written = 0U;
    return status_ok(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                                       (PUCHAR)size, sizeof(*size), &written, 0U)) &&
           written == sizeof(*size) && *size != 0U;
}

static bool hmac_message(conan_crypto *crypto,
                         const uint8_t *data,
                         size_t data_length,
                         uint8_t output[CONAN_HMAC_SIZE])
{
    if (crypto == NULL || data == NULL || output == NULL || data_length > ULONG_MAX) {
        return false;
    }
    return status_ok(BCryptHashData(crypto->hmac, (PUCHAR)data, (ULONG)data_length, 0U)) &&
           status_ok(BCryptFinishHash(crypto->hmac, output, CONAN_HMAC_SIZE, 0U));
}

static bool constant_time_equal(const uint8_t *left, const uint8_t *right, size_t length)
{
    uint8_t difference = 0U;
    size_t index;
    for (index = 0U; index < length; ++index) {
        difference |= (uint8_t)(left[index] ^ right[index]);
    }
    return difference == 0U;
}

bool conan_crypto_init(conan_crypto *crypto, const uint8_t key[CONAN_AES_KEY_SIZE])
{
    if (crypto == NULL || key == NULL) {
        return false;
    }
    ZeroMemory(crypto, sizeof(*crypto));

    if (!status_ok(BCryptOpenAlgorithmProvider(&crypto->aes_algorithm,
                                                BCRYPT_AES_ALGORITHM, NULL, 0U)) ||
        !status_ok(BCryptSetProperty(crypto->aes_algorithm, BCRYPT_CHAINING_MODE,
                                    (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                                    sizeof(BCRYPT_CHAIN_MODE_CBC), 0U)) ||
        !get_object_size(crypto->aes_algorithm, &crypto->aes_key_object_size)) {
        conan_crypto_destroy(crypto);
        return false;
    }
    crypto->aes_key_object = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                   crypto->aes_key_object_size);
    if (crypto->aes_key_object == NULL ||
        !status_ok(BCryptGenerateSymmetricKey(crypto->aes_algorithm, &crypto->aes_key,
                                              crypto->aes_key_object,
                                              crypto->aes_key_object_size,
                                              (PUCHAR)key, CONAN_AES_KEY_SIZE, 0U))) {
        conan_crypto_destroy(crypto);
        return false;
    }

    if (!status_ok(BCryptOpenAlgorithmProvider(&crypto->hmac_algorithm,
                                                BCRYPT_SHA256_ALGORITHM, NULL,
                                                BCRYPT_ALG_HANDLE_HMAC_FLAG)) ||
        !get_object_size(crypto->hmac_algorithm, &crypto->hmac_object_size)) {
        conan_crypto_destroy(crypto);
        return false;
    }
    crypto->hmac_object = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                crypto->hmac_object_size);
    if (crypto->hmac_object == NULL ||
        !status_ok(BCryptCreateHash(crypto->hmac_algorithm, &crypto->hmac,
                                    crypto->hmac_object, crypto->hmac_object_size,
                                    (PUCHAR)key, CONAN_AES_KEY_SIZE,
                                    BCRYPT_HASH_REUSABLE_FLAG))) {
        conan_crypto_destroy(crypto);
        return false;
    }
    return true;
}

void conan_crypto_destroy(conan_crypto *crypto)
{
    if (crypto == NULL) {
        return;
    }
    if (crypto->hmac != NULL) {
        BCryptDestroyHash(crypto->hmac);
    }
    if (crypto->aes_key != NULL) {
        BCryptDestroyKey(crypto->aes_key);
    }
    if (crypto->hmac_object != NULL) {
        SecureZeroMemory(crypto->hmac_object, crypto->hmac_object_size);
        HeapFree(GetProcessHeap(), 0U, crypto->hmac_object);
    }
    if (crypto->aes_key_object != NULL) {
        SecureZeroMemory(crypto->aes_key_object, crypto->aes_key_object_size);
        HeapFree(GetProcessHeap(), 0U, crypto->aes_key_object);
    }
    if (crypto->hmac_algorithm != NULL) {
        BCryptCloseAlgorithmProvider(crypto->hmac_algorithm, 0U);
    }
    if (crypto->aes_algorithm != NULL) {
        BCryptCloseAlgorithmProvider(crypto->aes_algorithm, 0U);
    }
    ZeroMemory(crypto, sizeof(*crypto));
}

bool conan_crypto_encrypt(conan_crypto *crypto,
                          const uint8_t *plaintext,
                          size_t plaintext_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length)
{
    uint8_t iv[CONAN_AES_BLOCK_SIZE];
    ULONG required = 0U;
    ULONG written = 0U;
    size_t authenticated_length;

    if (crypto == NULL || plaintext == NULL || output == NULL || output_length == NULL ||
        plaintext_length > ULONG_MAX || output_capacity > ULONG_MAX ||
        output_capacity < CONAN_CRYPTO_OVERHEAD) {
        return false;
    }
    if (!status_ok(BCryptGenRandom(NULL, output, CONAN_AES_BLOCK_SIZE,
                                   BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return false;
    }
    memcpy(iv, output, sizeof(iv));
    if (!status_ok(BCryptEncrypt(crypto->aes_key, (PUCHAR)plaintext,
                                 (ULONG)plaintext_length, NULL, iv, sizeof(iv),
                                 NULL, 0U, &required, BCRYPT_BLOCK_PADDING))) {
        SecureZeroMemory(iv, sizeof(iv));
        return false;
    }
    if ((size_t)required + CONAN_AES_BLOCK_SIZE + CONAN_HMAC_SIZE > output_capacity) {
        SecureZeroMemory(iv, sizeof(iv));
        return false;
    }

    memcpy(iv, output, sizeof(iv));
    if (!status_ok(BCryptEncrypt(crypto->aes_key, (PUCHAR)plaintext,
                                 (ULONG)plaintext_length, NULL, iv, sizeof(iv),
                                 output + CONAN_AES_BLOCK_SIZE, required, &written,
                                 BCRYPT_BLOCK_PADDING)) || written != required) {
        SecureZeroMemory(iv, sizeof(iv));
        return false;
    }
    authenticated_length = CONAN_AES_BLOCK_SIZE + (size_t)written;
    if (!hmac_message(crypto, output, authenticated_length,
                      output + authenticated_length)) {
        SecureZeroMemory(iv, sizeof(iv));
        return false;
    }
    *output_length = authenticated_length + CONAN_HMAC_SIZE;
    SecureZeroMemory(iv, sizeof(iv));
    return true;
}

bool conan_crypto_decrypt(conan_crypto *crypto,
                          const uint8_t *message,
                          size_t message_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length)
{
    uint8_t expected_hmac[CONAN_HMAC_SIZE];
    uint8_t iv[CONAN_AES_BLOCK_SIZE];
    size_t authenticated_length;
    size_t ciphertext_length;
    ULONG written = 0U;
    bool success = false;

    if (crypto == NULL || message == NULL || output == NULL || output_length == NULL ||
        message_length < CONAN_CRYPTO_OVERHEAD || message_length > ULONG_MAX ||
        output_capacity > ULONG_MAX) {
        return false;
    }
    authenticated_length = message_length - CONAN_HMAC_SIZE;
    ciphertext_length = authenticated_length - CONAN_AES_BLOCK_SIZE;
    if (ciphertext_length == 0U || ciphertext_length % CONAN_AES_BLOCK_SIZE != 0U ||
        ciphertext_length > output_capacity ||
        !hmac_message(crypto, message, authenticated_length, expected_hmac) ||
        !constant_time_equal(expected_hmac, message + authenticated_length,
                             CONAN_HMAC_SIZE)) {
        SecureZeroMemory(expected_hmac, sizeof(expected_hmac));
        return false;
    }

    memcpy(iv, message, sizeof(iv));
    if (status_ok(BCryptDecrypt(crypto->aes_key,
                                (PUCHAR)(message + CONAN_AES_BLOCK_SIZE),
                                (ULONG)ciphertext_length, NULL, iv, sizeof(iv),
                                output, (ULONG)output_capacity, &written,
                                BCRYPT_BLOCK_PADDING))) {
        *output_length = (size_t)written;
        success = true;
    }
    SecureZeroMemory(iv, sizeof(iv));
    SecureZeroMemory(expected_hmac, sizeof(expected_hmac));
    return success;
}

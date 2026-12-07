#ifndef LOKI_CRYPTO_H
#define LOKI_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define LOKI_AES_KEY_SIZE 32U
#define LOKI_AES_BLOCK_SIZE 16U
#define LOKI_HMAC_SIZE 32U
#define LOKI_CRYPTO_OVERHEAD 64U

typedef struct loki_crypto {
    BCRYPT_ALG_HANDLE aes_algorithm;
    BCRYPT_ALG_HANDLE hmac_algorithm;
    BCRYPT_KEY_HANDLE aes_key;
    BCRYPT_HASH_HANDLE hmac;
    uint8_t *aes_key_object;
    uint8_t *hmac_object;
    DWORD aes_key_object_size;
    DWORD hmac_object_size;
} loki_crypto;

bool loki_crypto_init(loki_crypto *crypto, const uint8_t key[LOKI_AES_KEY_SIZE]);
void loki_crypto_destroy(loki_crypto *crypto);
bool loki_crypto_encrypt(loki_crypto *crypto,
                          const uint8_t *plaintext,
                          size_t plaintext_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length);
bool loki_crypto_decrypt(loki_crypto *crypto,
                          const uint8_t *message,
                          size_t message_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length);

#endif

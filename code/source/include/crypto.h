#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define AES_KEY_SIZE 32U
#define AES_BLOCK_SIZE 16U
#define HMAC_SIZE 32U
#define CRYPTO_OVERHEAD 64U

typedef struct crypto {
    BCRYPT_ALG_HANDLE aes_algorithm;
    BCRYPT_ALG_HANDLE hmac_algorithm;
    BCRYPT_KEY_HANDLE aes_key;
    BCRYPT_HASH_HANDLE hmac;
    uint8_t *aes_key_object;
    uint8_t *hmac_object;
    DWORD aes_key_object_size;
    DWORD hmac_object_size;
} agent_crypto;

bool crypto_init(agent_crypto *crypto, const uint8_t key[AES_KEY_SIZE]);
void crypto_destroy(agent_crypto *crypto);
bool crypto_encrypt(agent_crypto *crypto,
                          const uint8_t *plaintext,
                          size_t plaintext_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length);
bool crypto_decrypt(agent_crypto *crypto,
                          const uint8_t *message,
                          size_t message_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length);

#endif

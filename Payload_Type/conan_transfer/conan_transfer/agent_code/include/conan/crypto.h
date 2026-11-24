#ifndef CONAN_CRYPTO_H
#define CONAN_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define CONAN_AES_KEY_SIZE 32U
#define CONAN_AES_BLOCK_SIZE 16U
#define CONAN_HMAC_SIZE 32U
#define CONAN_CRYPTO_OVERHEAD 64U

typedef struct conan_crypto {
    BCRYPT_ALG_HANDLE aes_algorithm;
    BCRYPT_ALG_HANDLE hmac_algorithm;
    BCRYPT_KEY_HANDLE aes_key;
    BCRYPT_HASH_HANDLE hmac;
    uint8_t *aes_key_object;
    uint8_t *hmac_object;
    DWORD aes_key_object_size;
    DWORD hmac_object_size;
} conan_crypto;

bool conan_crypto_init(conan_crypto *crypto, const uint8_t key[CONAN_AES_KEY_SIZE]);
void conan_crypto_destroy(conan_crypto *crypto);
bool conan_crypto_encrypt(conan_crypto *crypto,
                          const uint8_t *plaintext,
                          size_t plaintext_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length);
bool conan_crypto_decrypt(conan_crypto *crypto,
                          const uint8_t *message,
                          size_t message_length,
                          uint8_t *output,
                          size_t output_capacity,
                          size_t *output_length);

#endif

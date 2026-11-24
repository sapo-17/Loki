#ifndef CONAN_SHA256_H
#define CONAN_SHA256_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define CONAN_SHA256_DIGEST_SIZE 32U

typedef struct conan_sha256 {
    BCRYPT_ALG_HANDLE algorithm;
    BCRYPT_HASH_HANDLE hash;
    uint8_t *object;
    DWORD object_size;
} conan_sha256;

bool conan_sha256_init(conan_sha256 *context);
bool conan_sha256_update(conan_sha256 *context, const uint8_t *data, size_t length);
bool conan_sha256_final(conan_sha256 *context, uint8_t digest[CONAN_SHA256_DIGEST_SIZE]);
void conan_sha256_destroy(conan_sha256 *context);

#endif

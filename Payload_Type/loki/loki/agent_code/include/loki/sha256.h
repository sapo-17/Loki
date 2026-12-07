#ifndef LOKI_SHA256_H
#define LOKI_SHA256_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define LOKI_SHA256_DIGEST_SIZE 32U

typedef struct loki_sha256 {
    BCRYPT_ALG_HANDLE algorithm;
    BCRYPT_HASH_HANDLE hash;
    uint8_t *object;
    DWORD object_size;
} loki_sha256;

bool loki_sha256_init(loki_sha256 *context);
bool loki_sha256_update(loki_sha256 *context, const uint8_t *data, size_t length);
bool loki_sha256_final(loki_sha256 *context, uint8_t digest[LOKI_SHA256_DIGEST_SIZE]);
void loki_sha256_destroy(loki_sha256 *context);

#endif

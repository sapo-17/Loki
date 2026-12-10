#ifndef SHA256_H
#define SHA256_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <windows.h>
#include <bcrypt.h>

#define SHA256_DIGEST_SIZE 32U

typedef struct sha256 {
    BCRYPT_ALG_HANDLE algorithm;
    BCRYPT_HASH_HANDLE hash;
    uint8_t *object;
    DWORD object_size;
} sha256_state;

bool sha256_init(sha256_state *context);
bool sha256_update(sha256_state *context, const uint8_t *data, size_t length);
bool sha256_final(sha256_state *context, uint8_t digest[SHA256_DIGEST_SIZE]);
void sha256_destroy(sha256_state *context);

#endif

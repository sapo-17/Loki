#include "conan/sha256.h"

#include <limits.h>

static bool status_ok(NTSTATUS status)
{
    return status >= 0;
}

bool conan_sha256_init(conan_sha256 *context)
{
    DWORD written = 0U;

    if (context == NULL) {
        return false;
    }
    ZeroMemory(context, sizeof(*context));
    if (!status_ok(BCryptOpenAlgorithmProvider(&context->algorithm,
                                                BCRYPT_SHA256_ALGORITHM,
                                                NULL, 0U)) ||
        !status_ok(BCryptGetProperty(context->algorithm, BCRYPT_OBJECT_LENGTH,
                                     (PUCHAR)&context->object_size,
                                     sizeof(context->object_size), &written, 0U)) ||
        written != sizeof(context->object_size) || context->object_size == 0U) {
        conan_sha256_destroy(context);
        return false;
    }
    context->object = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                            context->object_size);
    if (context->object == NULL ||
        !status_ok(BCryptCreateHash(context->algorithm, &context->hash,
                                    context->object, context->object_size,
                                    NULL, 0U, 0U))) {
        conan_sha256_destroy(context);
        return false;
    }
    return true;
}

bool conan_sha256_update(conan_sha256 *context, const uint8_t *data, size_t length)
{
    if (context == NULL || context->hash == NULL ||
        (length != 0U && data == NULL) || length > ULONG_MAX) {
        return false;
    }
    return status_ok(BCryptHashData(context->hash, (PUCHAR)data, (ULONG)length, 0U));
}

bool conan_sha256_final(conan_sha256 *context, uint8_t digest[CONAN_SHA256_DIGEST_SIZE])
{
    if (context == NULL || context->hash == NULL || digest == NULL) {
        return false;
    }
    return status_ok(BCryptFinishHash(context->hash, digest,
                                      CONAN_SHA256_DIGEST_SIZE, 0U));
}

void conan_sha256_destroy(conan_sha256 *context)
{
    if (context == NULL) {
        return;
    }
    if (context->hash != NULL) {
        BCryptDestroyHash(context->hash);
    }
    if (context->object != NULL) {
        SecureZeroMemory(context->object, context->object_size);
        HeapFree(GetProcessHeap(), 0U, context->object);
    }
    if (context->algorithm != NULL) {
        BCryptCloseAlgorithmProvider(context->algorithm, 0U);
    }
    ZeroMemory(context, sizeof(*context));
}

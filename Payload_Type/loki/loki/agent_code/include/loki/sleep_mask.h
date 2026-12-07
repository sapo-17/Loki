#ifndef LOKI_SLEEP_MASK_H
#define LOKI_SLEEP_MASK_H

#include <stdbool.h>
#include <stddef.h>
#include <windows.h>

typedef struct loki_sleep_mask {
    void *context;
    void *stub;
    size_t stub_size;
    bool ready;
} loki_sleep_mask;

bool loki_sleep_mask_init(loki_sleep_mask *mask);
void loki_sleep_mask_destroy(loki_sleep_mask *mask);
void loki_sleep_masked(loki_sleep_mask *mask, DWORD milliseconds);

#endif
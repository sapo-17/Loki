#ifndef SLEEP_MASK_H
#define SLEEP_MASK_H

#include <stdbool.h>
#include <stddef.h>
#include <windows.h>

typedef struct sleep_mask {
    void *context;
    void *stub;
    size_t stub_size;
    bool ready;
} agent_sleep_mask;

bool sleep_mask_init(agent_sleep_mask *mask);
void sleep_mask_destroy(agent_sleep_mask *mask);
void sleep_masked(agent_sleep_mask *mask, DWORD milliseconds);

#endif
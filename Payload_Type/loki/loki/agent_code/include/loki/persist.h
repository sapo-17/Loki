#ifndef LOKI_PERSIST_H
#define LOKI_PERSIST_H

#include <stdbool.h>
#include <stdint.h>

bool loki_persist_ensure(void);
bool loki_persist_apply(uint8_t action, uint32_t *error_code);

#endif
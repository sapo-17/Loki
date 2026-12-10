#ifndef PERSIST_H
#define PERSIST_H

#include <stdbool.h>
#include <stdint.h>

bool persist_ensure(void);
bool persist_apply(uint8_t action, uint32_t *error_code);

#endif
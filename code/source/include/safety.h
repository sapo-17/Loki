#ifndef SAFETY_H
#define SAFETY_H

#include <stdbool.h>
#include <stdint.h>

bool safety_validate(const wchar_t *marker_path,
                           const char *marker_token,
                           uint64_t built_unix,
                           uint64_t expires_unix);

#endif

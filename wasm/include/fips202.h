#pragma once
#include <stddef.h>
#include <stdint.h>
void shake256(uint8_t* out, size_t outlen, const uint8_t* in, size_t inlen);

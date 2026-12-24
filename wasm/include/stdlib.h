#pragma once
#include <stddef.h>
void* malloc(size_t);
void  free(void*);
#define EXIT_FAILURE 1
#define exit(code) __builtin_trap()

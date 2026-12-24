// what the MAYO and AES sources of liboqs use from liboqs' own common.h
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#define OQS_API
void OQS_MEM_cleanse(void* p, size_t n);
#define OQS_MEM_malloc(n) malloc(n)
#define OQS_MEM_secure_free(p, n) do { if (p) OQS_MEM_cleanse((p), (n)); } while (0)
#define OQS_MEM_insecure_free(p) ((void)(p))
#define OQS_EXIT_IF_NULLPTR(p, loc) do { if (!(p)) __builtin_trap(); } while (0)

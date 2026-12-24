// Reads lines "e <hex or -> <type>" and "d <text> <type>", prints the text, the hex or an error; for test/native.test.mjs
#include "pq_native.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char line[65536], a[65536], type[64];
int main(void) {
    char op;
    while (fgets(line, sizeof line, stdin)) {
        if (sscanf(line, "%c %65535s %63s", &op, a, type) != 3) return 1;
        size_t n = strlen(a);
        if (op == 'e') {
            n = strcmp(a, "-") ? n / 2 : 0;
            uint8_t* data = malloc(n ? n : 1); // exact sizes, so that the address sanitizer sees every step outside
            for (size_t i = 0; i < n; i++) { unsigned x; sscanf(a + 2 * i, "%2x", &x); data[i] = (uint8_t)x; }
            char* text = malloc(pq_base58_text_size(n));
            if (!pq_base58_encode(text, data, n, type)) return 1;
            puts(text); free(text); free(data);
        } else {
            uint8_t* data = malloc(n);
            char* text = malloc(n); memcpy(text, a, n);
            size_t size = 0;
            const int r = pq_base58_decode(data, &size, text, n, type);
            if (r == PQ_BASE58_OK) { printf("-"); for (size_t i = 0; i < size; i++) printf("%02x", data[i]); puts(""); } else printf("error %d\n", r);
            free(data); free(text);
        }
    }
    return 0;
}

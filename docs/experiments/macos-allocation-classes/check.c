#include <assert.h>
#include <malloc/malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SLOT_BYTES 16
#define MID_SLOTS 64
#define FULL_SLOTS 128
#define BUFFERS 128

int main(int argc, char **argv) {
    const int relocate = argc == 2 && strcmp(argv[1], "copy") == 0;
    unsigned char *buffers[BUFFERS];
    for (size_t i = 0; i < BUFFERS; ++i) {
        buffers[i] = malloc(MID_SLOTS * SLOT_BYTES);
        assert(buffers[i]);
        memset(buffers[i], (int)i, MID_SLOTS * SLOT_BYTES);
    }

    size_t total = 0;
    size_t largest = 0;
    for (size_t i = 0; i < BUFFERS; ++i) {
        unsigned char *next;
        if (relocate) {
            next = malloc(FULL_SLOTS * SLOT_BYTES);
            assert(next);
            memcpy(next, buffers[i], MID_SLOTS * SLOT_BYTES);
            free(buffers[i]);
        } else {
            next = realloc(buffers[i], FULL_SLOTS * SLOT_BYTES);
            assert(next);
        }
        buffers[i] = next;
        for (size_t j = 0; j < MID_SLOTS * SLOT_BYTES; ++j) {
            assert(buffers[i][j] == (unsigned char)i);
        }
        const size_t size = malloc_size(next);
        total += size;
        if (size > largest) {
            largest = size;
        }
    }

    printf("%s blocks=%d total=%zu greatest=%zu good_size=%zu\n",
           relocate ? "copy" : "realloc", BUFFERS, total, largest,
           malloc_good_size(FULL_SLOTS * SLOT_BYTES));
    for (size_t i = 0; i < BUFFERS; ++i) {
        free(buffers[i]);
    }
    return 0;
}

#include <malloc/malloc.h>
#include <stdio.h>
#include <stdlib.h>

static int measure(size_t requested)
{
    enum { COUNT = 128 };
    void *blocks[COUNT] = {0};
    size_t minimum = 0, maximum = 0, total = 0;
    for (size_t i = 0; i < COUNT; i++) {
        if (posix_memalign(&blocks[i], 128, requested) != 0) {
            for (size_t j = 0; j < i; j++)
                free(blocks[j]);
            return 1;
        }
        size_t size = malloc_size(blocks[i]);
        if (minimum == 0 || size < minimum)
            minimum = size;
        if (size > maximum)
            maximum = size;
        total += size;
    }
    printf("%zu,128,%zu,%zu,%zu\n", requested, minimum, maximum, total);
    for (size_t i = 0; i < COUNT; i++)
        free(blocks[i]);
    return 0;
}

int main(void)
{
    puts("requested_bytes,count,minimum_malloc_size,maximum_malloc_size,total_malloc_size");
    const size_t requests[] = { 3072, 2944, 2816, 2688, 2560, 2432, 2304, 2176, 2048 };
    for (size_t i = 0; i < sizeof(requests) / sizeof(requests[0]); i++) {
        if (measure(requests[i]) != 0)
            return 1;
    }
    return 0;
}

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum { COUNT = 32, BYTES = 65536 };

int main(void)
{
    volatile unsigned char *buffers[COUNT] = {0};
    setvbuf(stdout, NULL, _IONBF, 0);
    int allocated = 0;
    putchar('R');
    for (;;) {
        int command = getchar();
        if (command == 'a' && !allocated) {
            for (unsigned index = 0; index < COUNT; index++) {
                buffers[index] = malloc(BYTES);
                if (buffers[index] == NULL)
                    return 1;
                buffers[index][0] = (unsigned char)index;
                buffers[index][BYTES - 1] = (unsigned char)(index + 1);
            }
            allocated = 1;
        } else if (command == 'f' && allocated) {
            for (unsigned index = 0; index < COUNT; index++) {
                if (buffers[index][0] != index || buffers[index][BYTES - 1] != index + 1)
                    return 2;
                free((void *)buffers[index]);
                buffers[index] = NULL;
            }
            allocated = 0;
        } else if (command == EOF && !allocated) {
            return 0;
        } else {
            return 3;
        }
        putchar('R');
    }
}

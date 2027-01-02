#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int barrier(const char *stage) {
    return puts(stage) < 0 || fflush(stdout) != 0 || getchar() != 'y';
}

static void *worker(void *work) {
    static int failed;
    if (work != NULL) {
        void *bridge = dlopen(PROBE_BRIDGE_PATH, RTLD_NOW | RTLD_LOCAL);
        if (bridge == NULL ||
            dlsym(bridge, "tunnel_device_key_swift_create") == NULL ||
            dlsym(bridge, "tunnel_device_key_swift_public_key") == NULL ||
            dlsym(bridge, "tunnel_device_key_swift_sign") == NULL) {
            return &failed;
        }
    }
    return barrier("worker-ready") ? &failed : NULL;
}

int main(void) {
    const char *mode = getenv("UPLINK_BRIDGE_BARRIER");
    if (mode == NULL ||
        (strcmp(mode, "empty") != 0 && strcmp(mode, "load") != 0)) {
        return 2;
    }
    pthread_t handle;
    void *result;
    void *work = strcmp(mode, "load") == 0 ? &handle : NULL;
    if (pthread_create(&handle, NULL, worker, work) != 0 ||
        pthread_join(handle, &result) != 0 || result != NULL) {
        return 3;
    }
    return barrier("worker-joined");
}

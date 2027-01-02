#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *framework;
static int load_failed;

static void *load_bridge(void *unused) {
    (void)unused;
    framework = dlopen(PROBE_BRIDGE_PATH, RTLD_NOW | RTLD_LOCAL);
    load_failed = framework == NULL ||
        dlsym(framework, "tunnel_device_key_swift_create") == NULL ||
        dlsym(framework, "tunnel_device_key_swift_public_key") == NULL ||
        dlsym(framework, "tunnel_device_key_swift_sign") == NULL;
    return NULL;
}

static void *empty_worker(void *unused) {
    (void)unused;
    return NULL;
}

int main(void) {
    const char *mode = getenv("UPLINK_BRIDGE_PROBE");
    if (mode != NULL && strcmp(mode, "main") == 0) {
        load_bridge(NULL);
    } else if (mode != NULL &&
               (strcmp(mode, "worker") == 0 || strcmp(mode, "empty-worker") == 0)) {
        pthread_t worker;
        void *(*work)(void *) =
            strcmp(mode, "worker") == 0 ? load_bridge : empty_worker;
        if (pthread_create(&worker, NULL, work, NULL) != 0 ||
            pthread_join(worker, NULL) != 0) {
            return 2;
        }
    } else if (mode == NULL || strcmp(mode, "none") != 0) {
        return 2;
    }
    if (load_failed) {
        return 3;
    }
    return puts("probe 1.0") < 0;
}

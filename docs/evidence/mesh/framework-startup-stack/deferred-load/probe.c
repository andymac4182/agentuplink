#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *framework;
static int load_failed;

static void *load_foundation(void *unused) {
    (void)unused;
    framework = dlopen("/System/Library/Frameworks/Foundation.framework/"
                       "Versions/C/Foundation", RTLD_NOW | RTLD_LOCAL);
    load_failed = framework == NULL ||
        dlsym(framework, "NSFoundationVersionNumber") == NULL;
    return NULL;
}

static void *empty_worker(void *unused) {
    (void)unused;
    return NULL;
}

int main(void) {
    const char *mode = getenv("UPLINK_FRAMEWORK_PROBE");
    if (mode != NULL && strcmp(mode, "main") == 0) {
        load_foundation(NULL);
    } else if (mode != NULL &&
               (strcmp(mode, "worker") == 0 || strcmp(mode, "empty-worker") == 0)) {
        pthread_t worker;
        void *(*work)(void *) =
            strcmp(mode, "worker") == 0 ? load_foundation : empty_worker;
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

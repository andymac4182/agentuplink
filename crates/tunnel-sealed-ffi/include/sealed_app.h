#ifndef SEALED_APP_H
#define SEALED_APP_H

#ifdef __cplusplus
extern "C" {
#endif

/// The app's end of sealed connections. Every text is UTF-8 and ends in a zero byte.
typedef struct sealed_app sealed_app;

/// `answer` is JSON, and gone once this returns. It is called once for each call, on a thread of
/// the library's own.
typedef void (*sealed_app_done)(void *context, const char *answer);

/// `config` is JSON: {"tickets": a file of the app's own, "roots": PEM}, both optional.
/// NULL if it cannot be read or no thread can be started.
sealed_app *sealed_app_start(const char *config);

/// `call` is JSON: {"call": "open" | "close" | "away" | "back" | "redial", ...}. From any thread.
/// Calls are begun in the order they come in.
void sealed_app_call(const sealed_app *app, const char *call, void *context, sealed_app_done done);

/// Ends all connections. `app` must not be used again. Calls that wait are answered first.
void sealed_app_stop(sealed_app *app);

#ifdef __cplusplus
}
#endif

#endif

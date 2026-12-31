// Verify same-suite TLS 1.3 application records over in-memory OpenSSL BIOs.
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(bool ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "%s\n", message);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static SSL_CTX *context(bool server, const char *cert, const char *key) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    check(ctx != NULL, "create TLS context");
    check(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1 &&
          SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1, "require TLS 1.3");
    check(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") == 1, "select fixed suite");
    check(SSL_CTX_load_verify_locations(ctx, cert, NULL) == 1, "load fixture trust root");
    check(SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) == 1 &&
          SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) == 1 &&
          SSL_CTX_check_private_key(ctx) == 1, "load fixture identity");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
    if (server) {
        check(SSL_CTX_set_num_tickets(ctx, 0) == 1, "disable unused fixture tickets");
    }
    return ctx;
}

static bool handshake_step(SSL *side) {
    int result = SSL_do_handshake(side);
    if (result == 1) {
        return true;
    }
    int error = SSL_get_error(side, result);
    check(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE, "advance handshake");
    return false;
}

static void handshake(SSL *client, SSL *server) {
    BIO *out = NULL, *in = NULL;
    check(BIO_new_bio_pair(&out, 64 * 1024, &in, 64 * 1024) == 1, "create memory pipes");
    SSL_set_bio(client, out, out);
    SSL_set_bio(server, in, in);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    check(SSL_set1_host(client, "localhost") == 1, "verify fixture hostname");
    bool client_ready = false, server_ready = false;
    for (int step = 0; step < 16 && !(client_ready && server_ready); step++) {
        client_ready = client_ready || handshake_step(client);
        server_ready = server_ready || handshake_step(server);
    }
    check(client_ready && server_ready, "complete handshake");
    check(SSL_get_verify_result(client) == X509_V_OK &&
          SSL_get_verify_result(server) == X509_V_OK &&
          SSL_get0_peer_certificate(client) != NULL &&
          SSL_get0_peer_certificate(server) != NULL, "verify both peer certificates");
    check(strcmp(SSL_get_cipher_name(client), "TLS_AES_256_GCM_SHA384") == 0, "verify fixed suite");
}

static void exchange(SSL *send, SSL *receive, const unsigned char *body,
                     unsigned char *actual, size_t size) {
    size_t written = 0;
    check(SSL_write_ex(send, body, size, &written) == 1 && written == size, "seal record");
    size_t offset = 0;
    while (offset < size) {
        size_t read = 0;
        check(SSL_read_ex(receive, actual + offset, size - offset, &read) == 1 && read > 0,
              "open record");
        offset += read;
    }
    check(memcmp(body, actual, size) == 0, "verify received bytes");
}

static void command(const char *expected) {
    char line[16];
    check(fgets(line, sizeof(line), stdin) != NULL && strcmp(line, expected) == 0,
          "unexpected harness command");
}

static void iteration(SSL *client, SSL *server, unsigned char *body,
                      unsigned char *actual, size_t size, size_t round) {
    body[0] = (unsigned char)(round >> 8);
    body[1] = (unsigned char)round;
    body[4] = 0;
    exchange(server, client, body, actual, size);
    body[4] = 1;
    exchange(client, server, body, actual, size);
    body[4] = 2;
    exchange(server, client, body, actual, size);
}

int main(int argc, char *argv[]) {
    check(argc == 5, "usage: openssl-record-cost CERT KEY BYTES ROUNDS");
    char *end = NULL;
    size_t size = strtoul(argv[3], &end, 10);
    check(*end == '\0' && (size == 1024 || size == 16384), "expected 1,024 or 16,384 bytes");
    size_t rounds = strtoul(argv[4], &end, 10);
    check(*end == '\0' && rounds >= 1 && rounds <= 4096, "expected 1..4096 rounds");

    SSL_CTX *client_context = context(false, argv[1], argv[2]);
    SSL_CTX *server_context = context(true, argv[1], argv[2]);
    SSL *client = SSL_new(client_context), *server = SSL_new(server_context);
    check(client != NULL && server != NULL, "create TLS endpoints");
    handshake(client, server);

    unsigned char *body = malloc(size), *actual = malloc(size);
    check(body != NULL && actual != NULL, "allocate reusable payload buffers");
    for (size_t index = 0; index < size; index++) {
        body[index] = (unsigned char)(index * 13);
    }
    for (size_t round = 0; round < 16; round++) {
        iteration(client, server, body, actual, size, round);
    }
    puts("ready TLS13_AES_256_GCM_SHA384");
    fflush(stdout);
    command("start\n");
    for (size_t round = 0; round < rounds; round++) {
        iteration(client, server, body, actual, size, round);
    }
    printf("verified %zu\n", rounds);
    fflush(stdout);
    command("stop\n");
    free(actual);
    free(body);
    SSL_free(server);
    SSL_free(client);
    SSL_CTX_free(server_context);
    SSL_CTX_free(client_context);
    return EXIT_SUCCESS;
}

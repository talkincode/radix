/* Independent OpenSSL peer for m1.py. Exchange length-prefixed TLS flights
 * over private pipes. A zero-length result precedes the MSK and group name.
 * The Python test owns all EAP framing and RADIUS verification. */
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int ok, const char *step) {
    if (!ok) {
        fprintf(stderr, "OpenSSL test peer failed at %s\n", step);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

static void finish(SSL *ssl, int tls13) {
    unsigned char keys[128], type = 13;
    const char *label = tls13 ? "EXPORTER_EAP_TLS_Key_Material" : "client EAP encryption";
    const char *group = SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl));
    uint32_t zero = 0;
    check(group != NULL && SSL_get_verify_result(ssl) == X509_V_OK, "verified peer");
    check(SSL_export_keying_material(ssl, keys, sizeof keys, label, strlen(label),
                                    &type, tls13 ? 1 : 0, tls13) == 1, "exporter");
    check(fwrite(&zero, sizeof zero, 1, stdout) == 1 &&
          fwrite(keys, 64, 1, stdout) == 1 && puts(group) >= 0, "result pipe");
    OPENSSL_cleanse(keys, sizeof keys);
}

int main(int argc, char **argv) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    check(ctx != NULL, "TLS context");
    if (argc == 1) {
        /* Detect hybrid group support from the linked provider, not its version. */
        int supported = SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");
        puts(OpenSSL_version(OPENSSL_VERSION));
        SSL_CTX_free(ctx);
        return supported ? 0 : 77;
    }
    check(argc == 5, "arguments");
    int tls13 = strcmp(argv[1], "TLS1.3") == 0;
    int version = tls13 ? TLS1_3_VERSION : TLS1_2_VERSION;
    check(SSL_CTX_set_min_proto_version(ctx, version) &&
          SSL_CTX_set_max_proto_version(ctx, version) &&
          SSL_CTX_set1_groups_list(ctx, argv[2]), "version and groups");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    check(SSL_CTX_load_verify_locations(ctx, "ca.pem", NULL) == 1, "trust anchor");
    /* The server CA may share its subject with a different device issuer.
     * Send the direct client leaf without an inferred server trust anchor. */
    SSL_CTX_set_mode(ctx, SSL_MODE_NO_AUTO_CHAIN);
    if (strcmp(argv[3], "-") != 0) {
        check(SSL_CTX_use_certificate_file(ctx, argv[3], SSL_FILETYPE_PEM) == 1 &&
              SSL_CTX_use_PrivateKey_file(ctx, argv[4], SSL_FILETYPE_PEM) == 1 &&
              SSL_CTX_check_private_key(ctx) == 1, "client credential");
    }
    SSL *ssl = SSL_new(ctx);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    check(ssl && in && out && X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), "radix.test", 0) &&
          SSL_set_tlsext_host_name(ssl, "radix.test"), "peer name");
    SSL_set_bio(ssl, in, out);
    SSL_set_connect_state(ssl);
    unsigned char flight[65536];
    for (;;) {
        if (!SSL_is_init_finished(ssl)) {
            int rc = SSL_do_handshake(ssl);
            check(rc == 1 || SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ, "handshake");
        }
        size_t n = BIO_ctrl_pending(out);
        if (n == 0) {
            check(SSL_is_init_finished(ssl), "handshake completion");
            if (tls13) {
                unsigned char indicator[2];
                check(SSL_read(ssl, indicator, sizeof indicator) == 1 &&
                      indicator[0] == 0, "TLS 1.3 protected success");
            }
            finish(ssl, tls13);
            break;
        }
        uint32_t length = htonl(n);
        check(n <= sizeof flight && BIO_read(out, flight, n) == (int)n, "output flight");
        check(fwrite(&length, sizeof length, 1, stdout) == 1 &&
              fwrite(flight, n, 1, stdout) == 1 && fflush(stdout) == 0, "output pipe");
        if (fread(&length, sizeof length, 1, stdin) != 1)
            break;  /* The harness also ends exchanges on Access-Reject. */
        n = ntohl(length);
        check(n && n <= sizeof flight && fread(flight, n, 1, stdin) == 1 &&
              BIO_write(in, flight, n) == (int)n, "input flight");
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}

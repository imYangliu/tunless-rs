/* Loopback-only OpenSSL peer. Python passes an already bound UDP socket,
 * a fixture master secret on stdin, and reflects one IP packet. */
#include <assert.h>
#include <errno.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    assert(argc == 2);
    int fd = atoi(argv[1]);
    unsigned char secret[48], id[32] = {0}, cipher[] = {0xc0, 0x2f};
    assert(fread(secret, 1, sizeof secret, stdin) == sizeof secret);
    memset(id, 0x42, sizeof id);
    unsigned char buf[16384];
    struct sockaddr_in peer;
    socklen_t len = sizeof peer;
    alarm(10);
    assert(recvfrom(fd, buf, sizeof buf, MSG_PEEK, (struct sockaddr *)&peer, &len) > 0);
    assert(peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    assert(connect(fd, (struct sockaddr *)&peer, len) == 0);

    SSL_CTX *ctx = SSL_CTX_new(DTLS_server_method());
    SSL_CTX_set_options(ctx, SSL_OP_NO_EXTENDED_MASTER_SECRET | SSL_OP_NO_TICKET);
    SSL *ssl = SSL_new(ctx);
    SSL_SESSION *session = SSL_SESSION_new();
    assert(SSL_SESSION_set_protocol_version(session, DTLS1_2_VERSION));
    assert(SSL_SESSION_set_cipher(session, SSL_CIPHER_find(ssl, cipher)));
    assert(SSL_SESSION_set1_id(session, id, sizeof id));
    assert(SSL_SESSION_set1_master_key(session, secret, sizeof secret));
    assert(SSL_CTX_add_session(ctx, session));
    SSL_SESSION_free(session);
    BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, &peer);
    SSL_set_bio(ssl, bio, bio);
    int ret=SSL_accept(ssl);
    if (ret != 1) {
        fprintf(stderr,"DTLS peer accept ret=%d err=%d errno=%d\n",ret, SSL_get_error(ssl, ret),errno);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    assert(SSL_session_reused(ssl));
    assert(SSL_write(ssl, "\x03", 1) == 1);
    int dpd = 0, data = 0;
    while (!dpd || !data) {
        int n = SSL_read(ssl, buf, sizeof buf);
        assert(n > 0);
        if (buf[0] == 4) dpd = 1;
        if (buf[0] != 0) continue;
        assert(n > 20 && n < 1500);
        uint16_t size = htons(n-1);
        assert(fwrite(&size, 2, 1, stdout) == 1);
        assert(fwrite(buf+1, 1, n-1, stdout) == (size_t)n-1);
        fflush(stdout);
        assert(fread(&size, 2, 1, stdin) == 1);
        n = ntohs(size);
        assert(n <= 1500);
        assert(fread(buf+1, 1, n, stdin) == (size_t)n);
        assert(SSL_write(ssl, buf, n+1) == n+1);
        data = 1;
    }
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}

#ifndef _TLS_H_
#define _TLS_H_

#include <stddef.h>
#include <openssl/ssl.h>

#define TLS_READ_BUFSIZE 8192

typedef struct tls_info {
	int   ti_active;
	char  ti_version[64];
	char  ti_cipher[128];
	int   ti_cipher_bits;
	char  ti_cert_subject[512];
	char  ti_cert_issuer[512];
	char  ti_verify[16];     /* "OK", "FAIL", "NONE" */
} tls_info_t;

typedef struct tls_conn {
	int    tc_fd;
	SSL   *tc_ssl;
	int    tc_owns_fd;
	char   tc_rbuf[TLS_READ_BUFSIZE];
	size_t tc_rpos;
	size_t tc_rlen;
} tls_conn_t;

/* Return values for tls_conn_readline */
#define TLS_LINE_OK        0
#define TLS_LINE_EOF       1
#define TLS_LINE_ERR      -1
#define TLS_LINE_TOOLONG  -2
#define TLS_LINE_BADCRLF  -3

/* Context creation / destruction */
SSL_CTX *tls_server_ctx_create(const char *cert_file, const char *key_file,
    const char *ca_file, const char *ciphers, const char *min_version,
    int verify_client);
SSL_CTX *tls_client_ctx_create(const char *ca_file, const char *ciphers,
    const char *min_version, int verify_peer);
void tls_ctx_free(SSL_CTX *ctx);

/* Connection wrapper */
void tls_conn_init(tls_conn_t *tc, int fd, int owns_fd);
void tls_conn_close(tls_conn_t *tc);
int tls_conn_set_timeout(tls_conn_t *tc, int timeout_sec);
int tls_conn_has_buffered(const tls_conn_t *tc);
int tls_conn_accept(tls_conn_t *tc, SSL_CTX *ctx);
int tls_conn_connect(tls_conn_t *tc, SSL_CTX *ctx, const char *sni_host,
    int verify_peer);
int tls_conn_get_info(const tls_conn_t *tc, tls_info_t *info);

/* I/O */
int tls_conn_readline(tls_conn_t *tc, char *buf, size_t buf_size,
    size_t *out_len, int strict_crlf);
int tls_conn_write_all(tls_conn_t *tc, const void *buf, size_t len);
int tls_conn_printf(tls_conn_t *tc, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
int tls_conn_peer_alive(const tls_conn_t *tc);

#endif /* _TLS_H_ */

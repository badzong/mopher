#include <config.h>

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <log.h>
#include <tls.h>

static void
tls_log_errors(const char *where)
{
	unsigned long err;
	char buf[256];

	while ((err = ERR_get_error()) != 0) {
		ERR_error_string_n(err, buf, sizeof(buf));
		log_error("%s: OpenSSL: %s", where, buf);
	}
}

static int
parse_min_version(const char *min_version)
{
	if (min_version == NULL || *min_version == '\0')
		return TLS1_2_VERSION;
	if (strcasecmp(min_version, "TLSv1.3") == 0 ||
	    strcasecmp(min_version, "1.3") == 0)
		return TLS1_3_VERSION;
	if (strcasecmp(min_version, "TLSv1.2") == 0 ||
	    strcasecmp(min_version, "1.2") == 0)
		return TLS1_2_VERSION;
	log_warning("tls: unrecognized min_version '%s', defaulting to TLSv1.2",
	    min_version);
	return TLS1_2_VERSION;
}

static int
tls_verify_optional_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
	(void)preverify_ok;
	(void)ctx;
	/* Always continue handshake; caller inspects SSL_get_verify_result() */
	return 1;
}

SSL_CTX *
tls_server_ctx_create(const char *cert_file, const char *key_file,
    const char *ca_file, const char *ciphers, const char *min_version,
    int verify_client)
{
	SSL_CTX *ctx;
	int min_ver;

	if (cert_file == NULL || *cert_file == '\0' ||
	    key_file == NULL || *key_file == '\0')
	{
		log_error("tls_server_ctx_create: cert_file and key_file required");
		return NULL;
	}

	ctx = SSL_CTX_new(TLS_server_method());
	if (ctx == NULL) {
		tls_log_errors("tls_server_ctx_create: SSL_CTX_new");
		return NULL;
	}

	min_ver = parse_min_version(min_version);
	if (SSL_CTX_set_min_proto_version(ctx, min_ver) != 1) {
		tls_log_errors("tls_server_ctx_create: set_min_proto_version");
		SSL_CTX_free(ctx);
		return NULL;
	}

	SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION |
	    SSL_OP_CIPHER_SERVER_PREFERENCE);

	if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
		tls_log_errors("tls_server_ctx_create: use_certificate_chain_file");
		SSL_CTX_free(ctx);
		return NULL;
	}

	if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
		tls_log_errors("tls_server_ctx_create: use_PrivateKey_file");
		SSL_CTX_free(ctx);
		return NULL;
	}

	if (SSL_CTX_check_private_key(ctx) != 1) {
		tls_log_errors("tls_server_ctx_create: check_private_key");
		SSL_CTX_free(ctx);
		return NULL;
	}

	if (ciphers != NULL && *ciphers != '\0') {
		if (SSL_CTX_set_cipher_list(ctx, ciphers) != 1) {
			tls_log_errors("tls_server_ctx_create: set_cipher_list");
			SSL_CTX_free(ctx);
			return NULL;
		}
	}

	if (ca_file != NULL && *ca_file != '\0') {
		if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
			tls_log_errors("tls_server_ctx_create: load_verify_locations");
			SSL_CTX_free(ctx);
			return NULL;
		}
	} else if (verify_client) {
		SSL_CTX_set_default_verify_paths(ctx);
	}

	if (verify_client >= 2) {
		/* Require and enforce valid client certificate */
		SSL_CTX_set_verify(ctx,
		    SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
	} else if (verify_client == 1) {
		/* Request client certificate, expose verify status to ACL */
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, tls_verify_optional_cb);
	} else {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	}

	return ctx;
}

SSL_CTX *
tls_client_ctx_create(const char *ca_file, const char *ciphers,
    const char *min_version, int verify_peer)
{
	SSL_CTX *ctx;
	int min_ver;

	ctx = SSL_CTX_new(TLS_client_method());
	if (ctx == NULL) {
		tls_log_errors("tls_client_ctx_create: SSL_CTX_new");
		return NULL;
	}

	min_ver = parse_min_version(min_version);
	if (SSL_CTX_set_min_proto_version(ctx, min_ver) != 1) {
		tls_log_errors("tls_client_ctx_create: set_min_proto_version");
		SSL_CTX_free(ctx);
		return NULL;
	}

	SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);

	if (ciphers != NULL && *ciphers != '\0') {
		if (SSL_CTX_set_cipher_list(ctx, ciphers) != 1) {
			tls_log_errors("tls_client_ctx_create: set_cipher_list");
			SSL_CTX_free(ctx);
			return NULL;
		}
	}

	if (ca_file != NULL && *ca_file != '\0') {
		if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
			tls_log_errors("tls_client_ctx_create: load_verify_locations");
			SSL_CTX_free(ctx);
			return NULL;
		}
	} else if (verify_peer) {
		SSL_CTX_set_default_verify_paths(ctx);
	}

	if (verify_peer) {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	} else {
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	}

	return ctx;
}

void
tls_ctx_free(SSL_CTX *ctx)
{
	if (ctx != NULL)
		SSL_CTX_free(ctx);
}

void
tls_conn_init(tls_conn_t *tc, int fd, int owns_fd)
{
	memset(tc, 0, sizeof(*tc));
	tc->tc_fd = fd;
	tc->tc_owns_fd = owns_fd;
}

void
tls_conn_close(tls_conn_t *tc)
{
	if (tc == NULL)
		return;

	if (tc->tc_ssl != NULL) {
		SSL_shutdown(tc->tc_ssl);
		SSL_free(tc->tc_ssl);
		tc->tc_ssl = NULL;
	}

	if (tc->tc_owns_fd && tc->tc_fd >= 0) {
		close(tc->tc_fd);
	}
	tc->tc_fd = -1;
	tc->tc_rpos = 0;
	tc->tc_rlen = 0;
}

int
tls_conn_set_timeout(tls_conn_t *tc, int timeout_sec)
{
	struct timeval tv;

	if (tc == NULL || tc->tc_fd < 0)
		return -1;
	if (timeout_sec <= 0)
		return 0;

	tv.tv_sec = timeout_sec;
	tv.tv_usec = 0;

	if (setsockopt(tc->tc_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0 ||
	    setsockopt(tc->tc_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
	{
		log_sys_error("tls_conn_set_timeout: setsockopt");
		return -1;
	}
	return 0;
}

int
tls_conn_has_buffered(const tls_conn_t *tc)
{
	return (tc != NULL && tc->tc_rpos < tc->tc_rlen);
}

int
tls_conn_accept(tls_conn_t *tc, SSL_CTX *ctx)
{
	SSL *ssl;

	if (tc == NULL || ctx == NULL || tc->tc_fd < 0 || tc->tc_ssl != NULL)
		return -1;

	/* Prevent STARTTLS plaintext command injection (CVE-2011-0411) */
	if (tls_conn_has_buffered(tc)) {
		log_error("tls_conn_accept: unexpected buffered plaintext before TLS handshake");
		return -1;
	}

	ssl = SSL_new(ctx);
	if (ssl == NULL) {
		tls_log_errors("tls_conn_accept: SSL_new");
		return -1;
	}

	if (SSL_set_fd(ssl, tc->tc_fd) != 1) {
		tls_log_errors("tls_conn_accept: SSL_set_fd");
		SSL_free(ssl);
		return -1;
	}

	if (SSL_accept(ssl) != 1) {
		tls_log_errors("tls_conn_accept: SSL_accept");
		SSL_free(ssl);
		return -1;
	}

	tc->tc_ssl = ssl;
	tc->tc_rpos = 0;
	tc->tc_rlen = 0;
	return 0;
}

static int
is_ip_literal(const char *host)
{
	struct in_addr a4;
	struct in6_addr a6;

	if (host == NULL || *host == '\0')
		return 1;
	if (inet_pton(AF_INET, host, &a4) == 1)
		return 1;
	if (inet_pton(AF_INET6, host, &a6) == 1)
		return 1;
	return 0;
}

int
tls_conn_connect(tls_conn_t *tc, SSL_CTX *ctx, const char *sni_host,
    int verify_peer)
{
	SSL *ssl;

	if (tc == NULL || ctx == NULL || tc->tc_fd < 0 || tc->tc_ssl != NULL)
		return -1;

	if (tls_conn_has_buffered(tc)) {
		log_error("tls_conn_connect: unexpected buffered plaintext before TLS handshake");
		return -1;
	}

	ssl = SSL_new(ctx);
	if (ssl == NULL) {
		tls_log_errors("tls_conn_connect: SSL_new");
		return -1;
	}

	if (SSL_set_fd(ssl, tc->tc_fd) != 1) {
		tls_log_errors("tls_conn_connect: SSL_set_fd");
		SSL_free(ssl);
		return -1;
	}

	if (sni_host != NULL && *sni_host != '\0' && !is_ip_literal(sni_host)) {
		SSL_set_tlsext_host_name(ssl, sni_host);
		if (verify_peer) {
			X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
			X509_VERIFY_PARAM_set_hostflags(param,
			    X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
			if (X509_VERIFY_PARAM_set1_host(param, sni_host, 0) != 1) {
				tls_log_errors("tls_conn_connect: set1_host");
				SSL_free(ssl);
				return -1;
			}
		}
	} else if (verify_peer && sni_host != NULL && *sni_host != '\0') {
		X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
		if (X509_VERIFY_PARAM_set1_ip_asc(param, sni_host) != 1) {
			tls_log_errors("tls_conn_connect: set1_ip_asc");
			SSL_free(ssl);
			return -1;
		}
	}

	if (SSL_connect(ssl) != 1) {
		tls_log_errors("tls_conn_connect: SSL_connect");
		SSL_free(ssl);
		return -1;
	}

	tc->tc_ssl = ssl;
	tc->tc_rpos = 0;
	tc->tc_rlen = 0;
	return 0;
}

int
tls_conn_get_info(const tls_conn_t *tc, tls_info_t *info)
{
	const SSL_CIPHER *cipher;
	const char *ver, *cname;
	X509 *cert;

	if (info == NULL)
		return -1;

	memset(info, 0, sizeof(*info));
	snprintf(info->ti_verify, sizeof(info->ti_verify), "NONE");

	if (tc == NULL || tc->tc_ssl == NULL)
		return 0;

	info->ti_active = 1;

	ver = SSL_get_version(tc->tc_ssl);
	if (ver != NULL)
		snprintf(info->ti_version, sizeof(info->ti_version), "%s", ver);

	cipher = SSL_get_current_cipher(tc->tc_ssl);
	if (cipher != NULL) {
		cname = SSL_CIPHER_get_name(cipher);
		if (cname != NULL)
			snprintf(info->ti_cipher, sizeof(info->ti_cipher), "%s", cname);
		info->ti_cipher_bits = SSL_CIPHER_get_bits(cipher, NULL);
	}

	cert = SSL_get_peer_certificate(tc->tc_ssl);
	if (cert != NULL) {
		X509_NAME *subj = X509_get_subject_name(cert);
		X509_NAME *iss = X509_get_issuer_name(cert);

		if (subj != NULL)
			X509_NAME_oneline(subj, info->ti_cert_subject,
			    (int)sizeof(info->ti_cert_subject));
		if (iss != NULL)
			X509_NAME_oneline(iss, info->ti_cert_issuer,
			    (int)sizeof(info->ti_cert_issuer));

		if (SSL_get_verify_result(tc->tc_ssl) == X509_V_OK)
			snprintf(info->ti_verify, sizeof(info->ti_verify), "OK");
		else
			snprintf(info->ti_verify, sizeof(info->ti_verify), "FAIL");

		X509_free(cert);
	}

	return 0;
}

static ssize_t
tls_conn_fill(tls_conn_t *tc)
{
	ssize_t n;

	tc->tc_rpos = 0;
	tc->tc_rlen = 0;

	for (;;) {
		if (tc->tc_ssl != NULL) {
			int r = SSL_read(tc->tc_ssl, tc->tc_rbuf,
			    (int)sizeof(tc->tc_rbuf));
			if (r > 0) {
				tc->tc_rlen = (size_t)r;
				return r;
			}
			int err = SSL_get_error(tc->tc_ssl, r);
			if (err == SSL_ERROR_ZERO_RETURN)
				return 0;
			if (err == SSL_ERROR_SYSCALL && errno == EINTR)
				continue;
			return -1;
		} else {
			n = recv(tc->tc_fd, tc->tc_rbuf, sizeof(tc->tc_rbuf), 0);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				return -1;
			}
			tc->tc_rlen = (size_t)n;
			return n;
		}
	}
}

int
tls_conn_readline(tls_conn_t *tc, char *buf, size_t buf_size,
    size_t *out_len, int strict_crlf)
{
	size_t len = 0;

	if (tc == NULL || buf == NULL || buf_size == 0)
		return TLS_LINE_ERR;

	for (;;) {
		if (tc->tc_rpos >= tc->tc_rlen) {
			ssize_t n = tls_conn_fill(tc);
			if (n < 0)
				return TLS_LINE_ERR;
			if (n == 0) {
				if (len == 0) {
					buf[0] = '\0';
					if (out_len)
						*out_len = 0;
					return TLS_LINE_EOF;
				}
				/* Premature EOF mid-line */
				return TLS_LINE_ERR;
			}
		}

		while (tc->tc_rpos < tc->tc_rlen) {
			char c = tc->tc_rbuf[tc->tc_rpos++];

			if (c == '\n') {
				if (len > 0 && buf[len - 1] == '\r') {
					len--;
					buf[len] = '\0';
					if (out_len)
						*out_len = len;
					return TLS_LINE_OK;
				}
				if (strict_crlf)
					return TLS_LINE_BADCRLF;
				buf[len] = '\0';
				if (out_len)
					*out_len = len;
				return TLS_LINE_OK;
			}

			if (strict_crlf && len > 0 && buf[len - 1] == '\r') {
				/* Bare CR followed by non-LF */
				return TLS_LINE_BADCRLF;
			}

			if (len + 1 >= buf_size) {
				/*
				 * Drain the remainder of the oversized line up
				 * to '\n' (bounded) so the trailing fragment
				 * cannot be parsed as a separate SMTP command.
				 */
				size_t drained = 1;
				const size_t max_drain = 65536;

				buf[0] = '\0';
				if (out_len)
					*out_len = 0;

				for (;;) {
					while (tc->tc_rpos < tc->tc_rlen) {
						char dc = tc->tc_rbuf[tc->tc_rpos++];
						if (dc == '\n')
							return TLS_LINE_TOOLONG;
						if (++drained > max_drain)
							return TLS_LINE_ERR;
					}
					if (tls_conn_fill(tc) <= 0)
						return TLS_LINE_ERR;
				}
			}

			buf[len++] = c;
		}
	}
}

int
tls_conn_write_all(tls_conn_t *tc, const void *buf, size_t len)
{
	const unsigned char *p = (const unsigned char *)buf;
	size_t left = len;

	if (tc == NULL || tc->tc_fd < 0)
		return -1;

	while (left > 0) {
		if (tc->tc_ssl != NULL) {
			int chunk = (left > 16384) ? 16384 : (int)left;
			int n = SSL_write(tc->tc_ssl, p, chunk);
			if (n <= 0) {
				int err = SSL_get_error(tc->tc_ssl, n);
				if (err == SSL_ERROR_SYSCALL && errno == EINTR)
					continue;
				return -1;
			}
			p += n;
			left -= (size_t)n;
		} else {
			ssize_t n = send(tc->tc_fd, p, left,
#ifdef MSG_NOSIGNAL
			    MSG_NOSIGNAL
#else
			    0
#endif
			);
			if (n < 0) {
				if (errno == EINTR)
					continue;
				return -1;
			}
			if (n == 0)
				return -1;
			p += n;
			left -= (size_t)n;
		}
	}

	return 0;
}

int
tls_conn_printf(tls_conn_t *tc, const char *fmt, ...)
{
	char buf[4096];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);

	if (n < 0 || (size_t)n >= sizeof(buf)) {
		log_error("tls_conn_printf: buffer exhausted");
		return -1;
	}

	return tls_conn_write_all(tc, buf, (size_t)n);
}

int
tls_conn_peer_alive(const tls_conn_t *tc)
{
	struct pollfd pfd;
	int r;

	if (tc == NULL || tc->tc_fd < 0)
		return 0;

	pfd.fd = tc->tc_fd;
	pfd.events = POLLIN
#ifdef POLLRDHUP
	    | POLLRDHUP
#endif
	    ;
	pfd.revents = 0;

	r = poll(&pfd, 1, 0);
	if (r < 0)
		return (errno == EINTR) ? 1 : 0;
	if (r == 0)
		return 1;

	if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL
#ifdef POLLRDHUP
	    | POLLRDHUP
#endif
	    ))
		return 0;

	/* Check for EOF via MSG_PEEK without consuming bytes */
	if (pfd.revents & POLLIN) {
		char peek;
		ssize_t n = recv(tc->tc_fd, &peek, 1, MSG_PEEK | MSG_DONTWAIT);
		if (n == 0)
			return 0;
		if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return 0;
	}

	return 1;
}

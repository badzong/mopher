#ifdef DEBUG

#include <config.h>

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <mopher.h>

/* =========================================================================
 * Helper: collect msgbuf_stream output into dynamic buffer
 * ========================================================================= */

typedef struct collect_buf {
	char   *data;
	size_t  len;
	size_t  cap;
} collect_buf_t;

static int
collect_write_cb(const void *buf, size_t len, void *ctx)
{
	collect_buf_t *cb = (collect_buf_t *)ctx;
	if (cb->len + len + 1 > cb->cap) {
		size_t ncap = (cb->cap == 0) ? 1024 : cb->cap * 2;
		while (ncap < cb->len + len + 1)
			ncap *= 2;
		char *tmp = (char *)realloc(cb->data, ncap);
		if (tmp == NULL)
			return -1;
		cb->data = tmp;
		cb->cap = ncap;
	}
	memcpy(cb->data + cb->len, buf, len);
	cb->len += len;
	cb->data[cb->len] = '\0';
	return 0;
}

/* =========================================================================
 * 1. msgbuf_test (RAM, Disk Spill, mmap, Mutations, Dot-Stuffing, Limits)
 * ========================================================================= */

void
msgbuf_test(int n)
{
	msgbuf_t *mb;
	const char *ptr = NULL;
	size_t len = 0;
	collect_buf_t cb;
	int ended_crlf = 0;
	char chunk[2048];
	const unsigned char bin_body[] = { 'A', 'B', '\0', 'C', 'D', '\r', '\n' };

	/* Small RAM message (mem_limit = 1024) */
	mb = msgbuf_create(1024, 32768, 4096, "/tmp");
	TEST_ASSERT(mb != NULL);
	TEST_ASSERT(!msgbuf_on_disk(mb));

	/* Header add, insert, change, delete */
	TEST_ASSERT(msgbuf_add_header(mb, "From", "alice@example.com") == 0);
	TEST_ASSERT(msgbuf_add_header(mb, "X-Multi", "first") == 0);
	TEST_ASSERT(msgbuf_add_header(mb, "X-Multi", "second") == 0);
	TEST_ASSERT(msgbuf_insert_header(mb, 0, "X-Top", "zero") == 0);
	TEST_ASSERT(msgbuf_change_header(mb, "X-Multi", 2, "SECOND") == 0);
	TEST_ASSERT(msgbuf_delete_header(mb, "X-Multi", 1) == 0);
	TEST_ASSERT(msgbuf_add_header(mb, "Bad\r\nHdr", "val") == -1);
	TEST_ASSERT(msgbuf_add_header(mb, "Good", "val\ninj") == -1);

	TEST_ASSERT(msgbuf_headers_serialize(mb, &ptr, &len) == 0);
	TEST_ASSERT(strncmp(ptr, "X-Top: zero\r\nFrom: alice@example.com\r\nX-Multi: SECOND\r\n", len) == 0);

	/* Body right up to mem_limit stays in RAM */
	memset(chunk, 'x', sizeof(chunk));
	TEST_ASSERT(msgbuf_body_append(mb, chunk, 1024) == 0);
	TEST_ASSERT(!msgbuf_on_disk(mb));
	TEST_ASSERT(msgbuf_body_view(mb, &ptr, &len) == 0);
	TEST_ASSERT(len == 1024 && ptr[1024] == '\0');

	/* One more byte spills transparently to unlinked temp file on disk */
	TEST_ASSERT(msgbuf_body_append(mb, "Y\r\n", 3) == 0);
	TEST_ASSERT(msgbuf_on_disk(mb));
	TEST_ASSERT(msgbuf_body_view(mb, &ptr, &len) == 0);
	TEST_ASSERT(len == 1027 && ptr[0] == 'x' && ptr[1024] == 'Y' && ptr[1027] == '\0');

	/* Exceeding message_max_size fails cleanly */
	for (int i = 0; i < 15; i++) {
		TEST_ASSERT(msgbuf_body_append(mb, chunk, 2000) == 0);
	}
	TEST_ASSERT(msgbuf_body_append(mb, chunk, 2000) == -1);

	/* Dot-stuffing + binary NUL preservation across RAM & disk */
	msgbuf_reset(mb);
	TEST_ASSERT(!msgbuf_on_disk(mb));
	TEST_ASSERT(msgbuf_add_header(mb, "Subject", "DotTest") == 0);
	TEST_ASSERT(msgbuf_body_append(mb, ".lead\r\n..two\r\nnormal\r\n", 22) == 0);

	memset(&cb, 0, sizeof(cb));
	TEST_ASSERT(msgbuf_stream(mb, "Received: test\r\n", 16,
	    MSGBUF_STREAM_DOTSTUFF, collect_write_cb, &cb, &ended_crlf) == 0);
	TEST_ASSERT(ended_crlf == 1);
	TEST_ASSERT(strcmp(cb.data,
	    "Received: test\r\nSubject: DotTest\r\n\r\n..lead\r\n...two\r\nnormal\r\n") == 0);
	free(cb.data);

	/* Binary NUL preserved on disk spill */
	msgbuf_reset(mb);
	mb->mb_mem_limit = 4;
	TEST_ASSERT(msgbuf_body_append(mb, bin_body, sizeof(bin_body)) == 0);
	TEST_ASSERT(msgbuf_on_disk(mb));
	memset(&cb, 0, sizeof(cb));
	TEST_ASSERT(msgbuf_stream(mb, NULL, 0, MSGBUF_STREAM_RAW,
	    collect_write_cb, &cb, &ended_crlf) == 0);
	TEST_ASSERT(cb.len == 2 + sizeof(bin_body));
	TEST_ASSERT(memcmp(cb.data + 2, bin_body, sizeof(bin_body)) == 0);
	free(cb.data);

	/* Envelope dirty state tracking */
	TEST_ASSERT(msgbuf_set_from(mb, "a@example.com", NULL, 0) == 0);
	TEST_ASSERT(msgbuf_add_rcpt(mb, "r1@example.com", NULL, 0) == 0);
	TEST_ASSERT(mb->mb_env_state == MSGBUF_ENV_CLEAN);
	TEST_ASSERT(msgbuf_add_rcpt(mb, "r2@example.com", NULL, 1) == 0);
	TEST_ASSERT(mb->mb_env_state == MSGBUF_ENV_ADDED_RCPT);
	TEST_ASSERT(msgbuf_del_rcpt(mb, "<r1@example.com>") == 0);
	TEST_ASSERT(mb->mb_env_state == MSGBUF_ENV_NEEDS_RSET);

	(void)n;
	msgbuf_delete(mb);
}

/* =========================================================================
 * 2. smtp_proto_test (Commands, ESMTP Params, Smuggling, DATA, Formatters)
 * ========================================================================= */

typedef struct dp_test_ctx {
	int    hdr_count;
	char   last_name[64];
	char   last_val[256];
	size_t body_bytes;
} dp_test_ctx_t;

static int
dp_test_on_hdr(const char *name, const char *val, const char *raw,
    size_t raw_len, void *ctx)
{
	dp_test_ctx_t *tc = (dp_test_ctx_t *)ctx;
	(void)raw;
	(void)raw_len;
	tc->hdr_count++;
	snprintf(tc->last_name, sizeof(tc->last_name), "%s", name);
	snprintf(tc->last_val, sizeof(tc->last_val), "%s", val);
	return 0;
}

static int
dp_test_on_body(const char *data, size_t len, void *ctx)
{
	dp_test_ctx_t *tc = (dp_test_ctx_t *)ctx;
	(void)data;
	tc->body_bytes += len;
	return 0;
}

void
smtp_proto_test(int n)
{
	smtp_cmd_t cmd;
	smtp_data_parser_t dp;
	dp_test_ctx_t dctx;
	char buf[1024];
	char qid[64];
	struct sockaddr_storage ss4, sd4, ss6, sd6;

	(void)n;

	/* Commands */
	TEST_ASSERT(smtp_parse_command("EHLO mail.example.com", 21, 1, &cmd) == 0);
	TEST_ASSERT(cmd.sc_type == SMTP_CMD_EHLO && strcmp(cmd.sc_arg, "mail.example.com") == 0);

	TEST_ASSERT(smtp_parse_command("STARTTLS", 8, 1, &cmd) == 0);
	TEST_ASSERT(cmd.sc_type == SMTP_CMD_STARTTLS);
	TEST_ASSERT(smtp_parse_command("STARTTLS extra", 14, 1, &cmd) == -1);

	TEST_ASSERT(smtp_parse_command("MAIL FROM:<>", 12, 1, &cmd) == 0);
	TEST_ASSERT(cmd.sc_type == SMTP_CMD_MAIL && cmd.sc_addr[0] == '\0');

	TEST_ASSERT(smtp_parse_command("MAIL FROM:<Alice@Example.COM> SIZE=4096 BODY=8BITMIME", 53, 1, &cmd) == 0);
	TEST_ASSERT(cmd.sc_type == SMTP_CMD_MAIL);
	TEST_ASSERT(strcmp(cmd.sc_addr, "Alice@Example.COM") == 0);
	TEST_ASSERT(strcmp(cmd.sc_domain, "example.com") == 0);
	TEST_ASSERT(cmd.sc_has_size && cmd.sc_size == 4096);
	TEST_ASSERT(strstr(cmd.sc_esmtp, "BODY=8BITMIME") != NULL);

	/* Bad SIZE rejected */
	TEST_ASSERT(smtp_parse_command("MAIL FROM:<a@b.c> SIZE=abc", 26, 1, &cmd) == -1);

	/* Display names in envelope rejected; bare address & quoted local part accepted */
	TEST_ASSERT(smtp_parse_command("MAIL FROM: Alice <alice@example.com>", 36, 1, &cmd) == -1);
	TEST_ASSERT(smtp_parse_command("RCPT TO: \"Bob\" <bob@example.org>", 32, 1, &cmd) == -1);
	TEST_ASSERT(smtp_parse_command("MAIL FROM: user@example.com", 27, 1, &cmd) == 0);
	TEST_ASSERT(strcmp(cmd.sc_addr, "user@example.com") == 0);
	/* Strict envelope rejects bare addresses without <> */
	TEST_ASSERT(smtp_parse_command_ex("MAIL FROM: user@example.com", 27, 1, 1, &cmd) == -1);
	TEST_ASSERT(smtp_parse_command_ex("MAIL FROM:<user@example.com>", 28, 1, 1, &cmd) == 0);
	TEST_ASSERT(smtp_parse_command("MAIL FROM:<\"first last\"@example.org>", 36, 1, &cmd) == 0);
	TEST_ASSERT(strcmp(cmd.sc_addr, "\"first last\"@example.org") == 0);
	TEST_ASSERT(strcmp(cmd.sc_domain, "example.org") == 0);

	/* RCPT with source route */
	TEST_ASSERT(smtp_parse_command("RCPT TO:<@hop1,@hop2:bob@Example.ORG> NOTIFY=NEVER", 50, 1, &cmd) == 0);
	TEST_ASSERT(cmd.sc_type == SMTP_CMD_RCPT);
	TEST_ASSERT(strcmp(cmd.sc_addr, "bob@Example.ORG") == 0);
	TEST_ASSERT(strcmp(cmd.sc_domain, "example.org") == 0);

	/* Unknown command */
	TEST_ASSERT(smtp_parse_command("FOOBAR baz", 10, 1, &cmd) == 0);
	TEST_ASSERT(cmd.sc_type == SMTP_CMD_UNKNOWN && strcmp(cmd.sc_verb, "FOOBAR") == 0);

	/* Bare CR/LF smuggling rejected in strict mode */
	TEST_ASSERT(smtp_parse_command("EHLO a\nb", 8, 1, &cmd) == -1);
	TEST_ASSERT(smtp_parse_command("EHLO a\rb", 8, 1, &cmd) == -1);

	/* DATA parser: folded headers + dot-unstuffing + EOH + EOM */
	memset(&dctx, 0, sizeof(dctx));
	TEST_ASSERT(smtp_data_parser_init(&dp, 8192, 1, dp_test_on_hdr, dp_test_on_body, &dctx) == 0);
	TEST_ASSERT(smtp_data_parser_line(&dp, "From: a@b.com", 13) == SMTP_DATA_MORE);
	TEST_ASSERT(smtp_data_parser_line(&dp, "Subject: Hello", 14) == SMTP_DATA_MORE);
	TEST_ASSERT(smtp_data_parser_line(&dp, " World", 6) == SMTP_DATA_MORE);
	TEST_ASSERT(smtp_data_parser_line(&dp, "", 0) == SMTP_DATA_EOH);
	TEST_ASSERT(dctx.hdr_count == 2);
	TEST_ASSERT(strcmp(dctx.last_name, "Subject") == 0);
	TEST_ASSERT(strcmp(dctx.last_val, "Hello World") == 0);
	TEST_ASSERT(smtp_data_parser_line(&dp, "..dotline", 9) == SMTP_DATA_MORE);
	TEST_ASSERT(smtp_data_parser_line(&dp, "bad\nline", 8) == SMTP_DATA_ERR);
	TEST_ASSERT(smtp_data_parser_line(&dp, ".", 1) == SMTP_DATA_EOM);
	TEST_ASSERT(dctx.body_bytes == 10); /* ".dotline\r\n" */
	smtp_data_parser_clear(&dp);

	/* Formatters */
	TEST_ASSERT(smtp_format_received(buf, sizeof(buf), "mail.sender.test",
	    "mail.sender.test", "198.51.100.1", "mx.local.test", "ESMTPS",
	    "id123", "bob@local.test", "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256) > 0);
	TEST_ASSERT(strstr(buf, "with ESMTPS id id123") != NULL);
	TEST_ASSERT(strstr(buf, "version=TLSv1.3") != NULL);

	TEST_ASSERT(smtp_format_xforward(buf, sizeof(buf), "mail.test",
	    "2001:db8::1", 1, "ESMTPS", "mail.test", "id123") > 0);
	TEST_ASSERT(strstr(buf, "ADDR=IPV6:2001:db8::1") != NULL);

	memset(&ss4, 0, sizeof(ss4));
	memset(&sd4, 0, sizeof(sd4));
	((struct sockaddr_in *)&ss4)->sin_family = AF_INET;
	inet_pton(AF_INET, "198.51.100.5", &((struct sockaddr_in *)&ss4)->sin_addr);
	((struct sockaddr_in *)&ss4)->sin_port = htons(54321);
	((struct sockaddr_in *)&sd4)->sin_family = AF_INET;
	inet_pton(AF_INET, "127.0.0.1", &((struct sockaddr_in *)&sd4)->sin_addr);
	((struct sockaddr_in *)&sd4)->sin_port = htons(2525);
	TEST_ASSERT(smtp_format_proxy_v1(buf, sizeof(buf), &ss4, &sd4) > 0);
	TEST_ASSERT(strcmp(buf, "PROXY TCP4 198.51.100.5 127.0.0.1 54321 2525\r\n") == 0);

	memset(&ss6, 0, sizeof(ss6));
	memset(&sd6, 0, sizeof(sd6));
	((struct sockaddr_in6 *)&ss6)->sin6_family = AF_INET6;
	inet_pton(AF_INET6, "2001:db8::1", &((struct sockaddr_in6 *)&ss6)->sin6_addr);
	((struct sockaddr_in6 *)&ss6)->sin6_port = htons(12345);
	((struct sockaddr_in6 *)&sd6)->sin6_family = AF_INET6;
	inet_pton(AF_INET6, "::1", &((struct sockaddr_in6 *)&sd6)->sin6_addr);
	((struct sockaddr_in6 *)&sd6)->sin6_port = htons(465);
	TEST_ASSERT(smtp_format_proxy_v1(buf, sizeof(buf), &ss6, &sd6) > 0);
	TEST_ASSERT(strcmp(buf, "PROXY TCP6 2001:db8::1 ::1 12345 465\r\n") == 0);

	/* Queue ID extractor */
	TEST_ASSERT(smtp_extract_queue_id("2.0.0 Ok: queued as 4AbC99Z1", qid, sizeof(qid)) > 0);
	TEST_ASSERT(strcmp(qid, "4AbC99Z1") == 0);
	TEST_ASSERT(smtp_extract_queue_id("OK id=1rXYZ-000123-AB", qid, sizeof(qid)) > 0);
	TEST_ASSERT(strcmp(qid, "1rXYZ-000123-AB") == 0);
}

/* =========================================================================
 * 3. tls_test (Multi-Threaded TLS Handshake, Info, Injection Guard)
 * ========================================================================= */

static char tls_test_cert_path[256];
static char tls_test_key_path[256];
static SSL_CTX *tls_test_srv_ctx;
static SSL_CTX *tls_test_cli_ctx;

static int
generate_self_signed_pem(const char *cert_path, const char *key_path)
{
	EVP_PKEY *pkey = NULL;
	X509 *x509 = NULL;
	X509_NAME *name = NULL;
	FILE *fp = NULL;
	int ok = -1;

	pkey = EVP_RSA_gen(2048);
	if (pkey == NULL)
		goto done;

	x509 = X509_new();
	if (x509 == NULL)
		goto done;

	ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
	X509_gmtime_adj(X509_get_notBefore(x509), -60);
	X509_gmtime_adj(X509_get_notAfter(x509), 86400);
	X509_set_pubkey(x509, pkey);

	name = X509_get_subject_name(x509);
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
	    (const unsigned char *)"localhost", -1, -1, 0);
	X509_set_issuer_name(x509, name);

	if (!X509_sign(x509, pkey, EVP_sha256()))
		goto done;

	fp = fopen(key_path, "wb");
	if (fp == NULL || !PEM_write_PrivateKey(fp, pkey, NULL, NULL, 0, NULL, NULL))
		goto done;
	fclose(fp);
	fp = NULL;

	fp = fopen(cert_path, "wb");
	if (fp == NULL || !PEM_write_X509(fp, x509))
		goto done;
	fclose(fp);
	fp = NULL;

	ok = 0;

done:
	if (fp)
		fclose(fp);
	X509_free(x509);
	EVP_PKEY_free(pkey);
	return ok;
}

int
tls_test_init(void)
{
	snprintf(tls_test_cert_path, sizeof(tls_test_cert_path),
	    "/tmp/mopher-tls-test-%d.crt", (int)getpid());
	snprintf(tls_test_key_path, sizeof(tls_test_key_path),
	    "/tmp/mopher-tls-test-%d.key", (int)getpid());

	if (generate_self_signed_pem(tls_test_cert_path, tls_test_key_path) != 0)
		return -1;

	tls_test_srv_ctx = tls_server_ctx_create(tls_test_cert_path,
	    tls_test_key_path, NULL, NULL, "TLSv1.2", 0);
	tls_test_cli_ctx = tls_client_ctx_create(tls_test_cert_path,
	    NULL, "TLSv1.2", 1);

	if (tls_test_srv_ctx == NULL || tls_test_cli_ctx == NULL)
		return -1;

	return 0;
}

void
tls_test_clear(void)
{
	tls_ctx_free(tls_test_srv_ctx);
	tls_test_srv_ctx = NULL;
	tls_ctx_free(tls_test_cli_ctx);
	tls_test_cli_ctx = NULL;
	unlink(tls_test_cert_path);
	unlink(tls_test_key_path);
}

static void *
tls_test_client_thread(void *arg)
{
	int fd = *(int *)arg;
	tls_conn_t cli;
	char line[256];
	size_t len;

	tls_conn_init(&cli, fd, 1);
	if (tls_conn_connect(&cli, tls_test_cli_ctx, "localhost", 1) == 0) {
		tls_conn_printf(&cli, "PING TLS\r\n");
		if (tls_conn_readline(&cli, line, sizeof(line), &len, 1) == TLS_LINE_OK) {
			/* verified on server side */
		}
	}
	tls_conn_close(&cli);
	return NULL;
}

void
tls_test(int n)
{
	int sv[2];
	pthread_t tid;
	tls_conn_t srv;
	tls_info_t info;
	char line[256];
	size_t len = 0;

	(void)n;

	TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	TEST_ASSERT(pthread_create(&tid, NULL, tls_test_client_thread, &sv[1]) == 0);

	tls_conn_init(&srv, sv[0], 1);
	TEST_ASSERT(tls_conn_accept(&srv, tls_test_srv_ctx) == 0);
	TEST_ASSERT(tls_conn_get_info(&srv, &info) == 0);
	TEST_ASSERT(info.ti_active == 1);
	TEST_ASSERT(info.ti_version[0] != '\0');
	TEST_ASSERT(info.ti_cipher[0] != '\0');
	TEST_ASSERT(info.ti_cipher_bits >= 128);

	TEST_ASSERT(tls_conn_readline(&srv, line, sizeof(line), &len, 1) == TLS_LINE_OK);
	TEST_ASSERT(strcmp(line, "PING TLS") == 0);
	TEST_ASSERT(tls_conn_printf(&srv, "PONG TLS\r\n") == 0);

	tls_conn_close(&srv);
	pthread_join(tid, NULL);

	/* Test CVE-2011-0411 buffered plaintext injection guard */
	TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
	TEST_ASSERT(send(sv[1], "STARTTLS\r\nINJECTED\r\n", 20, 0) == 20);
	tls_conn_init(&srv, sv[0], 1);
	TEST_ASSERT(tls_conn_readline(&srv, line, sizeof(line), &len, 1) == TLS_LINE_OK);
	TEST_ASSERT(strcmp(line, "STARTTLS") == 0);
	TEST_ASSERT(tls_conn_has_buffered(&srv) == 1);
	TEST_ASSERT(tls_conn_accept(&srv, tls_test_srv_ctx) == -1);
	tls_conn_close(&srv);
	close(sv[1]);
}

/* =========================================================================
 * 4. proxy_test (Loopback smtp_client + RSET Replay + XFORWARD + PROXY)
 * ========================================================================= */

typedef struct mock_be_arg {
	int   listen_fd;
	int   saw_proxy;
	int   saw_xforward;
	int   saw_rset;
	int   saw_modified_from;
	int   saw_dot_unstuffed;
	int   rcpt_count;
} mock_be_arg_t;

static void *
mock_be_thread(void *arg)
{
	mock_be_arg_t *m = (mock_be_arg_t *)arg;
	int cfd = accept(m->listen_fd, NULL, NULL);
	tls_conn_t tc;
	char line[1024];
	size_t len;
	int in_data = 0;

	if (cfd < 0)
		return NULL;

	tls_conn_init(&tc, cfd, 1);

	/* Expect PROXY v1 line before 220 */
	if (tls_conn_readline(&tc, line, sizeof(line), &len, 0) == TLS_LINE_OK &&
	    strncmp(line, "PROXY TCP4 ", 11) == 0)
		m->saw_proxy = 1;

	tls_conn_printf(&tc, "220 mock.backend ESMTP\r\n");

	while (tls_conn_readline(&tc, line, sizeof(line), &len, 0) == TLS_LINE_OK) {
		if (in_data) {
			if (strcmp(line, ".") == 0) {
				in_data = 0;
				tls_conn_printf(&tc, "250 2.0.0 Ok: queued as MOCKQ99\r\n");
			} else if (strcmp(line, "..dotline") == 0) {
				m->saw_dot_unstuffed = 1;
			}
			continue;
		}
		if (strncasecmp(line, "EHLO ", 5) == 0) {
			tls_conn_printf(&tc, "250-mock.backend\r\n250-XFORWARD NAME ADDR PROTO HELO IDENT SOURCE\r\n250 8BITMIME\r\n");
		} else if (strncasecmp(line, "XFORWARD ", 9) == 0) {
			m->saw_xforward = 1;
			tls_conn_printf(&tc, "250 2.0.0 Ok\r\n");
		} else if (strncasecmp(line, "MAIL FROM:", 10) == 0) {
			if (strstr(line, "rewritten@example.com") != NULL)
				m->saw_modified_from = 1;
			tls_conn_printf(&tc, "250 2.1.0 Ok\r\n");
		} else if (strncasecmp(line, "RCPT TO:", 8) == 0) {
			m->rcpt_count++;
			tls_conn_printf(&tc, "250 2.1.5 Ok\r\n");
		} else if (strcasecmp(line, "RSET") == 0) {
			m->saw_rset = 1;
			tls_conn_printf(&tc, "250 2.0.0 Ok\r\n");
		} else if (strcasecmp(line, "DATA") == 0) {
			in_data = 1;
			tls_conn_printf(&tc, "354 End data\r\n");
		} else if (strcasecmp(line, "QUIT") == 0) {
			tls_conn_printf(&tc, "221 2.0.0 Bye\r\n");
			break;
		} else {
			tls_conn_printf(&tc, "502 Unknown\r\n");
		}
	}

	tls_conn_close(&tc);
	return NULL;
}

void
proxy_test(int n)
{
	int lfd, opt = 1;
	struct sockaddr_in sin;
	socklen_t slen = sizeof(sin);
	char uri[64];
	pthread_t tid;
	mock_be_arg_t mock;
	smtp_client_t sc;
	smtp_client_cfg_t cfg;
	smtp_peer_meta_t peer;
	smtp_reply_t reply;
	msgbuf_t *mb;
	struct sockaddr_storage src, dst;

	(void)n;

	lfd = socket(AF_INET, SOCK_STREAM, 0);
	TEST_ASSERT(lfd >= 0);
	setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sin.sin_port = 0;
	TEST_ASSERT(bind(lfd, (struct sockaddr *)&sin, sizeof(sin)) == 0);
	TEST_ASSERT(listen(lfd, 4) == 0);
	TEST_ASSERT(getsockname(lfd, (struct sockaddr *)&sin, &slen) == 0);

	memset(&mock, 0, sizeof(mock));
	mock.listen_fd = lfd;
	TEST_ASSERT(pthread_create(&tid, NULL, mock_be_thread, &mock) == 0);

	snprintf(uri, sizeof(uri), "inet:%u@127.0.0.1", (unsigned)ntohs(sin.sin_port));

	memset(&src, 0, sizeof(src));
	memset(&dst, 0, sizeof(dst));
	((struct sockaddr_in *)&src)->sin_family = AF_INET;
	inet_pton(AF_INET, "198.51.100.42", &((struct sockaddr_in *)&src)->sin_addr);
	((struct sockaddr_in *)&src)->sin_port = htons(40000);
	((struct sockaddr_in *)&dst)->sin_family = AF_INET;
	inet_pton(AF_INET, "127.0.0.1", &((struct sockaddr_in *)&dst)->sin_addr);
	((struct sockaddr_in *)&dst)->sin_port = htons(2525);

	memset(&cfg, 0, sizeof(cfg));
	cfg.scc_uri = uri;
	cfg.scc_helo_name = "proxy.test";
	cfg.scc_xforward = 1;
	cfg.scc_proxy_proto = 1;
	cfg.scc_timeout = 10;

	memset(&peer, 0, sizeof(peer));
	peer.spm_src_addr = &src;
	peer.spm_dst_addr = &dst;
	peer.spm_hostname = "client.test";
	peer.spm_hostaddr = "198.51.100.42";
	peer.spm_protocol = "ESMTP";
	peer.spm_helo = "client.test";
	peer.spm_id = "TESTID01";

	smtp_client_init(&sc, &cfg, &peer);
	TEST_ASSERT(smtp_client_connect(&sc, &reply) == 0);
	TEST_ASSERT(smtp_client_mail(&sc, "orig@example.com", NULL, &reply) == 250);
	TEST_ASSERT(smtp_client_rcpt(&sc, "bob@example.org", NULL, &reply) == 250);

	/* Build disk-spilled msgbuf with EOM change_from + add_rcpt + dot line */
	mb = msgbuf_create(16, 65536, 4096, "/tmp");
	TEST_ASSERT(mb != NULL);
	TEST_ASSERT(msgbuf_set_from(mb, "orig@example.com", NULL, 0) == 0);
	TEST_ASSERT(msgbuf_add_rcpt(mb, "bob@example.org", NULL, 0) == 0);
	TEST_ASSERT(msgbuf_set_from(mb, "rewritten@example.com", NULL, 1) == 0);
	TEST_ASSERT(msgbuf_add_rcpt(mb, "carol@example.org", NULL, 1) == 0);
	TEST_ASSERT(msgbuf_add_header(mb, "Subject", "ProxyTest") == 0);
	TEST_ASSERT(msgbuf_body_append(mb, "Line one\r\n.dotline\r\nLine three\r\n", 32) == 0);
	TEST_ASSERT(msgbuf_on_disk(mb));

	TEST_ASSERT(smtp_client_deliver(&sc, mb, "Received: test\r\n", 16, &reply) == 250);
	TEST_ASSERT(strcmp(sc.sc_queue_id, "MOCKQ99") == 0);

	smtp_client_close(&sc, 1);
	pthread_join(tid, NULL);
	close(lfd);
	msgbuf_delete(mb);

	TEST_ASSERT(mock.saw_proxy == 1);
	TEST_ASSERT(mock.saw_xforward == 1);
	TEST_ASSERT(mock.saw_rset == 1);
	TEST_ASSERT(mock.saw_modified_from == 1);
	TEST_ASSERT(mock.saw_dot_unstuffed == 1);
	TEST_ASSERT(mock.rcpt_count == 3); /* 1 original + 2 replayed after RSET */
}

#endif

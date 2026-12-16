#include <errno.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <mopher.h>

#define BUFLEN 4096

#define SPAMD_SPAMD "SPAMD/"
#define SPAMD_SPAMDLEN 6
#define SPAMD_VERSION "1.1"
#define SPAMD_VERSIONLEN 3
#define SPAMD_EX_OK "EX_OK"
#define SPAMD_EX_OKLEN 5
#define SPAMD_SPAM "Spam: "
#define SPAMD_SPAMLEN 6
#define SPAMD_TRUE "True ; "
#define SPAMD_TRUELEN 7
#define SPAMD_FALSE "False ; "
#define SPAMD_FALSELEN 8


static const char spamd_single[] = "Received: from %s (%s)\r\n\tby %s "
    "(envelope-sender <%s>) (%s) with SMTP id %s\r\n\tfor <%s>; %s\r\n";

static const char spamd_multi[] = "Received: from %s (%s)\r\n\tby %s "
    "(envelope-sender <%s>) (%s) with SMTP id %s;\r\n\t%s%s\r\n";

static char *spamd_symbols[] = { "spamd_spam", "spamd_score",
	"spamd_symbols", NULL};

static sock_rr_t spamd_srr;

static void
spamd_printable_buffer(char *buffer, size_t len)
{
	size_t i;

	if (len == 0)
	{
		return;
	}

	--len;

	for (i = 0; i < len && buffer[i] != '\0'; ++i)
	{
		unsigned char c = (unsigned char) buffer[i];
		if (c < 33 || c > 126)
		{
			buffer[i] = '.';
		}
	}

	buffer[i] = '\0';

	return;
}

static void
spamd_copy_clean(char *dst, size_t dstlen, const char *src)
{
	size_t i;

	if (dstlen == 0)
	{
		return;
	}

	if (src == NULL)
	{
		dst[0] = '\0';
		return;
	}

	for (i = 0; i < dstlen - 1 && src[i] != '\0'; ++i)
	{
		char c = src[i];
		dst[i] = (c == '\r' || c == '\n') ? ' ' : c;
	}
	dst[i] = '\0';
}

static int
spamd_write_all(int sock, const void *buf, size_t len)
{
	const unsigned char *p = buf;
	size_t left = len;

	while (left > 0)
	{
		ssize_t n = send(sock, p, left, MSG_NOSIGNAL);
		if (n < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			return -1;
		}
		if (n == 0)
		{
			return -1;
		}
		p += n;
		left -= (size_t) n;
	}

	return 0;
}

static ssize_t
spamd_read_all(int sock, char *buf, size_t buflen)
{
	size_t total = 0;

	if (buflen == 0)
	{
		return -1;
	}

	while (total < buflen - 1)
	{
		ssize_t n = read(sock, buf + total, (buflen - 1) - total);
		if (n < 0)
		{
			if (errno == EINTR)
			{
				continue;
			}
			return -1;
		}
		if (n == 0)
		{
			break;
		}
		total += (size_t) n;
	}

	buf[total] = '\0';
	return (ssize_t) total;
}

static int
spamd_rdns_none(char *hostname, char *hostaddr)
{
	char *clean_hostname;
	int r = 0;

	clean_hostname = util_strdupenc(hostname, "[]");
	if (clean_hostname == NULL)
	{
		/*
                 * If we just ran out of memory. Don't care.
                 */
		return 0;
	}

	if (strcmp(clean_hostname, hostaddr) == 0)
	{
		r = 1;
	}

	free(clean_hostname);
	return r;
}

static int
spamd_header(var_t *attrs, char *header, size_t len)
{
	char *hostname = NULL;
	char *hostaddr_str = NULL;
	char *helo = NULL;
	char *envfrom = NULL;
	VAR_INT_T *recipients = NULL;
	VAR_INT_T *received = NULL;
	char *envrcpt = NULL;
	char *queue_id = NULL;
	time_t t;
	char timestamp[128];
	char host[BUFLEN];
	char helo_clean[512];
	char envfrom_clean[512];
	char envrcpt_clean[512];
	char qid_clean[128];
	char host_clean[512];
	char addr_clean[128];
	struct tm tm;
	int r;
	const char *fmt;

	r = acl_symbol_dereference(attrs, "received", &received, "hostname",
		&hostname, "helo", &helo, "envfrom_addr", &envfrom,
		"envrcpt_addr", &envrcpt, "recipients", &recipients, "queue_id",
		&queue_id, "hostaddr_str", &hostaddr_str, NULL);
	if (r || hostname == NULL || hostaddr_str == NULL || helo == NULL ||
	    envfrom == NULL || envrcpt == NULL || recipients == NULL ||
	    queue_id == NULL)
	{
		log_error("spamd_header: acl_symbol_dereference failed");
		return -1;
	}

	t = time(NULL);
	if (t == (time_t) -1)
	{
		log_sys_error("spamd_header: time failed");
		return -1;
	}

	if (gmtime_r(&t, &tm) == NULL) {
		log_sys_error("spamd_header: gmtime failed");
		return -1;
	}

	if (strftime(timestamp, sizeof(timestamp),
	    "%a, %d %b %Y %H:%M:%S +0000", &tm) == 0)
	{
		log_sys_error("spamd_header: strftime failed");
		timestamp[0] = '\0';
	}

	spamd_copy_clean(helo_clean, sizeof helo_clean, helo);
	spamd_copy_clean(envfrom_clean, sizeof envfrom_clean, envfrom);
	spamd_copy_clean(envrcpt_clean, sizeof envrcpt_clean, envrcpt);
	spamd_copy_clean(qid_clean, sizeof qid_clean, queue_id);
	spamd_copy_clean(host_clean, sizeof host_clean, hostname);
	spamd_copy_clean(addr_clean, sizeof addr_clean, hostaddr_str);

	if (*recipients == 1)
	{
		fmt = spamd_single;
	}
	else
	{
		fmt = spamd_multi;
		envrcpt_clean[0] = '\0';
	}

	/*
 	 * Handle RDNS None
 	 */
	if (spamd_rdns_none(host_clean, addr_clean))
	{
		r = snprintf(host, sizeof(host), "[%s]", addr_clean);
	}
	else
	{
		r = snprintf(host, sizeof(host), "%s [%s]", host_clean,
			addr_clean);
	}

	if (r < 0 || (size_t) r >= sizeof(host))
	{
		log_error("spamd_header: buffer exhausted");
		return -1;
	}

	r = snprintf(header, len, fmt, helo_clean, host, cf_hostname,
		envfrom_clean, BINNAME, qid_clean, envrcpt_clean, timestamp);
	if (r < 0 || (size_t) r >= len)
	{
		log_error("spamd_header: header buffer exhausted");
		return -1;
	}

	return r;
}


static int
spamd_query(milter_stage_t stage, char *name, var_t *attrs)
{
	int sock = -1;
	var_t *symbols = NULL;
	ssize_t n;
	char recv_header[BUFLEN];
	char buffer[BUFLEN];
	char *p, *q;
	char *message = NULL;
	VAR_INT_T spam;
	VAR_FLOAT_T score;
	VAR_INT_T *message_size;
	long header_size, size;
	int reqlen;

	/*
         * Build received header
         */
	header_size = spamd_header(attrs, recv_header, sizeof recv_header);
	if (header_size < 0)
	{
		log_error("spamd_query: spamd_header failed");
		goto error;
	}

	log_debug("spamd_query: received header:\n%s", recv_header);

	/*
         * Get message size
         */
	message_size = vtable_get(attrs, "message_size");
	if (message_size == NULL || *message_size < 0)
	{
		log_error("spamd_query: vtable_get failed");
		goto error;
	}

	if (*message_size > LONG_MAX - header_size - 1)
	{
		log_error("spamd_query: message size overflow");
		goto error;
	}

	size = header_size + *message_size;

	/*
	 * Allocate message buffer
	 */
	message = (char *) malloc((size_t) size + 1);
	if (message == NULL)
	{
		log_sys_error("spamd_query: malloc");
		goto error;
	}

	/*
	 * Dump message
	 */
	memcpy(message, recv_header, (size_t) header_size);
	if (milter_dump_message(message + header_size, (size_t) (size - header_size + 1),
	    attrs) == -1)
	{
		log_error("spamd_query: milter_dump_message failed");
		goto error;
	}

	reqlen = snprintf(buffer, sizeof(buffer), "SYMBOLS SPAMC/1.2\r\n"
	    "Content-length: %ld\r\n\r\n", size);
	if (reqlen < 0 || (size_t) reqlen >= sizeof(buffer))
	{
		log_error("spamd_query: request buffer exhausted");
		goto error;
	}

	sock = sock_connect_rr(&spamd_srr);
	if (sock == -1)
	{
		log_error("spamd_query: sock_connect failed");
		goto error;
	}
	 
	 /*
	  * Write spamassassin request
	  */
	if (spamd_write_all(sock, buffer, (size_t) reqlen)) {
		log_sys_error("spamd_query: write");
		goto error;
	}

	/*
	 * Write message
	 */
	if (spamd_write_all(sock, message, (size_t) size)) {
		log_sys_error("spamd_query: write");
		goto error;
	}

	/*
	 * Read full response
	 */
	n = spamd_read_all(sock, buffer, sizeof buffer);
	if (n < 0) {
		log_sys_error("spamd_query: read");
		goto error;
	}

	close(sock);
	sock = -1;

	/*
	 * No answer. Seen when spamd ran out of mem.
         */
	if (n == 0)
	{
		log_error("spamd_query: no data received");
		goto error;
	}

	/*
	 * Parse response
	 */
	p = buffer;
	if (strncmp(p, SPAMD_SPAMD, SPAMD_SPAMDLEN)) {
		spamd_printable_buffer(p, SPAMD_SPAMDLEN + 1);
		log_error("spamd_query: protocol error: expected='%s' "
			"received='%s'", SPAMD_SPAMD, p);
		goto error;
	}

	p += SPAMD_SPAMDLEN;
	if (strncmp(p, SPAMD_VERSION, SPAMD_VERSIONLEN)) {
		char ver[SPAMD_VERSIONLEN + 1];
		snprintf(ver, sizeof ver, "%.*s", SPAMD_VERSIONLEN, p);
		spamd_printable_buffer(ver, sizeof ver);
		log_notice("spamd_query: protocol version mismatch: "
			"expected='%s' received='%s'", SPAMD_VERSION, ver);
	}

	q = strstr(p, "\r\n");
	if (q == NULL) {
		log_error("spamd_query: malformed response status line");
		goto error;
	}
	*q = '\0';

	if (strstr(p, SPAMD_EX_OK) == NULL) {
		log_error("spamd_query: spamd returned non EX_OK");
		goto error;
	}

	p = q + 2;

	/*
	 * Parse results
	 */
	if (strncmp(p, SPAMD_SPAM, SPAMD_SPAMLEN)) {
		spamd_printable_buffer(p, SPAMD_SPAMLEN + 1);
		log_error("spamd_query: protocol error: expected='%s' "
			"received='%s'", SPAMD_SPAM, p);
		goto error;
	}

	p += SPAMD_SPAMLEN;
	if (!strncmp(p, SPAMD_TRUE, SPAMD_TRUELEN)) {
		spam = 1;
		p += SPAMD_TRUELEN;
	}
	else if (!strncmp(p, SPAMD_FALSE, SPAMD_FALSELEN)) {
		spam = 0;
		p += SPAMD_FALSELEN;
	}
	else
	{
		spamd_printable_buffer(p, (SPAMD_TRUELEN > SPAMD_FALSELEN ?
			SPAMD_TRUELEN: SPAMD_FALSELEN) + 1);
		log_error("spamd_query: protocol error: expected: '%s|%s' "
			"received='%s'", SPAMD_TRUE, SPAMD_FALSE, p);
		goto error;
	}

	/*
	 * Cut score.
	 */
	q = strchr(p, ' ');
	if (q == NULL) {
		log_error("spamd_query: protocol error: couldn't find the "
			"next space character");
		goto error;
	}
	*q++ = '\0';

	score = (VAR_FLOAT_T) strtod(p, NULL);

	/*
	 * Set SYMBOLS
	 */
	p = strstr(q, "\r\n\r\n");
	if (p == NULL) {
		log_error("spamd_query: protocol error: couldn't find the "
			"start of the spamd symbols");
		goto error;
	}
	p += 4; /* \r\n\r\n */

	q = strpbrk(p, "\r\n");
	if (q != NULL) {
		*q = '\0';
	}

	log_message(LOG_ERR, attrs, "spamd: spam=%ld score=%.1f symbols=%s",
	    spam, score, p);

	symbols = var_create(VT_LIST, "spamd_symbols", NULL,
		VF_KEEPNAME | VF_CREATE);
	if (symbols == NULL) {
		log_error("spamd_query: var_create failed");
		goto error;
	}

	if (*p != '\0') {
		for (;;) {
			q = strchr(p, ',');
			if (q != NULL) {
				*q = '\0';
			}

			if (vlist_append_new(symbols, VT_STRING, NULL, p,
				VF_COPYDATA) == -1) {
				log_error("spamd_query: vlist_append failed");
				goto error;
			}

			if (q == NULL) {
				break;
			}
			p = q + 1;
		}
	}

	if (vtable_setv(attrs, VT_INT, "spamd_spam", &spam,
		VF_KEEPNAME | VF_COPYDATA, VT_FLOAT, "spamd_score", &score,
		VF_KEEPNAME | VF_COPYDATA, VT_NULL)) {
		log_error("spamd_query: vtable_setv failed");
		goto error;
	}

	if (vtable_set(attrs, symbols)) {
		log_error("spamd_query: vtable_set failed");
		goto error;
	}

	free(message);

	return 0;

error:
	if (message)
	{
		free(message);
	}

	if (sock >= 0) {
		close(sock);
	}

	if (symbols) {
		var_delete(symbols);
	}

	return -1;
}


int
spamd_init(void)
{
	char **p;
	
	if (sock_rr_init(&spamd_srr, "spamd_socket"))
	{
		log_die(EX_SOFTWARE, "spamd_init: sock_rr_init failed");
	}

	for (p = spamd_symbols; *p; ++p) {
		acl_symbol_register(*p, MS_OFF_EOM, spamd_query, AS_CACHE);
	}

	return 0;
}

void
spamd_fini(void)
{
	sock_rr_clear(&spamd_srr);

	return;
}

#include <errno.h>
#include <limits.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <arpa/inet.h>

#include <mopher.h>

#define CLAMAV_CLEAN "clamav_clean"
#define CLAMAV_VIRUS "clamav_virus"
#define CLAMAV_INSTREAM "zINSTREAM\0"
#define CLAMAV_INSTREAMLEN 10
#define CLAMAV_STREAM "stream: "
#define CLAMAV_STREAMLEN 8
#define CLAMAV_OK "OK"
#define CLAMAV_OKLEN 2
#define CLAMAV_FOUND " FOUND"
#define CLAMAV_FOUNDLEN 6
#define CLAMAV_CHUNKSIZE 65536

#define BUFLEN 4096

static sock_rr_t clamav_srr;

static int
clamav_write_all(int sock, const void *buf, size_t len)
{
	const unsigned char *p = (const unsigned char *) buf;
	size_t sent = 0;

	while (sent < len)
	{
		ssize_t n = send(sock, p + sent, len - sent,
#ifdef MSG_NOSIGNAL
			MSG_NOSIGNAL
#else
			0
#endif
		);
		if (n == -1)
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
		sent += (size_t) n;
	}

	return 0;
}

static int
clamav_stream_cb(const void *buf, size_t len, void *ctx)
{
	int sock = *(int *)ctx;
	const unsigned char *p = (const unsigned char *)buf;
	size_t off = 0;

	while (off < len) {
		size_t chunk = len - off;
		uint32_t net_len;
		if (chunk > CLAMAV_CHUNKSIZE)
			chunk = CLAMAV_CHUNKSIZE;
		net_len = htonl((uint32_t)chunk);
		if (clamav_write_all(sock, &net_len, sizeof(net_len)) == -1 ||
		    clamav_write_all(sock, p + off, chunk) == -1)
			return -1;
		off += chunk;
	}
	return 0;
}

static int
clamav_query(proxy_stage_t stage, char *name, var_t *attrs)
{
	int sock = -1;
	ssize_t n;
	size_t total = 0;
	char buffer[BUFLEN];
	msgbuf_t *mb;
	uint32_t zero = 0;
	char *virus = NULL;
	VAR_INT_T clean = 1;
	size_t resp_len;

	(void) stage;
	(void) name;

	mb = proxy_get_msgbuf(attrs);
	if (mb == NULL)
	{
		log_error("clamav_query: msgbuf not set");
		goto error;
	}

	sock = sock_connect_rr(&clamav_srr);
	if (sock == -1)
	{
		log_error("clamav_query: sock_connect failed");
		goto error;
	}

	/*
	 * Write zINSTREAM
	 */
	if (clamav_write_all(sock, CLAMAV_INSTREAM, CLAMAV_INSTREAMLEN) == -1)
	{
		log_sys_error("clamav_query: write");
		goto error;
	}

	/*
	 * Stream message directly from RAM or disk in zINSTREAM chunks
	 */
	if (msgbuf_stream(mb, NULL, 0, MSGBUF_STREAM_RAW,
	    clamav_stream_cb, &sock, NULL) != 0)
	{
		log_sys_error("clamav_query: msgbuf_stream");
		goto error;
	}

	/*
	 * Write 4-byte zero chunk terminator
	 */
	if (clamav_write_all(sock, &zero, sizeof zero) == -1)
	{
		log_sys_error("clamav_query: write");
		goto error;
	}

	/*
	 * Read response until NUL terminator or EOF
	 */
	while (total < sizeof buffer - 1)
	{
		n = read(sock, buffer + total, sizeof buffer - 1 - total);
		if (n == -1)
		{
			if (errno == EINTR)
			{
				continue;
			}
			log_sys_error("clamav_query: read");
			goto error;
		}
		if (n == 0)
		{
			break;
		}
		total += (size_t) n;
		if (memchr(buffer, '\0', total) != NULL)
		{
			break;
		}
	}
	buffer[total] = 0;

	if (total == 0)
	{
		log_error("clamav_query: no data received");
		goto error;
	}

	/* Trim trailing NUL / newline / CR */
	resp_len = strlen(buffer);
	while (resp_len > 0 && (buffer[resp_len - 1] == '\n' || buffer[resp_len - 1] == '\r'))
	{
		buffer[--resp_len] = 0;
	}

	/* Reject embedded CR/LF in response to prevent response smuggling */
	if (strpbrk(buffer, "\r\n") != NULL)
	{
		log_error("clamav_query: protocol error: embedded CR/LF");
		goto error;
	}

	/*
	 * Expect exact "stream: OK" or "stream: <virus> FOUND"
	 */
	if (resp_len == CLAMAV_STREAMLEN + CLAMAV_OKLEN &&
	    strcmp(buffer, CLAMAV_STREAM CLAMAV_OK) == 0)
	{
		log_message(LOG_INFO, attrs, "clamav: clean message");
		goto exit;
	}

	if (resp_len <= CLAMAV_STREAMLEN + CLAMAV_FOUNDLEN ||
	    strncmp(buffer, CLAMAV_STREAM, CLAMAV_STREAMLEN) != 0 ||
	    strcmp(buffer + resp_len - CLAMAV_FOUNDLEN, CLAMAV_FOUND) != 0)
	{
		log_error("clamav_query: protocol error: unexpected: %s",
			buffer);
		goto error;
	}

	/*
	 * Virus found
	 */
	buffer[resp_len - CLAMAV_FOUNDLEN] = 0;
	virus = buffer + CLAMAV_STREAMLEN;
	clean = 0;

	log_message(LOG_WARNING, attrs, "clamav: virus=%s", virus);

exit:
	if (vtable_setv(attrs,
		VT_INT, CLAMAV_CLEAN, &clean, VF_KEEPNAME | VF_COPYDATA,
		VT_STRING, CLAMAV_VIRUS, virus, VF_KEEPNAME | VF_COPYDATA,
		VT_NULL))
	{
		log_error("clamav_query: vtable_setv failed");
		goto error;
	}

	close(sock);

	return 0;

error:
	if (sock >= 0) {
		close(sock);
	}

	return -1;
}


MOPHER_MODULE_EXPORT int
mopher_clamav_init(void)
{
	if (sock_rr_init(&clamav_srr, "clamav_socket"))
	{
		log_die(EX_SOFTWARE, "clamav_init: sock_rr_init failed");
	}

	acl_symbol_register(CLAMAV_CLEAN, MS_EOM, clamav_query, AS_CACHE);
	acl_symbol_register(CLAMAV_VIRUS, MS_EOM, clamav_query, AS_CACHE);

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_clamav_fini(void)
{
	sock_rr_clear(&clamav_srr);

	return;
}

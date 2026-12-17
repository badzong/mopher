#include <config.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <log.h>
#include <smtp_proto.h>
#include <util.h>

#ifndef BINNAME
#define BINNAME "mopherd"
#endif

#define SMTP_BODY_CHUNK_SIZE 65536

static void
copy_clean_field(char *dst, size_t dst_size, const char *src)
{
	size_t i;

	if (dst_size == 0)
		return;
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	for (i = 0; i < dst_size - 1 && src[i] != '\0'; i++) {
		unsigned char c = (unsigned char)src[i];
		if (c == '\r' || c == '\n' || c < 0x20 || c >= 0x7f)
			dst[i] = ' ';
		else
			dst[i] = (char)c;
	}
	dst[i] = '\0';
}

int
smtp_check_bare_crlf(const char *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i] == '\r' || buf[i] == '\n')
			return -1;
	}
	return 0;
}

static int
parse_path_and_params(const char *p, int allow_empty, int strict_envelope,
    smtp_cmd_t *out)
{
	const char *start, *end, *after;
	size_t addr_len;
	int in_quote = 0;

	while (*p == ' ' || *p == '\t')
		p++;

	if (*p == '<') {
		start = p + 1;
		end = NULL;
		for (p = start; *p != '\0'; p++) {
			if (in_quote) {
				if (*p == '\\' && p[1] != '\0') {
					p++;
				} else if (*p == '"') {
					in_quote = 0;
				}
				continue;
			}
			if (*p == '"') {
				in_quote = 1;
			} else if (*p == '<') {
				return -1;
			} else if (*p == '>') {
				end = p;
				break;
			}
		}
		if (end == NULL || in_quote)
			return -1;
		after = end + 1;
	} else {
		/*
		 * Tolerate bare address without <> (non-strict senders), unless
		 * strict_envelope is enabled; always reject header-style display
		 * names like "Alice <alice@example.com>".
		 */
		int has_at = 0;
		const char *q;

		if (strict_envelope)
			return -1;
		if (*p == '\0')
			return -1;
		start = p;
		while (*p != '\0' && *p != ' ' && *p != '\t') {
			if (*p == '<' || *p == '>' || *p == '"')
				return -1;
			if (*p == '@')
				has_at = 1;
			p++;
		}
		end = p;
		after = p;

		if (!has_at &&
		    !((size_t)(end - start) == 10 &&
		      strncasecmp(start, "postmaster", 10) == 0))
			return -1;

		for (q = after; *q != '\0'; q++) {
			if (*q == '<' || *q == '>')
				return -1;
		}
	}

	addr_len = (size_t)(end - start);
	if (addr_len == 0 && !allow_empty)
		return -1;
	if (addr_len + 3 > sizeof(out->sc_arg) || addr_len >= sizeof(out->sc_addr))
		return -1;

	/* Strip optional RFC 5321 source route (@a,@b:user@host) into sc_addr */
	{
		const char *addr_start = start;
		size_t clean_len = addr_len;

		if (clean_len > 0 && addr_start[0] == '@') {
			const char *colon = (const char *)memchr(addr_start, ':', clean_len);
			if (colon != NULL && colon + 1 <= end) {
				addr_start = colon + 1;
				clean_len = (size_t)(end - addr_start);
			}
		}

		memcpy(out->sc_addr, addr_start, clean_len);
		out->sc_addr[clean_len] = '\0';

		out->sc_arg[0] = '<';
		memcpy(out->sc_arg + 1, start, addr_len);
		out->sc_arg[1 + addr_len] = '>';
		out->sc_arg[2 + addr_len] = '\0';
	}

	/* Extract lowercased domain */
	if (out->sc_addr[0] == '\0') {
		out->sc_domain[0] = '\0';
	} else if (util_strdomain(out->sc_domain, sizeof(out->sc_domain),
	    out->sc_addr) == -1)
	{
		out->sc_domain[0] = '\0';
	} else {
		util_tolower(out->sc_domain);
	}

	/* Parse optional ESMTP parameters */
	while (*after == ' ' || *after == '\t')
		after++;

	if (*after != '\0') {
		size_t plen = strlen(after);
		const char *tok;

		while (plen > 0 && (after[plen - 1] == ' ' || after[plen - 1] == '\t'))
			plen--;
		if (plen >= sizeof(out->sc_esmtp))
			return -1;

		memcpy(out->sc_esmtp, after, plen);
		out->sc_esmtp[plen] = '\0';

		/* Scan for SIZE=<digits> */
		tok = out->sc_esmtp;
		while (*tok != '\0') {
			const char *tend;
			size_t tlen;

			while (*tok == ' ' || *tok == '\t')
				tok++;
			if (*tok == '\0')
				break;
			tend = tok;
			while (*tend != '\0' && *tend != ' ' && *tend != '\t')
				tend++;
			tlen = (size_t)(tend - tok);

			if (tlen >= 5 && strncasecmp(tok, "SIZE=", 5) == 0) {
				char numbuf[32];
				size_t nlen = tlen - 5;
				char *ep = NULL;
				long long val;

				if (nlen == 0 || nlen >= sizeof(numbuf))
					return -1;
				memcpy(numbuf, tok + 5, nlen);
				numbuf[nlen] = '\0';
				if (!isdigit((unsigned char)numbuf[0]))
					return -1;

				errno = 0;
				val = strtoll(numbuf, &ep, 10);
				if (errno != 0 || ep == numbuf || *ep != '\0' || val < 0)
					return -1;

				out->sc_size = (int64_t)val;
				out->sc_has_size = 1;
			}
			tok = tend;
		}
	}

	return 0;
}

int
smtp_parse_command_ex(const char *line, size_t len, int strict_crlf,
    int strict_envelope, smtp_cmd_t *out)
{
	const char *p, *vstart, *vend;
	size_t vlen;

	if (line == NULL || out == NULL)
		return -1;

	memset(out, 0, sizeof(*out));
	out->sc_type = SMTP_CMD_INVALID;
	out->sc_size = -1;

	if (strict_crlf && smtp_check_bare_crlf(line, len) != 0)
		return -1;

	if (len == 0 || len >= SMTP_MAX_LINE)
		return -1;

	/* Reject embedded NUL bytes to prevent parser differentials */
	if (memchr(line, '\0', len) != NULL)
		return -1;

	/* Trim trailing spaces only for verb matching; command must not start with space */
	if (line[0] == ' ' || line[0] == '\t') {
		out->sc_type = SMTP_CMD_UNKNOWN;
		snprintf(out->sc_verb, sizeof(out->sc_verb), "%.*s",
		    (int)UTIL_MIN(len, sizeof(out->sc_verb) - 1), line);
		return 0;
	}

	vstart = line;
	vend = line;
	while ((size_t)(vend - line) < len && *vend != ' ' && *vend != '\t' &&
	    *vend != ':')
		vend++;

	vlen = (size_t)(vend - vstart);
	if (vlen == 0)
		return -1;

	snprintf(out->sc_verb, sizeof(out->sc_verb), "%.*s",
	    (int)UTIL_MIN(vlen, sizeof(out->sc_verb) - 1), vstart);

	p = vend;
	while ((size_t)(p - line) < len && (*p == ' ' || *p == '\t'))
		p++;

	if (strcasecmp(out->sc_verb, "HELO") == 0 ||
	    strcasecmp(out->sc_verb, "EHLO") == 0)
	{
		size_t alen = len - (size_t)(p - line);
		while (alen > 0 && (p[alen - 1] == ' ' || p[alen - 1] == '\t'))
			alen--;
		if (alen == 0 || alen >= sizeof(out->sc_arg))
			return -1;
		memcpy(out->sc_arg, p, alen);
		out->sc_arg[alen] = '\0';
		out->sc_type = (strcasecmp(out->sc_verb, "EHLO") == 0) ?
		    SMTP_CMD_EHLO : SMTP_CMD_HELO;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "STARTTLS") == 0) {
		if ((size_t)(p - line) < len)
			return -1;
		out->sc_type = SMTP_CMD_STARTTLS;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "DATA") == 0) {
		if ((size_t)(p - line) < len)
			return -1;
		out->sc_type = SMTP_CMD_DATA;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "RSET") == 0) {
		if ((size_t)(p - line) < len)
			return -1;
		out->sc_type = SMTP_CMD_RSET;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "NOOP") == 0) {
		out->sc_type = SMTP_CMD_NOOP;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "QUIT") == 0) {
		if ((size_t)(p - line) < len)
			return -1;
		out->sc_type = SMTP_CMD_QUIT;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "MAIL") == 0) {
		size_t rem = len - (size_t)(p - line);
		char tmp[SMTP_MAX_LINE];

		if (rem < 5 || strncasecmp(p, "FROM:", 5) != 0)
			return -1;
		p += 5;
		rem -= 5;
		if (rem >= sizeof(tmp))
			return -1;
		memcpy(tmp, p, rem);
		tmp[rem] = '\0';

		if (parse_path_and_params(tmp, 1, strict_envelope, out) != 0)
			return -1;
		out->sc_type = SMTP_CMD_MAIL;
		return 0;
	}

	if (strcasecmp(out->sc_verb, "RCPT") == 0) {
		size_t rem = len - (size_t)(p - line);
		char tmp[SMTP_MAX_LINE];

		if (rem < 3 || strncasecmp(p, "TO:", 3) != 0)
			return -1;
		p += 3;
		rem -= 3;
		if (rem >= sizeof(tmp))
			return -1;
		memcpy(tmp, p, rem);
		tmp[rem] = '\0';

		if (parse_path_and_params(tmp, 0, strict_envelope, out) != 0)
			return -1;
		out->sc_type = SMTP_CMD_RCPT;
		return 0;
	}

	out->sc_type = SMTP_CMD_UNKNOWN;
	return 0;
}

int
smtp_parse_command(const char *line, size_t len, int strict_crlf,
    smtp_cmd_t *out)
{
	return smtp_parse_command_ex(line, len, strict_crlf, 0, out);
}

/* =========================================================================
 * DATA Streaming Parser
 * ========================================================================= */

int
smtp_data_parser_init(smtp_data_parser_t *dp, size_t max_header_size,
    int strict_crlf, smtp_header_cb on_header, smtp_body_cb on_body, void *ctx)
{
	if (dp == NULL)
		return -1;

	memset(dp, 0, sizeof(*dp));
	dp->dp_max_header_size = max_header_size;
	dp->dp_strict_crlf = strict_crlf;
	dp->dp_on_header = on_header;
	dp->dp_on_body = on_body;
	dp->dp_ctx = ctx;
	return 0;
}

void
smtp_data_parser_set_max_headers(smtp_data_parser_t *dp, size_t max_headers)
{
	if (dp != NULL)
		dp->dp_max_headers = max_headers;
}

void
smtp_data_parser_clear(smtp_data_parser_t *dp)
{
	if (dp == NULL)
		return;
	free(dp->dp_hdr_buf);
	free(dp->dp_body_buf);
	memset(dp, 0, sizeof(*dp));
}

static int
dp_append_hdr_line(smtp_data_parser_t *dp, const char *line, size_t len)
{
	size_t add = len + 2;
	size_t need;

	if (dp->dp_max_header_size > 0 &&
	    (add > dp->dp_max_header_size ||
	     dp->dp_header_bytes > dp->dp_max_header_size - add))
	{
		log_warning("smtp_data_parser: header size limit exceeded");
		return -1;
	}

	need = dp->dp_hdr_len + add + 1;
	if (need > dp->dp_hdr_cap) {
		size_t new_cap = (dp->dp_hdr_cap == 0) ? 512 : dp->dp_hdr_cap * 2;
		while (new_cap < need)
			new_cap *= 2;
		char *tmp = (char *)realloc(dp->dp_hdr_buf, new_cap);
		if (tmp == NULL) {
			log_sys_error("smtp_data_parser: realloc");
			return -1;
		}
		dp->dp_hdr_buf = tmp;
		dp->dp_hdr_cap = new_cap;
	}

	if (len > 0)
		memcpy(dp->dp_hdr_buf + dp->dp_hdr_len, line, len);
	dp->dp_hdr_len += len;
	dp->dp_hdr_buf[dp->dp_hdr_len++] = '\r';
	dp->dp_hdr_buf[dp->dp_hdr_len++] = '\n';
	dp->dp_hdr_buf[dp->dp_hdr_len] = '\0';
	dp->dp_header_bytes += add;
	return 0;
}

static int
dp_commit_header(smtp_data_parser_t *dp)
{
	char *colon;
	size_t name_len, val_len, i;
	char *name = NULL;
	char *val = NULL;
	int r = 0;

	if (dp->dp_hdr_len == 0)
		return 0;

	if (dp->dp_max_headers > 0 && dp->dp_header_count >= dp->dp_max_headers) {
		log_warning("smtp_data_parser: maximum header count (%zu) exceeded",
		    dp->dp_max_headers);
		dp->dp_hdr_len = 0;
		return -1;
	}
	dp->dp_header_count++;

	colon = (char *)memchr(dp->dp_hdr_buf, ':', dp->dp_hdr_len);
	if (colon == NULL || colon == dp->dp_hdr_buf) {
		dp->dp_hdr_len = 0;
		return 0;
	}

	name_len = (size_t)(colon - dp->dp_hdr_buf);
	while (name_len > 0 && (dp->dp_hdr_buf[name_len - 1] == ' ' ||
	    dp->dp_hdr_buf[name_len - 1] == '\t'))
		name_len--;

	name = (char *)malloc(name_len + 1);
	if (name == NULL)
		return -1;
	memcpy(name, dp->dp_hdr_buf, name_len);
	name[name_len] = '\0';

	/* Skip single optional space/tab after ':' and trailing CRLF for header_value */
	{
		const char *vstart = colon + 1;
		const char *vend = dp->dp_hdr_buf + dp->dp_hdr_len;
		size_t out_pos = 0;

		if (vstart < vend && (*vstart == ' ' || *vstart == '\t'))
			vstart++;
		if (vend >= vstart + 2 && vend[-2] == '\r' && vend[-1] == '\n')
			vend -= 2;

		val_len = (size_t)(vend - vstart);
		val = (char *)malloc(val_len + 1);
		if (val == NULL) {
			free(name);
			return -1;
		}
		/* Unfold CRLF + WSP into single space for header_value symbol, keeping raw_line untouched */
		for (i = 0; i < val_len; i++) {
			if (vstart[i] == '\r' && i + 1 < val_len && vstart[i + 1] == '\n') {
				i++;
				continue;
			}
			val[out_pos++] = vstart[i];
		}
		val[out_pos] = '\0';
	}

	if (dp->dp_on_header != NULL) {
		r = dp->dp_on_header(name, val, dp->dp_hdr_buf, dp->dp_hdr_len,
		    dp->dp_ctx);
	}

	free(name);
	free(val);
	dp->dp_hdr_len = 0;
	return r;
}

static int
dp_flush_body(smtp_data_parser_t *dp)
{
	int r = 0;

	if (dp->dp_body_len == 0)
		return 0;

	if (dp->dp_on_body != NULL)
		r = dp->dp_on_body(dp->dp_body_buf, dp->dp_body_len, dp->dp_ctx);

	dp->dp_body_len = 0;
	return r;
}

static int
dp_append_body_line(smtp_data_parser_t *dp, const char *line, size_t len)
{
	size_t add = len + 2;

	if (dp->dp_body_cap == 0) {
		dp->dp_body_buf = (char *)malloc(SMTP_BODY_CHUNK_SIZE);
		if (dp->dp_body_buf == NULL) {
			log_sys_error("smtp_data_parser: malloc");
			return -1;
		}
		dp->dp_body_cap = SMTP_BODY_CHUNK_SIZE;
	}

	if (dp->dp_body_len > 0 && dp->dp_body_len + add > dp->dp_body_cap) {
		if (dp_flush_body(dp) != 0)
			return -1;
	}

	if (add > dp->dp_body_cap) {
		/* Line larger than chunk buffer: send directly */
		char *tmp = (char *)malloc(add);
		int r;
		if (tmp == NULL)
			return -1;
		memcpy(tmp, line, len);
		tmp[len] = '\r';
		tmp[len + 1] = '\n';
		r = dp->dp_on_body ? dp->dp_on_body(tmp, add, dp->dp_ctx) : 0;
		free(tmp);
		return r;
	}

	if (len > 0)
		memcpy(dp->dp_body_buf + dp->dp_body_len, line, len);
	dp->dp_body_len += len;
	dp->dp_body_buf[dp->dp_body_len++] = '\r';
	dp->dp_body_buf[dp->dp_body_len++] = '\n';

	if (dp->dp_body_len >= dp->dp_body_cap)
		return dp_flush_body(dp);

	return 0;
}

smtp_data_status_t
smtp_data_parser_line(smtp_data_parser_t *dp, const char *line, size_t len)
{
	if (dp == NULL || line == NULL)
		return SMTP_DATA_ERR;

	if (dp->dp_strict_crlf && smtp_check_bare_crlf(line, len) != 0) {
		log_warning("smtp_data_parser: bare CR/LF in DATA line");
		return SMTP_DATA_ERR;
	}

	/* End of DATA: exact "." line */
	if (len == 1 && line[0] == '.') {
		if (!dp->dp_in_body) {
			if (dp_commit_header(dp) != 0)
				return SMTP_DATA_ERR;
			dp->dp_in_body = 1;
		}
		if (dp_flush_body(dp) != 0)
			return SMTP_DATA_ERR;
		return SMTP_DATA_EOM;
	}

	/* RFC 5321 §4.5.2 dot-unstuffing */
	if (len > 1 && line[0] == '.') {
		line++;
		len--;
	}

	if (!dp->dp_in_body) {
		/* Blank line terminates header block */
		if (len == 0) {
			if (dp_commit_header(dp) != 0)
				return SMTP_DATA_ERR;
			dp->dp_in_body = 1;
			return SMTP_DATA_EOH;
		}

		/* Folded continuation line */
		if (line[0] == ' ' || line[0] == '\t') {
			if (dp->dp_hdr_len > 0) {
				if (dp_append_hdr_line(dp, line, len) != 0)
					return SMTP_DATA_ERR;
				return SMTP_DATA_MORE;
			}
			/* Leading whitespace with no preceding header -> treat as body */
			dp->dp_in_body = 1;
			if (dp_append_body_line(dp, line, len) != 0)
				return SMTP_DATA_ERR;
			return SMTP_DATA_EOH;
		}

		/* Header line must contain ':' before whitespace */
		if (memchr(line, ':', len) == NULL) {
			if (dp_commit_header(dp) != 0)
				return SMTP_DATA_ERR;
			dp->dp_in_body = 1;
			if (dp_append_body_line(dp, line, len) != 0)
				return SMTP_DATA_ERR;
			return SMTP_DATA_EOH;
		}

		/* Start of a new header: commit previous */
		if (dp->dp_hdr_len > 0) {
			if (dp_commit_header(dp) != 0)
				return SMTP_DATA_ERR;
		}

		if (dp_append_hdr_line(dp, line, len) != 0)
			return SMTP_DATA_ERR;
		return SMTP_DATA_MORE;
	}

	/* Body line */
	if (dp_append_body_line(dp, line, len) != 0)
		return SMTP_DATA_ERR;

	return SMTP_DATA_MORE;
}

/* =========================================================================
 * Protocol Formatters
 * ========================================================================= */

int
smtp_format_received(char *buf, size_t size, const char *helo,
    const char *hostname, const char *hostaddr, const char *server_name,
    const char *protocol, const char *id, const char *single_rcpt,
    const char *tls_version, const char *tls_cipher, int tls_bits)
{
	char helo_c[256], host_c[256], addr_c[128], srv_c[256];
	char proto_c[32], id_c[64], rcpt_c[256];
	char tls_v[64], tls_c[128], ts[128];
	char from_clause[512];
	char tls_clause[256] = "";
	char for_clause[300] = "";
	time_t now;
	struct tm tm;
	int n;

	if (buf == NULL || size == 0)
		return -1;

	now = time(NULL);
	if (now == (time_t)-1 || gmtime_r(&now, &tm) == NULL)
		return -1;
	if (strftime(ts, sizeof(ts), "%a, %d %b %Y %H:%M:%S +0000", &tm) == 0)
		return -1;

	copy_clean_field(helo_c, sizeof(helo_c), helo && *helo ? helo : "unknown");
	copy_clean_field(host_c, sizeof(host_c), hostname ? hostname : "");
	copy_clean_field(addr_c, sizeof(addr_c), hostaddr ? hostaddr : "unknown");
	copy_clean_field(srv_c, sizeof(srv_c), server_name && *server_name ? server_name : "localhost");
	copy_clean_field(proto_c, sizeof(proto_c), protocol && *protocol ? protocol : "SMTP");
	copy_clean_field(id_c, sizeof(id_c), id && *id ? id : "unknown");

	if (host_c[0] != '\0' && host_c[0] != '[' && strcmp(host_c, addr_c) != 0) {
		n = snprintf(from_clause, sizeof(from_clause), "%s [%s]",
		    host_c, addr_c);
	} else {
		n = snprintf(from_clause, sizeof(from_clause), "[%s]", addr_c);
	}
	if (n < 0 || (size_t)n >= sizeof(from_clause))
		return -1;

	if (tls_version != NULL && *tls_version != '\0') {
		copy_clean_field(tls_v, sizeof(tls_v), tls_version);
		copy_clean_field(tls_c, sizeof(tls_c), tls_cipher ? tls_cipher : "unknown");
		n = snprintf(tls_clause, sizeof(tls_clause),
		    "\r\n\t(version=%s cipher=%s bits=%d)", tls_v, tls_c, tls_bits);
		if (n < 0 || (size_t)n >= sizeof(tls_clause))
			return -1;
	}

	if (single_rcpt != NULL && *single_rcpt != '\0') {
		copy_clean_field(rcpt_c, sizeof(rcpt_c), single_rcpt);
		n = snprintf(for_clause, sizeof(for_clause),
		    "\r\n\tfor <%s>", rcpt_c);
		if (n < 0 || (size_t)n >= sizeof(for_clause))
			return -1;
	}

	n = snprintf(buf, size,
	    "Received: from %s (%s)\r\n"
	    "\tby %s (%s) with %s id %s%s%s;\r\n"
	    "\t%s\r\n",
	    helo_c, from_clause, srv_c, BINNAME, proto_c, id_c,
	    tls_clause, for_clause, ts);

	if (n < 0 || (size_t)n >= size)
		return -1;

	return n;
}

static int
xtext_encode(char *dst, size_t dst_size, const char *src)
{
	size_t pos = 0;

	if (dst_size == 0)
		return -1;
	if (src == NULL || *src == '\0') {
		if (dst_size < 14)
			return -1;
		memcpy(dst, "[UNAVAILABLE]", 14);
		return 13;
	}

	for (; *src != '\0'; src++) {
		unsigned char c = (unsigned char)*src;
		if (c < 33 || c > 126 || c == '+' || c == '=') {
			if (pos + 3 >= dst_size)
				return -1;
			snprintf(dst + pos, dst_size - pos, "+%02X", c);
			pos += 3;
		} else {
			if (pos + 1 >= dst_size)
				return -1;
			dst[pos++] = (char)c;
		}
	}
	dst[pos] = '\0';
	return (int)pos;
}

int
smtp_format_xforward(char *buf, size_t size, const char *hostname,
    const char *hostaddr, int is_ipv6, const char *protocol,
    const char *helo, const char *id)
{
	char name_enc[512], addr_raw[160], addr_enc[512];
	char proto_enc[64], helo_enc[512], ident_enc[128];
	int n;

	if (buf == NULL || size == 0)
		return -1;

	if (hostname == NULL || *hostname == '\0' || hostname[0] == '[') {
		snprintf(name_enc, sizeof(name_enc), "[UNAVAILABLE]");
	} else if (xtext_encode(name_enc, sizeof(name_enc), hostname) < 0) {
		return -1;
	}

	if (hostaddr == NULL || *hostaddr == '\0') {
		snprintf(addr_enc, sizeof(addr_enc), "[UNAVAILABLE]");
	} else {
		if (is_ipv6)
			snprintf(addr_raw, sizeof(addr_raw), "IPV6:%s", hostaddr);
		else
			snprintf(addr_raw, sizeof(addr_raw), "%s", hostaddr);
		if (xtext_encode(addr_enc, sizeof(addr_enc), addr_raw) < 0)
			return -1;
	}

	if (xtext_encode(proto_enc, sizeof(proto_enc),
	    (protocol && *protocol) ? protocol : "ESMTP") < 0)
		return -1;
	if (xtext_encode(helo_enc, sizeof(helo_enc),
	    (helo && *helo) ? helo : "[UNAVAILABLE]") < 0)
		return -1;
	if (xtext_encode(ident_enc, sizeof(ident_enc),
	    (id && *id) ? id : "[UNAVAILABLE]") < 0)
		return -1;

	n = snprintf(buf, size,
	    "XFORWARD NAME=%s ADDR=%s PROTO=%s HELO=%s IDENT=%s SOURCE=REMOTE\r\n",
	    name_enc, addr_enc, proto_enc, helo_enc, ident_enc);
	if (n < 0 || (size_t)n >= size)
		return -1;

	return n;
}

int
smtp_format_proxy_v1(char *buf, size_t size,
    const struct sockaddr_storage *src, const struct sockaddr_storage *dst)
{
	char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
	uint16_t src_port, dst_port;
	const char *proto;
	int n;

	if (buf == NULL || size == 0)
		return -1;

	if (src == NULL || dst == NULL || src->ss_family != dst->ss_family) {
		n = snprintf(buf, size, "PROXY UNKNOWN\r\n");
		return (n < 0 || (size_t)n >= size) ? -1 : n;
	}

	if (src->ss_family == AF_INET) {
		const struct sockaddr_in *s4 = (const struct sockaddr_in *)src;
		const struct sockaddr_in *d4 = (const struct sockaddr_in *)dst;
		if (!inet_ntop(AF_INET, &s4->sin_addr, src_ip, sizeof(src_ip)) ||
		    !inet_ntop(AF_INET, &d4->sin_addr, dst_ip, sizeof(dst_ip)))
			return -1;
		src_port = ntohs(s4->sin_port);
		dst_port = ntohs(d4->sin_port);
		proto = "TCP4";
	} else if (src->ss_family == AF_INET6) {
		const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)src;
		const struct sockaddr_in6 *d6 = (const struct sockaddr_in6 *)dst;
		if (!inet_ntop(AF_INET6, &s6->sin6_addr, src_ip, sizeof(src_ip)) ||
		    !inet_ntop(AF_INET6, &d6->sin6_addr, dst_ip, sizeof(dst_ip)))
			return -1;
		src_port = ntohs(s6->sin6_port);
		dst_port = ntohs(d6->sin6_port);
		proto = "TCP6";
	} else {
		n = snprintf(buf, size, "PROXY UNKNOWN\r\n");
		return (n < 0 || (size_t)n >= size) ? -1 : n;
	}

	n = snprintf(buf, size, "PROXY %s %s %s %u %u\r\n",
	    proto, src_ip, dst_ip, (unsigned)src_port, (unsigned)dst_port);
	if (n < 0 || (size_t)n >= size)
		return -1;

	return n;
}

int
smtp_extract_queue_id(const char *reply_text, char *out, size_t out_size)
{
	const char *p;
	size_t i = 0;

	if (reply_text == NULL || out == NULL || out_size < 2)
		return -1;

	out[0] = '\0';

	/* Pattern 1: "queued as <QID>" (Postfix / OpenSMTPD) */
	p = strcasestr(reply_text, "queued as ");
	if (p != NULL) {
		p += 10;
	} else {
		/* Pattern 2: "id=<QID>" (Exim) */
		p = strcasestr(reply_text, "id=");
		if (p != NULL)
			p += 3;
	}

	if (p == NULL)
		return -1;

	while (*p == ' ' || *p == '\t')
		p++;

	while (*p != '\0' && i < out_size - 1) {
		unsigned char c = (unsigned char)*p;
		if (isalnum(c) || c == '-' || c == '_' || c == '.') {
			out[i++] = (char)c;
			p++;
		} else {
			break;
		}
	}

	if (i == 0)
		return -1;

	out[i] = '\0';
	return (int)i;
}

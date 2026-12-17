#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifndef RSPAMD_PARSER_ONLY
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <config.h>
#include <mopher.h>
#endif

#define RSPAMD_MAX_RESPONSE  (2 * 1024 * 1024)
#define RSPAMD_MAX_SYMBOLS   512
#define RSPAMD_JSON_MAXDEPTH 32

typedef struct rspamd_result {
	double  rr_score;
	int     rr_has_score;
	double  rr_required_score;
	int     rr_has_required_score;
	char    rr_action[64];
	char    rr_subject[512];
	char  **rr_symbols;
	size_t  rr_symbol_count;
	size_t  rr_symbol_cap;
	int     rr_spam;
} rspamd_result_t;

static void
rspamd_result_free(rspamd_result_t *res)
{
	size_t i;

	if (res == NULL)
		return;
	for (i = 0; i < res->rr_symbol_count; i++)
		free(res->rr_symbols[i]);
	free(res->rr_symbols);
	memset(res, 0, sizeof(*res));
}

static int
rspamd_result_add_symbol(rspamd_result_t *res, const char *name)
{
	char *dup;
	char **tmp;

	if (name == NULL || *name == '\0')
		return 0;
	if (res->rr_symbol_count >= RSPAMD_MAX_SYMBOLS)
		return 0;

	if (res->rr_symbol_count >= res->rr_symbol_cap) {
		size_t ncap = (res->rr_symbol_cap == 0) ? 16 : res->rr_symbol_cap * 2;
		if (ncap > RSPAMD_MAX_SYMBOLS)
			ncap = RSPAMD_MAX_SYMBOLS;
		tmp = (char **)realloc(res->rr_symbols, ncap * sizeof(char *));
		if (tmp == NULL)
			return -1;
		res->rr_symbols = tmp;
		res->rr_symbol_cap = ncap;
	}

	dup = strdup(name);
	if (dup == NULL)
		return -1;
	res->rr_symbols[res->rr_symbol_count++] = dup;
	return 0;
}

/* =========================================================================
 * Minimal Fuzz-Safe RFC 8259 JSON & HTTP/1.1 Response Parser
 * ========================================================================= */

typedef struct json_cursor {
	const char *p;
	const char *end;
	int         depth;
} json_cursor_t;

static void
json_skip_ws(json_cursor_t *c)
{
	while (c->p < c->end) {
		unsigned char ch = (unsigned char)*c->p;
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
			c->p++;
		else
			break;
	}
}

static int
json_hex_val(unsigned char ch)
{
	if (ch >= '0' && ch <= '9')
		return ch - '0';
	if (ch >= 'a' && ch <= 'f')
		return 10 + (ch - 'a');
	if (ch >= 'A' && ch <= 'F')
		return 10 + (ch - 'A');
	return -1;
}

static int
json_parse_string(json_cursor_t *c, char *out, size_t out_size)
{
	size_t pos = 0;

	json_skip_ws(c);
	if (c->p >= c->end || *c->p != '"')
		return -1;
	c->p++;

	while (c->p < c->end) {
		unsigned char ch = (unsigned char)*c->p++;
		if (ch == '"') {
			if (out != NULL && out_size > 0)
				out[pos] = '\0';
			return 0;
		}
		if (ch < 0x20)
			return -1;
		if (ch == '\\') {
			unsigned char esc;
			if (c->p >= c->end)
				return -1;
			esc = (unsigned char)*c->p++;
			switch (esc) {
			case '"':  ch = '"'; break;
			case '\\': ch = '\\'; break;
			case '/':  ch = '/'; break;
			case 'b':  ch = '\b'; break;
			case 'f':  ch = '\f'; break;
			case 'n':  ch = '\n'; break;
			case 'r':  ch = '\r'; break;
			case 't':  ch = '\t'; break;
			case 'u': {
				int i, h;
				unsigned int cp = 0;
				if (c->end - c->p < 4)
					return -1;
				for (i = 0; i < 4; i++) {
					h = json_hex_val((unsigned char)c->p[i]);
					if (h < 0)
						return -1;
					cp = (cp << 4) | (unsigned int)h;
				}
				c->p += 4;
				if (out != NULL && out_size > 0) {
					if (cp == 0) {
						/* skip embedded NUL */
					} else if (cp < 0x80) {
						if (pos + 1 < out_size)
							out[pos++] = (char)cp;
					} else if (cp < 0x800) {
						if (pos + 2 < out_size) {
							out[pos++] = (char)(0xC0 | (cp >> 6));
							out[pos++] = (char)(0x80 | (cp & 0x3F));
						}
					} else {
						if (pos + 3 < out_size) {
							out[pos++] = (char)(0xE0 | (cp >> 12));
							out[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F));
							out[pos++] = (char)(0x80 | (cp & 0x3F));
						}
					}
				}
				continue;
			}
			default:
				return -1;
			}
		}
		if (out != NULL && out_size > 0 && pos + 1 < out_size)
			out[pos++] = (char)ch;
	}

	return -1;
}

static int
json_parse_number(json_cursor_t *c, double *val_out)
{
	const char *start;
	char buf[128];
	size_t n;
	char *endp = NULL;
	double v;

	json_skip_ws(c);
	start = c->p;
	if (c->p >= c->end)
		return -1;

	if (*c->p == '-')
		c->p++;
	if (c->p >= c->end || !isdigit((unsigned char)*c->p))
		return -1;
	if (*c->p == '0') {
		c->p++;
	} else {
		while (c->p < c->end && isdigit((unsigned char)*c->p))
			c->p++;
	}
	if (c->p < c->end && *c->p == '.') {
		c->p++;
		if (c->p >= c->end || !isdigit((unsigned char)*c->p))
			return -1;
		while (c->p < c->end && isdigit((unsigned char)*c->p))
			c->p++;
	}
	if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
		c->p++;
		if (c->p < c->end && (*c->p == '+' || *c->p == '-'))
			c->p++;
		if (c->p >= c->end || !isdigit((unsigned char)*c->p))
			return -1;
		while (c->p < c->end && isdigit((unsigned char)*c->p))
			c->p++;
	}

	n = (size_t)(c->p - start);
	if (n == 0 || n >= sizeof(buf))
		return -1;
	memcpy(buf, start, n);
	buf[n] = '\0';

	errno = 0;
	v = strtod(buf, &endp);
	if (endp == buf || *endp != '\0' || !isfinite(v))
		return -1;

	if (val_out != NULL)
		*val_out = v;
	return 0;
}

static int json_skip_value(json_cursor_t *c);

static int
json_skip_object(json_cursor_t *c)
{
	if (c->depth >= RSPAMD_JSON_MAXDEPTH)
		return -1;
	json_skip_ws(c);
	if (c->p >= c->end || *c->p != '{')
		return -1;
	c->p++;
	c->depth++;

	json_skip_ws(c);
	if (c->p < c->end && *c->p == '}') {
		c->p++;
		c->depth--;
		return 0;
	}

	for (;;) {
		if (json_parse_string(c, NULL, 0) != 0)
			return -1;
		json_skip_ws(c);
		if (c->p >= c->end || *c->p != ':')
			return -1;
		c->p++;
		if (json_skip_value(c) != 0)
			return -1;
		json_skip_ws(c);
		if (c->p >= c->end)
			return -1;
		if (*c->p == ',') {
			c->p++;
			continue;
		}
		if (*c->p == '}') {
			c->p++;
			c->depth--;
			return 0;
		}
		return -1;
	}
}

static int
json_skip_array(json_cursor_t *c)
{
	if (c->depth >= RSPAMD_JSON_MAXDEPTH)
		return -1;
	json_skip_ws(c);
	if (c->p >= c->end || *c->p != '[')
		return -1;
	c->p++;
	c->depth++;

	json_skip_ws(c);
	if (c->p < c->end && *c->p == ']') {
		c->p++;
		c->depth--;
		return 0;
	}

	for (;;) {
		if (json_skip_value(c) != 0)
			return -1;
		json_skip_ws(c);
		if (c->p >= c->end)
			return -1;
		if (*c->p == ',') {
			c->p++;
			continue;
		}
		if (*c->p == ']') {
			c->p++;
			c->depth--;
			return 0;
		}
		return -1;
	}
}

static int
json_skip_value(json_cursor_t *c)
{
	json_skip_ws(c);
	if (c->p >= c->end)
		return -1;

	switch (*c->p) {
	case '{':
		return json_skip_object(c);
	case '[':
		return json_skip_array(c);
	case '"':
		return json_parse_string(c, NULL, 0);
	case 't':
		if (c->end - c->p >= 4 && memcmp(c->p, "true", 4) == 0) {
			c->p += 4;
			return 0;
		}
		return -1;
	case 'f':
		if (c->end - c->p >= 5 && memcmp(c->p, "false", 5) == 0) {
			c->p += 5;
			return 0;
		}
		return -1;
	case 'n':
		if (c->end - c->p >= 4 && memcmp(c->p, "null", 4) == 0) {
			c->p += 4;
			return 0;
		}
		return -1;
	default:
		if (*c->p == '-' || isdigit((unsigned char)*c->p))
			return json_parse_number(c, NULL);
		return -1;
	}
}

static int
rspamd_parse_symbols_obj(json_cursor_t *c, rspamd_result_t *res)
{
	if (c->depth >= RSPAMD_JSON_MAXDEPTH)
		return -1;
	json_skip_ws(c);
	if (c->p >= c->end || *c->p != '{')
		return json_skip_value(c);
	c->p++;
	c->depth++;

	json_skip_ws(c);
	if (c->p < c->end && *c->p == '}') {
		c->p++;
		c->depth--;
		return 0;
	}

	for (;;) {
		char sym[256];
		if (json_parse_string(c, sym, sizeof(sym)) != 0)
			return -1;
		json_skip_ws(c);
		if (c->p >= c->end || *c->p != ':')
			return -1;
		c->p++;
		if (json_skip_value(c) != 0)
			return -1;
		if (rspamd_result_add_symbol(res, sym) != 0)
			return -1;

		json_skip_ws(c);
		if (c->p >= c->end)
			return -1;
		if (*c->p == ',') {
			c->p++;
			continue;
		}
		if (*c->p == '}') {
			c->p++;
			c->depth--;
			return 0;
		}
		return -1;
	}
}

static int
rspamd_parse_json(const char *json, size_t len, rspamd_result_t *res)
{
	json_cursor_t c;

	memset(res, 0, sizeof(*res));
	snprintf(res->rr_action, sizeof(res->rr_action), "no action");

	if (json == NULL || len == 0)
		return -1;

	c.p = json;
	c.end = json + len;
	c.depth = 0;

	json_skip_ws(&c);
	if (c.p >= c.end || *c.p != '{')
		return -1;
	c.p++;
	c.depth++;

	json_skip_ws(&c);
	if (c.p < c.end && *c.p == '}') {
		c.p++;
		return 0;
	}

	for (;;) {
		char key[128];

		if (json_parse_string(&c, key, sizeof(key)) != 0)
			goto error;
		json_skip_ws(&c);
		if (c.p >= c.end || *c.p != ':')
			goto error;
		c.p++;
		json_skip_ws(&c);
		if (c.p >= c.end)
			goto error;

		if (strcmp(key, "score") == 0) {
			if (json_parse_number(&c, &res->rr_score) != 0)
				goto error;
			res->rr_has_score = 1;
		} else if (strcmp(key, "required_score") == 0) {
			if (json_parse_number(&c, &res->rr_required_score) != 0)
				goto error;
			res->rr_has_required_score = 1;
		} else if (strcmp(key, "action") == 0) {
			if (*c.p == '"') {
				if (json_parse_string(&c, res->rr_action,
				    sizeof(res->rr_action)) != 0)
					goto error;
			} else if (json_skip_value(&c) != 0) {
				goto error;
			}
		} else if (strcmp(key, "subject") == 0) {
			if (*c.p == '"') {
				if (json_parse_string(&c, res->rr_subject,
				    sizeof(res->rr_subject)) != 0)
					goto error;
			} else if (json_skip_value(&c) != 0) {
				goto error;
			}
		} else if (strcmp(key, "symbols") == 0) {
			if (rspamd_parse_symbols_obj(&c, res) != 0)
				goto error;
		} else {
			if (json_skip_value(&c) != 0)
				goto error;
		}

		json_skip_ws(&c);
		if (c.p >= c.end)
			goto error;
		if (*c.p == ',') {
			c.p++;
			continue;
		}
		if (*c.p == '}') {
			c.p++;
			break;
		}
		goto error;
	}

	/* Determine boolean spam flag matching Rspamd X-Spam semantics */
	if (strcasecmp(res->rr_action, "reject") == 0 ||
	    strcasecmp(res->rr_action, "soft reject") == 0 ||
	    strcasecmp(res->rr_action, "add header") == 0 ||
	    strcasecmp(res->rr_action, "rewrite subject") == 0)
	{
		res->rr_spam = 1;
	} else if (res->rr_has_score && res->rr_has_required_score &&
	    res->rr_required_score > 0.0 &&
	    res->rr_score >= res->rr_required_score)
	{
		res->rr_spam = 1;
	}

	return 0;

error:
	rspamd_result_free(res);
	return -1;
}

static int
rspamd_dechunk(const char *in, size_t in_len, char **out, size_t *out_len)
{
	const char *p = in;
	const char *end = in + in_len;
	char *buf = NULL;
	size_t len = 0, cap = 0;

	*out = NULL;
	*out_len = 0;

	while (p < end) {
		size_t chunk_size = 0;
		int digits = 0;

		while (p < end) {
			int h = json_hex_val((unsigned char)*p);
			if (h < 0)
				break;
			if (chunk_size > (RSPAMD_MAX_RESPONSE >> 4)) {
				free(buf);
				return -1;
			}
			chunk_size = (chunk_size << 4) | (size_t)h;
			digits++;
			p++;
		}
		if (digits == 0) {
			free(buf);
			return -1;
		}
		/* Optional chunk extensions until CRLF */
		while (p < end && *p != '\r' && *p != '\n')
			p++;
		if (p < end && *p == '\r')
			p++;
		if (p >= end || *p != '\n') {
			free(buf);
			return -1;
		}
		p++;

		if (chunk_size == 0)
			break;

		if ((size_t)(end - p) < chunk_size ||
		    chunk_size > RSPAMD_MAX_RESPONSE - len)
		{
			free(buf);
			return -1;
		}

		if (len + chunk_size + 1 > cap) {
			size_t ncap = (cap == 0) ? 1024 : cap * 2;
			char *tmp;
			while (ncap < len + chunk_size + 1)
				ncap *= 2;
			if (ncap > RSPAMD_MAX_RESPONSE + 1)
				ncap = RSPAMD_MAX_RESPONSE + 1;
			tmp = (char *)realloc(buf, ncap);
			if (tmp == NULL) {
				free(buf);
				return -1;
			}
			buf = tmp;
			cap = ncap;
		}

		memcpy(buf + len, p, chunk_size);
		len += chunk_size;
		buf[len] = '\0';
		p += chunk_size;

		if (p < end && *p == '\r')
			p++;
		if (p >= end || *p != '\n') {
			free(buf);
			return -1;
		}
		p++;
	}

	if (buf == NULL) {
		buf = strdup("");
		if (buf == NULL)
			return -1;
	}

	*out = buf;
	*out_len = len;
	return 0;
}

static int
rspamd_parse_http_response(const char *raw, size_t raw_len, rspamd_result_t *res)
{
	const char *p, *end, *hdr_end = NULL, *body;
	size_t body_len, hdr_len;
	int status = 0;
	int chunked = 0;
	const char *line, *lend;

	memset(res, 0, sizeof(*res));
	if (raw == NULL || raw_len < 12)
		return -1;

	end = raw + raw_len;

	/* Locate end of HTTP headers (\r\n\r\n or \n\n) */
	for (p = raw; p + 3 < end; p++) {
		if (p[0] == '\r' && p[1] == '\n' && p[2] == '\r' && p[3] == '\n') {
			hdr_end = p;
			body = p + 4;
			break;
		}
	}
	if (hdr_end == NULL) {
		for (p = raw; p + 1 < end; p++) {
			if (p[0] == '\n' && p[1] == '\n') {
				hdr_end = p;
				body = p + 2;
				break;
			}
		}
	}
	if (hdr_end == NULL)
		return -1;

	hdr_len = (size_t)(hdr_end - raw);
	body_len = (size_t)(end - body);

	/* Parse HTTP status line: HTTP/1.x 200 ... */
	if (hdr_len < 12 || strncasecmp(raw, "HTTP/", 5) != 0)
		return -1;
	p = raw + 5;
	while (p < hdr_end && *p != ' ' && *p != '\r' && *p != '\n')
		p++;
	while (p < hdr_end && *p == ' ')
		p++;
	if (hdr_end - p < 3 || !isdigit((unsigned char)p[0]) ||
	    !isdigit((unsigned char)p[1]) || !isdigit((unsigned char)p[2]))
		return -1;
	status = (p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0');
	if (status != 200)
		return -1;

	/* Scan headers for Transfer-Encoding: chunked */
	line = memchr(raw, '\n', hdr_len);
	while (line != NULL && line < hdr_end) {
		line++;
		if (line >= hdr_end)
			break;
		lend = memchr(line, '\n', (size_t)(hdr_end - line));
		if (lend == NULL)
			lend = hdr_end;
		if ((size_t)(lend - line) >= 18 &&
		    strncasecmp(line, "Transfer-Encoding:", 18) == 0)
		{
			const char *v = line + 18;
			while (v < lend && (*v == ' ' || *v == '\t'))
				v++;
			if ((size_t)(lend - v) >= 7 &&
			    strncasecmp(v, "chunked", 7) == 0)
				chunked = 1;
		}
		line = (lend < hdr_end) ? lend : NULL;
	}

	if (chunked) {
		char *decoded = NULL;
		size_t decoded_len = 0;
		int rc;

		if (rspamd_dechunk(body, body_len, &decoded, &decoded_len) != 0)
			return -1;
		rc = rspamd_parse_json(decoded, decoded_len, res);
		free(decoded);
		return rc;
	}

	return rspamd_parse_json(body, body_len, res);
}

#ifndef RSPAMD_PARSER_ONLY

/* =========================================================================
 * Mopher Module Integration (mopher_rspamd.so)
 * ========================================================================= */

static sock_rr_t rspamd_rr;
static int       rspamd_rr_init;
static char     *rspamd_password;
static int       rspamd_timeout = 10;

static char *rspamd_symbols_list[] = {
	"rspamd_score",
	"rspamd_required_score",
	"rspamd_action",
	"rspamd_spam",
	"rspamd_symbols",
	"rspamd_subject",
	NULL
};

static char *rspamd_static_keys[] = {
	"RSPAMD_NO_ACTION",
	"RSPAMD_GREYLIST",
	"RSPAMD_ADD_HEADER",
	"RSPAMD_REWRITE_SUBJECT",
	"RSPAMD_SOFT_REJECT",
	"RSPAMD_REJECT",
	NULL
};

static char *rspamd_static_values[] = {
	"no action",
	"greylist",
	"add header",
	"rewrite subject",
	"soft reject",
	"reject",
	NULL
};

static int
rspamd_write_all(int fd, const void *buf, size_t len)
{
	const unsigned char *p = (const unsigned char *)buf;
	size_t sent = 0;

	while (sent < len) {
		ssize_t n = send(fd, p + sent, len - sent,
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
		sent += (size_t)n;
	}
	return 0;
}

static int
rspamd_stream_cb(const void *data, size_t len, void *ctx)
{
	int fd = *(int *)ctx;
	return rspamd_write_all(fd, data, len);
}

static int
rspamd_buf_append(char **buf, size_t *len, size_t *cap,
    const char *data, size_t dlen)
{
	if (*len + dlen + 1 > *cap) {
		size_t ncap = (*cap == 0) ? 1024 : *cap * 2;
		char *tmp;
		while (ncap < *len + dlen + 1)
			ncap *= 2;
		tmp = (char *)realloc(*buf, ncap);
		if (tmp == NULL)
			return -1;
		*buf = tmp;
		*cap = ncap;
	}
	memcpy(*buf + *len, data, dlen);
	*len += dlen;
	(*buf)[*len] = '\0';
	return 0;
}

static int
rspamd_append_header(char **buf, size_t *len, size_t *cap,
    const char *name, const char *value)
{
	char clean[1024];
	size_t i = 0;

	if (value == NULL || *value == '\0')
		return 0;

	/* Strip CR/LF to prevent HTTP header injection */
	while (*value != '\0' && i + 1 < sizeof(clean)) {
		if (*value != '\r' && *value != '\n')
			clean[i++] = *value;
		value++;
	}
	clean[i] = '\0';
	if (i == 0)
		return 0;

	if (rspamd_buf_append(buf, len, cap, name, strlen(name)) != 0 ||
	    rspamd_buf_append(buf, len, cap, ": ", 2) != 0 ||
	    rspamd_buf_append(buf, len, cap, clean, i) != 0 ||
	    rspamd_buf_append(buf, len, cap, "\r\n", 2) != 0)
		return -1;

	return 0;
}

static int
rspamd_read_response(int fd, char **out, size_t *out_len)
{
	char *buf = NULL;
	size_t len = 0, cap = 0;
	char chunk[4096];

	*out = NULL;
	*out_len = 0;

	for (;;) {
		ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			return -1;
		}
		if (n == 0)
			break;
		if ((size_t)n > RSPAMD_MAX_RESPONSE - len) {
			log_error("rspamd: response exceeds %d bytes",
			    RSPAMD_MAX_RESPONSE);
			free(buf);
			return -1;
		}
		if (rspamd_buf_append(&buf, &len, &cap, chunk, (size_t)n) != 0) {
			free(buf);
			return -1;
		}
	}

	if (buf == NULL)
		return -1;

	*out = buf;
	*out_len = len;
	return 0;
}

static int
rspamd_symbol_cb(proxy_stage_t stage, char *name, var_t *attrs)
{
	msgbuf_t *mb;
	int fd = -1;
	struct timeval tv;
	char *req = NULL;
	size_t req_len = 0, req_cap = 0;
	char *resp = NULL;
	size_t resp_len = 0;
	char first_line[128];
	size_t msg_size;
	char *hostaddr, *hostname, *helo, *envfrom, *queue_id;
	char *tls_cipher, *tls_version;
	var_t *rcpts_var, *syms_list = NULL;
	rspamd_result_t res;
	VAR_FLOAT_T score, req_score;
	VAR_INT_T spam;
	size_t i;
	int rc = -1;

	(void)stage;
	(void)name;

	memset(&res, 0, sizeof(res));

	mb = proxy_get_msgbuf(attrs);
	if (mb == NULL) {
		log_error("rspamd: no message buffer available");
		return -1;
	}

	if (!rspamd_rr_init) {
		log_error("rspamd: rspamd_socket not configured");
		return -1;
	}

	/* Ensure headers are serialized so msgbuf_message_size() is exact */
	{
		const char *hdrs = NULL;
		size_t hdrs_len = 0;
		if (msgbuf_headers_serialize(mb, &hdrs, &hdrs_len) != 0) {
			log_error("rspamd: msgbuf_headers_serialize failed");
			return -1;
		}
		msg_size = hdrs_len + 2 + mb->mb_body_len;
	}

	snprintf(first_line, sizeof(first_line),
	    "POST /checkv2 HTTP/1.1\r\n"
	    "Host: localhost\r\n"
	    "Content-Length: %zu\r\n"
	    "Connection: close\r\n",
	    msg_size);
	if (rspamd_buf_append(&req, &req_len, &req_cap,
	    first_line, strlen(first_line)) != 0)
		goto done;

	hostaddr = (char *)vtable_get(attrs, "hostaddr_str");
	hostname = (char *)vtable_get(attrs, "hostname");
	helo = (char *)vtable_get(attrs, "helo");
	envfrom = (char *)vtable_get(attrs, "envfrom_addr");
	queue_id = (char *)vtable_get(attrs, "queue_id");
	tls_cipher = (char *)vtable_get(attrs, "tls_cipher");
	tls_version = (char *)vtable_get(attrs, "tls_version");

	if (rspamd_append_header(&req, &req_len, &req_cap, "IP", hostaddr) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "Hostname", hostname) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "Helo", helo) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "From", envfrom) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "Queue-Id", queue_id) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "TLS-Cipher", tls_cipher) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "TLS-Version", tls_version) != 0 ||
	    rspamd_append_header(&req, &req_len, &req_cap, "Password", rspamd_password) != 0)
		goto done;

	/* Include all accepted recipients */
	rcpts_var = vtable_lookup(attrs, "recipient_list");
	if (rcpts_var != NULL && rcpts_var->v_type == VT_LIST &&
	    rcpts_var->v_data != NULL)
	{
		ll_t *list = (ll_t *)rcpts_var->v_data;
		ll_entry_t *pos = LL_START(list);
		var_t *r;
		while ((r = ll_next(list, &pos)) != NULL) {
			if (r->v_type == VT_STRING && r->v_data != NULL) {
				if (rspamd_append_header(&req, &req_len, &req_cap,
				    "Rcpt", (const char *)r->v_data) != 0)
					goto done;
			}
		}
	} else {
		char *rcpt = (char *)vtable_get(attrs, "envrcpt_addr");
		if (rspamd_append_header(&req, &req_len, &req_cap, "Rcpt", rcpt) != 0)
			goto done;
	}

	if (rspamd_buf_append(&req, &req_len, &req_cap, "\r\n", 2) != 0)
		goto done;

	fd = sock_connect_rr(&rspamd_rr);
	if (fd < 0) {
		log_error("rspamd: connection failed");
		goto done;
	}

	if (rspamd_timeout > 0) {
		tv.tv_sec = rspamd_timeout;
		tv.tv_usec = 0;
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	}

	if (rspamd_write_all(fd, req, req_len) != 0) {
		log_sys_error("rspamd: write request headers failed");
		goto done;
	}

	if (msgbuf_stream(mb, NULL, 0, MSGBUF_STREAM_RAW,
	    rspamd_stream_cb, &fd, NULL) != 0)
	{
		log_error("rspamd: failed streaming message body");
		goto done;
	}

	if (rspamd_read_response(fd, &resp, &resp_len) != 0) {
		log_error("rspamd: failed reading response");
		goto done;
	}

	if (rspamd_parse_http_response(resp, resp_len, &res) != 0) {
		log_error("rspamd: failed parsing HTTP/JSON response");
		goto done;
	}

	syms_list = var_create(VT_LIST, "rspamd_symbols", NULL,
	    VF_KEEPNAME | VF_CREATE);
	if (syms_list == NULL) {
		log_error("rspamd: var_create failed");
		goto done;
	}

	for (i = 0; i < res.rr_symbol_count; i++) {
		if (vlist_append_new(syms_list, VT_STRING, NULL,
		    res.rr_symbols[i], VF_COPYDATA) == -1)
		{
			log_error("rspamd: vlist_append_new failed");
			goto done;
		}
	}

	score = res.rr_score;
	req_score = res.rr_required_score;
	spam = res.rr_spam;

	log_message(LOG_INFO, attrs,
	    "rspamd: action=%s score=%.2f required=%.2f spam=%ld symbols=%zu",
	    res.rr_action, score, req_score, (long)spam, res.rr_symbol_count);

	if (vtable_setv(attrs,
	    VT_FLOAT,  "rspamd_score", &score, VF_KEEPNAME | VF_COPYDATA,
	    VT_FLOAT,  "rspamd_required_score", &req_score, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "rspamd_action", res.rr_action, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "rspamd_spam", &spam, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "rspamd_subject", res.rr_subject, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		log_error("rspamd: vtable_setv failed");
		goto done;
	}

	if (vtable_set(attrs, syms_list)) {
		log_error("rspamd: vtable_set failed");
		goto done;
	}
	syms_list = NULL;
	rc = 0;

done:
	if (syms_list != NULL)
		var_delete(syms_list);
	if (fd >= 0)
		close(fd);
	free(req);
	free(resp);
	rspamd_result_free(&res);
	return rc;
}

MOPHER_MODULE_EXPORT int
mopher_rspamd_init(void)
{
	char **s, **k, **v;
	VAR_INT_T *iv;

	if (cf_get(VT_STRING, "rspamd_socket", NULL) ||
	    cf_get(VT_LIST, "rspamd_socket", NULL))
	{
		if (sock_rr_init(&rspamd_rr, "rspamd_socket") != 0) {
			log_error("rspamd_init: sock_rr_init failed");
			return -1;
		}
		rspamd_rr_init = 1;
	}

	rspamd_password = (char *)cf_get_value(VT_STRING, "rspamd_password", NULL);
	iv = (VAR_INT_T *)cf_get_value(VT_INT, "rspamd_timeout", NULL);
	if (iv != NULL && *iv > 0)
		rspamd_timeout = (int)*iv;

	for (s = rspamd_symbols_list; *s; ++s) {
		acl_symbol_register(*s, MS_OFF_EOM, rspamd_symbol_cb, AS_CACHE);
	}

	for (k = rspamd_static_keys, v = rspamd_static_values; *k && *v; ++k, ++v) {
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_rspamd_fini(void)
{
	if (rspamd_rr_init) {
		sock_rr_clear(&rspamd_rr);
		rspamd_rr_init = 0;
	}
}

#endif /* !RSPAMD_PARSER_ONLY */

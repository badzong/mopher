#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <resolv.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <auth.h>

#ifndef AUTH_STANDALONE
#include <regdom.h>
#endif

#define AUTH_DNS_BUF_SIZE 65536

/* =========================================================================
 * System DNS Resolver (Thread-Safe via res_ninit / res_nquery)
 * ========================================================================= */

typedef struct mx_entry {
	uint16_t  pref;
	char     *host;
} mx_entry_t;

static int
mx_cmp(const void *a, const void *b)
{
	const mx_entry_t *ma = (const mx_entry_t *)a;
	const mx_entry_t *mb = (const mx_entry_t *)b;
	if (ma->pref < mb->pref)
		return -1;
	if (ma->pref > mb->pref)
		return 1;
	return 0;
}

static int
dns_append_record(auth_dns_result_t *res, char *rec)
{
	char **tmp;

	tmp = (char **)realloc(res->records,
	    (size_t)(res->count + 1) * sizeof(char *));
	if (tmp == NULL) {
		free(rec);
		return -1;
	}
	res->records = tmp;
	res->records[res->count++] = rec;
	return 0;
}

static int
auth_dns_sys_query(const char *name, auth_dns_type_t type,
    auth_dns_result_t *res, void *ctx)
{
	struct __res_state state;
	unsigned char *buf = NULL;
	int len;
	ns_msg handle;
	int ancount, i;
	int rtype;
	mx_entry_t *mx_list = NULL;
	int mx_count = 0;

	(void)ctx;

	memset(res, 0, sizeof(*res));
	res->status = AUTH_DNS_TEMPFAIL;

	if (name == NULL || *name == '\0') {
		res->status = AUTH_DNS_NXDOMAIN;
		return 0;
	}

	switch (type) {
	case AUTH_DNS_TXT:  rtype = ns_t_txt;  break;
	case AUTH_DNS_A:    rtype = ns_t_a;    break;
	case AUTH_DNS_AAAA: rtype = ns_t_aaaa; break;
	case AUTH_DNS_MX:   rtype = ns_t_mx;   break;
	case AUTH_DNS_PTR:  rtype = ns_t_ptr;  break;
	default:
		res->status = AUTH_DNS_NODATA;
		return 0;
	}

	memset(&state, 0, sizeof(state));
	if (res_ninit(&state) != 0) {
		res->status = AUTH_DNS_TEMPFAIL;
		return 0;
	}

	buf = (unsigned char *)malloc(AUTH_DNS_BUF_SIZE);
	if (buf == NULL) {
		res_nclose(&state);
		res->status = AUTH_DNS_TEMPFAIL;
		return -1;
	}

	len = res_nquery(&state, name, ns_c_in, rtype, buf, AUTH_DNS_BUF_SIZE);
	if (len < 0) {
		switch (state.res_h_errno) {
		case HOST_NOT_FOUND:
			res->status = AUTH_DNS_NXDOMAIN;
			break;
		case NO_DATA:
			res->status = AUTH_DNS_NODATA;
			break;
		default:
			res->status = AUTH_DNS_TEMPFAIL;
			break;
		}
		free(buf);
		res_nclose(&state);
		return 0;
	}

	if (ns_initparse(buf, len, &handle) < 0) {
		res->status = AUTH_DNS_TEMPFAIL;
		free(buf);
		res_nclose(&state);
		return 0;
	}

	ancount = ns_msg_count(handle, ns_s_an);
	for (i = 0; i < ancount; i++) {
		ns_rr rr;
		const unsigned char *rdata;
		int rdlen;

		if (ns_parserr(&handle, ns_s_an, i, &rr) < 0)
			continue;
		if ((int)ns_rr_type(rr) != rtype)
			continue;

		rdata = ns_rr_rdata(rr);
		rdlen = ns_rr_rdlen(rr);

		if (type == AUTH_DNS_TXT) {
			/* Concatenate all <character-string> chunks */
			char *txt;
			int pos = 0, outpos = 0;

			txt = (char *)malloc((size_t)rdlen + 1);
			if (txt == NULL)
				continue;

			while (pos < rdlen) {
				unsigned char clen = rdata[pos++];
				if (pos + clen > rdlen)
					break;
				memcpy(txt + outpos, rdata + pos, clen);
				outpos += clen;
				pos += clen;
			}
			txt[outpos] = '\0';
			dns_append_record(res, txt);
		} else if (type == AUTH_DNS_A && rdlen == 4) {
			char addr[INET_ADDRSTRLEN];
			if (inet_ntop(AF_INET, rdata, addr, sizeof(addr))) {
				char *dup = strdup(addr);
				if (dup)
					dns_append_record(res, dup);
			}
		} else if (type == AUTH_DNS_AAAA && rdlen == 16) {
			char addr[INET6_ADDRSTRLEN];
			if (inet_ntop(AF_INET6, rdata, addr, sizeof(addr))) {
				char *dup = strdup(addr);
				if (dup)
					dns_append_record(res, dup);
			}
		} else if (type == AUTH_DNS_MX && rdlen >= 3) {
			char host[NS_MAXDNAME];
			uint16_t pref = (uint16_t)((rdata[0] << 8) | rdata[1]);
			if (ns_name_uncompress(ns_msg_base(handle),
			    ns_msg_end(handle), rdata + 2, host,
			    sizeof(host)) >= 0) {
				mx_entry_t *tmp = (mx_entry_t *)realloc(mx_list,
				    (size_t)(mx_count + 1) * sizeof(*mx_list));
				if (tmp) {
					mx_list = tmp;
					mx_list[mx_count].pref = pref;
					mx_list[mx_count].host = strdup(host);
					if (mx_list[mx_count].host)
						mx_count++;
				}
			}
		} else if (type == AUTH_DNS_PTR && rdlen >= 1) {
			char host[NS_MAXDNAME];
			if (ns_name_uncompress(ns_msg_base(handle),
			    ns_msg_end(handle), rdata, host,
			    sizeof(host)) >= 0) {
				char *dup = strdup(host);
				if (dup)
					dns_append_record(res, dup);
			}
		}
	}

	if (type == AUTH_DNS_MX && mx_count > 0) {
		qsort(mx_list, (size_t)mx_count, sizeof(*mx_list), mx_cmp);
		for (i = 0; i < mx_count; i++) {
			dns_append_record(res, mx_list[i].host);
		}
		free(mx_list);
	}

	res->status = (res->count > 0) ? AUTH_DNS_OK : AUTH_DNS_NODATA;

	free(buf);
	res_nclose(&state);
	return 0;
}

static const auth_dns_t default_dns = {
	auth_dns_sys_query,
	NULL
};

const auth_dns_t *
auth_dns_default(void)
{
	return &default_dns;
}

int
auth_dns_query(const auth_dns_t *dns, const char *name, auth_dns_type_t type,
    auth_dns_result_t *res)
{
	if (dns == NULL || dns->query == NULL)
		dns = &default_dns;
	return dns->query(name, type, res, dns->ctx);
}

void
auth_dns_result_free(auth_dns_result_t *res)
{
	int i;

	if (res == NULL)
		return;
	for (i = 0; i < res->count; i++)
		free(res->records[i]);
	free(res->records);
	res->records = NULL;
	res->count = 0;
}

/* =========================================================================
 * Domain & Whitespace Helpers
 * ========================================================================= */

int
auth_domain_normalize(const char *in, char *out, size_t out_size)
{
	size_t i = 0, len;

	if (in == NULL || out == NULL || out_size < 2)
		return -1;

	while (*in && isspace((unsigned char)*in))
		in++;

	len = strlen(in);
	while (len > 0 && (isspace((unsigned char)in[len - 1]) ||
	    in[len - 1] == '.'))
		len--;

	if (len == 0 || len >= out_size)
		return -1;

	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)in[i];
		if (c <= 0x20 || c >= 0x7f)
			return -1;
		out[i] = (char)tolower(c);
	}
	out[len] = '\0';
	return 0;
}

int
auth_org_domain(const char *domain, char *out, size_t out_size)
{
	char norm[256];
#ifndef AUTH_STANDALONE
	int len;
#endif
	const char *p, *last_dot = NULL, *prev_dot = NULL;

	if (auth_domain_normalize(domain, norm, sizeof(norm)) != 0)
		return -1;

#ifndef AUTH_STANDALONE
	len = regdom_punycode(out, (int)out_size, norm);
	if (len > 0) {
		/* Normalize output to lowercase */
		size_t i;
		for (i = 0; out[i]; i++)
			out[i] = (char)tolower((unsigned char)out[i]);
		return 0;
	}
#endif

	/*
	 * Fallback when regdom rules are not loaded or domain is not covered:
	 * extract the last two labels (or the whole domain if fewer).
	 */
	for (p = norm; *p; p++) {
		if (*p == '.') {
			prev_dot = last_dot;
			last_dot = p;
		}
	}

	if (prev_dot != NULL)
		p = prev_dot + 1;
	else
		p = norm;

	if (strlen(p) >= out_size)
		return -1;
	strcpy(out, p);
	return 0;
}

int
auth_strip_whitespace(const char *in, char *out, size_t out_size)
{
	size_t j = 0;

	if (in == NULL || out == NULL || out_size == 0)
		return -1;

	for (; *in; in++) {
		if (*in == ' ' || *in == '\t' || *in == '\r' || *in == '\n')
			continue;
		if (j + 1 >= out_size)
			return -1;
		out[j++] = *in;
	}
	out[j] = '\0';
	return (int)j;
}

void
auth_string_array_free(char **arr, int count)
{
	int i;

	if (arr == NULL)
		return;
	for (i = 0; i < count; i++)
		free(arr[i]);
	free(arr);
}

/* =========================================================================
 * RFC 5322 Header Parser
 * ========================================================================= */

static int
append_normalized_line(char **buf, size_t *len, size_t *cap,
    const char *line, size_t line_len)
{
	size_t need = *len + line_len + 3;
	if (need > *cap) {
		size_t new_cap = (*cap == 0) ? 256 : *cap * 2;
		while (new_cap < need)
			new_cap *= 2;
		char *tmp = (char *)realloc(*buf, new_cap);
		if (tmp == NULL)
			return -1;
		*buf = tmp;
		*cap = new_cap;
	}
	memcpy(*buf + *len, line, line_len);
	*len += line_len;
	(*buf)[*len] = '\r';
	(*buf)[*len + 1] = '\n';
	*len += 2;
	(*buf)[*len] = '\0';
	return 0;
}

static int
commit_header(auth_headers_t *out, char *raw_line, size_t raw_len)
{
	char *colon;
	size_t name_len, val_len;
	auth_header_t *tmp;
	auth_header_t *h;

	if (raw_line == NULL || raw_len == 0)
		return 0;

	colon = strchr(raw_line, ':');
	if (colon == NULL || colon == raw_line) {
		free(raw_line);
		return 0;
	}

	tmp = (auth_header_t *)realloc(out->items,
	    (size_t)(out->count + 1) * sizeof(*tmp));
	if (tmp == NULL) {
		free(raw_line);
		return -1;
	}
	out->items = tmp;
	h = &out->items[out->count];
	memset(h, 0, sizeof(*h));

	name_len = (size_t)(colon - raw_line);
	/* Trim trailing whitespace from header name if any */
	while (name_len > 0 && (raw_line[name_len - 1] == ' ' ||
	    raw_line[name_len - 1] == '\t'))
		name_len--;

	h->name = (char *)malloc(name_len + 1);
	if (h->name == NULL) {
		free(raw_line);
		return -1;
	}
	memcpy(h->name, raw_line, name_len);
	h->name[name_len] = '\0';

	/* raw_value is everything after ':' minus trailing CRLF */
	val_len = raw_len - (size_t)((colon + 1) - raw_line);
	if (val_len >= 2 && colon[1 + val_len - 2] == '\r' &&
	    colon[1 + val_len - 1] == '\n')
		val_len -= 2;

	h->raw_value = (char *)malloc(val_len + 1);
	if (h->raw_value == NULL) {
		free(h->name);
		free(raw_line);
		return -1;
	}
	memcpy(h->raw_value, colon + 1, val_len);
	h->raw_value[val_len] = '\0';

	h->raw_line = raw_line;
	out->count++;
	return 0;
}

int
auth_headers_parse(const char *headers, size_t headers_len, auth_headers_t *out)
{
	size_t pos = 0;
	char *cur_buf = NULL;
	size_t cur_len = 0, cur_cap = 0;

	memset(out, 0, sizeof(*out));
	if (headers == NULL || headers_len == 0)
		return 0;

	while (pos < headers_len) {
		size_t line_start = pos;
		size_t line_end;

		while (pos < headers_len && headers[pos] != '\n')
			pos++;
		line_end = pos;
		if (pos < headers_len && headers[pos] == '\n')
			pos++;

		/* Strip trailing \r */
		if (line_end > line_start && headers[line_end - 1] == '\r')
			line_end--;

		/* Blank line terminates headers */
		if (line_end == line_start)
			break;

		/* Folded continuation line */
		if (headers[line_start] == ' ' || headers[line_start] == '\t') {
			if (cur_buf != NULL) {
				if (append_normalized_line(&cur_buf, &cur_len,
				    &cur_cap, headers + line_start,
				    line_end - line_start) != 0)
					goto error;
			}
			continue;
		}

		/* Start of a new header: commit previous */
		if (cur_buf != NULL) {
			if (commit_header(out, cur_buf, cur_len) != 0)
				goto error;
			cur_buf = NULL;
			cur_len = 0;
			cur_cap = 0;
		}

		if (append_normalized_line(&cur_buf, &cur_len, &cur_cap,
		    headers + line_start, line_end - line_start) != 0)
			goto error;
	}

	if (cur_buf != NULL) {
		if (commit_header(out, cur_buf, cur_len) != 0)
			goto error;
	}

	return 0;

error:
	free(cur_buf);
	auth_headers_free(out);
	return -1;
}

void
auth_headers_free(auth_headers_t *hdrs)
{
	int i;

	if (hdrs == NULL)
		return;
	for (i = 0; i < hdrs->count; i++) {
		free(hdrs->items[i].name);
		free(hdrs->items[i].raw_value);
		free(hdrs->items[i].raw_line);
	}
	free(hdrs->items);
	hdrs->items = NULL;
	hdrs->count = 0;
}

/* =========================================================================
 * Tag-Value List Parser (RFC 6376 / RFC 7489 / RFC 8617)
 * ========================================================================= */

static int
is_fws_char(char c)
{
	return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

int
auth_taglist_parse(const char *str, auth_taglist_t *out, int reject_dups)
{
	const char *p;

	memset(out, 0, sizeof(*out));
	if (str == NULL)
		return -1;

	p = str;
	while (*p) {
		const char *kstart, *kend, *vstart, *vend, *semi;
		size_t klen, vlen, i;
		char *key = NULL, *val = NULL;
		auth_tag_t *tmp;

		while (*p && is_fws_char(*p))
			p++;
		if (*p == '\0')
			break;

		/* Find end of tag (';' or NUL) */
		semi = strchr(p, ';');
		const char *eq = strchr(p, '=');
		if (eq == NULL || (semi != NULL && eq > semi)) {
			auth_taglist_free(out);
			return -1;
		}

		kstart = p;
		kend = eq;
		while (kend > kstart && is_fws_char(kend[-1]))
			kend--;
		klen = (size_t)(kend - kstart);
		if (klen == 0) {
			auth_taglist_free(out);
			return -1;
		}

		/* Tag names must be ALPHA *(ALPHA / DIGIT / "_") */
		if (!isalpha((unsigned char)kstart[0])) {
			auth_taglist_free(out);
			return -1;
		}
		for (i = 1; i < klen; i++) {
			unsigned char c = (unsigned char)kstart[i];
			if (!isalnum(c) && c != '_') {
				auth_taglist_free(out);
				return -1;
			}
		}

		vstart = eq + 1;
		while (*vstart && is_fws_char(*vstart) &&
		    (semi == NULL || vstart < semi))
			vstart++;

		vend = (semi != NULL) ? semi : (vstart + strlen(vstart));
		while (vend > vstart && is_fws_char(vend[-1]))
			vend--;
		vlen = (size_t)(vend - vstart);

		key = (char *)malloc(klen + 1);
		val = (char *)malloc(vlen + 1);
		if (key == NULL || val == NULL) {
			free(key);
			free(val);
			auth_taglist_free(out);
			return -1;
		}
		memcpy(key, kstart, klen);
		key[klen] = '\0';
		memcpy(val, vstart, vlen);
		val[vlen] = '\0';

		if (reject_dups && auth_taglist_get(out, key) != NULL) {
			free(key);
			free(val);
			auth_taglist_free(out);
			return -1;
		}

		tmp = (auth_tag_t *)realloc(out->items,
		    (size_t)(out->count + 1) * sizeof(*tmp));
		if (tmp == NULL) {
			free(key);
			free(val);
			auth_taglist_free(out);
			return -1;
		}
		out->items = tmp;
		out->items[out->count].key = key;
		out->items[out->count].val = val;
		out->count++;

		p = (semi != NULL) ? (semi + 1) : vend;
	}

	return 0;
}

const char *
auth_taglist_get(const auth_taglist_t *tl, const char *key)
{
	int i;

	if (tl == NULL || key == NULL)
		return NULL;
	for (i = 0; i < tl->count; i++) {
		if (strcmp(tl->items[i].key, key) == 0)
			return tl->items[i].val;
	}
	return NULL;
}

void
auth_taglist_free(auth_taglist_t *tl)
{
	int i;

	if (tl == NULL)
		return;
	for (i = 0; i < tl->count; i++) {
		free(tl->items[i].key);
		free(tl->items[i].val);
	}
	free(tl->items);
	tl->items = NULL;
	tl->count = 0;
}

/* =========================================================================
 * RFC 5322 From: Domain Extraction
 * ========================================================================= */

static int
append_domain(char ***arr, int *count, const char *raw_domain)
{
	char norm[256];
	char **tmp;
	char *dup;

	if (auth_domain_normalize(raw_domain, norm, sizeof(norm)) != 0)
		return -1;

	/* Reject domains with spaces or invalid chars */
	if (strchr(norm, '@') != NULL || strchr(norm, '<') != NULL ||
	    strchr(norm, '>') != NULL)
		return -1;

	dup = strdup(norm);
	if (dup == NULL)
		return -1;

	tmp = (char **)realloc(*arr, (size_t)(*count + 1) * sizeof(char *));
	if (tmp == NULL) {
		free(dup);
		return -1;
	}
	*arr = tmp;
	(*arr)[(*count)++] = dup;
	return 0;
}

/* Strip RFC 5322 comments (...) while preserving quoted strings "..." */
static char *
strip_rfc5322_comments(const char *in)
{
	size_t len = strlen(in);
	char *out = (char *)malloc(len + 1);
	size_t j = 0;
	int depth = 0;
	int in_quote = 0;
	size_t i;

	if (out == NULL)
		return NULL;

	for (i = 0; i < len; i++) {
		char c = in[i];
		if (in_quote) {
			out[j++] = c;
			if (c == '\\' && i + 1 < len) {
				out[j++] = in[++i];
			} else if (c == '"') {
				in_quote = 0;
			}
			continue;
		}
		if (depth > 0) {
			if (c == '\\' && i + 1 < len) {
				i++;
			} else if (c == '(') {
				depth++;
			} else if (c == ')') {
				depth--;
				if (depth == 0)
					out[j++] = ' ';
			}
			continue;
		}
		if (c == '"') {
			in_quote = 1;
			out[j++] = c;
		} else if (c == '(') {
			depth = 1;
		} else if (c == '\r' || c == '\n') {
			out[j++] = ' ';
		} else {
			out[j++] = c;
		}
	}
	out[j] = '\0';
	return out;
}

static void
extract_mailbox_domain(const char *mb, size_t mb_len, char ***domains,
    int *count)
{
	const char *lt = NULL, *gt = NULL, *at = NULL;
	int in_quote = 0;
	size_t i;
	char dom[256];
	size_t dlen;

	for (i = 0; i < mb_len; i++) {
		char c = mb[i];
		if (in_quote) {
			if (c == '\\' && i + 1 < mb_len)
				i++;
			else if (c == '"')
				in_quote = 0;
			continue;
		}
		if (c == '"') {
			in_quote = 1;
		} else if (c == '<') {
			lt = mb + i;
		} else if (c == '>' && lt != NULL) {
			gt = mb + i;
			break;
		}
	}

	if (lt != NULL && gt != NULL && gt > lt + 1) {
		const char *p;
		for (p = gt - 1; p > lt; p--) {
			if (*p == '@') {
				at = p;
				break;
			}
		}
		if (at == NULL)
			return;
		dlen = (size_t)(gt - (at + 1));
		if (dlen == 0 || dlen >= sizeof(dom))
			return;
		memcpy(dom, at + 1, dlen);
		dom[dlen] = '\0';
		append_domain(domains, count, dom);
		return;
	}

	/* Bare addr-spec without angle brackets */
	in_quote = 0;
	for (i = 0; i < mb_len; i++) {
		char c = mb[i];
		if (in_quote) {
			if (c == '\\' && i + 1 < mb_len)
				i++;
			else if (c == '"')
				in_quote = 0;
			continue;
		}
		if (c == '"')
			in_quote = 1;
		else if (c == '@')
			at = mb + i;
	}

	if (at == NULL)
		return;

	dlen = (size_t)((mb + mb_len) - (at + 1));
	if (dlen == 0 || dlen >= sizeof(dom))
		return;
	memcpy(dom, at + 1, dlen);
	dom[dlen] = '\0';
	append_domain(domains, count, dom);
}

int
auth_extract_from_domains(const auth_headers_t *hdrs, char ***domains_out,
    int *count_out)
{
	int i;
	char **domains = NULL;
	int count = 0;

	*domains_out = NULL;
	*count_out = 0;

	if (hdrs == NULL)
		return 0;

	for (i = 0; i < hdrs->count; i++) {
		char *clean;
		const char *p, *start;
		int in_quote = 0;

		if (strcasecmp(hdrs->items[i].name, "From") != 0)
			continue;

		clean = strip_rfc5322_comments(hdrs->items[i].raw_value);
		if (clean == NULL) {
			auth_string_array_free(domains, count);
			return -1;
		}

		start = clean;
		for (p = clean; ; p++) {
			if (in_quote) {
				if (*p == '\\' && p[1] != '\0')
					p++;
				else if (*p == '"')
					in_quote = 0;
				else if (*p == '\0')
					break;
				continue;
			}
			if (*p == '"') {
				in_quote = 1;
			} else if (*p == ',' || *p == '\0') {
				if (p > start)
					extract_mailbox_domain(start,
					    (size_t)(p - start), &domains,
					    &count);
				if (*p == '\0')
					break;
				start = p + 1;
			}
		}

		free(clean);
	}

	*domains_out = domains;
	*count_out = count;
	return 0;
}

/* =========================================================================
 * Sender MTA Authorization (IP/CIDR & FCrDNS PTR Matching)
 * ========================================================================= */

#define AUTH_SENDER_MAX_PTR_RECORDS 10

static int
cidr_parse_prefix(const char *s, int max_v, int *out)
{
	long val = 0;
	const char *p = s;

	if (s == NULL || *s == '\0')
		return -1;
	if (*s == '0' && s[1] != '\0')
		return -1;
	while (*p) {
		if (!isdigit((unsigned char)*p))
			return -1;
		val = val * 10 + (*p - '0');
		if (val > max_v)
			return -1;
		p++;
	}
	*out = (int)val;
	return 0;
}

static int
cidr_ipv4_match(const struct in_addr *a, const struct in_addr *b, int prefix)
{
	uint32_t mask;

	if (prefix < 0 || prefix > 32)
		return 0;
	if (prefix == 0)
		return 1;
	mask = htonl(0xffffffffU << (32 - prefix));
	return (a->s_addr & mask) == (b->s_addr & mask);
}

static int
cidr_ipv6_match(const struct in6_addr *a, const struct in6_addr *b, int prefix)
{
	int full_bytes, rem_bits;

	if (prefix < 0 || prefix > 128)
		return 0;
	full_bytes = prefix / 8;
	rem_bits = prefix % 8;

	if (full_bytes > 0 &&
	    memcmp(a->s6_addr, b->s6_addr, (size_t)full_bytes) != 0)
		return 0;
	if (rem_bits > 0) {
		unsigned char mask = (unsigned char)(0xffU << (8 - rem_bits));
		if ((a->s6_addr[full_bytes] & mask) !=
		    (b->s6_addr[full_bytes] & mask))
			return 0;
	}
	return 1;
}

int
auth_cidr_parse(const char *str, auth_cidr_t *out)
{
	const char *slash;
	char addr_buf[128];
	int prefix = -1;

	if (str == NULL || out == NULL || *str == '\0')
		return -1;

	memset(out, 0, sizeof(*out));
	slash = strchr(str, '/');
	if (slash != NULL) {
		size_t alen = (size_t)(slash - str);
		if (alen == 0 || alen >= sizeof(addr_buf))
			return -1;
		memcpy(addr_buf, str, alen);
		addr_buf[alen] = '\0';
	} else {
		if (strlen(str) >= sizeof(addr_buf))
			return -1;
		strcpy(addr_buf, str);
	}

	if (inet_pton(AF_INET, addr_buf, &out->addr.v4) == 1) {
		out->family = AF_INET;
		if (slash != NULL) {
			if (cidr_parse_prefix(slash + 1, 32, &prefix) != 0)
				return -1;
			out->prefix = prefix;
		} else {
			out->prefix = 32;
		}
		return 0;
	}

	if (inet_pton(AF_INET6, addr_buf, &out->addr.v6) == 1) {
		out->family = AF_INET6;
		if (slash != NULL) {
			if (cidr_parse_prefix(slash + 1, 128, &prefix) != 0)
				return -1;
			out->prefix = prefix;
		} else {
			out->prefix = 128;
		}
		return 0;
	}

	return -1;
}

int
auth_cidr_from_sockaddr(const struct sockaddr_storage *ss, auth_cidr_t *out)
{
	if (ss == NULL || out == NULL)
		return -1;

	memset(out, 0, sizeof(*out));
	if (ss->ss_family == AF_INET) {
		out->family = AF_INET;
		out->prefix = 32;
		out->addr.v4 = ((const struct sockaddr_in *)ss)->sin_addr;
		return 0;
	}
	if (ss->ss_family == AF_INET6) {
		out->family = AF_INET6;
		out->prefix = 128;
		out->addr.v6 = ((const struct sockaddr_in6 *)ss)->sin6_addr;
		return 0;
	}
	return -1;
}

int
auth_cidr_match(const auth_cidr_t *cidr, const struct sockaddr_storage *ip)
{
	if (cidr == NULL || ip == NULL)
		return 0;

	if (cidr->family == AF_INET) {
		if (ip->ss_family == AF_INET) {
			return cidr_ipv4_match(
			    &((const struct sockaddr_in *)ip)->sin_addr,
			    &cidr->addr.v4, cidr->prefix);
		}
		if (ip->ss_family == AF_INET6) {
			const struct in6_addr *v6 =
			    &((const struct sockaddr_in6 *)ip)->sin6_addr;
			if (IN6_IS_ADDR_V4MAPPED(v6)) {
				struct in_addr v4;
				memcpy(&v4.s_addr, v6->s6_addr + 12, 4);
				return cidr_ipv4_match(&v4, &cidr->addr.v4,
				    cidr->prefix);
			}
		}
		return 0;
	}

	if (cidr->family == AF_INET6 && ip->ss_family == AF_INET6) {
		return cidr_ipv6_match(
		    &((const struct sockaddr_in6 *)ip)->sin6_addr,
		    &cidr->addr.v6, cidr->prefix);
	}

	return 0;
}

int
auth_ptr_pattern_normalize(const char *in, char *out, size_t out_size)
{
	int is_wild = 0;
	const char *body;
	size_t len, i, pos = 0, label_len = 0;

	if (in == NULL || out == NULL || out_size < 3 || *in == '\0')
		return -1;

	if (in[0] == '.') {
		is_wild = 1;
		body = in + 1;
	} else {
		body = in;
	}

	len = strlen(body);
	/* Allow a single optional trailing FQDN dot */
	if (len > 0 && body[len - 1] == '.')
		len--;

	if (len == 0 || len > 253)
		return -1;
	if ((size_t)(is_wild ? 1 : 0) + len + 1 > out_size)
		return -1;

	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)body[i];
		if (c == '.') {
			if (label_len == 0 || body[i - 1] == '-')
				return -1;
			label_len = 0;
		} else if (isalnum(c) || c == '-' || c == '_') {
			if (label_len == 0 && c == '-')
				return -1;
			label_len++;
			if (label_len > 63)
				return -1;
		} else {
			return -1;
		}
	}
	if (label_len == 0 || body[len - 1] == '-')
		return -1;

	if (is_wild)
		out[pos++] = '.';
	for (i = 0; i < len; i++)
		out[pos++] = (char)tolower((unsigned char)body[i]);
	out[pos] = '\0';
	return 0;
}

int
auth_ptr_pattern_match(const char *ptr_host, const char *pattern)
{
	char nhost[256];
	char npat[260];

	if (auth_domain_normalize(ptr_host, nhost, sizeof(nhost)) != 0 ||
	    auth_ptr_pattern_normalize(pattern, npat, sizeof(npat)) != 0)
		return 0;

	if (npat[0] == '.') {
		size_t hlen = strlen(nhost);
		size_t plen = strlen(npat);
		if (strcmp(nhost, npat + 1) == 0)
			return 1;
		if (hlen >= plen && strcmp(nhost + (hlen - plen), npat) == 0)
			return 1;
		return 0;
	}

	return strcmp(nhost, npat) == 0;
}

void
auth_sender_acl_init(auth_sender_acl_t *acl)
{
	if (acl != NULL)
		memset(acl, 0, sizeof(*acl));
}

void
auth_sender_acl_free(auth_sender_acl_t *acl)
{
	if (acl == NULL)
		return;
	free(acl->cidrs);
	auth_string_array_free(acl->ptrs, acl->ptr_count);
	memset(acl, 0, sizeof(*acl));
}

static int
sender_acl_append_cidr(auth_sender_acl_t *acl, const auth_cidr_t *cidr)
{
	auth_cidr_t *tmp;

	tmp = (auth_cidr_t *)realloc(acl->cidrs,
	    (size_t)(acl->cidr_count + 1) * sizeof(*tmp));
	if (tmp == NULL)
		return -1;
	acl->cidrs = tmp;
	acl->cidrs[acl->cidr_count++] = *cidr;
	return 0;
}

int
auth_sender_acl_add_cidr_str(auth_sender_acl_t *acl, const char *str)
{
	auth_cidr_t cidr;

	if (acl == NULL || auth_cidr_parse(str, &cidr) != 0)
		return -1;
	return sender_acl_append_cidr(acl, &cidr);
}

int
auth_sender_acl_add_addr(auth_sender_acl_t *acl,
    const struct sockaddr_storage *ss)
{
	auth_cidr_t cidr;

	if (acl == NULL || auth_cidr_from_sockaddr(ss, &cidr) != 0)
		return -1;
	return sender_acl_append_cidr(acl, &cidr);
}

int
auth_sender_acl_add_ptr(auth_sender_acl_t *acl, const char *pattern)
{
	char norm[260];
	char **tmp;
	char *dup;

	if (acl == NULL ||
	    auth_ptr_pattern_normalize(pattern, norm, sizeof(norm)) != 0)
		return -1;

	dup = strdup(norm);
	if (dup == NULL)
		return -1;

	tmp = (char **)realloc(acl->ptrs,
	    (size_t)(acl->ptr_count + 1) * sizeof(char *));
	if (tmp == NULL) {
		free(dup);
		return -1;
	}
	acl->ptrs = tmp;
	acl->ptrs[acl->ptr_count++] = dup;
	return 0;
}

int
auth_sender_acl_copy(auth_sender_acl_t *dst, const auth_sender_acl_t *src)
{
	int i;

	if (dst == NULL)
		return -1;
	auth_sender_acl_init(dst);
	if (src == NULL)
		return 0;

	if (src->cidr_count > 0) {
		dst->cidrs = (auth_cidr_t *)malloc(
		    (size_t)src->cidr_count * sizeof(*dst->cidrs));
		if (dst->cidrs == NULL)
			return -1;
		memcpy(dst->cidrs, src->cidrs,
		    (size_t)src->cidr_count * sizeof(*dst->cidrs));
		dst->cidr_count = src->cidr_count;
	}

	if (src->ptr_count > 0) {
		dst->ptrs = (char **)calloc((size_t)src->ptr_count,
		    sizeof(char *));
		if (dst->ptrs == NULL) {
			auth_sender_acl_free(dst);
			return -1;
		}
		for (i = 0; i < src->ptr_count; i++) {
			dst->ptrs[i] = strdup(src->ptrs[i]);
			if (dst->ptrs[i] == NULL) {
				dst->ptr_count = i;
				auth_sender_acl_free(dst);
				return -1;
			}
		}
		dst->ptr_count = src->ptr_count;
	}

	return 0;
}

int
auth_sender_acl_is_empty(const auth_sender_acl_t *acl)
{
	if (acl == NULL)
		return 1;
	return (acl->cidr_count == 0 && acl->ptr_count == 0);
}

static int
format_sender_reverse_ip(const struct sockaddr_storage *ss, char *out,
    size_t out_size)
{
	if (ss->ss_family == AF_INET) {
		const unsigned char *b = (const unsigned char *)
		    &((const struct sockaddr_in *)ss)->sin_addr.s_addr;
		int n = snprintf(out, out_size, "%u.%u.%u.%u.in-addr.arpa",
		    b[3], b[2], b[1], b[0]);
		return (n > 0 && (size_t)n < out_size) ? 0 : -1;
	}
	if (ss->ss_family == AF_INET6) {
		static const char hex[] = "0123456789abcdef";
		const unsigned char *b =
		    ((const struct sockaddr_in6 *)ss)->sin6_addr.s6_addr;
		size_t pos = 0;
		int i, n;
		for (i = 15; i >= 0 && pos + 4 < out_size; i--) {
			out[pos++] = hex[b[i] & 0x0f];
			out[pos++] = '.';
			out[pos++] = hex[(b[i] >> 4) & 0x0f];
			out[pos++] = '.';
		}
		n = snprintf(out + pos, out_size - pos, "ip6.arpa");
		return (n > 0 && pos + (size_t)n < out_size) ? 0 : -1;
	}
	return -1;
}

int
auth_sender_acl_check(const auth_dns_t *dns, const auth_sender_acl_t *acl,
    const struct sockaddr_storage *ip, char *matched_ptr,
    size_t matched_ptr_size)
{
	struct sockaddr_storage eff_ip;
	char rev_name[128];
	auth_dns_result_t ptr_res;
	int i, j, lim;

	if (matched_ptr != NULL && matched_ptr_size > 0)
		matched_ptr[0] = '\0';

	if (acl == NULL || ip == NULL)
		return 0;

	/* 1. Fast path: match against configured IP / CIDR list */
	for (i = 0; i < acl->cidr_count; i++) {
		if (auth_cidr_match(&acl->cidrs[i], ip))
			return 1;
	}

	/* 2. PTR + Forward-Confirmed Reverse DNS (FCrDNS) check */
	if (acl->ptr_count == 0)
		return 0;

	memset(&eff_ip, 0, sizeof(eff_ip));
	if (ip->ss_family == AF_INET6 &&
	    IN6_IS_ADDR_V4MAPPED(&((const struct sockaddr_in6 *)ip)->sin6_addr))
	{
		struct sockaddr_in *sin = (struct sockaddr_in *)&eff_ip;
		sin->sin_family = AF_INET;
		memcpy(&sin->sin_addr.s_addr,
		    ((const struct sockaddr_in6 *)ip)->sin6_addr.s6_addr + 12,
		    4);
	} else if (ip->ss_family == AF_INET || ip->ss_family == AF_INET6) {
		eff_ip = *ip;
	} else {
		return 0;
	}

	if (format_sender_reverse_ip(&eff_ip, rev_name, sizeof(rev_name)) != 0)
		return 0;

	auth_dns_query(dns, rev_name, AUTH_DNS_PTR, &ptr_res);
	if (ptr_res.status != AUTH_DNS_OK || ptr_res.count == 0) {
		auth_dns_result_free(&ptr_res);
		return 0;
	}

	lim = ptr_res.count < AUTH_SENDER_MAX_PTR_RECORDS ?
	    ptr_res.count : AUTH_SENDER_MAX_PTR_RECORDS;

	for (i = 0; i < lim; i++) {
		char norm_ptr[256];
		int pat_matched = 0;
		auth_dns_type_t fwd_type;
		auth_dns_result_t fwd_res;
		int k, fwd_matched = 0;

		if (auth_domain_normalize(ptr_res.records[i], norm_ptr,
		    sizeof(norm_ptr)) != 0)
			continue;

		for (j = 0; j < acl->ptr_count; j++) {
			if (auth_ptr_pattern_match(norm_ptr, acl->ptrs[j])) {
				pat_matched = 1;
				break;
			}
		}
		if (!pat_matched)
			continue;

		/* Forward confirmation: A (IPv4) or AAAA (IPv6) must match IP */
		fwd_type = (eff_ip.ss_family == AF_INET) ?
		    AUTH_DNS_A : AUTH_DNS_AAAA;
		auth_dns_query(dns, norm_ptr, fwd_type, &fwd_res);
		if (fwd_res.status == AUTH_DNS_OK) {
			for (k = 0; k < fwd_res.count; k++) {
				if (eff_ip.ss_family == AF_INET) {
					struct in_addr a;
					if (inet_pton(AF_INET,
					    fwd_res.records[k], &a) == 1 &&
					    a.s_addr ==
					    ((const struct sockaddr_in *)&eff_ip)->sin_addr.s_addr)
					{
						fwd_matched = 1;
						break;
					}
				} else {
					struct in6_addr a6;
					if (inet_pton(AF_INET6,
					    fwd_res.records[k], &a6) == 1 &&
					    memcmp(&a6,
					    &((const struct sockaddr_in6 *)&eff_ip)->sin6_addr,
					    sizeof(a6)) == 0)
					{
						fwd_matched = 1;
						break;
					}
				}
			}
		}
		auth_dns_result_free(&fwd_res);

		if (fwd_matched) {
			if (matched_ptr != NULL && matched_ptr_size > 0)
				snprintf(matched_ptr, matched_ptr_size, "%s",
				    norm_ptr);
			auth_dns_result_free(&ptr_res);
			return 1;
		}
	}

	auth_dns_result_free(&ptr_res);
	return 0;
}

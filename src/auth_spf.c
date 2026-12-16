#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>

#include <auth.h>

#define SPF_MAX_DNS_LOOKUPS  10
#define SPF_MAX_VOID_LOOKUPS 2
#define SPF_MAX_MX_RECORDS   10
#define SPF_MAX_PTR_RECORDS  10
#define SPF_MAX_DEPTH        10

typedef struct spf_ctx {
	const auth_dns_t              *dns;
	const struct sockaddr_storage *ip;
	int                            is_ipv6;
	char                           ip_str[INET6_ADDRSTRLEN];
	char                           sender[320];
	char                           local_part[128];
	char                           sender_domain[256];
	char                           helo[256];
	char                           receiver[256];
	int                            dns_lookups;
	int                            void_lookups;
	int                            depth;
	char                           reason[512];
	char                           explanation[512];
} spf_ctx_t;

const char *
auth_spf_result_str(auth_spf_result_t r)
{
	switch (r) {
	case AUTH_SPF_NONE:      return "none";
	case AUTH_SPF_NEUTRAL:   return "neutral";
	case AUTH_SPF_PASS:      return "pass";
	case AUTH_SPF_FAIL:      return "fail";
	case AUTH_SPF_SOFTFAIL:  return "softfail";
	case AUTH_SPF_TEMPERROR: return "temperror";
	case AUTH_SPF_PERMERROR: return "permerror";
	default:                 return "none";
	}
}

/* =========================================================================
 * IP & CIDR Matching Helpers
 * ========================================================================= */

static int
ipv4_match(const struct in_addr *a, const struct in_addr *b, int prefix)
{
	uint32_t mask, ua, ub;

	if (prefix < 0 || prefix > 32)
		return 0;
	if (prefix == 0)
		return 1;
	mask = htonl(0xffffffffU << (32 - prefix));
	ua = a->s_addr & mask;
	ub = b->s_addr & mask;
	return ua == ub;
}

static int
ipv6_match(const struct in6_addr *a, const struct in6_addr *b, int prefix)
{
	int full_bytes, rem_bits;

	if (prefix < 0 || prefix > 128)
		return 0;
	full_bytes = prefix / 8;
	rem_bits = prefix % 8;

	if (full_bytes > 0 && memcmp(a->s6_addr, b->s6_addr, (size_t)full_bytes) != 0)
		return 0;
	if (rem_bits > 0) {
		unsigned char mask = (unsigned char)(0xffU << (8 - rem_bits));
		if ((a->s6_addr[full_bytes] & mask) != (b->s6_addr[full_bytes] & mask))
			return 0;
	}
	return 1;
}

static void
format_ipv6_nibbles(const struct in6_addr *addr, char *out, size_t out_size)
{
	static const char hex[] = "0123456789abcdef";
	size_t pos = 0;
	int i;

	for (i = 0; i < 16 && pos + 4 < out_size; i++) {
		if (i > 0)
			out[pos++] = '.';
		out[pos++] = hex[(addr->s6_addr[i] >> 4) & 0x0f];
		out[pos++] = '.';
		out[pos++] = hex[addr->s6_addr[i] & 0x0f];
	}
	out[pos] = '\0';
}

static void
format_reverse_ip(const spf_ctx_t *ctx, char *out, size_t out_size)
{
	if (!ctx->is_ipv6) {
		const unsigned char *b = (const unsigned char *)
		    &((const struct sockaddr_in *)ctx->ip)->sin_addr.s_addr;
		snprintf(out, out_size, "%u.%u.%u.%u.in-addr.arpa",
		    b[3], b[2], b[1], b[0]);
	} else {
		static const char hex[] = "0123456789abcdef";
		const unsigned char *b =
		    ((const struct sockaddr_in6 *)ctx->ip)->sin6_addr.s6_addr;
		size_t pos = 0;
		int i;
		for (i = 15; i >= 0 && pos + 4 < out_size; i--) {
			out[pos++] = hex[b[i] & 0x0f];
			out[pos++] = '.';
			out[pos++] = hex[(b[i] >> 4) & 0x0f];
			out[pos++] = '.';
		}
		snprintf(out + pos, out_size - pos, "ip6.arpa");
	}
}

static int
domain_is_subdomain_or_eq(const char *host, const char *domain)
{
	char nhost[256], ndom[256];
	size_t hlen, dlen;

	if (auth_domain_normalize(host, nhost, sizeof(nhost)) != 0 ||
	    auth_domain_normalize(domain, ndom, sizeof(ndom)) != 0)
		return 0;

	hlen = strlen(nhost);
	dlen = strlen(ndom);
	if (hlen == dlen)
		return strcmp(nhost, ndom) == 0;
	if (hlen > dlen && nhost[hlen - dlen - 1] == '.')
		return strcmp(nhost + (hlen - dlen), ndom) == 0;
	return 0;
}

static int
parse_nonneg_int(const char *s, int *out, int min_v, int max_v)
{
	long val = 0;
	const char *p = s;

	if (s == NULL || *s == '\0')
		return -1;
	if (*s == '0' && s[1] != '\0')
		return -1; /* RFC 7208 forbids leading zeros in CIDR lengths */
	while (*p) {
		if (!isdigit((unsigned char)*p))
			return -1;
		val = val * 10 + (*p - '0');
		if (val > max_v)
			return -1;
		p++;
	}
	if (val < min_v)
		return -1;
	*out = (int)val;
	return 0;
}

/* =========================================================================
 * RFC 7208 §7 Macro Expansion
 * ========================================================================= */

static int
url_encode_append(char *dst, size_t dst_size, size_t *pos, const char *src)
{
	static const char hex[] = "0123456789ABCDEF";
	const unsigned char *p = (const unsigned char *)src;

	for (; *p; p++) {
		if (isalnum(*p) || *p == '-' || *p == '_' || *p == '.' ||
		    *p == '~') {
			if (*pos + 1 >= dst_size)
				return -1;
			dst[(*pos)++] = (char)*p;
		} else {
			if (*pos + 3 >= dst_size)
				return -1;
			dst[(*pos)++] = '%';
			dst[(*pos)++] = hex[(*p >> 4) & 0x0f];
			dst[(*pos)++] = hex[*p & 0x0f];
		}
	}
	dst[*pos] = '\0';
	return 0;
}

static int
spf_macro_expand(spf_ctx_t *ctx, const char *tmpl, const char *cur_domain,
    int is_exp, char *out, size_t out_size)
{
	const char *p = tmpl;
	size_t pos = 0;

	if (out_size == 0)
		return -1;
	out[0] = '\0';

	while (*p) {
		if (*p != '%') {
			if (pos + 1 >= out_size)
				return -1;
			out[pos++] = *p++;
			continue;
		}
		p++;
		if (*p == '%') {
			if (pos + 1 >= out_size)
				return -1;
			out[pos++] = '%';
			p++;
			continue;
		}
		if (*p == '_') {
			if (pos + 1 >= out_size)
				return -1;
			out[pos++] = ' ';
			p++;
			continue;
		}
		if (*p == '-') {
			if (pos + 3 >= out_size)
				return -1;
			memcpy(out + pos, "%20", 3);
			pos += 3;
			p++;
			continue;
		}
		if (*p != '{')
			return -1;
		p++;

		char letter = *p++;
		if (!isalpha((unsigned char)letter))
			return -1;
		int upper = isupper((unsigned char)letter);
		char low = (char)tolower((unsigned char)letter);

		int digits = -1;
		if (isdigit((unsigned char)*p)) {
			digits = 0;
			while (isdigit((unsigned char)*p)) {
				digits = digits * 10 + (*p - '0');
				if (digits > 128)
					return -1;
				p++;
			}
			if (digits == 0)
				return -1;
		}

		int reverse = 0;
		if (*p == 'r' || *p == 'R') {
			reverse = 1;
			p++;
		}

		char delims[16];
		size_t dlen = 0;
		while (*p && *p != '}') {
			if (strchr(".-+,/_=", *p) == NULL)
				return -1;
			if (dlen + 1 < sizeof(delims))
				delims[dlen++] = *p;
			p++;
		}
		if (*p != '}')
			return -1;
		p++;
		if (dlen == 0) {
			delims[0] = '.';
			delims[1] = '\0';
		} else {
			delims[dlen] = '\0';
		}

		char raw[512];
		raw[0] = '\0';

		switch (low) {
		case 's':
			snprintf(raw, sizeof(raw), "%s", ctx->sender);
			break;
		case 'l':
			snprintf(raw, sizeof(raw), "%s", ctx->local_part);
			break;
		case 'o':
			snprintf(raw, sizeof(raw), "%s", ctx->sender_domain);
			break;
		case 'd':
			snprintf(raw, sizeof(raw), "%s", cur_domain);
			break;
		case 'i':
			if (!ctx->is_ipv6) {
				snprintf(raw, sizeof(raw), "%s", ctx->ip_str);
			} else {
				format_ipv6_nibbles(
				    &((const struct sockaddr_in6 *)ctx->ip)->sin6_addr,
				    raw, sizeof(raw));
			}
			break;
		case 'p':
			snprintf(raw, sizeof(raw), "unknown");
			break;
		case 'v':
			snprintf(raw, sizeof(raw), "%s",
			    ctx->is_ipv6 ? "ip6" : "in-addr");
			break;
		case 'h':
			snprintf(raw, sizeof(raw), "%s", ctx->helo);
			break;
		case 'c':
			if (!is_exp)
				return -1;
			snprintf(raw, sizeof(raw), "%s", ctx->ip_str);
			break;
		case 'r':
			if (!is_exp)
				return -1;
			snprintf(raw, sizeof(raw), "%s",
			    ctx->receiver[0] ? ctx->receiver : "unknown");
			break;
		case 't':
			if (!is_exp)
				return -1;
			snprintf(raw, sizeof(raw), "%lld",
			    (long long)time(NULL));
			break;
		default:
			return -1;
		}

		/* Split raw into parts by delims */
		char *parts[128];
		int nparts = 0;
		char *copy = strdup(raw);
		if (copy == NULL)
			return -1;

		char *tok = copy;
		while (nparts < 128) {
			parts[nparts++] = tok;
			char *brk = strpbrk(tok, delims);
			if (brk == NULL)
				break;
			*brk = '\0';
			tok = brk + 1;
		}

		if (reverse) {
			int i;
			for (i = 0; i < nparts / 2; i++) {
				char *tmp = parts[i];
				parts[i] = parts[nparts - 1 - i];
				parts[nparts - 1 - i] = tmp;
			}
		}

		int start_idx = 0;
		if (digits > 0 && digits < nparts)
			start_idx = nparts - digits;

		char transformed[512];
		size_t tpos = 0;
		transformed[0] = '\0';
		int i;
		for (i = start_idx; i < nparts; i++) {
			size_t plen = strlen(parts[i]);
			if (i > start_idx) {
				if (tpos + 1 >= sizeof(transformed)) {
					free(copy);
					return -1;
				}
				transformed[tpos++] = '.';
			}
			if (tpos + plen >= sizeof(transformed)) {
				free(copy);
				return -1;
			}
			memcpy(transformed + tpos, parts[i], plen);
			tpos += plen;
		}
		transformed[tpos] = '\0';
		free(copy);

		if (upper) {
			if (url_encode_append(out, out_size, &pos,
			    transformed) != 0)
				return -1;
		} else {
			if (pos + tpos >= out_size)
				return -1;
			memcpy(out + pos, transformed, tpos);
			pos += tpos;
		}
	}

	out[pos] = '\0';
	return 0;
}

/* =========================================================================
 * Mechanism Helpers
 * ========================================================================= */

static int
parse_dual_cidr(const char *str, int *v4_cidr, int *v6_cidr)
{
	const char *p = str;

	*v4_cidr = 32;
	*v6_cidr = 128;

	if (p == NULL || *p == '\0')
		return 0;

	if (p[0] == '/' && p[1] == '/') {
		return parse_nonneg_int(p + 2, v6_cidr, 0, 128);
	}

	if (p[0] == '/') {
		const char *dbl = strstr(p + 1, "//");
		if (dbl != NULL) {
			char buf[16];
			size_t len = (size_t)(dbl - (p + 1));
			if (len == 0 || len >= sizeof(buf))
				return -1;
			memcpy(buf, p + 1, len);
			buf[len] = '\0';
			if (parse_nonneg_int(buf, v4_cidr, 0, 32) != 0)
				return -1;
			return parse_nonneg_int(dbl + 2, v6_cidr, 0, 128);
		}
		return parse_nonneg_int(p + 1, v4_cidr, 0, 32);
	}

	return -1;
}

static int
split_domain_and_cidr(const char *arg, const char *cur_domain, spf_ctx_t *ctx,
    char *dom_out, size_t dom_size, int *v4_cidr, int *v6_cidr)
{
	char dom_spec[256];
	const char *slash = NULL;

	*v4_cidr = 32;
	*v6_cidr = 128;

	if (arg == NULL || *arg == '\0') {
		snprintf(dom_out, dom_size, "%s", cur_domain);
		return 0;
	}

	if (*arg == ':') {
		arg++;
		if (*arg == '\0')
			return -1;
		slash = strchr(arg, '/');
		if (slash != NULL) {
			size_t len = (size_t)(slash - arg);
			if (len == 0 || len >= sizeof(dom_spec))
				return -1;
			memcpy(dom_spec, arg, len);
			dom_spec[len] = '\0';
			if (parse_dual_cidr(slash, v4_cidr, v6_cidr) != 0)
				return -1;
		} else {
			if (strlen(arg) >= sizeof(dom_spec))
				return -1;
			strcpy(dom_spec, arg);
		}
		return spf_macro_expand(ctx, dom_spec, cur_domain, 0,
		    dom_out, dom_size);
	}

	if (*arg == '/') {
		snprintf(dom_out, dom_size, "%s", cur_domain);
		return parse_dual_cidr(arg, v4_cidr, v6_cidr);
	}

	return -1;
}

static int
check_host_ips(spf_ctx_t *ctx, const char *target, int v4_cidr, int v6_cidr,
    int count_void, int *matched)
{
	auth_dns_result_t res;
	auth_dns_type_t qtype = ctx->is_ipv6 ? AUTH_DNS_AAAA : AUTH_DNS_A;
	int i;

	*matched = 0;
	auth_dns_query(ctx->dns, target, qtype, &res);

	if (res.status == AUTH_DNS_TEMPFAIL) {
		auth_dns_result_free(&res);
		return AUTH_SPF_TEMPERROR;
	}

	if (res.status == AUTH_DNS_NXDOMAIN || res.status == AUTH_DNS_NODATA ||
	    res.count == 0) {
		auth_dns_result_free(&res);
		if (count_void) {
			ctx->void_lookups++;
			if (ctx->void_lookups > SPF_MAX_VOID_LOOKUPS) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "void DNS lookup limit exceeded");
				return AUTH_SPF_PERMERROR;
			}
		}
		return AUTH_SPF_NONE;
	}

	for (i = 0; i < res.count; i++) {
		if (!ctx->is_ipv6) {
			struct in_addr addr;
			if (inet_pton(AF_INET, res.records[i], &addr) == 1) {
				if (ipv4_match(
				    &((const struct sockaddr_in *)ctx->ip)->sin_addr,
				    &addr, v4_cidr)) {
					*matched = 1;
					break;
				}
			}
		} else {
			struct in6_addr addr6;
			if (inet_pton(AF_INET6, res.records[i], &addr6) == 1) {
				if (ipv6_match(
				    &((const struct sockaddr_in6 *)ctx->ip)->sin6_addr,
				    &addr6, v6_cidr)) {
					*matched = 1;
					break;
				}
			}
		}
	}

	auth_dns_result_free(&res);
	return AUTH_SPF_NONE;
}

static auth_spf_result_t
qualifier_to_result(char q)
{
	switch (q) {
	case '+': return AUTH_SPF_PASS;
	case '-': return AUTH_SPF_FAIL;
	case '~': return AUTH_SPF_SOFTFAIL;
	case '?': return AUTH_SPF_NEUTRAL;
	default:  return AUTH_SPF_PASS;
	}
}

/* Forward declaration for recursion */
static auth_spf_result_t spf_eval_domain(spf_ctx_t *ctx, const char *domain);

static void
spf_fetch_explanation(spf_ctx_t *ctx, const char *exp_spec,
    const char *cur_domain)
{
	char exp_dom[256];
	auth_dns_result_t res;

	if (spf_macro_expand(ctx, exp_spec, cur_domain, 0, exp_dom,
	    sizeof(exp_dom)) != 0)
		return;

	auth_dns_query(ctx->dns, exp_dom, AUTH_DNS_TXT, &res);
	if (res.status == AUTH_DNS_OK && res.count == 1) {
		spf_macro_expand(ctx, res.records[0], cur_domain, 1,
		    ctx->explanation, sizeof(ctx->explanation));
	}
	auth_dns_result_free(&res);
}

static auth_spf_result_t
spf_eval_domain(spf_ctx_t *ctx, const char *domain)
{
	auth_dns_result_t res;
	const char *spf_rec = NULL;
	int spf_count = 0;
	int i;
	char *rec_copy = NULL;
	char *tok, *saveptr = NULL;
	char redirect_spec[256] = "";
	char exp_spec[256] = "";
	int has_redirect = 0, has_exp = 0, has_all = 0;
	auth_spf_result_t final_res = AUTH_SPF_NEUTRAL;
	int matched_any = 0;

	if (ctx->depth >= SPF_MAX_DEPTH) {
		snprintf(ctx->reason, sizeof(ctx->reason),
		    "SPF recursion depth exceeded");
		return AUTH_SPF_PERMERROR;
	}

	auth_dns_query(ctx->dns, domain, AUTH_DNS_TXT, &res);
	if (res.status == AUTH_DNS_TEMPFAIL) {
		snprintf(ctx->reason, sizeof(ctx->reason),
		    "DNS temporary failure querying %s", domain);
		auth_dns_result_free(&res);
		return AUTH_SPF_TEMPERROR;
	}
	if (res.status == AUTH_DNS_NXDOMAIN || res.status == AUTH_DNS_NODATA) {
		snprintf(ctx->reason, sizeof(ctx->reason),
		    "no SPF record for %s", domain);
		auth_dns_result_free(&res);
		return AUTH_SPF_NONE;
	}

	for (i = 0; i < res.count; i++) {
		const char *r = res.records[i];
		if (strncasecmp(r, "v=spf1", 6) == 0 &&
		    (r[6] == '\0' || r[6] == ' ' || r[6] == '\t')) {
			spf_rec = r;
			spf_count++;
		}
	}

	if (spf_count == 0) {
		snprintf(ctx->reason, sizeof(ctx->reason),
		    "no v=spf1 record for %s", domain);
		auth_dns_result_free(&res);
		return AUTH_SPF_NONE;
	}
	if (spf_count > 1) {
		snprintf(ctx->reason, sizeof(ctx->reason),
		    "multiple SPF records for %s", domain);
		auth_dns_result_free(&res);
		return AUTH_SPF_PERMERROR;
	}

	rec_copy = strdup(spf_rec);
	auth_dns_result_free(&res);
	if (rec_copy == NULL)
		return AUTH_SPF_TEMPERROR;

	/* First pass: collect and validate modifiers (redirect=, exp=) and syntax */
	{
		char *scan = strdup(rec_copy);
		char *sp = NULL, *t;
		if (scan == NULL) {
			free(rec_copy);
			return AUTH_SPF_TEMPERROR;
		}
		t = strtok_r(scan, " \t", &sp); /* skip v=spf1 */
		while ((t = strtok_r(NULL, " \t", &sp)) != NULL) {
			char *eq = strchr(t, '=');
			char *colon = strchr(t, ':');
			char *slash = strchr(t, '/');
			if (eq != NULL && (colon == NULL || eq < colon) &&
			    (slash == NULL || eq < slash)) {
				/* Modifier */
				size_t mlen = (size_t)(eq - t);
				if (mlen == 0 || !isalpha((unsigned char)t[0])) {
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "invalid modifier syntax: %s", t);
					free(scan);
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
				if (mlen == 8 && strncasecmp(t, "redirect", 8) == 0) {
					if (has_redirect) {
						snprintf(ctx->reason, sizeof(ctx->reason),
						    "duplicate redirect modifier");
						free(scan);
						free(rec_copy);
						return AUTH_SPF_PERMERROR;
					}
					has_redirect = 1;
					snprintf(redirect_spec, sizeof(redirect_spec),
					    "%s", eq + 1);
				} else if (mlen == 3 && strncasecmp(t, "exp", 3) == 0) {
					if (has_exp) {
						snprintf(ctx->reason, sizeof(ctx->reason),
						    "duplicate exp modifier");
						free(scan);
						free(rec_copy);
						return AUTH_SPF_PERMERROR;
					}
					has_exp = 1;
					snprintf(exp_spec, sizeof(exp_spec),
					    "%s", eq + 1);
				}
			}
		}
		free(scan);
	}

	/* Second pass: evaluate mechanisms left to right */
	tok = strtok_r(rec_copy, " \t", &saveptr); /* skip v=spf1 */
	while ((tok = strtok_r(NULL, " \t", &saveptr)) != NULL) {
		char qual = '+';
		char *mech = tok;
		char *eq, *colon, *slash;
		int matched = 0;

		/* Skip modifiers in mechanism pass */
		eq = strchr(tok, '=');
		colon = strchr(tok, ':');
		slash = strchr(tok, '/');
		if (eq != NULL && (colon == NULL || eq < colon) &&
		    (slash == NULL || eq < slash)) {
			continue;
		}

		if (*mech == '+' || *mech == '-' || *mech == '~' || *mech == '?') {
			qual = *mech++;
		}

		/* all */
		if (strcasecmp(mech, "all") == 0) {
			has_all = 1;
			matched = 1;
		}
		/* ip4:<addr>[/<prefix>] */
		else if (strncasecmp(mech, "ip4:", 4) == 0) {
			const char *arg = mech + 4;
			char addr_buf[64];
			int prefix = 32;
			struct in_addr net;
			const char *sl = strchr(arg, '/');

			if (sl != NULL) {
				size_t alen = (size_t)(sl - arg);
				if (alen == 0 || alen >= sizeof(addr_buf)) {
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "invalid ip4 mechanism: %s", tok);
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
				memcpy(addr_buf, arg, alen);
				addr_buf[alen] = '\0';
				if (parse_nonneg_int(sl + 1, &prefix, 0, 32) != 0) {
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "invalid ip4 CIDR: %s", tok);
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
			} else {
				if (strlen(arg) >= sizeof(addr_buf)) {
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
				strcpy(addr_buf, arg);
			}

			if (inet_pton(AF_INET, addr_buf, &net) != 1) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "invalid ip4 address: %s", addr_buf);
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (!ctx->is_ipv6) {
				matched = ipv4_match(
				    &((const struct sockaddr_in *)ctx->ip)->sin_addr,
				    &net, prefix);
			}
		}
		/* ip6:<addr>[/<prefix>] */
		else if (strncasecmp(mech, "ip6:", 4) == 0) {
			const char *arg = mech + 4;
			char addr_buf[128];
			int prefix = 128;
			struct in6_addr net6;
			const char *sl = strchr(arg, '/');

			if (sl != NULL) {
				size_t alen = (size_t)(sl - arg);
				if (alen == 0 || alen >= sizeof(addr_buf)) {
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
				memcpy(addr_buf, arg, alen);
				addr_buf[alen] = '\0';
				if (parse_nonneg_int(sl + 1, &prefix, 0, 128) != 0) {
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "invalid ip6 CIDR: %s", tok);
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
			} else {
				if (strlen(arg) >= sizeof(addr_buf)) {
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
				strcpy(addr_buf, arg);
			}

			if (inet_pton(AF_INET6, addr_buf, &net6) != 1) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "invalid ip6 address: %s", addr_buf);
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (ctx->is_ipv6) {
				matched = ipv6_match(
				    &((const struct sockaddr_in6 *)ctx->ip)->sin6_addr,
				    &net6, prefix);
			}
		}
		/* a[:domain][/cidr] */
		else if ((mech[0] == 'a' || mech[0] == 'A') &&
		    (mech[1] == '\0' || mech[1] == ':' || mech[1] == '/')) {
			char target[256];
			int v4c, v6c, rc;

			if (++ctx->dns_lookups > SPF_MAX_DNS_LOOKUPS) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "DNS lookup limit (10) exceeded");
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (split_domain_and_cidr(mech + 1, domain, ctx,
			    target, sizeof(target), &v4c, &v6c) != 0) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "invalid a mechanism: %s", tok);
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			rc = check_host_ips(ctx, target, v4c, v6c, 1, &matched);
			if (rc == AUTH_SPF_TEMPERROR || rc == AUTH_SPF_PERMERROR) {
				free(rec_copy);
				return (auth_spf_result_t)rc;
			}
		}
		/* mx[:domain][/cidr] */
		else if (strncasecmp(mech, "mx", 2) == 0 &&
		    (mech[2] == '\0' || mech[2] == ':' || mech[2] == '/')) {
			char target[256];
			int v4c, v6c;
			auth_dns_result_t mx_res;

			if (++ctx->dns_lookups > SPF_MAX_DNS_LOOKUPS) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "DNS lookup limit (10) exceeded");
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (split_domain_and_cidr(mech + 2, domain, ctx,
			    target, sizeof(target), &v4c, &v6c) != 0) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "invalid mx mechanism: %s", tok);
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}

			auth_dns_query(ctx->dns, target, AUTH_DNS_MX, &mx_res);
			if (mx_res.status == AUTH_DNS_TEMPFAIL) {
				auth_dns_result_free(&mx_res);
				free(rec_copy);
				return AUTH_SPF_TEMPERROR;
			}
			if (mx_res.status != AUTH_DNS_OK || mx_res.count == 0) {
				auth_dns_result_free(&mx_res);
				ctx->void_lookups++;
				if (ctx->void_lookups > SPF_MAX_VOID_LOOKUPS) {
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "void DNS lookup limit exceeded");
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
			} else {
				int m;
				if (mx_res.count > SPF_MAX_MX_RECORDS) {
					auth_dns_result_free(&mx_res);
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "MX record limit exceeded");
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
				for (m = 0; m < mx_res.count && !matched; m++) {
					int rc = check_host_ips(ctx,
					    mx_res.records[m], v4c, v6c, 0,
					    &matched);
					if (rc == AUTH_SPF_TEMPERROR ||
					    rc == AUTH_SPF_PERMERROR) {
						auth_dns_result_free(&mx_res);
						free(rec_copy);
						return (auth_spf_result_t)rc;
					}
				}
				auth_dns_result_free(&mx_res);
			}
		}
		/* ptr[:domain] */
		else if (strncasecmp(mech, "ptr", 3) == 0 &&
		    (mech[3] == '\0' || mech[3] == ':')) {
			char target[256], rev[128];
			auth_dns_result_t ptr_res;

			if (++ctx->dns_lookups > SPF_MAX_DNS_LOOKUPS) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "DNS lookup limit (10) exceeded");
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (mech[3] == ':') {
				if (mech[4] == '\0' ||
				    spf_macro_expand(ctx, mech + 4, domain, 0,
				    target, sizeof(target)) != 0) {
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
			} else {
				snprintf(target, sizeof(target), "%s", domain);
			}

			format_reverse_ip(ctx, rev, sizeof(rev));
			auth_dns_query(ctx->dns, rev, AUTH_DNS_PTR, &ptr_res);
			if (ptr_res.status == AUTH_DNS_TEMPFAIL) {
				auth_dns_result_free(&ptr_res);
				free(rec_copy);
				return AUTH_SPF_TEMPERROR;
			}
			if (ptr_res.status == AUTH_DNS_OK) {
				int p_idx;
				int lim = ptr_res.count < SPF_MAX_PTR_RECORDS ?
				    ptr_res.count : SPF_MAX_PTR_RECORDS;
				for (p_idx = 0; p_idx < lim && !matched; p_idx++) {
					int fwd_ok = 0;
					if (!domain_is_subdomain_or_eq(
					    ptr_res.records[p_idx], target))
						continue;
					check_host_ips(ctx,
					    ptr_res.records[p_idx], 32, 128, 0,
					    &fwd_ok);
					if (fwd_ok)
						matched = 1;
				}
			} else {
				ctx->void_lookups++;
				if (ctx->void_lookups > SPF_MAX_VOID_LOOKUPS) {
					auth_dns_result_free(&ptr_res);
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "void DNS lookup limit exceeded");
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
			}
			auth_dns_result_free(&ptr_res);
		}
		/* exists:<domain-spec> */
		else if (strncasecmp(mech, "exists:", 7) == 0) {
			char target[256];
			auth_dns_result_t ex_res;

			if (++ctx->dns_lookups > SPF_MAX_DNS_LOOKUPS) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "DNS lookup limit (10) exceeded");
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (mech[7] == '\0' ||
			    spf_macro_expand(ctx, mech + 7, domain, 0,
			    target, sizeof(target)) != 0) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "invalid exists mechanism: %s", tok);
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			auth_dns_query(ctx->dns, target, AUTH_DNS_A, &ex_res);
			if (ex_res.status == AUTH_DNS_TEMPFAIL) {
				auth_dns_result_free(&ex_res);
				free(rec_copy);
				return AUTH_SPF_TEMPERROR;
			}
			if (ex_res.status == AUTH_DNS_OK && ex_res.count > 0) {
				matched = 1;
			} else {
				ctx->void_lookups++;
				if (ctx->void_lookups > SPF_MAX_VOID_LOOKUPS) {
					auth_dns_result_free(&ex_res);
					snprintf(ctx->reason, sizeof(ctx->reason),
					    "void DNS lookup limit exceeded");
					free(rec_copy);
					return AUTH_SPF_PERMERROR;
				}
			}
			auth_dns_result_free(&ex_res);
		}
		/* include:<domain-spec> */
		else if (strncasecmp(mech, "include:", 8) == 0) {
			char target[256];
			auth_spf_result_t sub_res;

			if (++ctx->dns_lookups > SPF_MAX_DNS_LOOKUPS) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "DNS lookup limit (10) exceeded");
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			if (mech[8] == '\0' ||
			    spf_macro_expand(ctx, mech + 8, domain, 0,
			    target, sizeof(target)) != 0) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "invalid include mechanism: %s", tok);
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
			ctx->depth++;
			sub_res = spf_eval_domain(ctx, target);
			ctx->depth--;

			if (sub_res == AUTH_SPF_PASS) {
				matched = 1;
			} else if (sub_res == AUTH_SPF_TEMPERROR) {
				free(rec_copy);
				return AUTH_SPF_TEMPERROR;
			} else if (sub_res == AUTH_SPF_PERMERROR ||
			    sub_res == AUTH_SPF_NONE) {
				snprintf(ctx->reason, sizeof(ctx->reason),
				    "include:%s returned %s", target,
				    auth_spf_result_str(sub_res));
				free(rec_copy);
				return AUTH_SPF_PERMERROR;
			}
		}
		else {
			snprintf(ctx->reason, sizeof(ctx->reason),
			    "unknown SPF mechanism: %s", tok);
			free(rec_copy);
			return AUTH_SPF_PERMERROR;
		}

		if (matched) {
			final_res = qualifier_to_result(qual);
			matched_any = 1;
			snprintf(ctx->reason, sizeof(ctx->reason),
			    "matched mechanism %s in %s", tok, domain);
			break;
		}
	}

	free(rec_copy);

	if (matched_any) {
		if (final_res == AUTH_SPF_FAIL && has_exp && exp_spec[0] != '\0')
			spf_fetch_explanation(ctx, exp_spec, domain);
		return final_res;
	}

	/* Handle redirect= if no mechanism matched and no 'all' was present */
	if (has_redirect && !has_all) {
		char target[256];
		auth_spf_result_t red_res;

		if (++ctx->dns_lookups > SPF_MAX_DNS_LOOKUPS) {
			snprintf(ctx->reason, sizeof(ctx->reason),
			    "DNS lookup limit (10) exceeded");
			return AUTH_SPF_PERMERROR;
		}
		if (redirect_spec[0] == '\0' ||
		    spf_macro_expand(ctx, redirect_spec, domain, 0,
		    target, sizeof(target)) != 0) {
			snprintf(ctx->reason, sizeof(ctx->reason),
			    "invalid redirect target");
			return AUTH_SPF_PERMERROR;
		}
		ctx->depth++;
		red_res = spf_eval_domain(ctx, target);
		ctx->depth--;
		if (red_res == AUTH_SPF_NONE) {
			snprintf(ctx->reason, sizeof(ctx->reason),
			    "redirect target %s has no SPF record", target);
			return AUTH_SPF_PERMERROR;
		}
		return red_res;
	}

	snprintf(ctx->reason, sizeof(ctx->reason),
	    "default neutral for %s", domain);
	return AUTH_SPF_NEUTRAL;
}

/* =========================================================================
 * Public SPF Entry Points
 * ========================================================================= */

int
auth_spf_check_domain(const auth_dns_t *dns, const struct sockaddr_storage *ip,
    const char *domain, const char *sender, const char *helo,
    const char *receiver, auth_spf_out_t *out)
{
	spf_ctx_t ctx;
	const char *at;
	char norm_dom[256];

	memset(out, 0, sizeof(*out));
	memset(&ctx, 0, sizeof(ctx));

	if (ip == NULL) {
		out->result = AUTH_SPF_NONE;
		snprintf(out->reason, sizeof(out->reason), "no client IP");
		return 0;
	}

	ctx.dns = dns;
	ctx.ip = ip;
	if (ip->ss_family == AF_INET6) {
		ctx.is_ipv6 = 1;
		inet_ntop(AF_INET6,
		    &((const struct sockaddr_in6 *)ip)->sin6_addr,
		    ctx.ip_str, sizeof(ctx.ip_str));
	} else if (ip->ss_family == AF_INET) {
		ctx.is_ipv6 = 0;
		inet_ntop(AF_INET,
		    &((const struct sockaddr_in *)ip)->sin_addr,
		    ctx.ip_str, sizeof(ctx.ip_str));
	} else {
		out->result = AUTH_SPF_NONE;
		snprintf(out->reason, sizeof(out->reason),
		    "unsupported address family");
		return 0;
	}

	if (auth_domain_normalize(domain, norm_dom, sizeof(norm_dom)) != 0) {
		out->result = AUTH_SPF_NONE;
		snprintf(out->reason, sizeof(out->reason), "invalid domain");
		return 0;
	}

	snprintf(out->domain, sizeof(out->domain), "%s", norm_dom);
	snprintf(ctx.helo, sizeof(ctx.helo), "%s",
	    (helo && *helo) ? helo : norm_dom);
	snprintf(ctx.receiver, sizeof(ctx.receiver), "%s",
	    (receiver && *receiver) ? receiver : "localhost");

	if (sender && *sender) {
		snprintf(ctx.sender, sizeof(ctx.sender), "%s", sender);
		at = strrchr(sender, '@');
		if (at != NULL && at > sender) {
			size_t llen = (size_t)(at - sender);
			if (llen >= sizeof(ctx.local_part))
				llen = sizeof(ctx.local_part) - 1;
			memcpy(ctx.local_part, sender, llen);
			ctx.local_part[llen] = '\0';
			snprintf(ctx.sender_domain, sizeof(ctx.sender_domain),
			    "%s", at + 1);
		} else {
			snprintf(ctx.local_part, sizeof(ctx.local_part),
			    "postmaster");
			snprintf(ctx.sender_domain, sizeof(ctx.sender_domain),
			    "%s", norm_dom);
		}
	} else {
		snprintf(ctx.local_part, sizeof(ctx.local_part), "postmaster");
		snprintf(ctx.sender_domain, sizeof(ctx.sender_domain),
		    "%s", norm_dom);
		snprintf(ctx.sender, sizeof(ctx.sender), "postmaster@%s",
		    norm_dom);
	}

	out->result = spf_eval_domain(&ctx, norm_dom);
	snprintf(out->reason, sizeof(out->reason), "%s", ctx.reason);
	snprintf(out->explanation, sizeof(out->explanation), "%s",
	    ctx.explanation);

	snprintf(out->header, sizeof(out->header),
	    "%s (%.128s: %.200s) client-ip=%.64s; envelope-from=%.256s; helo=%.128s;",
	    auth_spf_result_str(out->result),
	    ctx.receiver,
	    out->reason[0] ? out->reason : auth_spf_result_str(out->result),
	    ctx.ip_str,
	    ctx.sender,
	    ctx.helo);

	return 0;
}

static void
strip_angle_brackets(const char *in, char *out, size_t out_size)
{
	const char *lt, *gt;

	if (in == NULL) {
		out[0] = '\0';
		return;
	}
	lt = strchr(in, '<');
	gt = strrchr(in, '>');
	if (lt != NULL && gt != NULL && gt > lt) {
		size_t len = (size_t)(gt - (lt + 1));
		if (len >= out_size)
			len = out_size - 1;
		memcpy(out, lt + 1, len);
		out[len] = '\0';
	} else {
		snprintf(out, out_size, "%s", in);
	}
}

int
auth_spf_check(const auth_dns_t *dns, const struct sockaddr_storage *ip,
    const char *helo, const char *mailfrom, const char *receiver,
    auth_spf_out_t *out)
{
	char addr[320];
	char domain[256];
	auth_spf_out_t helo_out;
	const char *at;

	memset(out, 0, sizeof(*out));
	memset(&helo_out, 0, sizeof(helo_out));

	/* Evaluate HELO identity if valid domain (not an IP literal like [1.2.3.4]) */
	if (helo && *helo && helo[0] != '[') {
		auth_spf_check_domain(dns, ip, helo, NULL, helo, receiver,
		    &helo_out);
	} else {
		helo_out.result = AUTH_SPF_NONE;
	}

	strip_angle_brackets(mailfrom, addr, sizeof(addr));

	/* RFC 7208 §2.4: Empty reverse-path uses HELO identity */
	if (addr[0] == '\0') {
		if (helo && *helo && helo[0] != '[') {
			*out = helo_out;
			out->helo_result = helo_out.result;
			return 0;
		}
		out->result = AUTH_SPF_NONE;
		out->helo_result = AUTH_SPF_NONE;
		snprintf(out->reason, sizeof(out->reason),
		    "empty mailfrom and no valid helo domain");
		return 0;
	}

	at = strrchr(addr, '@');
	if (at == NULL || at[1] == '\0') {
		out->result = AUTH_SPF_NONE;
		out->helo_result = helo_out.result;
		snprintf(out->reason, sizeof(out->reason),
		    "mailfrom has no domain");
		return 0;
	}

	snprintf(domain, sizeof(domain), "%s", at + 1);
	auth_spf_check_domain(dns, ip, domain, addr, helo, receiver, out);
	out->helo_result = helo_out.result;
	return 0;
}

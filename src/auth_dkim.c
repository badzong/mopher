#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#ifndef AUTH_STANDALONE
#include <config.h>
#else
#define WITH_OPENSSL 1
#endif

#include <auth.h>

#ifdef WITH_OPENSSL
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#endif

#define DKIM_DEFAULT_MIN_RSA_BITS 1024
#define DKIM_DEFAULT_MAX_SIGS     10

const char *
auth_dkim_result_str(auth_dkim_result_t r)
{
	switch (r) {
	case AUTH_DKIM_NONE:      return "none";
	case AUTH_DKIM_PASS:      return "pass";
	case AUTH_DKIM_FAIL:      return "fail";
	case AUTH_DKIM_POLICY:    return "policy";
	case AUTH_DKIM_NEUTRAL:   return "neutral";
	case AUTH_DKIM_TEMPERROR: return "temperror";
	case AUTH_DKIM_PERMERROR: return "permerror";
	default:                  return "none";
	}
}

void
auth_dkim_opts_default(auth_dkim_opts_t *opts)
{
	memset(opts, 0, sizeof(*opts));
	opts->min_rsa_bits = DKIM_DEFAULT_MIN_RSA_BITS;
	opts->allow_sha1 = 1;
	opts->max_signatures = DKIM_DEFAULT_MAX_SIGS;
	opts->now = 0;
}

auth_sig_alg_t
auth_alg_parse(const char *alg)
{
	if (alg == NULL)
		return AUTH_ALG_UNKNOWN;
	if (strcasecmp(alg, "rsa-sha256") == 0)
		return AUTH_ALG_RSA_SHA256;
	if (strcasecmp(alg, "rsa-sha1") == 0)
		return AUTH_ALG_RSA_SHA1;
	if (strcasecmp(alg, "ed25519-sha256") == 0)
		return AUTH_ALG_ED25519_SHA256;
	return AUTH_ALG_UNKNOWN;
}

const char *
auth_alg_name(auth_sig_alg_t alg)
{
	switch (alg) {
	case AUTH_ALG_RSA_SHA256:     return "rsa-sha256";
	case AUTH_ALG_RSA_SHA1:       return "rsa-sha1";
	case AUTH_ALG_ED25519_SHA256: return "ed25519-sha256";
	default:                      return "unknown";
	}
}

int
auth_canon_parse(const char *c, auth_canon_mode_t *hdr_out,
    auth_canon_mode_t *body_out)
{
	const char *slash;

	*hdr_out = AUTH_CANON_SIMPLE;
	*body_out = AUTH_CANON_SIMPLE;

	if (c == NULL || *c == '\0')
		return 0;

	slash = strchr(c, '/');
	if (slash == NULL) {
		if (strcasecmp(c, "simple") == 0) {
			*hdr_out = AUTH_CANON_SIMPLE;
			*body_out = AUTH_CANON_SIMPLE;
			return 0;
		}
		if (strcasecmp(c, "relaxed") == 0) {
			*hdr_out = AUTH_CANON_RELAXED;
			*body_out = AUTH_CANON_SIMPLE;
			return 0;
		}
		return -1;
	}

	if ((size_t)(slash - c) == 6 && strncasecmp(c, "simple", 6) == 0)
		*hdr_out = AUTH_CANON_SIMPLE;
	else if ((size_t)(slash - c) == 7 && strncasecmp(c, "relaxed", 7) == 0)
		*hdr_out = AUTH_CANON_RELAXED;
	else
		return -1;

	if (strcasecmp(slash + 1, "simple") == 0)
		*body_out = AUTH_CANON_SIMPLE;
	else if (strcasecmp(slash + 1, "relaxed") == 0)
		*body_out = AUTH_CANON_RELAXED;
	else
		return -1;

	return 0;
}

/* =========================================================================
 * Strict Base64 Encode/Decode (with FWS stripping on decode)
 * ========================================================================= */

static const char b64_enc_tbl[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int
auth_b64_encode_str(const unsigned char *src, size_t slen, char **out)
{
	size_t olen = 4 * ((slen + 2) / 3);
	char *buf = (char *)malloc(olen + 1);
	size_t i = 0, j = 0;

	if (buf == NULL)
		return -1;

	while (i < slen) {
		uint32_t a = src[i++];
		uint32_t b = (i < slen) ? src[i++] : 0;
		uint32_t c = (i < slen) ? src[i++] : 0;
		uint32_t t = (a << 16) | (b << 8) | c;

		buf[j++] = b64_enc_tbl[(t >> 18) & 0x3f];
		buf[j++] = b64_enc_tbl[(t >> 12) & 0x3f];
		buf[j++] = b64_enc_tbl[(t >> 6) & 0x3f];
		buf[j++] = b64_enc_tbl[t & 0x3f];
	}

	if (slen % 3 == 1) {
		buf[j - 2] = '=';
		buf[j - 1] = '=';
	} else if (slen % 3 == 2) {
		buf[j - 1] = '=';
	}
	buf[j] = '\0';
	*out = buf;
	return 0;
}

static int
b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

int
auth_b64_decode_buf(const char *b64, unsigned char **out, size_t *out_len)
{
	size_t in_len, clean_len = 0, i, j = 0, pad = 0;
	char *clean;
	unsigned char *buf;

	*out = NULL;
	*out_len = 0;
	if (b64 == NULL)
		return -1;

	in_len = strlen(b64);
	clean = (char *)malloc(in_len + 1);
	if (clean == NULL)
		return -1;

	for (i = 0; i < in_len; i++) {
		char c = b64[i];
		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;
		clean[clean_len++] = c;
	}
	clean[clean_len] = '\0';

	if (clean_len == 0) {
		free(clean);
		buf = (unsigned char *)malloc(1);
		if (buf == NULL)
			return -1;
		buf[0] = 0;
		*out = buf;
		*out_len = 0;
		return 0;
	}

	if (clean_len % 4 != 0) {
		free(clean);
		return -1;
	}

	if (clean[clean_len - 1] == '=') pad++;
	if (clean[clean_len - 2] == '=') pad++;

	buf = (unsigned char *)malloc((clean_len / 4) * 3 + 1);
	if (buf == NULL) {
		free(clean);
		return -1;
	}

	for (i = 0; i < clean_len; i += 4) {
		int a = b64_val((unsigned char)clean[i]);
		int b = b64_val((unsigned char)clean[i + 1]);
		int c = (i + 2 == clean_len - 2 && clean[i + 2] == '=') ? 0 :
		    b64_val((unsigned char)clean[i + 2]);
		int d = (i + 3 == clean_len - 1 && clean[i + 3] == '=') ? 0 :
		    b64_val((unsigned char)clean[i + 3]);

		if (a < 0 || b < 0 || c < 0 || d < 0) {
			free(clean);
			free(buf);
			return -1;
		}
		if (clean[i + 2] == '=' && clean[i + 3] != '=') {
			free(clean);
			free(buf);
			return -1;
		}

		uint32_t t = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
		    ((uint32_t)c << 6) | (uint32_t)d;
		buf[j++] = (unsigned char)((t >> 16) & 0xff);
		buf[j++] = (unsigned char)((t >> 8) & 0xff);
		buf[j++] = (unsigned char)(t & 0xff);
	}

	free(clean);
	*out = buf;
	*out_len = j - pad;
	return 0;
}

/* =========================================================================
 * Header Canonicalization & b= Stripping (RFC 6376 §3.4 / §3.7)
 * ========================================================================= */

int
auth_canon_header_line(const char *raw_line, auth_canon_mode_t mode,
    int strip_trailing_crlf, char **out, size_t *out_len)
{
	size_t rlen;

	if (raw_line == NULL)
		return -1;

	rlen = strlen(raw_line);
	if (mode == AUTH_CANON_SIMPLE) {
		size_t len = rlen;
		char *buf;
		if (strip_trailing_crlf && len >= 2 &&
		    raw_line[len - 2] == '\r' && raw_line[len - 1] == '\n')
			len -= 2;
		buf = (char *)malloc(len + 1);
		if (buf == NULL)
			return -1;
		memcpy(buf, raw_line, len);
		buf[len] = '\0';
		*out = buf;
		if (out_len)
			*out_len = len;
		return 0;
	}

	/* Relaxed header canonicalization (RFC 6376 §3.4.2) */
	const char *colon = strchr(raw_line, ':');
	if (colon == NULL)
		return -1;

	char *buf = (char *)malloc(rlen + 4);
	if (buf == NULL)
		return -1;

	size_t j = 0;
	const char *p = raw_line;
	const char *name_end = colon;

	/* Lowercase name, delete trailing WSP before ':' */
	while (name_end > raw_line &&
	    (name_end[-1] == ' ' || name_end[-1] == '\t'))
		name_end--;
	while (p < name_end)
		buf[j++] = (char)tolower((unsigned char)*p++);
	buf[j++] = ':';

	/* Skip leading WSP/CRLF after ':' */
	p = colon + 1;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;

	/* Unfold and collapse WSP sequences to single SP */
	int in_wsp = 0;
	while (*p) {
		if (*p == '\r' || *p == '\n') {
			/* Look ahead: CRLF followed by WSP is folding */
			p++;
			continue;
		}
		if (*p == ' ' || *p == '\t') {
			in_wsp = 1;
			p++;
			continue;
		}
		if (in_wsp) {
			buf[j++] = ' ';
			in_wsp = 0;
		}
		buf[j++] = *p++;
	}

	/* Trim any trailing space */
	while (j > 0 && buf[j - 1] == ' ' && buf[j - 1] != ':') {
		/* Stop before ':' */
		if (j - 1 == (size_t)(name_end - raw_line))
			break;
		j--;
	}

	if (!strip_trailing_crlf) {
		buf[j++] = '\r';
		buf[j++] = '\n';
	}
	buf[j] = '\0';

	*out = buf;
	if (out_len)
		*out_len = j;
	return 0;
}

int
auth_strip_b_tag(const char *raw_line, char **out)
{
	const char *colon = strchr(raw_line, ':');
	const char *p, *val_start = NULL, *val_end = NULL;
	size_t len;
	char *buf;

	if (colon == NULL)
		return -1;

	/* Scan tag boundaries after ':' or ';' */
	p = colon + 1;
	while (*p) {
		while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
			p++;
		if (*p == '\0')
			break;

		if (*p == 'b' || *p == 'B') {
			const char *q = p + 1;
			while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')
				q++;
			if (*q == '=') {
				val_start = q + 1;
				val_end = strchr(val_start, ';');
				if (val_end == NULL) {
					val_end = val_start + strlen(val_start);
					while (val_end > val_start &&
					    (val_end[-1] == '\r' ||
					    val_end[-1] == '\n'))
						val_end--;
				}
				break;
			}
		}

		/* Advance to next ';' */
		p = strchr(p, ';');
		if (p == NULL)
			break;
		p++;
	}

	if (val_start == NULL)
		return -1;

	len = (size_t)(val_start - raw_line) + strlen(val_end);
	buf = (char *)malloc(len + 1);
	if (buf == NULL)
		return -1;

	memcpy(buf, raw_line, (size_t)(val_start - raw_line));
	strcpy(buf + (val_start - raw_line), val_end);
	*out = buf;
	return 0;
}

/* =========================================================================
 * Signed Header Assembly (RFC 6376 §5.4.2 bottom-up selection)
 * ========================================================================= */

static int
buf_append(char **buf, size_t *len, size_t *cap, const char *data, size_t dlen)
{
	if (*len + dlen + 1 > *cap) {
		size_t ncap = (*cap == 0) ? 1024 : *cap * 2;
		while (ncap < *len + dlen + 1)
			ncap *= 2;
		char *tmp = (char *)realloc(*buf, ncap);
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

int
auth_build_signed_headers(const auth_headers_t *hdrs, const char *h_tag,
    auth_canon_mode_t mode, const char *sig_raw_line, char **out,
    size_t *out_len)
{
	unsigned char *used = NULL;
	char *h_copy = NULL;
	char *tok, *saveptr = NULL;
	char *res = NULL;
	size_t rlen = 0, rcap = 0;
	char *stripped_sig = NULL;
	char *canon_sig = NULL;
	size_t canon_sig_len = 0;

	if (hdrs == NULL || h_tag == NULL || sig_raw_line == NULL)
		return -1;

	if (hdrs->count > 0) {
		used = (unsigned char *)calloc((size_t)hdrs->count, 1);
		if (used == NULL)
			return -1;
	}

	h_copy = strdup(h_tag);
	if (h_copy == NULL) {
		free(used);
		return -1;
	}

	tok = strtok_r(h_copy, ":", &saveptr);
	while (tok != NULL) {
		char *name = tok;
		char *end;
		int idx;

		while (*name == ' ' || *name == '\t' || *name == '\r' ||
		    *name == '\n')
			name++;
		end = name + strlen(name);
		while (end > name && (end[-1] == ' ' || end[-1] == '\t' ||
		    end[-1] == '\r' || end[-1] == '\n'))
			*--end = '\0';

		if (*name != '\0') {
			for (idx = hdrs->count - 1; idx >= 0; idx--) {
				if (used[idx])
					continue;
				if (strcasecmp(hdrs->items[idx].name, name) == 0) {
					char *cline = NULL;
					size_t clen = 0;
					used[idx] = 1;
					if (auth_canon_header_line(
					    hdrs->items[idx].raw_line, mode, 0,
					    &cline, &clen) != 0)
						goto error;
					if (buf_append(&res, &rlen, &rcap,
					    cline, clen) != 0) {
						free(cline);
						goto error;
					}
					free(cline);
					break;
				}
			}
		}

		tok = strtok_r(NULL, ":", &saveptr);
	}

	/* Append canonicalized signature header with empty b= and no trailing CRLF */
	if (auth_strip_b_tag(sig_raw_line, &stripped_sig) != 0)
		goto error;
	if (auth_canon_header_line(stripped_sig, mode, 1, &canon_sig,
	    &canon_sig_len) != 0)
		goto error;
	if (buf_append(&res, &rlen, &rcap, canon_sig, canon_sig_len) != 0)
		goto error;

	free(used);
	free(h_copy);
	free(stripped_sig);
	free(canon_sig);

	*out = res;
	if (out_len)
		*out_len = rlen;
	return 0;

error:
	free(used);
	free(h_copy);
	free(stripped_sig);
	free(canon_sig);
	free(res);
	return -1;
}

/* =========================================================================
 * OpenSSL-Backed Body Hashing, Verification, and Signing
 * ========================================================================= */

#ifdef WITH_OPENSSL

static const EVP_MD *
alg_to_evp_md(auth_sig_alg_t alg)
{
	switch (alg) {
	case AUTH_ALG_RSA_SHA256:
	case AUTH_ALG_ED25519_SHA256:
		return EVP_sha256();
	case AUTH_ALG_RSA_SHA1:
		return EVP_sha1();
	default:
		return NULL;
	}
}

int
auth_hash_body(const char *body, size_t body_len, auth_canon_mode_t mode,
    auth_sig_alg_t alg, int64_t body_limit, unsigned char *digest,
    unsigned int *digest_len)
{
	const EVP_MD *md = alg_to_evp_md(alg);
	EVP_MD_CTX *ctx = NULL;
	size_t pos = 0;
	size_t empty_lines = 0;
	size_t hashed_bytes = 0;
	int seen_nonempty = 0;
	char *line_buf = NULL;
	size_t line_cap = 0;

	if (md == NULL || digest == NULL || digest_len == NULL)
		return -1;

	ctx = EVP_MD_CTX_new();
	if (ctx == NULL)
		return -1;
	if (EVP_DigestInit_ex(ctx, md, NULL) != 1) {
		EVP_MD_CTX_free(ctx);
		return -1;
	}

	/* Helper macro to feed bytes respecting optional l= body_limit */
#define FEED_BYTES(ptr, nbytes) do { \
	size_t _n = (nbytes); \
	if (body_limit >= 0) { \
		if (hashed_bytes >= (size_t)body_limit) { \
			_n = 0; \
		} else if (hashed_bytes + _n > (size_t)body_limit) { \
			_n = (size_t)body_limit - hashed_bytes; \
		} \
	} \
	if (_n > 0) { \
		if (EVP_DigestUpdate(ctx, (ptr), _n) != 1) goto error; \
		hashed_bytes += _n; \
	} \
} while (0)

	if (body == NULL)
		body_len = 0;

	while (pos < body_len) {
		size_t start = pos;
		size_t end;

		while (pos < body_len && body[pos] != '\n')
			pos++;
		end = pos;
		if (pos < body_len && body[pos] == '\n')
			pos++;

		if (end > start && body[end - 1] == '\r')
			end--;

		size_t raw_len = end - start;
		if (raw_len + 4 > line_cap) {
			size_t ncap = raw_len + 256;
			char *tmp = (char *)realloc(line_buf, ncap);
			if (tmp == NULL)
				goto error;
			line_buf = tmp;
			line_cap = ncap;
		}

		size_t clen = 0;
		if (mode == AUTH_CANON_SIMPLE) {
			memcpy(line_buf, body + start, raw_len);
			clen = raw_len;
		} else {
			/* Relaxed: strip trailing WSP, collapse WSP runs to SP */
			size_t i = 0;
			int in_wsp = 0;
			size_t r = raw_len;
			while (r > 0 && (body[start + r - 1] == ' ' ||
			    body[start + r - 1] == '\t'))
				r--;
			for (i = 0; i < r; i++) {
				char c = body[start + i];
				if (c == ' ' || c == '\t') {
					in_wsp = 1;
				} else {
					if (in_wsp) {
						line_buf[clen++] = ' ';
						in_wsp = 0;
					}
					line_buf[clen++] = c;
				}
			}
		}

		if (clen == 0) {
			empty_lines++;
		} else {
			/* Flush deferred empty lines before this non-empty line */
			while (empty_lines > 0) {
				FEED_BYTES("\r\n", 2);
				empty_lines--;
			}
			seen_nonempty = 1;
			line_buf[clen++] = '\r';
			line_buf[clen++] = '\n';
			FEED_BYTES(line_buf, clen);
		}
	}

	/*
	 * RFC 6376 §3.4.3 vs §3.4.4:
	 * simple: empty body (or only empty lines) canonicalizes to "\r\n"
	 * relaxed: empty body (or only empty lines) canonicalizes to ""
	 */
	if (!seen_nonempty && mode == AUTH_CANON_SIMPLE) {
		FEED_BYTES("\r\n", 2);
	}

#undef FEED_BYTES

	free(line_buf);
	line_buf = NULL;

	/* RFC 6376 §3.5: l= exceeds actual canonicalized body length */
	if (body_limit >= 0 && hashed_bytes < (size_t)body_limit) {
		EVP_MD_CTX_free(ctx);
		return -2;
	}

	if (EVP_DigestFinal_ex(ctx, digest, digest_len) != 1) {
		EVP_MD_CTX_free(ctx);
		return -1;
	}
	EVP_MD_CTX_free(ctx);
	return 0;

error:
	free(line_buf);
	EVP_MD_CTX_free(ctx);
	return -1;
}

static int
colon_list_contains(const char *list, const char *needle)
{
	char *copy, *tok, *sp = NULL;
	int found = 0;

	if (list == NULL || *list == '\0')
		return 0;
	copy = strdup(list);
	if (copy == NULL)
		return 0;
	tok = strtok_r(copy, ":", &sp);
	while (tok != NULL) {
		char *t = tok;
		char *e;
		while (*t == ' ' || *t == '\t') t++;
		e = t + strlen(t);
		while (e > t && (e[-1] == ' ' || e[-1] == '\t')) *--e = '\0';
		if (strcasecmp(t, needle) == 0) {
			found = 1;
			break;
		}
		tok = strtok_r(NULL, ":", &sp);
	}
	free(copy);
	return found;
}

auth_dkim_result_t
auth_verify_dns_signature(const auth_dns_t *dns, const char *selector,
    const char *domain, auth_sig_alg_t alg, const unsigned char *data,
    size_t data_len, const char *b_tag_b64, const auth_dkim_opts_t *opts,
    char *reason, size_t reason_size)
{
	char qname[512];
	auth_dns_result_t dres;
	auth_taglist_t ktags;
	const char *v_tag, *k_tag, *p_tag, *h_tag, *s_tag;
	unsigned char *pub_bytes = NULL, *sig_bytes = NULL;
	size_t pub_len = 0, sig_len = 0;
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *mctx = NULL;
	auth_dkim_result_t res = AUTH_DKIM_FAIL;
	int min_bits = (opts && opts->min_rsa_bits > 0) ?
	    opts->min_rsa_bits : DKIM_DEFAULT_MIN_RSA_BITS;

	if (snprintf(qname, sizeof(qname), "%s._domainkey.%s",
	    selector, domain) >= (int)sizeof(qname)) {
		snprintf(reason, reason_size, "DNS query name too long");
		return AUTH_DKIM_PERMERROR;
	}

	auth_dns_query(dns, qname, AUTH_DNS_TXT, &dres);
	if (dres.status == AUTH_DNS_TEMPFAIL) {
		snprintf(reason, reason_size,
		    "DNS temporary failure for %s", qname);
		auth_dns_result_free(&dres);
		return AUTH_DKIM_TEMPERROR;
	}
	if (dres.status != AUTH_DNS_OK || dres.count == 0) {
		snprintf(reason, reason_size, "no public key at %s", qname);
		auth_dns_result_free(&dres);
		return AUTH_DKIM_PERMERROR;
	}

	if (auth_taglist_parse(dres.records[0], &ktags, 1) != 0) {
		snprintf(reason, reason_size, "malformed public key record");
		auth_dns_result_free(&dres);
		return AUTH_DKIM_PERMERROR;
	}
	auth_dns_result_free(&dres);

	v_tag = auth_taglist_get(&ktags, "v");
	if (v_tag != NULL && strcmp(v_tag, "DKIM1") != 0) {
		snprintf(reason, reason_size, "unsupported key version v=%s",
		    v_tag);
		res = AUTH_DKIM_PERMERROR;
		goto done;
	}

	s_tag = auth_taglist_get(&ktags, "s");
	if (s_tag != NULL && !colon_list_contains(s_tag, "*") &&
	    !colon_list_contains(s_tag, "email")) {
		snprintf(reason, reason_size, "key service type mismatch");
		res = AUTH_DKIM_POLICY;
		goto done;
	}

	h_tag = auth_taglist_get(&ktags, "h");
	if (h_tag != NULL) {
		const char *want_h = (alg == AUTH_ALG_RSA_SHA1) ?
		    "sha1" : "sha256";
		if (!colon_list_contains(h_tag, want_h)) {
			snprintf(reason, reason_size,
			    "key hash restriction excludes %s", want_h);
			res = AUTH_DKIM_FAIL;
			goto done;
		}
	}

	k_tag = auth_taglist_get(&ktags, "k");
	if (k_tag == NULL || *k_tag == '\0')
		k_tag = "rsa";

	if (alg == AUTH_ALG_ED25519_SHA256) {
		if (strcasecmp(k_tag, "ed25519") != 0) {
			snprintf(reason, reason_size,
			    "key type %s does not match ed25519", k_tag);
			res = AUTH_DKIM_FAIL;
			goto done;
		}
	} else {
		if (strcasecmp(k_tag, "rsa") != 0) {
			snprintf(reason, reason_size,
			    "key type %s does not match rsa", k_tag);
			res = AUTH_DKIM_FAIL;
			goto done;
		}
	}

	p_tag = auth_taglist_get(&ktags, "p");
	if (p_tag == NULL) {
		snprintf(reason, reason_size, "missing p= in key record");
		res = AUTH_DKIM_PERMERROR;
		goto done;
	}
	if (*p_tag == '\0') {
		snprintf(reason, reason_size, "public key revoked (empty p=)");
		res = AUTH_DKIM_FAIL;
		goto done;
	}

	if (auth_b64_decode_buf(p_tag, &pub_bytes, &pub_len) != 0 ||
	    pub_len == 0) {
		snprintf(reason, reason_size, "invalid base64 in public key");
		res = AUTH_DKIM_PERMERROR;
		goto done;
	}

	if (auth_b64_decode_buf(b_tag_b64, &sig_bytes, &sig_len) != 0 ||
	    sig_len == 0) {
		snprintf(reason, reason_size, "invalid base64 in signature");
		res = AUTH_DKIM_PERMERROR;
		goto done;
	}

	if (alg == AUTH_ALG_ED25519_SHA256) {
		/* RFC 8463: p= is raw 32-byte public key (also accept SPKI) */
		if (pub_len == 32) {
			pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,
			    NULL, pub_bytes, pub_len);
		} else {
			const unsigned char *pp = pub_bytes;
			pkey = d2i_PUBKEY(NULL, &pp, (long)pub_len);
		}
		if (pkey == NULL ||
		    EVP_PKEY_base_id(pkey) != EVP_PKEY_ED25519) {
			snprintf(reason, reason_size,
			    "invalid Ed25519 public key");
			res = AUTH_DKIM_PERMERROR;
			goto done;
		}

		/* RFC 8463 §3.3: Ed25519 signs the SHA-256 hash of headers */
		unsigned char hdr_hash[EVP_MAX_MD_SIZE];
		unsigned int hdr_hash_len = 0;
		if (EVP_Digest(data, data_len, hdr_hash, &hdr_hash_len,
		    EVP_sha256(), NULL) != 1) {
			snprintf(reason, reason_size, "SHA-256 digest failed");
			res = AUTH_DKIM_TEMPERROR;
			goto done;
		}

		mctx = EVP_MD_CTX_new();
		if (mctx == NULL) {
			res = AUTH_DKIM_TEMPERROR;
			goto done;
		}
		if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
		    EVP_DigestVerify(mctx, sig_bytes, sig_len, hdr_hash,
		    hdr_hash_len) == 1) {
			snprintf(reason, reason_size, "signature verified");
			res = AUTH_DKIM_PASS;
		} else {
			snprintf(reason, reason_size,
			    "Ed25519 signature verification failed");
			res = AUTH_DKIM_FAIL;
		}
	} else {
		const unsigned char *pp = pub_bytes;
		const EVP_MD *md = alg_to_evp_md(alg);

		pkey = d2i_PUBKEY(NULL, &pp, (long)pub_len);
		if (pkey == NULL || EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
			snprintf(reason, reason_size, "invalid RSA public key");
			res = AUTH_DKIM_PERMERROR;
			goto done;
		}

		if (EVP_PKEY_bits(pkey) < min_bits) {
			snprintf(reason, reason_size,
			    "RSA key too short (%d < %d bits)",
			    EVP_PKEY_bits(pkey), min_bits);
			res = AUTH_DKIM_POLICY;
			goto done;
		}

		mctx = EVP_MD_CTX_new();
		if (mctx == NULL) {
			res = AUTH_DKIM_TEMPERROR;
			goto done;
		}
		if (EVP_DigestVerifyInit(mctx, NULL, md, NULL, pkey) == 1 &&
		    EVP_DigestVerifyUpdate(mctx, data, data_len) == 1 &&
		    EVP_DigestVerifyFinal(mctx, sig_bytes, sig_len) == 1) {
			snprintf(reason, reason_size, "signature verified");
			res = AUTH_DKIM_PASS;
		} else {
			snprintf(reason, reason_size,
			    "RSA signature verification failed");
			res = AUTH_DKIM_FAIL;
		}
	}

done:
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_free(pkey);
	free(pub_bytes);
	free(sig_bytes);
	auth_taglist_free(&ktags);
	return res;
}

int
auth_sign_pem_bytes(const char *private_key_pem, auth_sig_alg_t alg,
    const unsigned char *data, size_t data_len, char **b64_sig_out)
{
	BIO *bio = NULL;
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *mctx = NULL;
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	int rc = -1;

	*b64_sig_out = NULL;
	if (private_key_pem == NULL || data == NULL)
		return -1;

	bio = BIO_new_mem_buf(private_key_pem, -1);
	if (bio == NULL)
		return -1;
	pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
	BIO_free(bio);
	if (pkey == NULL)
		return -1;

	mctx = EVP_MD_CTX_new();
	if (mctx == NULL)
		goto done;

	if (alg == AUTH_ALG_ED25519_SHA256) {
		unsigned char hdr_hash[EVP_MAX_MD_SIZE];
		unsigned int hdr_hash_len = 0;

		if (EVP_PKEY_base_id(pkey) != EVP_PKEY_ED25519)
			goto done;
		if (EVP_Digest(data, data_len, hdr_hash, &hdr_hash_len,
		    EVP_sha256(), NULL) != 1)
			goto done;
		if (EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) != 1)
			goto done;
		if (EVP_DigestSign(mctx, NULL, &sig_len, hdr_hash,
		    hdr_hash_len) != 1)
			goto done;
		sig = (unsigned char *)malloc(sig_len);
		if (sig == NULL)
			goto done;
		if (EVP_DigestSign(mctx, sig, &sig_len, hdr_hash,
		    hdr_hash_len) != 1)
			goto done;
	} else {
		const EVP_MD *md = alg_to_evp_md(alg);
		if (md == NULL || EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA)
			goto done;
		if (EVP_DigestSignInit(mctx, NULL, md, NULL, pkey) != 1)
			goto done;
		if (EVP_DigestSignUpdate(mctx, data, data_len) != 1)
			goto done;
		if (EVP_DigestSignFinal(mctx, NULL, &sig_len) != 1)
			goto done;
		sig = (unsigned char *)malloc(sig_len);
		if (sig == NULL)
			goto done;
		if (EVP_DigestSignFinal(mctx, sig, &sig_len) != 1)
			goto done;
	}

	rc = auth_b64_encode_str(sig, sig_len, b64_sig_out);

done:
	free(sig);
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_free(pkey);
	return rc;
}

int
auth_dkim_validate_key(const char *private_key_pem, const char *algorithm)
{
	BIO *bio;
	EVP_PKEY *pkey;
	auth_sig_alg_t alg;
	int ok = 0;

	if (private_key_pem == NULL || *private_key_pem == '\0')
		return -1;

	alg = auth_alg_parse(algorithm ? algorithm : "rsa-sha256");
	if (alg == AUTH_ALG_UNKNOWN)
		return -1;

	bio = BIO_new_mem_buf(private_key_pem, -1);
	if (bio == NULL)
		return -1;
	pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
	BIO_free(bio);
	if (pkey == NULL)
		return -1;

	if (alg == AUTH_ALG_ED25519_SHA256)
		ok = (EVP_PKEY_base_id(pkey) == EVP_PKEY_ED25519);
	else
		ok = (EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA);

	EVP_PKEY_free(pkey);
	return ok ? 0 : -1;
}

#else /* !WITH_OPENSSL */

int
auth_hash_body(const char *body, size_t body_len, auth_canon_mode_t mode,
    auth_sig_alg_t alg, int64_t body_limit, unsigned char *digest,
    unsigned int *digest_len)
{
	(void)body; (void)body_len; (void)mode; (void)alg; (void)body_limit;
	(void)digest; (void)digest_len;
	return -1;
}

auth_dkim_result_t
auth_verify_dns_signature(const auth_dns_t *dns, const char *selector,
    const char *domain, auth_sig_alg_t alg, const unsigned char *data,
    size_t data_len, const char *b_tag_b64, const auth_dkim_opts_t *opts,
    char *reason, size_t reason_size)
{
	(void)dns; (void)selector; (void)domain; (void)alg; (void)data;
	(void)data_len; (void)b_tag_b64; (void)opts;
	snprintf(reason, reason_size, "OpenSSL support not compiled in");
	return AUTH_DKIM_PERMERROR;
}

int
auth_sign_pem_bytes(const char *private_key_pem, auth_sig_alg_t alg,
    const unsigned char *data, size_t data_len, char **b64_sig_out)
{
	(void)private_key_pem; (void)alg; (void)data; (void)data_len;
	*b64_sig_out = NULL;
	return -1;
}

int
auth_dkim_validate_key(const char *private_key_pem, const char *algorithm)
{
	(void)private_key_pem; (void)algorithm;
	return -1;
}

#endif /* WITH_OPENSSL */

/* =========================================================================
 * DKIM Verification (RFC 6376)
 * ========================================================================= */

static int
h_tag_contains_from(const char *h_tag)
{
	return colon_list_contains(h_tag, "from");
}

static int
parse_uint64_strict(const char *s, uint64_t *out)
{
	uint64_t val = 0;

	if (s == NULL || *s == '\0')
		return -1;
	while (*s) {
		if (!isdigit((unsigned char)*s))
			return -1;
		if (val > (UINT64_MAX - 9) / 10)
			return -1;
		val = val * 10 + (uint64_t)(*s - '0');
		s++;
	}
	*out = val;
	return 0;
}

static int
auid_matches_sdid(const char *auid, const char *sdid)
{
	const char *at = strrchr(auid, '@');
	char idom[256];
	size_t ilen, slen;

	if (at == NULL || at[1] == '\0')
		return 0;
	if (auth_domain_normalize(at + 1, idom, sizeof(idom)) != 0)
		return 0;
	ilen = strlen(idom);
	slen = strlen(sdid);
	if (ilen == slen)
		return strcmp(idom, sdid) == 0;
	if (ilen > slen && idom[ilen - slen - 1] == '.')
		return strcmp(idom + (ilen - slen), sdid) == 0;
	return 0;
}

static void
verify_single_dkim(const auth_dns_t *dns, const auth_headers_t *hdrs,
    const auth_header_t *sig_hdr, const char *body, size_t body_len,
    const auth_dkim_opts_t *opts, auth_dkim_sig_result_t *sr)
{
	auth_taglist_t tags;
	const char *v, *a, *b, *bh, *c, *d, *h, *s, *i_tag, *l_tag, *t_tag, *x_tag;
	auth_sig_alg_t alg;
	auth_canon_mode_t hcanon, bcanon;
	int64_t body_limit = -1;
	time_t now = (opts && opts->now > 0) ? opts->now : time(NULL);
	unsigned char calc_bh[64];
	unsigned int calc_bh_len = 0;
	unsigned char *exp_bh = NULL;
	size_t exp_bh_len = 0;
	char *signed_data = NULL;
	size_t signed_len = 0;
	int hrc;

	memset(sr, 0, sizeof(*sr));
	sr->result = AUTH_DKIM_PERMERROR;

	if (auth_taglist_parse(sig_hdr->raw_value, &tags, 1) != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "malformed DKIM-Signature tag list");
		return;
	}

	v = auth_taglist_get(&tags, "v");
	a = auth_taglist_get(&tags, "a");
	b = auth_taglist_get(&tags, "b");
	bh = auth_taglist_get(&tags, "bh");
	c = auth_taglist_get(&tags, "c");
	d = auth_taglist_get(&tags, "d");
	h = auth_taglist_get(&tags, "h");
	s = auth_taglist_get(&tags, "s");
	i_tag = auth_taglist_get(&tags, "i");
	l_tag = auth_taglist_get(&tags, "l");
	t_tag = auth_taglist_get(&tags, "t");
	x_tag = auth_taglist_get(&tags, "x");

	if (d != NULL)
		auth_domain_normalize(d, sr->domain, sizeof(sr->domain));
	if (s != NULL)
		snprintf(sr->selector, sizeof(sr->selector), "%s", s);
	if (a != NULL)
		snprintf(sr->algorithm, sizeof(sr->algorithm), "%s", a);
	if (i_tag != NULL)
		snprintf(sr->identity, sizeof(sr->identity), "%s", i_tag);
	else if (sr->domain[0] != '\0')
		snprintf(sr->identity, sizeof(sr->identity), "@%s", sr->domain);

	if (v == NULL || strcmp(v, "1") != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "invalid or missing v=1 tag");
		goto done;
	}
	if (a == NULL || b == NULL || *b == '\0' || bh == NULL || *bh == '\0' ||
	    d == NULL || sr->domain[0] == '\0' || h == NULL || *h == '\0' ||
	    s == NULL || *s == '\0') {
		snprintf(sr->reason, sizeof(sr->reason),
		    "missing required DKIM-Signature tag");
		goto done;
	}

	if (!h_tag_contains_from(h)) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "From header not included in h=");
		goto done;
	}

	if (i_tag != NULL && !auid_matches_sdid(i_tag, sr->domain)) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "i= domain does not match d= domain");
		goto done;
	}

	alg = auth_alg_parse(a);
	if (alg == AUTH_ALG_UNKNOWN) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "unsupported algorithm a=%s", a);
		goto done;
	}
	if (alg == AUTH_ALG_RSA_SHA1 && opts && !opts->allow_sha1) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "rsa-sha1 disallowed by policy");
		sr->result = AUTH_DKIM_POLICY;
		goto done;
	}

	if (auth_canon_parse(c, &hcanon, &bcanon) != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "unsupported canonicalization c=%s", c ? c : "");
		goto done;
	}

	if (l_tag != NULL) {
		uint64_t lv = 0;
		if (parse_uint64_strict(l_tag, &lv) != 0 || lv > INT64_MAX) {
			snprintf(sr->reason, sizeof(sr->reason),
			    "invalid l= tag");
			goto done;
		}
		body_limit = (int64_t)lv;
	}

	if (x_tag != NULL) {
		uint64_t xv = 0, tv = 0;
		if (parse_uint64_strict(x_tag, &xv) != 0) {
			snprintf(sr->reason, sizeof(sr->reason),
			    "invalid x= tag");
			goto done;
		}
		if (t_tag != NULL && parse_uint64_strict(t_tag, &tv) == 0 &&
		    xv <= tv) {
			snprintf(sr->reason, sizeof(sr->reason),
			    "x= expiration is not after t=");
			goto done;
		}
		if ((time_t)xv < now) {
			snprintf(sr->reason, sizeof(sr->reason),
			    "signature expired");
			sr->result = AUTH_DKIM_FAIL;
			goto done;
		}
	}

	/* Verify body hash first */
	if (auth_b64_decode_buf(bh, &exp_bh, &exp_bh_len) != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "invalid base64 in bh=");
		goto done;
	}

	hrc = auth_hash_body(body, body_len, bcanon, alg, body_limit,
	    calc_bh, &calc_bh_len);
	if (hrc == -2) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "l= exceeds canonicalized body length");
		sr->result = AUTH_DKIM_FAIL;
		goto done;
	}
	if (hrc != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "body hash computation failed");
		sr->result = AUTH_DKIM_TEMPERROR;
		goto done;
	}

	if (exp_bh_len != (size_t)calc_bh_len ||
	    memcmp(exp_bh, calc_bh, exp_bh_len) != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "body hash did not verify");
		sr->result = AUTH_DKIM_FAIL;
		goto done;
	}

	/* Build canonicalized signed header data */
	if (auth_build_signed_headers(hdrs, h, hcanon, sig_hdr->raw_line,
	    &signed_data, &signed_len) != 0) {
		snprintf(sr->reason, sizeof(sr->reason),
		    "failed to canonicalize signed headers");
		sr->result = AUTH_DKIM_PERMERROR;
		goto done;
	}

	sr->result = auth_verify_dns_signature(dns, sr->selector, sr->domain,
	    alg, (const unsigned char *)signed_data, signed_len, b, opts,
	    sr->reason, sizeof(sr->reason));

done:
	free(exp_bh);
	free(signed_data);
	auth_taglist_free(&tags);
}

int
auth_dkim_verify(const auth_dns_t *dns, const char *headers,
    size_t headers_len, const char *body, size_t body_len,
    const auth_dkim_opts_t *opts, auth_dkim_out_t *out)
{
	auth_headers_t hdrs;
	auth_dkim_opts_t def_opts;
	int i, max_sigs;

	memset(out, 0, sizeof(*out));
	out->result = AUTH_DKIM_NONE;
	out->best_idx = -1;

	if (opts == NULL) {
		auth_dkim_opts_default(&def_opts);
		opts = &def_opts;
	}
	max_sigs = (opts->max_signatures > 0) ?
	    opts->max_signatures : DKIM_DEFAULT_MAX_SIGS;

	if (auth_headers_parse(headers, headers_len, &hdrs) != 0)
		return -1;

	/* Count DKIM-Signature headers */
	for (i = 0; i < hdrs.count; i++) {
		if (strcasecmp(hdrs.items[i].name, "DKIM-Signature") == 0) {
			if (out->sig_count < max_sigs)
				out->sig_count++;
		}
	}

	if (out->sig_count == 0) {
		auth_headers_free(&hdrs);
		return 0;
	}

	out->sigs = (auth_dkim_sig_result_t *)calloc((size_t)out->sig_count,
	    sizeof(*out->sigs));
	if (out->sigs == NULL) {
		auth_headers_free(&hdrs);
		out->sig_count = 0;
		return -1;
	}

	int sidx = 0;
	for (i = 0; i < hdrs.count && sidx < out->sig_count; i++) {
		if (strcasecmp(hdrs.items[i].name, "DKIM-Signature") != 0)
			continue;
		verify_single_dkim(dns, &hdrs, &hdrs.items[i], body, body_len,
		    opts, &out->sigs[sidx]);
		if (out->sigs[sidx].result == AUTH_DKIM_PASS) {
			out->valid_count++;
			if (out->best_idx < 0)
				out->best_idx = sidx;
		}
		sidx++;
	}

	if (out->valid_count > 0) {
		out->result = AUTH_DKIM_PASS;
	} else {
		/* Choose primary non-pass result (prefer temperror over fail) */
		out->best_idx = 0;
		out->result = out->sigs[0].result;
		for (i = 0; i < out->sig_count; i++) {
			if (out->sigs[i].result == AUTH_DKIM_TEMPERROR) {
				out->best_idx = i;
				out->result = AUTH_DKIM_TEMPERROR;
				break;
			}
		}
	}

	auth_headers_free(&hdrs);
	return 0;
}

void
auth_dkim_out_free(auth_dkim_out_t *out)
{
	if (out == NULL)
		return;
	free(out->sigs);
	out->sigs = NULL;
	out->sig_count = 0;
	out->valid_count = 0;
	out->best_idx = -1;
}

/* =========================================================================
 * DKIM Signing (RFC 6376 / RFC 8463)
 * ========================================================================= */

static const char *default_sign_headers =
    "From:To:Cc:Subject:Date:Message-ID:Reply-To:MIME-Version:Content-Type";

int
auth_dkim_sign(const auth_dkim_sign_cfg_t *cfg, const char *headers,
    size_t headers_len, const char *body, size_t body_len,
    char **sig_value_out)
{
	auth_headers_t hdrs;
	auth_sig_alg_t alg;
	auth_canon_mode_t hcanon, bcanon;
	unsigned char bh_raw[64];
	unsigned int bh_len = 0;
	char *bh_b64 = NULL;
	char *b_b64 = NULL;
	char h_list[1024] = "";
	size_t h_pos = 0;
	char *sh_copy = NULL;
	char *tok, *sp = NULL;
	char sig_val_stub[2048];
	char sig_raw_line[2100];
	char *signed_data = NULL;
	size_t signed_len = 0;
	time_t ts;
	char *final_val = NULL;

	*sig_value_out = NULL;
	if (cfg == NULL || cfg->domain == NULL || cfg->selector == NULL ||
	    cfg->private_key_pem == NULL)
		return -1;

	alg = auth_alg_parse(cfg->algorithm ? cfg->algorithm : "rsa-sha256");
	if (alg == AUTH_ALG_UNKNOWN)
		return -1;

	if (auth_canon_parse(cfg->canon ? cfg->canon : "relaxed/relaxed",
	    &hcanon, &bcanon) != 0)
		return -1;

	if (auth_headers_parse(headers, headers_len, &hdrs) != 0)
		return -1;

	if (auth_hash_body(body, body_len, bcanon, alg, -1, bh_raw,
	    &bh_len) != 0) {
		auth_headers_free(&hdrs);
		return -1;
	}
	if (auth_b64_encode_str(bh_raw, bh_len, &bh_b64) != 0) {
		auth_headers_free(&hdrs);
		return -1;
	}

	/* Build h= list containing headers actually present (always include from) */
	sh_copy = strdup(cfg->sign_headers ? cfg->sign_headers :
	    default_sign_headers);
	if (sh_copy == NULL)
		goto error;

	tok = strtok_r(sh_copy, ":", &sp);
	while (tok != NULL) {
		int i;
		while (*tok == ' ' || *tok == '\t') tok++;
		for (i = 0; i < hdrs.count; i++) {
			if (strcasecmp(hdrs.items[i].name, tok) == 0) {
				int n = snprintf(h_list + h_pos,
				    sizeof(h_list) - h_pos, "%s%s",
				    h_pos > 0 ? ":" : "", tok);
				if (n > 0 && h_pos + (size_t)n < sizeof(h_list))
					h_pos += (size_t)n;
			}
		}
		tok = strtok_r(NULL, ":", &sp);
	}
	free(sh_copy);
	sh_copy = NULL;

	if (h_pos == 0)
		snprintf(h_list, sizeof(h_list), "From");

	/* Lowercase h= names for neatness */
	{
		size_t k;
		for (k = 0; h_list[k]; k++)
			h_list[k] = (char)tolower((unsigned char)h_list[k]);
	}

	ts = (cfg->timestamp > 0) ? cfg->timestamp : time(NULL);

	if (cfg->expire > 0) {
		snprintf(sig_val_stub, sizeof(sig_val_stub),
		    "v=1; a=%s; c=%s/%s; d=%s; s=%s; t=%lld; x=%lld; "
		    "h=%s; bh=%s; b=",
		    auth_alg_name(alg),
		    hcanon == AUTH_CANON_RELAXED ? "relaxed" : "simple",
		    bcanon == AUTH_CANON_RELAXED ? "relaxed" : "simple",
		    cfg->domain, cfg->selector,
		    (long long)ts, (long long)cfg->expire,
		    h_list, bh_b64);
	} else {
		snprintf(sig_val_stub, sizeof(sig_val_stub),
		    "v=1; a=%s; c=%s/%s; d=%s; s=%s; t=%lld; "
		    "h=%s; bh=%s; b=",
		    auth_alg_name(alg),
		    hcanon == AUTH_CANON_RELAXED ? "relaxed" : "simple",
		    bcanon == AUTH_CANON_RELAXED ? "relaxed" : "simple",
		    cfg->domain, cfg->selector,
		    (long long)ts,
		    h_list, bh_b64);
	}

	snprintf(sig_raw_line, sizeof(sig_raw_line), "DKIM-Signature: %s\r\n",
	    sig_val_stub);

	if (auth_build_signed_headers(&hdrs, h_list, hcanon, sig_raw_line,
	    &signed_data, &signed_len) != 0)
		goto error;

	if (auth_sign_pem_bytes(cfg->private_key_pem, alg,
	    (const unsigned char *)signed_data, signed_len, &b_b64) != 0)
		goto error;

	final_val = (char *)malloc(strlen(sig_val_stub) + strlen(b_b64) + 1);
	if (final_val == NULL)
		goto error;
	strcpy(final_val, sig_val_stub);
	strcat(final_val, b_b64);

	*sig_value_out = final_val;
	free(bh_b64);
	free(b_b64);
	free(signed_data);
	auth_headers_free(&hdrs);
	return 0;

error:
	free(sh_copy);
	free(bh_b64);
	free(b_b64);
	free(signed_data);
	auth_headers_free(&hdrs);
	return -1;
}

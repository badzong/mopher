#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <auth.h>

const char *
auth_arc_result_str(auth_arc_result_t r)
{
	switch (r) {
	case AUTH_ARC_NONE: return "none";
	case AUTH_ARC_PASS: return "pass";
	case AUTH_ARC_FAIL: return "fail";
	default:            return "none";
	}
}

/* =========================================================================
 * ARC Header Set Extraction
 * ========================================================================= */

typedef struct arc_set {
	const auth_header_t *aar;
	const auth_header_t *ams;
	const auth_header_t *as;
} arc_set_t;

/*
 * Parse leading "i=<num>;" from ARC-Authentication-Results (or any ARC header).
 * Returns instance number 1..AUTH_ARC_MAX_CHAIN, or -1 on error.
 */
static int
parse_arc_instance_prefix(const char *raw_value)
{
	const char *p = raw_value;
	int val = 0;

	if (p == NULL)
		return -1;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != 'i')
		return -1;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '=')
		return -1;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (!isdigit((unsigned char)*p))
		return -1;
	while (isdigit((unsigned char)*p)) {
		val = val * 10 + (*p - '0');
		if (val > AUTH_ARC_MAX_CHAIN)
			return -1;
		p++;
	}
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != ';')
		return -1;
	if (val < 1 || val > AUTH_ARC_MAX_CHAIN)
		return -1;
	return val;
}

static int
parse_arc_instance_tag(const auth_taglist_t *tags)
{
	const char *ival = auth_taglist_get(tags, "i");
	int val = 0;

	if (ival == NULL || *ival == '\0')
		return -1;
	while (*ival) {
		if (!isdigit((unsigned char)*ival))
			return -1;
		val = val * 10 + (*ival - '0');
		if (val > AUTH_ARC_MAX_CHAIN)
			return -1;
		ival++;
	}
	if (val < 1 || val > AUTH_ARC_MAX_CHAIN)
		return -1;
	return val;
}

/*
 * Collect ARC sets 1..max_i from parsed headers.
 * Returns:
 *   0 = no ARC headers present (*max_i_out = 0)
 *   1 = ARC headers collected cleanly (*max_i_out = N)
 *  -1 = structural error (duplicate, out-of-range, gap, malformed)
 */
static int
collect_arc_sets(const auth_headers_t *hdrs, arc_set_t sets[AUTH_ARC_MAX_CHAIN],
    int *max_i_out, char *reason, size_t reason_size)
{
	int i, max_i = 0, any = 0;

	memset(sets, 0, sizeof(arc_set_t) * AUTH_ARC_MAX_CHAIN);
	*max_i_out = 0;

	for (i = 0; i < hdrs->count; i++) {
		const auth_header_t *h = &hdrs->items[i];

		if (strcasecmp(h->name, "ARC-Authentication-Results") == 0) {
			int inst = parse_arc_instance_prefix(h->raw_value);
			any = 1;
			if (inst < 1) {
				snprintf(reason, reason_size,
				    "invalid i= in ARC-Authentication-Results");
				return -1;
			}
			if (sets[inst - 1].aar != NULL) {
				snprintf(reason, reason_size,
				    "duplicate ARC-Authentication-Results i=%d",
				    inst);
				return -1;
			}
			sets[inst - 1].aar = h;
			if (inst > max_i) max_i = inst;
		} else if (strcasecmp(h->name, "ARC-Message-Signature") == 0) {
			auth_taglist_t tags;
			int inst;
			any = 1;
			if (auth_taglist_parse(h->raw_value, &tags, 1) != 0) {
				snprintf(reason, reason_size,
				    "malformed ARC-Message-Signature");
				return -1;
			}
			inst = parse_arc_instance_tag(&tags);
			auth_taglist_free(&tags);
			if (inst < 1) {
				snprintf(reason, reason_size,
				    "invalid i= in ARC-Message-Signature");
				return -1;
			}
			if (sets[inst - 1].ams != NULL) {
				snprintf(reason, reason_size,
				    "duplicate ARC-Message-Signature i=%d",
				    inst);
				return -1;
			}
			sets[inst - 1].ams = h;
			if (inst > max_i) max_i = inst;
		} else if (strcasecmp(h->name, "ARC-Seal") == 0) {
			auth_taglist_t tags;
			int inst;
			any = 1;
			if (auth_taglist_parse(h->raw_value, &tags, 1) != 0) {
				snprintf(reason, reason_size,
				    "malformed ARC-Seal");
				return -1;
			}
			inst = parse_arc_instance_tag(&tags);
			auth_taglist_free(&tags);
			if (inst < 1) {
				snprintf(reason, reason_size,
				    "invalid i= in ARC-Seal");
				return -1;
			}
			if (sets[inst - 1].as != NULL) {
				snprintf(reason, reason_size,
				    "duplicate ARC-Seal i=%d", inst);
				return -1;
			}
			sets[inst - 1].as = h;
			if (inst > max_i) max_i = inst;
		}
	}

	if (!any)
		return 0;

	/* Verify contiguous sets 1..max_i with no missing headers */
	for (i = 0; i < max_i; i++) {
		if (sets[i].aar == NULL || sets[i].ams == NULL ||
		    sets[i].as == NULL) {
			snprintf(reason, reason_size,
			    "incomplete ARC set at i=%d", i + 1);
			return -1;
		}
	}

	*max_i_out = max_i;
	return 1;
}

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

static int
h_list_contains(const char *h_tag, const char *needle)
{
	char *copy, *tok, *sp = NULL;
	int found = 0;

	if (h_tag == NULL)
		return 0;
	copy = strdup(h_tag);
	if (copy == NULL)
		return 0;
	tok = strtok_r(copy, ":", &sp);
	while (tok != NULL) {
		char *t = tok;
		char *e;
		while (*t == ' ' || *t == '\t' || *t == '\r' || *t == '\n') t++;
		e = t + strlen(t);
		while (e > t && (e[-1] == ' ' || e[-1] == '\t' ||
		    e[-1] == '\r' || e[-1] == '\n'))
			*--e = '\0';
		if (strcasecmp(t, needle) == 0) {
			found = 1;
			break;
		}
		tok = strtok_r(NULL, ":", &sp);
	}
	free(copy);
	return found;
}

/* =========================================================================
 * ARC Chain Verification (RFC 8617 §5.2)
 * ========================================================================= */

static int
verify_ams(const auth_dns_t *dns, const auth_headers_t *hdrs,
    const auth_header_t *ams_hdr, const char *body, size_t body_len,
    const auth_dkim_opts_t *opts, char *reason, size_t reason_size)
{
	auth_taglist_t tags;
	const char *a, *b, *bh, *c, *d, *h, *s, *l_tag;
	char dom[256];
	auth_sig_alg_t alg;
	auth_canon_mode_t hcanon, bcanon;
	unsigned char calc_bh[64];
	unsigned int calc_bh_len = 0;
	unsigned char *exp_bh = NULL;
	size_t exp_bh_len = 0;
	char *signed_data = NULL;
	size_t signed_len = 0;
	auth_dkim_result_t vres;

	if (auth_taglist_parse(ams_hdr->raw_value, &tags, 1) != 0) {
		snprintf(reason, reason_size,
		    "malformed ARC-Message-Signature");
		return -1;
	}

	a = auth_taglist_get(&tags, "a");
	b = auth_taglist_get(&tags, "b");
	bh = auth_taglist_get(&tags, "bh");
	c = auth_taglist_get(&tags, "c");
	d = auth_taglist_get(&tags, "d");
	h = auth_taglist_get(&tags, "h");
	s = auth_taglist_get(&tags, "s");
	l_tag = auth_taglist_get(&tags, "l");

	/* RFC 8617 §4.1.2: l= is forbidden in AMS */
	if (l_tag != NULL) {
		snprintf(reason, reason_size,
		    "AMS contains forbidden l= tag");
		auth_taglist_free(&tags);
		return -1;
	}

	if (a == NULL || b == NULL || *b == '\0' || bh == NULL || *bh == '\0' ||
	    d == NULL || h == NULL || *h == '\0' || s == NULL || *s == '\0') {
		snprintf(reason, reason_size, "AMS missing required tag");
		auth_taglist_free(&tags);
		return -1;
	}

	/* RFC 8617 §4.1.2: ARC-Seal MUST NOT be included in AMS h= */
	if (h_list_contains(h, "ARC-Seal")) {
		snprintf(reason, reason_size,
		    "AMS h= must not include ARC-Seal");
		auth_taglist_free(&tags);
		return -1;
	}

	if (auth_domain_normalize(d, dom, sizeof(dom)) != 0) {
		snprintf(reason, reason_size, "AMS invalid d= domain");
		auth_taglist_free(&tags);
		return -1;
	}

	alg = auth_alg_parse(a);
	if (alg == AUTH_ALG_UNKNOWN ||
	    (alg == AUTH_ALG_RSA_SHA1 && opts && !opts->allow_sha1)) {
		snprintf(reason, reason_size, "AMS unsupported algorithm %s", a);
		auth_taglist_free(&tags);
		return -1;
	}

	if (auth_canon_parse(c, &hcanon, &bcanon) != 0) {
		snprintf(reason, reason_size, "AMS invalid canonicalization");
		auth_taglist_free(&tags);
		return -1;
	}

	if (auth_b64_decode_buf(bh, &exp_bh, &exp_bh_len) != 0) {
		snprintf(reason, reason_size, "AMS invalid bh= base64");
		auth_taglist_free(&tags);
		return -1;
	}

	if (auth_hash_body(body, body_len, bcanon, alg, -1,
	    calc_bh, &calc_bh_len) != 0 ||
	    exp_bh_len != (size_t)calc_bh_len ||
	    memcmp(exp_bh, calc_bh, exp_bh_len) != 0) {
		snprintf(reason, reason_size, "AMS body hash mismatch");
		free(exp_bh);
		auth_taglist_free(&tags);
		return -1;
	}
	free(exp_bh);

	if (auth_build_signed_headers(hdrs, h, hcanon, ams_hdr->raw_line,
	    &signed_data, &signed_len) != 0) {
		snprintf(reason, reason_size, "AMS header canonicalization failed");
		auth_taglist_free(&tags);
		return -1;
	}

	vres = auth_verify_dns_signature(dns, s, dom, alg,
	    (const unsigned char *)signed_data, signed_len, b, opts,
	    reason, reason_size);

	free(signed_data);
	auth_taglist_free(&tags);
	return (vres == AUTH_DKIM_PASS) ? 0 : -1;
}

static int
build_arc_seal_input(const arc_set_t sets[AUTH_ARC_MAX_CHAIN], int k,
    const char *extra_aar_line, const char *extra_ams_line,
    const char *extra_as_line, char **out, size_t *out_len)
{
	char *buf = NULL;
	size_t len = 0, cap = 0;
	int j;

	for (j = 1; j <= k; j++) {
		const char *aar_l = (j == k && extra_aar_line) ?
		    extra_aar_line : sets[j - 1].aar->raw_line;
		const char *ams_l = (j == k && extra_ams_line) ?
		    extra_ams_line : sets[j - 1].ams->raw_line;
		const char *as_l = (j == k && extra_as_line) ?
		    extra_as_line : sets[j - 1].as->raw_line;
		char *canon = NULL;
		size_t clen = 0;

		/* 1. ARC-Authentication-Results (j) */
		if (auth_canon_header_line(aar_l, AUTH_CANON_RELAXED, 0,
		    &canon, &clen) != 0)
			goto error;
		if (buf_append(&buf, &len, &cap, canon, clen) != 0) {
			free(canon);
			goto error;
		}
		free(canon);
		canon = NULL;

		/* 2. ARC-Message-Signature (j) */
		if (auth_canon_header_line(ams_l, AUTH_CANON_RELAXED, 0,
		    &canon, &clen) != 0)
			goto error;
		if (buf_append(&buf, &len, &cap, canon, clen) != 0) {
			free(canon);
			goto error;
		}
		free(canon);
		canon = NULL;

		/* 3. ARC-Seal (j): full with CRLF for j < k, stripped b= without CRLF for j == k */
		if (j < k) {
			if (auth_canon_header_line(as_l, AUTH_CANON_RELAXED, 0,
			    &canon, &clen) != 0)
				goto error;
		} else {
			char *stripped = NULL;
			if (auth_strip_b_tag(as_l, &stripped) != 0)
				goto error;
			if (auth_canon_header_line(stripped, AUTH_CANON_RELAXED,
			    1, &canon, &clen) != 0) {
				free(stripped);
				goto error;
			}
			free(stripped);
		}
		if (buf_append(&buf, &len, &cap, canon, clen) != 0) {
			free(canon);
			goto error;
		}
		free(canon);
		canon = NULL;
	}

	*out = buf;
	if (out_len)
		*out_len = len;
	return 0;

error:
	free(buf);
	return -1;
}

int
auth_arc_verify(const auth_dns_t *dns, const char *headers,
    size_t headers_len, const char *body, size_t body_len,
    const auth_dkim_opts_t *opts, auth_arc_out_t *out)
{
	auth_headers_t hdrs;
	arc_set_t sets[AUTH_ARC_MAX_CHAIN];
	auth_dkim_opts_t def_opts;
	int crc, max_i = 0, k;

	memset(out, 0, sizeof(*out));
	out->result = AUTH_ARC_NONE;

	if (opts == NULL) {
		auth_dkim_opts_default(&def_opts);
		opts = &def_opts;
	}

	if (auth_headers_parse(headers, headers_len, &hdrs) != 0) {
		out->result = AUTH_ARC_FAIL;
		snprintf(out->reason, sizeof(out->reason),
		    "failed to parse headers");
		return -1;
	}

	crc = collect_arc_sets(&hdrs, sets, &max_i, out->reason,
	    sizeof(out->reason));
	if (crc == 0) {
		out->result = AUTH_ARC_NONE;
		snprintf(out->reason, sizeof(out->reason), "no ARC headers");
		auth_headers_free(&hdrs);
		return 0;
	}
	if (crc < 0) {
		out->result = AUTH_ARC_FAIL;
		auth_headers_free(&hdrs);
		return 0;
	}

	out->chain_len = max_i;

	/* Validate cv= tags and forbidden tags across all ARC-Seal headers */
	for (k = 1; k <= max_i; k++) {
		auth_taglist_t tags;
		const char *cv, *d, *h_tag, *c_tag;

		if (auth_taglist_parse(sets[k - 1].as->raw_value, &tags, 1) != 0) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "malformed ARC-Seal at i=%d", k);
			auth_headers_free(&hdrs);
			return 0;
		}

		/* RFC 8617 §4.1.3: h= and c= MUST NOT appear in ARC-Seal */
		h_tag = auth_taglist_get(&tags, "h");
		c_tag = auth_taglist_get(&tags, "c");
		if (h_tag != NULL || c_tag != NULL) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "ARC-Seal i=%d contains forbidden h= or c= tag", k);
			auth_taglist_free(&tags);
			auth_headers_free(&hdrs);
			return 0;
		}

		cv = auth_taglist_get(&tags, "cv");
		d = auth_taglist_get(&tags, "d");
		if (d != NULL)
			auth_domain_normalize(d, out->seal_domains[k - 1],
			    sizeof(out->seal_domains[k - 1]));

		if (cv == NULL) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "ARC-Seal i=%d missing cv=", k);
			auth_taglist_free(&tags);
			auth_headers_free(&hdrs);
			return 0;
		}
		if (k == 1 && strcasecmp(cv, "none") != 0) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "ARC-Seal i=1 has cv=%s (expected none)", cv);
			auth_taglist_free(&tags);
			auth_headers_free(&hdrs);
			return 0;
		}
		if (k > 1 && strcasecmp(cv, "pass") != 0) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "ARC-Seal i=%d has cv=%s (expected pass)", k, cv);
			auth_taglist_free(&tags);
			auth_headers_free(&hdrs);
			return 0;
		}

		auth_taglist_free(&tags);
	}

	/* Verify the most recent ARC-Message-Signature (i = max_i) */
	if (verify_ams(dns, &hdrs, sets[max_i - 1].ams, body, body_len, opts,
	    out->reason, sizeof(out->reason)) != 0) {
		out->result = AUTH_ARC_FAIL;
		auth_headers_free(&hdrs);
		return 0;
	}

	/* Verify all ARC-Seal headers from k = max_i down to 1 */
	int oldest = 0;
	for (k = max_i; k >= 1; k--) {
		auth_taglist_t tags;
		const char *a, *b, *d, *s;
		char dom[256];
		auth_sig_alg_t alg;
		char *seal_data = NULL;
		size_t seal_len = 0;
		auth_dkim_result_t vres;

		if (auth_taglist_parse(sets[k - 1].as->raw_value, &tags, 1) != 0) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "malformed ARC-Seal i=%d", k);
			auth_headers_free(&hdrs);
			return 0;
		}

		a = auth_taglist_get(&tags, "a");
		b = auth_taglist_get(&tags, "b");
		d = auth_taglist_get(&tags, "d");
		s = auth_taglist_get(&tags, "s");
		alg = auth_alg_parse(a);

		if (alg == AUTH_ALG_UNKNOWN ||
		    (alg == AUTH_ALG_RSA_SHA1 && !opts->allow_sha1) ||
		    b == NULL || *b == '\0' || d == NULL || s == NULL ||
		    *s == '\0' ||
		    auth_domain_normalize(d, dom, sizeof(dom)) != 0) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "ARC-Seal i=%d invalid tags", k);
			auth_taglist_free(&tags);
			auth_headers_free(&hdrs);
			return 0;
		}

		if (build_arc_seal_input(sets, k, NULL, NULL, NULL,
		    &seal_data, &seal_len) != 0) {
			out->result = AUTH_ARC_FAIL;
			snprintf(out->reason, sizeof(out->reason),
			    "ARC-Seal i=%d canonicalization failed", k);
			auth_taglist_free(&tags);
			auth_headers_free(&hdrs);
			return 0;
		}

		vres = auth_verify_dns_signature(dns, s, dom, alg,
		    (const unsigned char *)seal_data, seal_len, b, opts,
		    out->reason, sizeof(out->reason));

		free(seal_data);
		auth_taglist_free(&tags);

		if (vres != AUTH_DKIM_PASS) {
			out->result = AUTH_ARC_FAIL;
			out->oldest_pass = oldest;
			auth_headers_free(&hdrs);
			return 0;
		}
		oldest = k;
	}

	out->result = AUTH_ARC_PASS;
	out->oldest_pass = oldest;
	snprintf(out->reason, sizeof(out->reason),
	    "ARC chain verified (%d hop%s)", max_i, max_i == 1 ? "" : "s");
	auth_headers_free(&hdrs);
	return 0;
}

/* =========================================================================
 * ARC Sealing (RFC 8617 §5.1)
 * ========================================================================= */

static const char *default_arc_sign_headers =
    "From:To:Cc:Subject:Date:Message-ID:Reply-To:MIME-Version:Content-Type:DKIM-Signature";

int
auth_arc_seal(const auth_arc_seal_cfg_t *cfg, const auth_arc_out_t *prev_arc,
    const char *auth_results_body, const char *headers, size_t headers_len,
    const char *body, size_t body_len, auth_arc_seal_headers_t *out)
{
	auth_headers_t hdrs;
	arc_set_t sets[AUTH_ARC_MAX_CHAIN];
	char errbuf[256] = "";
	int crc, existing_i = 0, new_i;
	const char *cv_str;
	auth_sig_alg_t alg;
	time_t ts;
	unsigned char bh_raw[64];
	unsigned int bh_len = 0;
	char *bh_b64 = NULL;
	char *ams_b64 = NULL;
	char *as_b64 = NULL;
	char h_list[1024] = "";
	size_t h_pos = 0;
	char *sh_copy = NULL, *tok, *sp = NULL;
	char aar_val[2048], ams_stub[2048], as_stub[1024];
	char aar_line[2100], ams_line[4096], as_line[1100];
	char *ams_signed = NULL, *as_signed = NULL;
	size_t ams_signed_len = 0, as_signed_len = 0;

	memset(out, 0, sizeof(*out));
	if (cfg == NULL || cfg->domain == NULL || cfg->selector == NULL ||
	    cfg->private_key_pem == NULL || auth_results_body == NULL)
		return -1;

	alg = auth_alg_parse(cfg->algorithm ? cfg->algorithm : "rsa-sha256");
	if (alg == AUTH_ALG_UNKNOWN)
		return -1;

	if (auth_headers_parse(headers, headers_len, &hdrs) != 0)
		return -1;

	crc = collect_arc_sets(&hdrs, sets, &existing_i, errbuf, sizeof(errbuf));
	if (crc < 0) {
		/* Structurally broken incoming ARC sets cannot be sealed */
		auth_headers_free(&hdrs);
		return -1;
	}

	if (existing_i >= AUTH_ARC_MAX_CHAIN) {
		auth_headers_free(&hdrs);
		return -1;
	}

	new_i = existing_i + 1;
	if (new_i == 1) {
		cv_str = "none";
	} else if (prev_arc != NULL && prev_arc->result == AUTH_ARC_PASS &&
	    crc == 1) {
		cv_str = "pass";
	} else {
		cv_str = "fail";
	}

	ts = (cfg->timestamp > 0) ? cfg->timestamp : time(NULL);

	/* 1. Build ARC-Authentication-Results */
	if (snprintf(aar_val, sizeof(aar_val), "i=%d; %s", new_i,
	    auth_results_body) >= (int)sizeof(aar_val))
		goto error;
	snprintf(aar_line, sizeof(aar_line), "ARC-Authentication-Results: %s\r\n",
	    aar_val);

	/* 2. Build ARC-Message-Signature */
	if (auth_hash_body(body, body_len, AUTH_CANON_RELAXED, alg, -1,
	    bh_raw, &bh_len) != 0)
		goto error;
	if (auth_b64_encode_str(bh_raw, bh_len, &bh_b64) != 0)
		goto error;

	sh_copy = strdup(cfg->sign_headers ? cfg->sign_headers :
	    default_arc_sign_headers);
	if (sh_copy == NULL)
		goto error;

	tok = strtok_r(sh_copy, ":", &sp);
	while (tok != NULL) {
		int idx;
		while (*tok == ' ' || *tok == '\t') tok++;
		if (strcasecmp(tok, "ARC-Seal") != 0) {
			for (idx = 0; idx < hdrs.count; idx++) {
				if (strcasecmp(hdrs.items[idx].name, tok) == 0) {
					int n = snprintf(h_list + h_pos,
					    sizeof(h_list) - h_pos, "%s%s",
					    h_pos > 0 ? ":" : "", tok);
					if (n > 0 && h_pos + (size_t)n < sizeof(h_list))
						h_pos += (size_t)n;
				}
			}
		}
		tok = strtok_r(NULL, ":", &sp);
	}
	free(sh_copy);
	sh_copy = NULL;

	if (h_pos == 0)
		snprintf(h_list, sizeof(h_list), "from");
	{
		size_t m;
		for (m = 0; h_list[m]; m++)
			h_list[m] = (char)tolower((unsigned char)h_list[m]);
	}

	snprintf(ams_stub, sizeof(ams_stub),
	    "i=%d; a=%s; c=relaxed/relaxed; d=%s; s=%s; t=%lld; "
	    "h=%s; bh=%s; b=",
	    new_i, auth_alg_name(alg), cfg->domain, cfg->selector,
	    (long long)ts, h_list, bh_b64);
	snprintf(ams_line, sizeof(ams_line), "ARC-Message-Signature: %s\r\n",
	    ams_stub);

	if (auth_build_signed_headers(&hdrs, h_list, AUTH_CANON_RELAXED,
	    ams_line, &ams_signed, &ams_signed_len) != 0)
		goto error;

	if (auth_sign_pem_bytes(cfg->private_key_pem, alg,
	    (const unsigned char *)ams_signed, ams_signed_len, &ams_b64) != 0)
		goto error;

	out->ams_value = (char *)malloc(strlen(ams_stub) + strlen(ams_b64) + 1);
	if (out->ams_value == NULL)
		goto error;
	strcpy(out->ams_value, ams_stub);
	strcat(out->ams_value, ams_b64);

	snprintf(ams_line, sizeof(ams_line), "ARC-Message-Signature: %s\r\n",
	    out->ams_value);

	/* 3. Build ARC-Seal */
	snprintf(as_stub, sizeof(as_stub),
	    "i=%d; a=%s; t=%lld; cv=%s; d=%s; s=%s; b=",
	    new_i, auth_alg_name(alg), (long long)ts, cv_str,
	    cfg->domain, cfg->selector);
	snprintf(as_line, sizeof(as_line), "ARC-Seal: %s\r\n", as_stub);

	if (build_arc_seal_input(sets, new_i, aar_line, ams_line, as_line,
	    &as_signed, &as_signed_len) != 0)
		goto error;

	if (auth_sign_pem_bytes(cfg->private_key_pem, alg,
	    (const unsigned char *)as_signed, as_signed_len, &as_b64) != 0)
		goto error;

	out->as_value = (char *)malloc(strlen(as_stub) + strlen(as_b64) + 1);
	if (out->as_value == NULL)
		goto error;
	strcpy(out->as_value, as_stub);
	strcat(out->as_value, as_b64);

	out->aar_value = strdup(aar_val);
	if (out->aar_value == NULL)
		goto error;

	out->instance = new_i;

	free(bh_b64);
	free(ams_b64);
	free(as_b64);
	free(ams_signed);
	free(as_signed);
	auth_headers_free(&hdrs);
	return 0;

error:
	free(sh_copy);
	free(bh_b64);
	free(ams_b64);
	free(as_b64);
	free(ams_signed);
	free(as_signed);
	auth_arc_seal_headers_free(out);
	auth_headers_free(&hdrs);
	return -1;
}

void
auth_arc_seal_headers_free(auth_arc_seal_headers_t *h)
{
	if (h == NULL)
		return;
	free(h->aar_value);
	free(h->ams_value);
	free(h->as_value);
	memset(h, 0, sizeof(*h));
}

/* =========================================================================
 * RFC 8601 Authentication-Results Header Formatting
 * ========================================================================= */

int
auth_format_results(char *buf, size_t size, const char *authserv_id,
    const auth_spf_out_t *spf, const auth_dkim_out_t *dkim,
    const auth_dmarc_out_t *dmarc, const auth_arc_out_t *arc)
{
	size_t pos = 0;
	int n;
	int any = 0;

	if (buf == NULL || size < 16)
		return -1;

	n = snprintf(buf, size, "%s",
	    (authserv_id && *authserv_id) ? authserv_id : "localhost");
	if (n < 0 || (size_t)n >= size)
		return -1;
	pos = (size_t)n;

	if (spf != NULL) {
		any = 1;
		n = snprintf(buf + pos, size - pos, "; spf=%s%s%s",
		    auth_spf_result_str(spf->result),
		    spf->domain[0] ? " smtp.mailfrom=" : "",
		    spf->domain);
		if (n < 0 || pos + (size_t)n >= size)
			return -1;
		pos += (size_t)n;
	}

	if (dkim != NULL) {
		any = 1;
		if (dkim->sig_count == 0) {
			n = snprintf(buf + pos, size - pos, "; dkim=none");
			if (n < 0 || pos + (size_t)n >= size)
				return -1;
			pos += (size_t)n;
		} else {
			int i;
			for (i = 0; i < dkim->sig_count; i++) {
				const auth_dkim_sig_result_t *sr = &dkim->sigs[i];
				n = snprintf(buf + pos, size - pos,
				    "; dkim=%s%s%s%s%s",
				    auth_dkim_result_str(sr->result),
				    sr->domain[0] ? " header.d=" : "",
				    sr->domain,
				    sr->selector[0] ? " header.s=" : "",
				    sr->selector);
				if (n < 0 || pos + (size_t)n >= size)
					return -1;
				pos += (size_t)n;
			}
		}
	}

	if (dmarc != NULL) {
		any = 1;
		n = snprintf(buf + pos, size - pos, "; dmarc=%s%s%s%s%s",
		    auth_dmarc_result_str(dmarc->result),
		    (dmarc->result == AUTH_DMARC_FAIL ||
		     dmarc->result == AUTH_DMARC_PASS) ? " (p=" : "",
		    (dmarc->result == AUTH_DMARC_FAIL ||
		     dmarc->result == AUTH_DMARC_PASS) ?
			auth_dmarc_policy_str(dmarc->policy) : "",
		    (dmarc->result == AUTH_DMARC_FAIL ||
		     dmarc->result == AUTH_DMARC_PASS) ? ")" : "",
		    dmarc->from_domain[0] ? " header.from=" : "");
		if (n < 0 || pos + (size_t)n >= size)
			return -1;
		pos += (size_t)n;
		if (dmarc->from_domain[0]) {
			n = snprintf(buf + pos, size - pos, "%s",
			    dmarc->from_domain);
			if (n < 0 || pos + (size_t)n >= size)
				return -1;
			pos += (size_t)n;
		}
	}

	if (arc != NULL) {
		any = 1;
		n = snprintf(buf + pos, size - pos, "; arc=%s",
		    auth_arc_result_str(arc->result));
		if (n < 0 || pos + (size_t)n >= size)
			return -1;
		pos += (size_t)n;
	}

	if (!any) {
		n = snprintf(buf + pos, size - pos, "; none");
		if (n < 0 || pos + (size_t)n >= size)
			return -1;
		pos += (size_t)n;
	}

	return (int)pos;
}

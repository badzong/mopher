#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include <auth.h>

const char *
auth_dmarc_result_str(auth_dmarc_result_t r)
{
	switch (r) {
	case AUTH_DMARC_NONE:      return "none";
	case AUTH_DMARC_PASS:      return "pass";
	case AUTH_DMARC_FAIL:      return "fail";
	case AUTH_DMARC_TEMPERROR: return "temperror";
	case AUTH_DMARC_PERMERROR: return "permerror";
	default:                   return "none";
	}
}

const char *
auth_dmarc_policy_str(auth_dmarc_policy_t p)
{
	switch (p) {
	case AUTH_DMARC_POL_NONE:       return "none";
	case AUTH_DMARC_POL_QUARANTINE: return "quarantine";
	case AUTH_DMARC_POL_REJECT:     return "reject";
	default:                        return "none";
	}
}

static int
parse_policy_val(const char *val, auth_dmarc_policy_t *out)
{
	if (val == NULL)
		return -1;
	if (strcasecmp(val, "none") == 0) {
		*out = AUTH_DMARC_POL_NONE;
		return 0;
	}
	if (strcasecmp(val, "quarantine") == 0) {
		*out = AUTH_DMARC_POL_QUARANTINE;
		return 0;
	}
	if (strcasecmp(val, "reject") == 0) {
		*out = AUTH_DMARC_POL_REJECT;
		return 0;
	}
	return -1;
}

static int
parse_align_val(const char *val, auth_dmarc_align_t *out)
{
	if (val == NULL)
		return -1;
	if (strcasecmp(val, "r") == 0) {
		*out = AUTH_DMARC_ALIGN_RELAXED;
		return 0;
	}
	if (strcasecmp(val, "s") == 0) {
		*out = AUTH_DMARC_ALIGN_STRICT;
		return 0;
	}
	return -1;
}

typedef struct dmarc_record {
	auth_dmarc_policy_t p;
	auth_dmarc_policy_t sp;
	int                 has_sp;
	auth_dmarc_align_t  adkim;
	auth_dmarc_align_t  aspf;
	int                 pct;
	char                rua[512];
	char                ruf[512];
} dmarc_record_t;

static int
is_dmarc_prefix(const char *txt)
{
	const char *p = txt;

	while (*p == ' ' || *p == '\t')
		p++;
	if (strncmp(p, "v", 1) != 0)
		return 0;
	p++;
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p != '=')
		return 0;
	p++;
	while (*p == ' ' || *p == '\t')
		p++;
	if (strncmp(p, "DMARC1", 6) != 0)
		return 0;
	p += 6;
	return (*p == '\0' || *p == ';' || *p == ' ' || *p == '\t');
}

static int
parse_dmarc_record(const char *txt, dmarc_record_t *rec)
{
	auth_taglist_t tags;
	const char *p_val, *sp_val, *adkim_val, *aspf_val, *pct_val;
	const char *rua_val, *ruf_val;

	memset(rec, 0, sizeof(*rec));
	rec->p = AUTH_DMARC_POL_NONE;
	rec->sp = AUTH_DMARC_POL_NONE;
	rec->adkim = AUTH_DMARC_ALIGN_RELAXED;
	rec->aspf = AUTH_DMARC_ALIGN_RELAXED;
	rec->pct = 100;

	if (auth_taglist_parse(txt, &tags, 1) != 0)
		return -1;

	/* RFC 7489 §6.3: v=DMARC1 MUST be the first tag */
	if (tags.count < 2 || strcmp(tags.items[0].key, "v") != 0 ||
	    strcmp(tags.items[0].val, "DMARC1") != 0) {
		auth_taglist_free(&tags);
		return -1;
	}

	p_val = auth_taglist_get(&tags, "p");
	if (parse_policy_val(p_val, &rec->p) != 0) {
		auth_taglist_free(&tags);
		return -1;
	}

	sp_val = auth_taglist_get(&tags, "sp");
	if (sp_val != NULL) {
		if (parse_policy_val(sp_val, &rec->sp) != 0) {
			auth_taglist_free(&tags);
			return -1;
		}
		rec->has_sp = 1;
	} else {
		rec->sp = rec->p;
	}

	adkim_val = auth_taglist_get(&tags, "adkim");
	if (adkim_val != NULL && parse_align_val(adkim_val, &rec->adkim) != 0) {
		auth_taglist_free(&tags);
		return -1;
	}

	aspf_val = auth_taglist_get(&tags, "aspf");
	if (aspf_val != NULL && parse_align_val(aspf_val, &rec->aspf) != 0) {
		auth_taglist_free(&tags);
		return -1;
	}

	pct_val = auth_taglist_get(&tags, "pct");
	if (pct_val != NULL) {
		const char *q = pct_val;
		int v = 0;
		if (*q == '\0') {
			auth_taglist_free(&tags);
			return -1;
		}
		while (*q) {
			if (!isdigit((unsigned char)*q)) {
				auth_taglist_free(&tags);
				return -1;
			}
			v = v * 10 + (*q - '0');
			if (v > 100) {
				auth_taglist_free(&tags);
				return -1;
			}
			q++;
		}
		rec->pct = v;
	}

	rua_val = auth_taglist_get(&tags, "rua");
	if (rua_val != NULL)
		snprintf(rec->rua, sizeof(rec->rua), "%s", rua_val);

	ruf_val = auth_taglist_get(&tags, "ruf");
	if (ruf_val != NULL)
		snprintf(rec->ruf, sizeof(rec->ruf), "%s", ruf_val);

	auth_taglist_free(&tags);
	return 0;
}

/*
 * Query _dmarc.<domain>.
 * Returns:
 *   1 = valid DMARC record found (populated in rec)
 *   0 = no record found
 *  -1 = DNS tempfail
 *  -2 = syntactically invalid or multiple DMARC records
 */
static int
fetch_dmarc_record(const auth_dns_t *dns, const char *domain,
    dmarc_record_t *rec)
{
	char qname[512];
	auth_dns_result_t dres;
	int i, dmarc_seen = 0;
	const char *candidate = NULL;

	if (snprintf(qname, sizeof(qname), "_dmarc.%s", domain) >=
	    (int)sizeof(qname))
		return -2;

	auth_dns_query(dns, qname, AUTH_DNS_TXT, &dres);
	if (dres.status == AUTH_DNS_TEMPFAIL) {
		auth_dns_result_free(&dres);
		return -1;
	}
	if (dres.status != AUTH_DNS_OK || dres.count == 0) {
		auth_dns_result_free(&dres);
		return 0;
	}

	for (i = 0; i < dres.count; i++) {
		if (is_dmarc_prefix(dres.records[i])) {
			candidate = dres.records[i];
			dmarc_seen++;
		}
	}

	if (dmarc_seen == 0) {
		auth_dns_result_free(&dres);
		return 0;
	}
	if (dmarc_seen > 1) {
		/* RFC 7489 §6.6.3: multiple DMARC records MUST be discarded */
		auth_dns_result_free(&dres);
		return -2;
	}

	if (parse_dmarc_record(candidate, rec) != 0) {
		auth_dns_result_free(&dres);
		return -2;
	}

	auth_dns_result_free(&dres);
	return 1;
}

static int
domains_align(const char *auth_dom, const char *from_dom,
    const char *from_org, auth_dmarc_align_t mode)
{
	char norm[256];
	char auth_org[256];

	if (auth_dom == NULL || *auth_dom == '\0')
		return 0;
	if (auth_domain_normalize(auth_dom, norm, sizeof(norm)) != 0)
		return 0;

	if (mode == AUTH_DMARC_ALIGN_STRICT)
		return strcasecmp(norm, from_dom) == 0;

	if (auth_org_domain(norm, auth_org, sizeof(auth_org)) != 0)
		return 0;
	return strcasecmp(auth_org, from_org) == 0;
}

int
auth_dmarc_eval(const auth_dns_t *dns, const char *headers,
    size_t headers_len, auth_spf_result_t spf_res, const char *spf_domain,
    const char *const *dkim_pass_domains, int dkim_pass_count,
    int sample_roll, auth_dmarc_out_t *out)
{
	auth_headers_t hdrs;
	char **from_domains = NULL;
	int from_count = 0;
	dmarc_record_t rec;
	int i, frc;
	int is_subdomain = 0;

	memset(out, 0, sizeof(*out));
	out->result = AUTH_DMARC_NONE;
	out->policy = AUTH_DMARC_POL_NONE;
	out->disposition = AUTH_DMARC_POL_NONE;
	out->pct = 100;

	if (auth_headers_parse(headers, headers_len, &hdrs) != 0) {
		out->result = AUTH_DMARC_PERMERROR;
		snprintf(out->reason, sizeof(out->reason),
		    "failed to parse headers");
		return -1;
	}

	if (auth_extract_from_domains(&hdrs, &from_domains, &from_count) != 0) {
		auth_headers_free(&hdrs);
		out->result = AUTH_DMARC_PERMERROR;
		snprintf(out->reason, sizeof(out->reason),
		    "failed to parse From header");
		return -1;
	}
	auth_headers_free(&hdrs);

	if (from_count == 0) {
		auth_string_array_free(from_domains, from_count);
		out->result = AUTH_DMARC_PERMERROR;
		snprintf(out->reason, sizeof(out->reason),
		    "no valid RFC5322.From domain");
		return 0;
	}

	/* RFC 7489 §6.6.1: multiple distinct From domains cannot be evaluated */
	for (i = 1; i < from_count; i++) {
		if (strcasecmp(from_domains[i], from_domains[0]) != 0) {
			auth_string_array_free(from_domains, from_count);
			out->result = AUTH_DMARC_PERMERROR;
			snprintf(out->reason, sizeof(out->reason),
			    "multiple distinct RFC5322.From domains");
			return 0;
		}
	}

	snprintf(out->from_domain, sizeof(out->from_domain), "%s",
	    from_domains[0]);
	auth_string_array_free(from_domains, from_count);

	if (auth_org_domain(out->from_domain, out->org_domain,
	    sizeof(out->org_domain)) != 0) {
		snprintf(out->org_domain, sizeof(out->org_domain), "%s",
		    out->from_domain);
	}

	/* Step 1: Lookup _dmarc.<from_domain> */
	frc = fetch_dmarc_record(dns, out->from_domain, &rec);
	if (frc == -1) {
		out->result = AUTH_DMARC_TEMPERROR;
		snprintf(out->reason, sizeof(out->reason),
		    "DNS temporary failure querying _dmarc.%.200s",
		    out->from_domain);
		return 0;
	}

	if (frc == 1) {
		snprintf(out->policy_domain, sizeof(out->policy_domain), "%s",
		    out->from_domain);
		is_subdomain = 0;
	} else if (strcasecmp(out->from_domain, out->org_domain) != 0) {
		/* Step 2: Fallback to _dmarc.<org_domain> */
		int orc = fetch_dmarc_record(dns, out->org_domain, &rec);
		if (orc == -1) {
			out->result = AUTH_DMARC_TEMPERROR;
			snprintf(out->reason, sizeof(out->reason),
			    "DNS temporary failure querying _dmarc.%.200s",
			    out->org_domain);
			return 0;
		}
		if (orc == 1) {
			snprintf(out->policy_domain, sizeof(out->policy_domain),
			    "%s", out->org_domain);
			is_subdomain = 1;
		} else if (orc == -2 || frc == -2) {
			out->result = AUTH_DMARC_PERMERROR;
			snprintf(out->reason, sizeof(out->reason),
			    "invalid or duplicate DMARC record");
			return 0;
		} else {
			out->result = AUTH_DMARC_NONE;
			snprintf(out->reason, sizeof(out->reason),
			    "no DMARC policy published");
			return 0;
		}
	} else {
		if (frc == -2) {
			out->result = AUTH_DMARC_PERMERROR;
			snprintf(out->reason, sizeof(out->reason),
			    "invalid or duplicate DMARC record for %.200s",
			    out->from_domain);
		} else {
			out->result = AUTH_DMARC_NONE;
			snprintf(out->reason, sizeof(out->reason),
			    "no DMARC policy published for %.200s",
			    out->from_domain);
		}
		return 0;
	}

	out->adkim = rec.adkim;
	out->aspf = rec.aspf;
	out->pct = rec.pct;
	out->policy = is_subdomain ? rec.sp : rec.p;
	snprintf(out->rua, sizeof(out->rua), "%s", rec.rua);
	snprintf(out->ruf, sizeof(out->ruf), "%s", rec.ruf);

	/* Check SPF alignment */
	if (spf_res == AUTH_SPF_PASS &&
	    domains_align(spf_domain, out->from_domain, out->org_domain,
	    out->aspf)) {
		out->spf_aligned = 1;
	}

	/* Check DKIM alignment across all passing DKIM signatures */
	for (i = 0; i < dkim_pass_count; i++) {
		if (dkim_pass_domains && dkim_pass_domains[i] &&
		    domains_align(dkim_pass_domains[i], out->from_domain,
		    out->org_domain, out->adkim)) {
			out->dkim_aligned = 1;
			break;
		}
	}

	if (out->spf_aligned || out->dkim_aligned) {
		out->result = AUTH_DMARC_PASS;
		out->disposition = AUTH_DMARC_POL_NONE;
		snprintf(out->reason, sizeof(out->reason),
		    "aligned (%s%s%s)",
		    out->spf_aligned ? "spf" : "",
		    (out->spf_aligned && out->dkim_aligned) ? "+" : "",
		    out->dkim_aligned ? "dkim" : "");
		return 0;
	}

	out->result = AUTH_DMARC_FAIL;

	/* Apply pct sampling per RFC 7489 §6.6.4 */
	if (out->policy == AUTH_DMARC_POL_NONE) {
		out->disposition = AUTH_DMARC_POL_NONE;
	} else if (out->pct >= 100) {
		out->disposition = out->policy;
	} else {
		int roll = sample_roll;
		if (roll < 0 || roll >= 100) {
			unsigned int seed = (unsigned int)time(NULL) ^
			    (unsigned int)(uintptr_t)out;
			roll = (int)(rand_r(&seed) % 100);
		}
		if (roll < out->pct) {
			out->disposition = out->policy;
		} else {
			/* Downgrade one policy level when outside pct */
			if (out->policy == AUTH_DMARC_POL_REJECT)
				out->disposition = AUTH_DMARC_POL_QUARANTINE;
			else
				out->disposition = AUTH_DMARC_POL_NONE;
		}
	}

	snprintf(out->reason, sizeof(out->reason),
	    "neither SPF nor DKIM aligned (p=%s disp=%s pct=%d)",
	    auth_dmarc_policy_str(out->policy),
	    auth_dmarc_policy_str(out->disposition),
	    out->pct);

	return 0;
}

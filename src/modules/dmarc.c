#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <config.h>
#include <mopher.h>

static char *dmarc_static_keys[] = {
	"DMARC_NONE",
	"DMARC_PASS",
	"DMARC_FAIL",
	"DMARC_TEMPERROR",
	"DMARC_PERMERROR",
	"DMARC_POLICY_NONE",
	"DMARC_POLICY_QUARANTINE",
	"DMARC_POLICY_REJECT",
	NULL
};

static char *dmarc_static_values[] = {
	"none",
	"pass",
	"fail",
	"temperror",
	"permerror",
	"none",
	"quarantine",
	"reject",
	NULL
};

static char *dmarc_symbols[] = {
	"dmarc",
	"dmarc_policy",
	"dmarc_disposition",
	"dmarc_domain",
	"dmarc_org_domain",
	"dmarc_policy_domain",
	"dmarc_spf_aligned",
	"dmarc_dkim_aligned",
	"dmarc_pct",
	"dmarc_rua",
	"dmarc_ruf",
	"dmarc_reason",
	NULL
};

static auth_spf_result_t
parse_spf_str(const char *s)
{
	if (s == NULL) return AUTH_SPF_NONE;
	if (strcasecmp(s, "pass") == 0) return AUTH_SPF_PASS;
	if (strcasecmp(s, "fail") == 0) return AUTH_SPF_FAIL;
	if (strcasecmp(s, "softfail") == 0) return AUTH_SPF_SOFTFAIL;
	if (strcasecmp(s, "neutral") == 0) return AUTH_SPF_NEUTRAL;
	if (strcasecmp(s, "temperror") == 0) return AUTH_SPF_TEMPERROR;
	if (strcasecmp(s, "permerror") == 0) return AUTH_SPF_PERMERROR;
	return AUTH_SPF_NONE;
}

static int
dmarc_cb(proxy_stage_t stage, char *name, var_t *attrs)
{
	const char *headers = NULL;
	size_t headers_size = 0;
	auth_spf_result_t spf_res = AUTH_SPF_NONE;
	char spf_dom_buf[256] = "";
	const char **dkim_doms = NULL;
	int dkim_dom_count = 0;
	auth_dmarc_out_t out;
	const char *dmarcstr, *polstr, *dispstr;
	VAR_INT_T spf_aligned, dkim_aligned, pct;
	var_t *v;

	(void)stage;
	(void)name;

	if (proxy_get_headers(attrs, &headers, &headers_size) != 0) {
		log_error("dmarc: failed to read headers");
		return -1;
	}

	/* Obtain SPF result via spf module if loaded, else compute directly */
	if (acl_symbol_lookup("spf") != NULL) {
		v = acl_symbol_get(attrs, "spf");
		if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL)
			spf_res = parse_spf_str((const char *)v->v_data);
		v = acl_symbol_get(attrs, "spf_domain");
		if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL)
			snprintf(spf_dom_buf, sizeof(spf_dom_buf), "%s",
			    (const char *)v->v_data);
	} else {
		struct sockaddr_storage *ss = vtable_get(attrs, "hostaddr");
		char *helo = vtable_get(attrs, "helo");
		char *envfrom = vtable_get(attrs, "envfrom");
		auth_spf_out_t spf_out;
		if (auth_spf_check(auth_dns_default(), ss, helo, envfrom,
		    cf_hostname, &spf_out) == 0)
		{
			spf_res = spf_out.result;
			snprintf(spf_dom_buf, sizeof(spf_dom_buf), "%s",
			    spf_out.domain);
		}
	}

	/* Obtain passing DKIM domains via dkim module if loaded */
	if (acl_symbol_lookup("dkim_domains") != NULL) {
		v = acl_symbol_get(attrs, "dkim_domains");
		if (v != NULL && v->v_type == VT_LIST && v->v_data != NULL) {
			ll_t *ll = (ll_t *)v->v_data;
			ll_entry_t *pos = LL_START(ll);
			var_t *item;
			if (ll->ll_size > 0) {
				dkim_doms = (const char **)calloc(
				    (size_t)ll->ll_size, sizeof(const char *));
				if (dkim_doms != NULL) {
					while ((item = ll_next(ll, &pos))) {
						if (item->v_type == VT_STRING &&
						    item->v_data != NULL)
						{
							dkim_doms[dkim_dom_count++] =
							    (const char *)item->v_data;
						}
					}
				}
			}
		}
	}

	if (auth_dmarc_eval(auth_dns_default(),
	    headers, headers_size,
	    spf_res, spf_dom_buf, dkim_doms, dkim_dom_count, -1, &out) != 0)
	{
		log_error("dmarc: auth_dmarc_eval failed");
		free(dkim_doms);
		return -1;
	}
	free(dkim_doms);

	dmarcstr = auth_dmarc_result_str(out.result);
	polstr = auth_dmarc_policy_str(out.policy);
	dispstr = auth_dmarc_policy_str(out.disposition);
	spf_aligned = out.spf_aligned;
	dkim_aligned = out.dkim_aligned;
	pct = out.pct;

	log_message(LOG_INFO, attrs,
	    "dmarc: result=%s policy=%s disposition=%s from=%s spf_aligned=%ld "
	    "dkim_aligned=%ld reason=%s",
	    dmarcstr, polstr, dispstr, out.from_domain,
	    spf_aligned, dkim_aligned, out.reason);

	if (vtable_setv(attrs,
	    VT_STRING, "dmarc", (void *)dmarcstr, VF_KEEP,
	    VT_STRING, "dmarc_policy", (void *)polstr, VF_KEEP,
	    VT_STRING, "dmarc_disposition", (void *)dispstr, VF_KEEP,
	    VT_STRING, "dmarc_domain", out.from_domain,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dmarc_org_domain", out.org_domain,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dmarc_policy_domain", out.policy_domain,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_INT, "dmarc_spf_aligned", &spf_aligned,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_INT, "dmarc_dkim_aligned", &dkim_aligned,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_INT, "dmarc_pct", &pct, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dmarc_rua", out.rua, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dmarc_ruf", out.ruf, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dmarc_reason", out.reason, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		log_error("dmarc: vtable_setv failed");
		return -1;
	}

	return 0;
}

MOPHER_MODULE_EXPORT int
mopher_dmarc_init(void)
{
	char **k, **v, **s;

	for (s = dmarc_symbols; *s; ++s) {
		acl_symbol_register(*s, MS_OFF_EOM, dmarc_cb, AS_CACHE);
	}

	for (k = dmarc_static_keys, v = dmarc_static_values; *k && *v; ++k, ++v)
	{
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_dmarc_fini(void)
{
	return;
}

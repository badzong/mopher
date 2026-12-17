#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <config.h>
#include <mopher.h>

static char *spf_static_keys[] = {
	"SPF_NONE",
	"SPF_NEUTRAL",
	"SPF_PASS",
	"SPF_FAIL",
	"SPF_SOFTFAIL",
	"SPF_TEMPERROR",
	"SPF_PERMERROR",
	NULL
};

static char *spf_static_values[] = {
	"none",
	"neutral",
	"pass",
	"fail",
	"softfail",
	"temperror",
	"permerror",
	NULL
};

static char *spf_symbols[] = {
	"spf",
	"spf_helo",
	"spf_domain",
	"spf_reason",
	"spf_explanation",
	"spf_header",
	NULL
};

static int
spf(proxy_stage_t stage, char *name, var_t *attrs)
{
	struct sockaddr_storage *ss = NULL;
	char *helo = NULL;
	char *envfrom = NULL;
	auth_spf_out_t out;
	const char *spfstr;
	const char *helostr;

	(void)stage;
	(void)name;

	ss = vtable_get(attrs, "hostaddr");
	helo = vtable_get(attrs, "helo");
	envfrom = vtable_get(attrs, "envfrom");

	if (auth_spf_check(auth_dns_default(), ss, helo, envfrom,
	    cf_hostname, &out) != 0) {
		log_error("spf: auth_spf_check failed");
		return -1;
	}

	spfstr = auth_spf_result_str(out.result);
	helostr = auth_spf_result_str(out.helo_result);

	log_message(LOG_INFO, attrs, "spf: helo=%s from=%s domain=%s spf=%s",
	    helo ? helo : "", envfrom ? envfrom : "", out.domain, spfstr);

	if (vtable_setv(attrs,
	    VT_STRING, "spf", (void *)spfstr, VF_KEEP,
	    VT_STRING, "spf_helo", (void *)helostr, VF_KEEP,
	    VT_STRING, "spf_domain", out.domain, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "spf_reason", out.reason, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "spf_explanation", out.explanation,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "spf_header", out.header, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		log_error("spf: vtable_setv failed");
		return -1;
	}

	return 0;
}

MOPHER_MODULE_EXPORT int
mopher_spf_init(void)
{
	char **k, **v, **s;

	for (s = spf_symbols; *s; ++s) {
		acl_symbol_register(*s, MS_OFF_ENVFROM, spf, AS_CACHE);
	}

	for (k = spf_static_keys, v = spf_static_values; *k && *v; ++k, ++v) {
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_spf_fini(void)
{
	return;
}

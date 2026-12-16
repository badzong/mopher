#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <config.h>
#include <mopher.h>

static char *dkim_static_keys[] = {
	"DKIM_NONE",
	"DKIM_PASS",
	"DKIM_FAIL",
	"DKIM_POLICY",
	"DKIM_NEUTRAL",
	"DKIM_TEMPERROR",
	"DKIM_PERMERROR",
	NULL
};

static char *dkim_static_values[] = {
	"none",
	"pass",
	"fail",
	"policy",
	"neutral",
	"temperror",
	"permerror",
	NULL
};

static char *dkim_symbols[] = {
	"dkim",
	"dkim_domain",
	"dkim_selector",
	"dkim_identity",
	"dkim_algorithm",
	"dkim_reason",
	"dkim_domains",
	"dkim_count",
	"dkim_valid",
	NULL
};

static auth_dkim_opts_t dkim_opts;
static int dkim_sign_enabled;
static char *dkim_sign_domain;
static char *dkim_sign_selector;
static char *dkim_sign_key_pem;
static char *dkim_sign_algorithm;
static char *dkim_sign_canon;
static char *dkim_sign_headers;

static int
dkim_verify_cb(milter_stage_t stage, char *name, var_t *attrs)
{
	char *headers = NULL;
	char *body = NULL;
	VAR_INT_T *headers_size = NULL;
	VAR_INT_T *body_size = NULL;
	auth_dkim_out_t out;
	var_t *domains = NULL;
	const char *dkimstr;
	const char *domain = "";
	const char *selector = "";
	const char *identity = "";
	const char *algorithm = "";
	const char *reason = "";
	VAR_INT_T sig_count, valid_count;
	int i;

	(void)stage;
	(void)name;

	headers = vtable_get(attrs, "headers");
	headers_size = vtable_get(attrs, "headers_size");
	body = vtable_get(attrs, "body");
	body_size = vtable_get(attrs, "body_size");

	if (auth_dkim_verify(auth_dns_default(),
	    headers, headers_size ? (size_t)*headers_size : 0,
	    body, body_size ? (size_t)*body_size : 0,
	    &dkim_opts, &out) != 0)
	{
		log_error("dkim: auth_dkim_verify failed");
		return -1;
	}

	dkimstr = auth_dkim_result_str(out.result);
	if (out.best_idx >= 0 && out.best_idx < out.sig_count) {
		domain = out.sigs[out.best_idx].domain;
		selector = out.sigs[out.best_idx].selector;
		identity = out.sigs[out.best_idx].identity;
		algorithm = out.sigs[out.best_idx].algorithm;
		reason = out.sigs[out.best_idx].reason;
	} else {
		reason = "no DKIM-Signature header";
	}

	sig_count = out.sig_count;
	valid_count = out.valid_count;

	domains = var_create(VT_LIST, "dkim_domains", NULL,
	    VF_KEEPNAME | VF_CREATE);
	if (domains == NULL) {
		log_error("dkim: var_create failed");
		auth_dkim_out_free(&out);
		return -1;
	}

	for (i = 0; i < out.sig_count; i++) {
		if (out.sigs[i].result == AUTH_DKIM_PASS &&
		    out.sigs[i].domain[0] != '\0')
		{
			if (vlist_append_new(domains, VT_STRING, NULL,
			    out.sigs[i].domain, VF_COPYDATA) == -1)
			{
				log_error("dkim: vlist_append_new failed");
				var_delete(domains);
				auth_dkim_out_free(&out);
				return -1;
			}
		}
	}

	log_message(LOG_ERR, attrs,
	    "dkim: result=%s domain=%s selector=%s valid=%ld/%ld reason=%s",
	    dkimstr, domain, selector, valid_count, sig_count, reason);

	if (vtable_setv(attrs,
	    VT_STRING, "dkim", (void *)dkimstr, VF_KEEP,
	    VT_STRING, "dkim_domain", (void *)domain, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dkim_selector", (void *)selector,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dkim_identity", (void *)identity,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dkim_algorithm", (void *)algorithm,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "dkim_reason", (void *)reason, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT, "dkim_count", &sig_count, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT, "dkim_valid", &valid_count, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		log_error("dkim: vtable_setv failed");
		var_delete(domains);
		auth_dkim_out_free(&out);
		return -1;
	}

	if (vtable_set(attrs, domains)) {
		log_error("dkim: vtable_set failed");
		var_delete(domains);
		auth_dkim_out_free(&out);
		return -1;
	}

	auth_dkim_out_free(&out);
	return 0;
}

static int
dkim_sign_update(milter_stage_t stage, acl_action_type_t at, var_t *mailspec)
{
	void *ctx;
	char *headers = NULL;
	char *body = NULL;
	VAR_INT_T *headers_size = NULL;
	VAR_INT_T *body_size = NULL;
	auth_dkim_sign_cfg_t cfg;
	char *sig_value = NULL;

	if (stage != MS_EOM || !dkim_sign_enabled || dkim_sign_key_pem == NULL)
		return 0;

	switch (at) {
	case ACL_ACCEPT:
	case ACL_CONTINUE:
	case ACL_NONE:
		break;
	default:
		return 0;
	}

	ctx = vtable_get(mailspec, "milter_ctx");
	if (ctx == NULL)
		return 0;

	headers = vtable_get(mailspec, "headers");
	headers_size = vtable_get(mailspec, "headers_size");
	body = vtable_get(mailspec, "body");
	body_size = vtable_get(mailspec, "body_size");

	memset(&cfg, 0, sizeof(cfg));
	cfg.domain = dkim_sign_domain;
	cfg.selector = dkim_sign_selector;
	cfg.private_key_pem = dkim_sign_key_pem;
	cfg.algorithm = dkim_sign_algorithm;
	cfg.canon = dkim_sign_canon;
	cfg.sign_headers = dkim_sign_headers;

	if (auth_dkim_sign(&cfg,
	    headers, headers_size ? (size_t)*headers_size : 0,
	    body, body_size ? (size_t)*body_size : 0,
	    &sig_value) != 0)
	{
		log_error("dkim: auth_dkim_sign failed");
		return -1;
	}

	if (smfi_insheader(ctx, 0, "DKIM-Signature", sig_value) != MI_SUCCESS) {
		log_error("dkim: smfi_insheader failed");
		free(sig_value);
		return -1;
	}

	log_message(LOG_ERR, mailspec, "dkim: signed domain=%s selector=%s",
	    cfg.domain, cfg.selector);

	free(sig_value);
	return 0;
}

int
dkim_init(void)
{
	char **k, **v, **s;
	VAR_INT_T *iv;
	char *key_path;

	auth_dkim_opts_default(&dkim_opts);

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "dkim_min_rsa_bits", NULL);
	if (iv != NULL && *iv > 0)
		dkim_opts.min_rsa_bits = (int)*iv;

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "dkim_allow_sha1", NULL);
	if (iv != NULL)
		dkim_opts.allow_sha1 = (int)(*iv != 0);

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "dkim_max_signatures", NULL);
	if (iv != NULL && *iv > 0)
		dkim_opts.max_signatures = (int)*iv;

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "dkim_sign", NULL);
	if (iv != NULL && *iv) {
		dkim_sign_domain = (char *)cf_get_value(VT_STRING,
		    "dkim_domain", NULL);
		dkim_sign_selector = (char *)cf_get_value(VT_STRING,
		    "dkim_selector", NULL);
		key_path = (char *)cf_get_value(VT_STRING, "dkim_key", NULL);
		dkim_sign_algorithm = (char *)cf_get_value(VT_STRING,
		    "dkim_algorithm", NULL);
		dkim_sign_canon = (char *)cf_get_value(VT_STRING,
		    "dkim_canonicalization", NULL);
		dkim_sign_headers = (char *)cf_get_value(VT_STRING,
		    "dkim_sign_headers", NULL);

		if (dkim_sign_domain && dkim_sign_selector && key_path &&
		    *dkim_sign_domain && *dkim_sign_selector && *key_path)
		{
			if (util_file(key_path, &dkim_sign_key_pem) > 0) {
				dkim_sign_enabled = 1;
				acl_update_callback(dkim_sign_update);
			} else {
				log_error("dkim: failed to read key %s",
				    key_path);
				return -1;
			}
		} else {
			log_error("dkim: dkim_sign enabled but dkim_domain, "
			    "dkim_selector, or dkim_key not configured");
			return -1;
		}
	}

	for (s = dkim_symbols; *s; ++s) {
		acl_symbol_register(*s, MS_OFF_EOM, dkim_verify_cb, AS_CACHE);
	}

	for (k = dkim_static_keys, v = dkim_static_values; *k && *v; ++k, ++v) {
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}

	return 0;
}

void
dkim_fini(void)
{
	if (dkim_sign_key_pem != NULL) {
		free(dkim_sign_key_pem);
		dkim_sign_key_pem = NULL;
	}
	dkim_sign_enabled = 0;
}

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <config.h>
#include <mopher.h>

static char *arc_static_keys[] = {
	"ARC_NONE",
	"ARC_PASS",
	"ARC_FAIL",
	NULL
};

static char *arc_static_values[] = {
	"none",
	"pass",
	"fail",
	NULL
};

static char *arc_symbols[] = {
	"arc",
	"arc_chain_len",
	"arc_oldest_pass",
	"arc_seal_domains",
	"arc_reason",
	NULL
};

static auth_dkim_opts_t arc_opts;
static int arc_seal_enabled;
static int auth_results_hdr_enabled;
static char *arc_authserv_id;
static char *arc_seal_domain;
static char *arc_seal_selector;
static char *arc_seal_key_pem;
static char *arc_seal_algorithm;
static char *arc_seal_headers;

static int
arc_verify_cb(milter_stage_t stage, char *name, var_t *attrs)
{
	char *headers = NULL;
	char *body = NULL;
	VAR_INT_T *headers_size = NULL;
	VAR_INT_T *body_size = NULL;
	auth_arc_out_t out;
	var_t *domains = NULL;
	const char *arcstr;
	VAR_INT_T chain_len, oldest_pass;
	int i;

	(void)stage;
	(void)name;

	headers = vtable_get(attrs, "headers");
	headers_size = vtable_get(attrs, "headers_size");
	body = vtable_get(attrs, "body");
	body_size = vtable_get(attrs, "body_size");

	if (auth_arc_verify(auth_dns_default(),
	    headers, headers_size ? (size_t)*headers_size : 0,
	    body, body_size ? (size_t)*body_size : 0,
	    &arc_opts, &out) != 0)
	{
		log_error("arc: auth_arc_verify failed");
		return -1;
	}

	arcstr = auth_arc_result_str(out.result);
	chain_len = out.chain_len;
	oldest_pass = out.oldest_pass;

	domains = var_create(VT_LIST, "arc_seal_domains", NULL,
	    VF_KEEPNAME | VF_CREATE);
	if (domains == NULL) {
		log_error("arc: var_create failed");
		return -1;
	}

	for (i = 0; i < out.chain_len; i++) {
		if (out.seal_domains[i][0] != '\0') {
			if (vlist_append_new(domains, VT_STRING, NULL,
			    out.seal_domains[i], VF_COPYDATA) == -1)
			{
				log_error("arc: vlist_append_new failed");
				var_delete(domains);
				return -1;
			}
		}
	}

	log_message(LOG_ERR, attrs,
	    "arc: result=%s chain=%ld oldest_pass=%ld reason=%s",
	    arcstr, chain_len, oldest_pass, out.reason);

	if (vtable_setv(attrs,
	    VT_STRING, "arc", (void *)arcstr, VF_KEEP,
	    VT_INT, "arc_chain_len", &chain_len, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT, "arc_oldest_pass", &oldest_pass, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "arc_reason", out.reason, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		log_error("arc: vtable_setv failed");
		var_delete(domains);
		return -1;
	}

	if (vtable_set(attrs, domains)) {
		log_error("arc: vtable_set failed");
		var_delete(domains);
		return -1;
	}

	return 0;
}

static int
build_auth_results_header(var_t *attrs, char *buf, size_t size)
{
	const char *authserv = (arc_authserv_id && *arc_authserv_id) ?
	    arc_authserv_id : (cf_hostname ? cf_hostname : "localhost");
	size_t pos = 0;
	int n, any = 0;
	var_t *v;

	n = snprintf(buf, size, "%s", authserv);
	if (n < 0 || (size_t)n >= size)
		return -1;
	pos = (size_t)n;

	if (acl_symbol_lookup("spf") != NULL) {
		v = acl_symbol_get(attrs, "spf");
		if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL) {
			var_t *dom = acl_symbol_get(attrs, "spf_domain");
			const char *d = (dom && dom->v_type == VT_STRING &&
			    dom->v_data) ? (const char *)dom->v_data : "";
			any = 1;
			n = snprintf(buf + pos, size - pos, "; spf=%s%s%s",
			    (const char *)v->v_data,
			    *d ? " smtp.mailfrom=" : "", d);
			if (n < 0 || pos + (size_t)n >= size)
				return -1;
			pos += (size_t)n;
		}
	}

	if (acl_symbol_lookup("dkim") != NULL) {
		v = acl_symbol_get(attrs, "dkim");
		if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL) {
			var_t *dom = acl_symbol_get(attrs, "dkim_domain");
			var_t *sel = acl_symbol_get(attrs, "dkim_selector");
			const char *d = (dom && dom->v_type == VT_STRING &&
			    dom->v_data) ? (const char *)dom->v_data : "";
			const char *s = (sel && sel->v_type == VT_STRING &&
			    sel->v_data) ? (const char *)sel->v_data : "";
			any = 1;
			n = snprintf(buf + pos, size - pos,
			    "; dkim=%s%s%s%s%s",
			    (const char *)v->v_data,
			    *d ? " header.d=" : "", d,
			    *s ? " header.s=" : "", s);
			if (n < 0 || pos + (size_t)n >= size)
				return -1;
			pos += (size_t)n;
		}
	}

	if (acl_symbol_lookup("dmarc") != NULL) {
		v = acl_symbol_get(attrs, "dmarc");
		if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL) {
			var_t *pol = acl_symbol_get(attrs, "dmarc_policy");
			var_t *dom = acl_symbol_get(attrs, "dmarc_domain");
			const char *p = (pol && pol->v_type == VT_STRING &&
			    pol->v_data) ? (const char *)pol->v_data : "";
			const char *d = (dom && dom->v_type == VT_STRING &&
			    dom->v_data) ? (const char *)dom->v_data : "";
			any = 1;
			n = snprintf(buf + pos, size - pos,
			    "; dmarc=%s%s%s%s%s%s",
			    (const char *)v->v_data,
			    *p ? " (p=" : "", *p ? p : "", *p ? ")" : "",
			    *d ? " header.from=" : "", d);
			if (n < 0 || pos + (size_t)n >= size)
				return -1;
			pos += (size_t)n;
		}
	}

	if (acl_symbol_lookup("arc") != NULL) {
		v = acl_symbol_get(attrs, "arc");
		if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL) {
			any = 1;
			n = snprintf(buf + pos, size - pos, "; arc=%s",
			    (const char *)v->v_data);
			if (n < 0 || pos + (size_t)n >= size)
				return -1;
			pos += (size_t)n;
		}
	}

	if (!any) {
		n = snprintf(buf + pos, size - pos, "; none");
		if (n < 0 || pos + (size_t)n >= size)
			return -1;
		pos += (size_t)n;
	}

	return (int)pos;
}

static int
auth_results_cb(milter_stage_t stage, char *name, var_t *attrs)
{
	char buf[2048];

	(void)stage;
	(void)name;

	if (build_auth_results_header(attrs, buf, sizeof(buf)) < 0) {
		log_error("arc: build_auth_results_header failed");
		return -1;
	}

	if (vtable_set_new(attrs, VT_STRING, "auth_results", buf,
	    VF_KEEPNAME | VF_COPYDATA))
	{
		log_error("arc: vtable_set_new failed");
		return -1;
	}

	return 0;
}

static int
arc_eom_update(milter_stage_t stage, acl_action_type_t at, var_t *mailspec)
{
	void *ctx;
	char ar_buf[2048];
	var_t *v;

	if (stage != MS_EOM)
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

	v = acl_symbol_get(mailspec, "auth_results");
	if (v != NULL && v->v_type == VT_STRING && v->v_data != NULL) {
		snprintf(ar_buf, sizeof(ar_buf), "%s", (const char *)v->v_data);
	} else if (build_auth_results_header(mailspec, ar_buf,
	    sizeof(ar_buf)) < 0)
	{
		log_error("arc: failed to build auth_results");
		return -1;
	}

	if (auth_results_hdr_enabled) {
		if (smfi_insheader(ctx, 0, "Authentication-Results",
		    ar_buf) != MI_SUCCESS)
		{
			log_error("arc: smfi_insheader Authentication-Results "
			    "failed");
			return -1;
		}
	}

	if (arc_seal_enabled && arc_seal_key_pem != NULL) {
		char *headers = vtable_get(mailspec, "headers");
		VAR_INT_T *headers_size = vtable_get(mailspec, "headers_size");
		char *body = vtable_get(mailspec, "body");
		VAR_INT_T *body_size = vtable_get(mailspec, "body_size");
		auth_arc_out_t prev_arc;
		auth_arc_seal_cfg_t cfg;
		auth_arc_seal_headers_t sealed;

		if (auth_arc_verify(auth_dns_default(),
		    headers, headers_size ? (size_t)*headers_size : 0,
		    body, body_size ? (size_t)*body_size : 0,
		    &arc_opts, &prev_arc) != 0)
		{
			log_error("arc: auth_arc_verify failed before sealing");
			return -1;
		}

		memset(&cfg, 0, sizeof(cfg));
		cfg.domain = arc_seal_domain;
		cfg.selector = arc_seal_selector;
		cfg.authserv_id = (arc_authserv_id && *arc_authserv_id) ?
		    arc_authserv_id : cf_hostname;
		cfg.private_key_pem = arc_seal_key_pem;
		cfg.algorithm = arc_seal_algorithm;
		cfg.sign_headers = arc_seal_headers;

		if (auth_arc_seal(&cfg, &prev_arc, ar_buf,
		    headers, headers_size ? (size_t)*headers_size : 0,
		    body, body_size ? (size_t)*body_size : 0,
		    &sealed) != 0)
		{
			log_error("arc: auth_arc_seal failed");
			return -1;
		}

		/*
		 * Prepend in order: AAR, AMS, AS so final top-to-bottom order
		 * is ARC-Seal, ARC-Message-Signature, ARC-Authentication-Results
		 */
		if (smfi_insheader(ctx, 0, "ARC-Authentication-Results",
		        sealed.aar_value) != MI_SUCCESS ||
		    smfi_insheader(ctx, 0, "ARC-Message-Signature",
		        sealed.ams_value) != MI_SUCCESS ||
		    smfi_insheader(ctx, 0, "ARC-Seal",
		        sealed.as_value) != MI_SUCCESS)
		{
			log_error("arc: smfi_insheader failed");
			auth_arc_seal_headers_free(&sealed);
			return -1;
		}

		log_message(LOG_ERR, mailspec,
		    "arc: sealed i=%d domain=%s selector=%s",
		    sealed.instance, cfg.domain, cfg.selector);

		auth_arc_seal_headers_free(&sealed);
	}

	return 0;
}

int
arc_init(void)
{
	char **k, **v, **s;
	VAR_INT_T *iv;
	char *key_path;

	auth_dkim_opts_default(&arc_opts);

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "arc_min_rsa_bits", NULL);
	if (iv != NULL && *iv > 0)
		arc_opts.min_rsa_bits = (int)*iv;

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "arc_allow_sha1", NULL);
	if (iv != NULL)
		arc_opts.allow_sha1 = (int)(*iv != 0);

	arc_authserv_id = (char *)cf_get_value(VT_STRING, "authserv_id", NULL);

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "auth_results_header", NULL);
	if (iv != NULL && *iv)
		auth_results_hdr_enabled = 1;

	iv = (VAR_INT_T *)cf_get_value(VT_INT, "arc_seal", NULL);
	if (iv != NULL && *iv) {
		arc_seal_domain = (char *)cf_get_value(VT_STRING,
		    "arc_domain", NULL);
		arc_seal_selector = (char *)cf_get_value(VT_STRING,
		    "arc_selector", NULL);
		key_path = (char *)cf_get_value(VT_STRING, "arc_key", NULL);
		arc_seal_algorithm = (char *)cf_get_value(VT_STRING,
		    "arc_algorithm", NULL);
		arc_seal_headers = (char *)cf_get_value(VT_STRING,
		    "arc_sign_headers", NULL);

		if (arc_seal_domain && arc_seal_selector && key_path &&
		    *arc_seal_domain && *arc_seal_selector && *key_path)
		{
			if (util_file(key_path, &arc_seal_key_pem) > 0) {
				arc_seal_enabled = 1;
			} else {
				log_error("arc: failed to read key %s",
				    key_path);
				return -1;
			}
		} else {
			log_error("arc: arc_seal enabled but arc_domain, "
			    "arc_selector, or arc_key not configured");
			return -1;
		}
	}

	if (auth_results_hdr_enabled || arc_seal_enabled) {
		acl_update_callback(arc_eom_update);
	}

	for (s = arc_symbols; *s; ++s) {
		acl_symbol_register(*s, MS_OFF_EOM, arc_verify_cb, AS_CACHE);
	}

	acl_symbol_register("auth_results", MS_OFF_EOM, auth_results_cb,
	    AS_CACHE);

	for (k = arc_static_keys, v = arc_static_values; *k && *v; ++k, ++v) {
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}

	return 0;
}

void
arc_fini(void)
{
	if (arc_seal_key_pem != NULL) {
		free(arc_seal_key_pem);
		arc_seal_key_pem = NULL;
	}
	arc_seal_enabled = 0;
	auth_results_hdr_enabled = 0;
}

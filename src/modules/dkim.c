#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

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

typedef struct dkim_sign_profile {
	char                     *dsp_domain;
	char                     *dsp_selector;
	char                     *dsp_key_path;
	char                     *dsp_key_pem;
	char                     *dsp_algorithm;
	char                     *dsp_canon;
	char                     *dsp_sign_headers;
	auth_sender_acl_t         dsp_sender_acl;
	struct dkim_sign_profile *dsp_next;
} dkim_sign_profile_t;

typedef struct dkim_domain_entry {
	char                      dde_match[256]; /* lowercased domain or ".suffix" */
	dkim_sign_profile_t      *dde_profiles;
	struct dkim_domain_entry *dde_next;
} dkim_domain_entry_t;

static auth_dkim_opts_t dkim_opts;
static pthread_rwlock_t dkim_lock = PTHREAD_RWLOCK_INITIALIZER;
static int dkim_sign_enabled;
static int dkim_sign_cb_registered;
static dkim_sign_profile_t *dkim_default_profile;
static dkim_domain_entry_t *dkim_domain_entries;

static void
dkim_profile_free_list(dkim_sign_profile_t *p)
{
	while (p != NULL) {
		dkim_sign_profile_t *next = p->dsp_next;
		free(p->dsp_domain);
		free(p->dsp_selector);
		free(p->dsp_key_path);
		free(p->dsp_key_pem);
		free(p->dsp_algorithm);
		free(p->dsp_canon);
		free(p->dsp_sign_headers);
		auth_sender_acl_free(&p->dsp_sender_acl);
		free(p);
		p = next;
	}
}

static void
dkim_entries_free(dkim_domain_entry_t *e)
{
	while (e != NULL) {
		dkim_domain_entry_t *next = e->dde_next;
		dkim_profile_free_list(e->dde_profiles);
		free(e);
		e = next;
	}
}

static int
dkim_parse_ips_var(auth_sender_acl_t *acl, var_t *v, const char *ctx_name)
{
	if (v == NULL)
		return 0;

	if (v->v_type == VT_STRING) {
		const char *s = (const char *)v->v_data;
		if (s == NULL || auth_sender_acl_add_cidr_str(acl, s) != 0) {
			log_error("dkim: invalid IP/CIDR \"%s\" in %s",
			    s ? s : "(null)", ctx_name);
			return -1;
		}
		return 0;
	}

	if (v->v_type == VT_ADDR) {
		const struct sockaddr_storage *ss =
		    (const struct sockaddr_storage *)v->v_data;
		if (ss == NULL || auth_sender_acl_add_addr(acl, ss) != 0) {
			log_error("dkim: invalid IP address in %s", ctx_name);
			return -1;
		}
		return 0;
	}

	if (v->v_type == VT_LIST) {
		ll_t *list = (ll_t *)v->v_data;
		ll_entry_t *pos;
		var_t *item;

		if (list == NULL || list->ll_size == 0) {
			log_error("dkim: empty IP/CIDR list in %s", ctx_name);
			return -1;
		}

		pos = LL_START(list);
		while ((item = ll_next(list, &pos)) != NULL) {
			if (item->v_type == VT_STRING) {
				const char *s = (const char *)item->v_data;
				if (s == NULL ||
				    auth_sender_acl_add_cidr_str(acl, s) != 0)
				{
					log_error("dkim: invalid IP/CIDR \"%s\" in %s",
					    s ? s : "(null)", ctx_name);
					return -1;
				}
			} else if (item->v_type == VT_ADDR) {
				const struct sockaddr_storage *ss =
				    (const struct sockaddr_storage *)item->v_data;
				if (ss == NULL ||
				    auth_sender_acl_add_addr(acl, ss) != 0)
				{
					log_error("dkim: invalid IP address in %s",
					    ctx_name);
					return -1;
				}
			} else {
				log_error("dkim: %s entries must be IP addresses or CIDR strings",
				    ctx_name);
				return -1;
			}
		}
		return 0;
	}

	log_error("dkim: %s must be an IP address, CIDR string, or list",
	    ctx_name);
	return -1;
}

static int
dkim_parse_ptrs_var(auth_sender_acl_t *acl, var_t *v, const char *ctx_name)
{
	if (v == NULL)
		return 0;

	if (v->v_type == VT_STRING) {
		const char *s = (const char *)v->v_data;
		if (s == NULL || auth_sender_acl_add_ptr(acl, s) != 0) {
			log_error("dkim: invalid PTR pattern \"%s\" in %s "
			    "(use hostname or \".suffix\")",
			    s ? s : "(null)", ctx_name);
			return -1;
		}
		return 0;
	}

	if (v->v_type == VT_LIST) {
		ll_t *list = (ll_t *)v->v_data;
		ll_entry_t *pos;
		var_t *item;

		if (list == NULL || list->ll_size == 0) {
			log_error("dkim: empty PTR list in %s", ctx_name);
			return -1;
		}

		pos = LL_START(list);
		while ((item = ll_next(list, &pos)) != NULL) {
			const char *s;
			if (item->v_type != VT_STRING) {
				log_error("dkim: %s entries must be PTR hostname strings",
				    ctx_name);
				return -1;
			}
			s = (const char *)item->v_data;
			if (s == NULL || auth_sender_acl_add_ptr(acl, s) != 0) {
				log_error("dkim: invalid PTR pattern \"%s\" in %s "
				    "(use hostname or \".suffix\")",
				    s ? s : "(null)", ctx_name);
				return -1;
			}
		}
		return 0;
	}

	log_error("dkim: %s must be a PTR hostname string or list", ctx_name);
	return -1;
}

static int
dkim_sender_acl_set_loopback(auth_sender_acl_t *acl)
{
	if (auth_sender_acl_add_cidr_str(acl, "127.0.0.0/8") != 0 ||
	    auth_sender_acl_add_cidr_str(acl, "::1") != 0)
		return -1;
	return 0;
}

static dkim_sign_profile_t *
dkim_profile_build(const char *domain, const char *selector,
    const char *key_path, const char *algorithm, const char *canon,
    const char *sign_headers, const auth_sender_acl_t *sender_acl)
{
	dkim_sign_profile_t *p;
	char *pem = NULL;
	const char *alg = (algorithm && *algorithm) ? algorithm : "rsa-sha256";
	const char *can = (canon && *canon) ? canon : "relaxed/relaxed";

	if (domain == NULL || *domain == '\0' ||
	    selector == NULL || *selector == '\0' ||
	    key_path == NULL || *key_path == '\0')
	{
		log_error("dkim: signing profile missing domain, selector, or key");
		return NULL;
	}

	if (util_file((char *)key_path, &pem) <= 0 || pem == NULL) {
		log_error("dkim: failed to read key %s", key_path);
		free(pem);
		return NULL;
	}

	if (auth_dkim_validate_key(pem, alg) != 0) {
		log_error("dkim: invalid private key %s for algorithm %s",
		    key_path, alg);
		free(pem);
		return NULL;
	}

	p = (dkim_sign_profile_t *)calloc(1, sizeof(*p));
	if (p == NULL) {
		free(pem);
		return NULL;
	}

	p->dsp_domain = strdup(domain);
	p->dsp_selector = strdup(selector);
	p->dsp_key_path = strdup(key_path);
	p->dsp_key_pem = pem;
	p->dsp_algorithm = strdup(alg);
	p->dsp_canon = strdup(can);
	p->dsp_sign_headers = (sign_headers && *sign_headers) ?
	    strdup(sign_headers) : NULL;

	if (p->dsp_domain == NULL || p->dsp_selector == NULL ||
	    p->dsp_key_path == NULL || p->dsp_algorithm == NULL ||
	    p->dsp_canon == NULL ||
	    (sign_headers && *sign_headers && p->dsp_sign_headers == NULL) ||
	    auth_sender_acl_copy(&p->dsp_sender_acl, sender_acl) != 0)
	{
		dkim_profile_free_list(p);
		return NULL;
	}

	return p;
}

static dkim_sign_profile_t *
dkim_profile_from_table(var_t *tbl, const char *default_domain,
    const char *global_alg, const char *global_canon,
    const char *global_headers, const auth_sender_acl_t *global_acl,
    int global_acl_explicit, int *used_loopback_default)
{
	char *domain, *selector, *key_path, *alg, *canon, *hdrs;
	var_t *ips_v, *ptrs_v;
	auth_sender_acl_t local_acl;
	const auth_sender_acl_t *use_acl;
	dkim_sign_profile_t *p;

	if (tbl == NULL || tbl->v_type != VT_TABLE) {
		log_error("dkim: dkim_sign_domain entry must be a table or list of tables");
		return NULL;
	}

	domain = (char *)vtable_get(tbl, "domain");
	if (domain == NULL || *domain == '\0')
		domain = (char *)default_domain;

	selector = (char *)vtable_get(tbl, "selector");
	key_path = (char *)vtable_get(tbl, "key");
	alg = (char *)vtable_get(tbl, "algorithm");
	if (alg == NULL || *alg == '\0')
		alg = (char *)global_alg;
	canon = (char *)vtable_get(tbl, "canonicalization");
	if (canon == NULL || *canon == '\0')
		canon = (char *)global_canon;
	hdrs = (char *)vtable_get(tbl, "sign_headers");
	if (hdrs == NULL || *hdrs == '\0')
		hdrs = (char *)global_headers;

	auth_sender_acl_init(&local_acl);
	ips_v = vtable_lookup(tbl, "sign_ips");
	ptrs_v = vtable_lookup(tbl, "sign_ptrs");
	if (ips_v != NULL || ptrs_v != NULL) {
		if (dkim_parse_ips_var(&local_acl, ips_v, "sign_ips") != 0 ||
		    dkim_parse_ptrs_var(&local_acl, ptrs_v, "sign_ptrs") != 0)
		{
			auth_sender_acl_free(&local_acl);
			return NULL;
		}
		use_acl = &local_acl;
	} else {
		use_acl = global_acl;
		if (!global_acl_explicit && used_loopback_default != NULL)
			*used_loopback_default = 1;
	}

	p = dkim_profile_build(domain, selector, key_path, alg, canon, hdrs,
	    use_acl);
	auth_sender_acl_free(&local_acl);
	return p;
}

static int
dkim_load_signing_config(dkim_domain_entry_t **entries_out,
    dkim_sign_profile_t **default_out, int *enabled_out)
{
	dkim_domain_entry_t *entries = NULL;
	dkim_sign_profile_t *def = NULL;
	VAR_INT_T *iv;
	char *global_domain, *global_selector, *global_key;
	char *global_alg, *global_canon, *global_headers;
	var_t *cf_root, *global_ips_v, *global_ptrs_v;
	auth_sender_acl_t global_acl;
	int global_acl_explicit = 0;
	int used_loopback_default = 0;
	var_t *domains_tbl;
	int sign_flag = 0;

	*entries_out = NULL;
	*default_out = NULL;
	*enabled_out = 0;

	auth_sender_acl_init(&global_acl);

	global_alg = (char *)cf_get_value(VT_STRING, "dkim_algorithm", NULL);
	global_canon = (char *)cf_get_value(VT_STRING, "dkim_canonicalization", NULL);
	global_headers = (char *)cf_get_value(VT_STRING, "dkim_sign_headers", NULL);

	cf_root = cf_get(VT_TABLE, NULL);
	global_ips_v = cf_root ? vtable_lookup(cf_root, "dkim_sign_ips") : NULL;
	global_ptrs_v = cf_root ? vtable_lookup(cf_root, "dkim_sign_ptrs") : NULL;
	if (global_ips_v != NULL || global_ptrs_v != NULL) {
		global_acl_explicit = 1;
		if (dkim_parse_ips_var(&global_acl, global_ips_v,
		        "dkim_sign_ips") != 0 ||
		    dkim_parse_ptrs_var(&global_acl, global_ptrs_v,
		        "dkim_sign_ptrs") != 0)
			goto error;
	} else {
		if (dkim_sender_acl_set_loopback(&global_acl) != 0)
			goto error;
	}

	/* 1. Load per-domain signing table: dkim_sign_domain["example.org"] = ... */
	domains_tbl = cf_get(VT_TABLE, "dkim_sign_domain", NULL);
	if (domains_tbl != NULL && domains_tbl->v_data != NULL) {
		ht_t *ht = (ht_t *)domains_tbl->v_data;
		ht_pos_t pos;
		var_t *entry;

		ht_start(ht, &pos);
		while ((entry = ht_next(ht, &pos)) != NULL) {
			dkim_domain_entry_t *de;
			dkim_sign_profile_t **tail;
			const char *d_default;

			if (entry->v_name == NULL || *entry->v_name == '\0')
				continue;

			de = (dkim_domain_entry_t *)calloc(1, sizeof(*de));
			if (de == NULL)
				goto error;

			snprintf(de->dde_match, sizeof(de->dde_match), "%s",
			    entry->v_name);
			util_tolower(de->dde_match);

			/* Default d= strips leading '.' on wildcard entries */
			d_default = (de->dde_match[0] == '.') ?
			    de->dde_match + 1 : de->dde_match;
			tail = &de->dde_profiles;

			if (entry->v_type == VT_TABLE) {
				dkim_sign_profile_t *p = dkim_profile_from_table(
				    entry, d_default, global_alg, global_canon,
				    global_headers, &global_acl,
				    global_acl_explicit,
				    &used_loopback_default);
				if (p == NULL) {
					free(de);
					goto error;
				}
				*tail = p;
			} else if (entry->v_type == VT_LIST) {
				ll_t *list = (ll_t *)entry->v_data;
				ll_entry_t *lpos;
				var_t *item;

				if (list == NULL || list->ll_size == 0) {
					log_error("dkim: empty profile list for "
					    "dkim_sign_domain[\"%s\"]",
					    entry->v_name);
					free(de);
					goto error;
				}

				lpos = LL_START(list);
				while ((item = ll_next(list, &lpos)) != NULL) {
					dkim_sign_profile_t *p =
					    dkim_profile_from_table(item,
					        d_default, global_alg,
					        global_canon, global_headers,
					        &global_acl,
					        global_acl_explicit,
					        &used_loopback_default);
					if (p == NULL) {
						dkim_profile_free_list(de->dde_profiles);
						free(de);
						goto error;
					}
					*tail = p;
					tail = &p->dsp_next;
				}
			} else {
				log_error("dkim: invalid value for "
				    "dkim_sign_domain[\"%s\"]", entry->v_name);
				free(de);
				goto error;
			}

			de->dde_next = entries;
			entries = de;
		}
	}

	/* 2. Load legacy scalar dkim_sign / dkim_domain / dkim_selector / dkim_key */
	iv = (VAR_INT_T *)cf_get_value(VT_INT, "dkim_sign", NULL);
	sign_flag = (iv != NULL && *iv != 0);

	global_domain = (char *)cf_get_value(VT_STRING, "dkim_domain", NULL);
	global_selector = (char *)cf_get_value(VT_STRING, "dkim_selector", NULL);
	global_key = (char *)cf_get_value(VT_STRING, "dkim_key", NULL);

	if (sign_flag) {
		if (global_domain && *global_domain &&
		    global_selector && *global_selector &&
		    global_key && *global_key)
		{
			def = dkim_profile_build(global_domain, global_selector,
			    global_key, global_alg, global_canon, global_headers,
			    &global_acl);
			if (def == NULL)
				goto error;
			if (!global_acl_explicit)
				used_loopback_default = 1;
		} else if (entries == NULL) {
			log_error("dkim: dkim_sign enabled but dkim_domain, "
			    "dkim_selector, or dkim_key not configured");
			goto error;
		}
	}

	if (used_loopback_default && (entries != NULL || def != NULL)) {
		log_notice("dkim: neither dkim_sign_ips nor dkim_sign_ptrs "
		    "configured; restricting signing to loopback "
		    "(127.0.0.0/8, ::1)");
	}

	auth_sender_acl_free(&global_acl);
	*entries_out = entries;
	*default_out = def;
	*enabled_out = (entries != NULL || def != NULL);
	return 0;

error:
	auth_sender_acl_free(&global_acl);
	dkim_entries_free(entries);
	dkim_profile_free_list(def);
	return -1;
}

static dkim_sign_profile_t *
dkim_lookup_profiles_locked(const char *from_domain)
{
	dkim_domain_entry_t *e;
	dkim_domain_entry_t *best_wild = NULL;
	size_t best_wild_len = 0;

	if (from_domain != NULL && *from_domain != '\0' &&
	    dkim_domain_entries != NULL)
	{
		size_t dlen = strlen(from_domain);
		for (e = dkim_domain_entries; e != NULL; e = e->dde_next) {
			if (e->dde_match[0] == '.') {
				size_t slen = strlen(e->dde_match);
				if ((dlen >= slen &&
				     strcasecmp(from_domain + (dlen - slen),
				         e->dde_match) == 0) ||
				    strcasecmp(from_domain, e->dde_match + 1) == 0)
				{
					if (slen > best_wild_len) {
						best_wild = e;
						best_wild_len = slen;
					}
				}
			} else if (strcasecmp(from_domain, e->dde_match) == 0) {
				return e->dde_profiles;
			}
		}
		if (best_wild != NULL)
			return best_wild->dde_profiles;
	}

	return dkim_default_profile;
}

static int
dkim_reload(void)
{
	dkim_domain_entry_t *new_entries = NULL, *old_entries = NULL;
	dkim_sign_profile_t *new_default = NULL, *old_default = NULL;
	int new_enabled = 0;

	if (dkim_load_signing_config(&new_entries, &new_default, &new_enabled) != 0) {
		log_error("dkim: reload failed; keeping existing signing keys");
		return -1;
	}

	pthread_rwlock_wrlock(&dkim_lock);
	old_entries = dkim_domain_entries;
	old_default = dkim_default_profile;
	dkim_domain_entries = new_entries;
	dkim_default_profile = new_default;
	dkim_sign_enabled = new_enabled;
	pthread_rwlock_unlock(&dkim_lock);

	dkim_entries_free(old_entries);
	dkim_profile_free_list(old_default);

	log_info("dkim: reloaded signing keys");
	return 0;
}

static int
dkim_verify_cb(proxy_stage_t stage, char *name, var_t *attrs)
{
	const char *headers = NULL;
	const char *body = NULL;
	size_t headers_size = 0;
	size_t body_size = 0;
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

	if (proxy_get_headers(attrs, &headers, &headers_size) != 0 ||
	    proxy_get_body(attrs, &body, &body_size) != 0)
	{
		log_error("dkim: failed to read headers/body");
		return -1;
	}

	if (auth_dkim_verify(auth_dns_default(),
	    headers, headers_size,
	    body, body_size,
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

	log_message(LOG_INFO, attrs,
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
dkim_sign_update(proxy_stage_t stage, acl_action_type_t at, var_t *mailspec)
{
	msgbuf_t *mb;
	const char *headers = NULL;
	const char *body = NULL;
	size_t headers_size = 0;
	size_t body_size = 0;
	auth_headers_t parsed_hdrs;
	char **from_domains = NULL;
	int from_count = 0;
	const char *from_domain = NULL;
	struct sockaddr_storage *client_ip;
	const char *client_ip_str;
	dkim_sign_profile_t *profiles, *p;
	int insert_idx = 0;
	int rc = 0;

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

	mb = proxy_get_msgbuf(mailspec);
	if (mb == NULL)
		return 0;

	client_ip = (struct sockaddr_storage *)vtable_get(mailspec, "hostaddr");
	client_ip_str = (const char *)vtable_get(mailspec, "hostaddr_str");
	if (client_ip == NULL) {
		log_message(LOG_INFO, mailspec,
		    "dkim: skipping signing: missing client hostaddr");
		return 0;
	}

	if (proxy_get_headers(mailspec, &headers, &headers_size) != 0 ||
	    proxy_get_body(mailspec, &body, &body_size) != 0)
	{
		log_error("dkim: failed to read headers/body for signing");
		return -1;
	}

	pthread_rwlock_rdlock(&dkim_lock);

	if (!dkim_sign_enabled) {
		pthread_rwlock_unlock(&dkim_lock);
		return 0;
	}

	if (dkim_domain_entries != NULL) {
		memset(&parsed_hdrs, 0, sizeof(parsed_hdrs));
		if (auth_headers_parse(headers, headers_size, &parsed_hdrs) == 0) {
			if (auth_extract_from_domains(&parsed_hdrs,
			    &from_domains, &from_count) == 0 &&
			    from_count == 1)
			{
				from_domain = from_domains[0];
			}
			auth_headers_free(&parsed_hdrs);
		}
		if (from_count > 1) {
			/* Never sign messages with multiple distinct From: domains */
			log_message(LOG_INFO, mailspec,
			    "dkim: skipping signing for multi-domain From header (%d domains)",
			    from_count);
			auth_string_array_free(from_domains, from_count);
			pthread_rwlock_unlock(&dkim_lock);
			return 0;
		}
	}

	profiles = dkim_lookup_profiles_locked(from_domain);
	if (profiles == NULL) {
		auth_string_array_free(from_domains, from_count);
		pthread_rwlock_unlock(&dkim_lock);
		return 0;
	}

	for (p = profiles; p != NULL; p = p->dsp_next) {
		auth_dkim_sign_cfg_t cfg;
		char *sig_value = NULL;
		char matched_ptr[256];

		matched_ptr[0] = '\0';
		if (!auth_sender_acl_check(auth_dns_default(),
		    &p->dsp_sender_acl, client_ip,
		    matched_ptr, sizeof(matched_ptr)))
		{
			log_message(LOG_INFO, mailspec,
			    "dkim: skipping signing domain=%s selector=%s: "
			    "unauthorized sender ip=%s",
			    p->dsp_domain, p->dsp_selector,
			    client_ip_str ? client_ip_str : "(unknown)");
			continue;
		}

		memset(&cfg, 0, sizeof(cfg));
		cfg.domain = p->dsp_domain;
		cfg.selector = p->dsp_selector;
		cfg.private_key_pem = p->dsp_key_pem;
		cfg.algorithm = p->dsp_algorithm;
		cfg.canon = p->dsp_canon;
		cfg.sign_headers = p->dsp_sign_headers;

		if (auth_dkim_sign(&cfg,
		    headers, headers_size,
		    body, body_size,
		    &sig_value) != 0)
		{
			log_error("dkim: auth_dkim_sign failed domain=%s selector=%s alg=%s",
			    cfg.domain, cfg.selector, cfg.algorithm);
			rc = -1;
			break;
		}

		if (msgbuf_insert_header(mb, (long)insert_idx,
		    "DKIM-Signature", sig_value) != 0)
		{
			log_error("dkim: msgbuf_insert_header failed");
			free(sig_value);
			rc = -1;
			break;
		}

		if (matched_ptr[0] != '\0') {
			log_message(LOG_INFO, mailspec,
			    "dkim: signed domain=%s selector=%s algorithm=%s "
			    "sender=%s ptr=%s",
			    cfg.domain, cfg.selector, cfg.algorithm,
			    client_ip_str ? client_ip_str : "(unknown)",
			    matched_ptr);
		} else {
			log_message(LOG_INFO, mailspec,
			    "dkim: signed domain=%s selector=%s algorithm=%s "
			    "sender=%s",
			    cfg.domain, cfg.selector, cfg.algorithm,
			    client_ip_str ? client_ip_str : "(unknown)");
		}

		free(sig_value);
		insert_idx++;
	}

	auth_string_array_free(from_domains, from_count);
	pthread_rwlock_unlock(&dkim_lock);
	return rc;
}

MOPHER_MODULE_EXPORT int
mopher_dkim_init(void)
{
	char **k, **v, **s;
	VAR_INT_T *iv;
	dkim_domain_entry_t *entries = NULL;
	dkim_sign_profile_t *def = NULL;
	int enabled = 0;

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

	if (dkim_load_signing_config(&entries, &def, &enabled) != 0)
		return -1;

	pthread_rwlock_wrlock(&dkim_lock);
	dkim_entries_free(dkim_domain_entries);
	dkim_profile_free_list(dkim_default_profile);
	dkim_domain_entries = entries;
	dkim_default_profile = def;
	dkim_sign_enabled = enabled;
	pthread_rwlock_unlock(&dkim_lock);

	if (enabled) {
		if (!dkim_sign_cb_registered) {
			acl_update_callback(dkim_sign_update);
			dkim_sign_cb_registered = 1;
		}
		proxy_reload_callback(dkim_reload);
	}

	for (s = dkim_symbols; *s; ++s) {
		acl_symbol_register(*s, MS_OFF_EOM, dkim_verify_cb, AS_CACHE);
	}

	for (k = dkim_static_keys, v = dkim_static_values; *k && *v; ++k, ++v) {
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_dkim_fini(void)
{
	pthread_rwlock_wrlock(&dkim_lock);
	dkim_entries_free(dkim_domain_entries);
	dkim_domain_entries = NULL;
	dkim_profile_free_list(dkim_default_profile);
	dkim_default_profile = NULL;
	dkim_sign_enabled = 0;
	dkim_sign_cb_registered = 0;
	pthread_rwlock_unlock(&dkim_lock);
}

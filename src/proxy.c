#include <config.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <mopher.h>

#define PROXY_BACKLOG 128
#define IDLEN 17

#define MSN_INIT       "init"
#define MSN_CONNECT    "connect"
#define MSN_UNKNOWN    "unknown"
#define MSN_HELO       "helo"
#define MSN_ENVFROM    "envfrom"
#define MSN_ENVRCPT    "envrcpt"
#define MSN_DATA       "data"
#define MSN_HEADER     "header"
#define MSN_EOH        "eoh"
#define MSN_BODY       "body"
#define MSN_EOM        "eom"
#define MSN_ABORT      "abort"
#define MSN_CLOSE      "close"
#define MSN_DELIVERED  "delivered"

static proxy_symbol_t proxy_symbols[] = {
	{ "proxy_ctx",        MS_ANY | MS_INIT },
	{ "action",           MS_OFF_CONNECT },
	{ "id",               MS_ANY | MS_INIT },
	{ "stage",            MS_ANY | MS_INIT },
	{ "stagename",        MS_ANY | MS_INIT },
	{ "laststage",        MS_ANY },
	{ "unknown_command",  MS_UNKNOWN },
	{ "received",         MS_ANY | MS_INIT },
	{ "server_name",      MS_ANY | MS_INIT },
	{ "server_version",   MS_ANY | MS_INIT },
	{ "daemon_name",      MS_ANY | MS_INIT },
	{ "local_addr",       MS_ANY },
	{ "local_port",       MS_ANY },
	{ "hostaddr",         MS_ANY },
	{ "hostaddr_str",     MS_ANY },
	{ "hostport",         MS_ANY },
	{ "ipv6",             MS_ANY },
	{ "hostname",         MS_ANY },
	{ "client_resolve",   MS_ANY },
	{ "origin",           MS_ANY },
	{ "protocol",         MS_ANY },
	{ "tls_active",       MS_ANY },
	{ "tls_version",      MS_ANY },
	{ "tls_cipher",       MS_ANY },
	{ "tls_cipher_bits",  MS_ANY },
	{ "tls_cert_subject", MS_ANY },
	{ "tls_cert_issuer",  MS_ANY },
	{ "tls_verify",       MS_ANY },
	{ "helo",             MS_OFF_HELO },
	{ "envfrom",          MS_OFF_ENVFROM },
	{ "envfrom_addr",     MS_OFF_ENVFROM },
	{ "envfrom_domain",   MS_OFF_ENVFROM },
	{ "envrcpt",          MS_OFF_ENVRCPT },
	{ "envrcpt_addr",     MS_OFF_ENVRCPT },
	{ "envrcpt_domain",   MS_OFF_ENVRCPT },
	{ "recipients",       MS_OFF_ENVRCPT },
	{ "recipient_list",   MS_OFF_DATA },
	{ "header_name",      MS_HEADER },
	{ "header_value",     MS_HEADER },
	{ "headers",          MS_OFF_EOH },
	{ "headers_size",     MS_OFF_EOH },
	{ "message_id",       MS_OFF_EOH },
	{ "queue_id",         MS_OFF_DATA },
	{ "backend_queue_id", MS_CLOSE | MS_DELIVERED },
	{ "subject",          MS_OFF_EOH },
	{ "body_size",        MS_OFF_EOM },
	{ "message_size",     MS_OFF_EOM },
	{ "eom_complete",     MS_ANY },
	{ NULL, 0 }
};

/* Global proxy state */
static int proxy_running_flag = 1;
static pthread_mutex_t proxy_running_mutex = PTHREAD_MUTEX_INITIALIZER;
static int proxy_initialized;

int
proxy_is_running(void)
{
	int running;

	pthread_mutex_lock(&proxy_running_mutex);
	running = proxy_running_flag;
	pthread_mutex_unlock(&proxy_running_mutex);

	return running;
}

static void
proxy_set_running(int running)
{
	pthread_mutex_lock(&proxy_running_mutex);
	proxy_running_flag = running;
	pthread_mutex_unlock(&proxy_running_mutex);
}

static unsigned int proxy_random_seed;
static pthread_mutex_t proxy_random_mutex = PTHREAD_MUTEX_INITIALIZER;
static const char proxy_alpha62[] =
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

static SSL_CTX *proxy_server_tls_ctx;
static pthread_mutex_t proxy_tls_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct proxy_reload_node {
	proxy_reload_cb_t         prn_cb;
	struct proxy_reload_node *prn_next;
} proxy_reload_node_t;

static pthread_mutex_t proxy_reload_mutex = PTHREAD_MUTEX_INITIALIZER;
static proxy_reload_node_t *proxy_reload_cbs;

/* Backend route descriptor (global default or per-domain override) */
typedef struct proxy_route {
	char                 pr_domain[256]; /* "" for default, lowercased domain or ".suffix" */
	sock_rr_t            pr_rr;
	int                  pr_rr_init;
	SSL_CTX             *pr_tls_ctx;
	int                  pr_owns_tls_ctx;
	backend_tls_mode_t   pr_tls_mode;
	char                 pr_sni[256];
	int                  pr_tls_verify;
	char                 pr_tls_ca[512];
	char                 pr_tls_ciphers[512];
	char                 pr_tls_min_ver[32];
	int                  pr_custom_tls;
	int                  pr_xforward;
	int                  pr_proxy_proto;
	int                  pr_timeout;
	char                 pr_helo_name[256];
	struct proxy_route  *pr_next;
} proxy_route_t;

static proxy_route_t  proxy_default_route;
static proxy_route_t *proxy_domain_routes;

typedef struct proxy_listener {
	int   pl_fd;
	int   pl_smtps;
	char *pl_uri;
} proxy_listener_t;

static proxy_listener_t *proxy_listeners;
static size_t            proxy_listener_count;
static int proxy_wake_pipe[2] = { -1, -1 };

/* Connection tracking and clean thread joining */
typedef struct proxy_worker_node {
	pthread_t                 pwn_tid;
	int                       pwn_done;
	struct proxy_worker_node *pwn_next;
} proxy_worker_node_t;

typedef struct proxy_worker_arg {
	int                      pwa_fd;
	int                      pwa_smtps;
	struct sockaddr_storage  pwa_src;
	struct sockaddr_storage  pwa_dst;
	char                     pwa_ip[INET6_ADDRSTRLEN];
	proxy_worker_node_t     *pwa_node;
} proxy_worker_arg_t;

static pthread_mutex_t proxy_conn_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  proxy_conn_cond  = PTHREAD_COND_INITIALIZER;
static int             proxy_active_conns;
static sht_t           proxy_ip_conns;
static int             proxy_ip_conns_init;
static proxy_worker_node_t *proxy_workers;

/* =========================================================================
 * Helpers: ID, Origin, rDNS, TLS Info, Reply Formatting
 * ========================================================================= */

static int
proxy_get_id(char *id, size_t len)
{
	struct timeval tv;
	unsigned long long x;
	unsigned int rnd;
	int i = 0;

	if (len < IDLEN)
		return -1;
	if (gettimeofday(&tv, NULL))
		return -1;

	memset(id, 0, len);

	pthread_mutex_lock(&proxy_random_mutex);
	rnd = (unsigned int)rand_r(&proxy_random_seed);
	pthread_mutex_unlock(&proxy_random_mutex);

	x = rnd;
	for (; i < 5; ++i) {
		id[i] = proxy_alpha62[x % 62];
		x /= 62;
	}

	x = ((unsigned long long)(uint64_t)tv.tv_sec << 32) |
	    (unsigned long long)(uint32_t)tv.tv_usec;
	for (; i < 16; ++i) {
		id[i] = proxy_alpha62[x % 62];
		x /= 62;
	}

	return 0;
}

static int
proxy_origin(char *buffer, int size, const char *hostname, const char *hostaddr)
{
	size_t len;

	if (buffer == NULL || size <= 0 || hostaddr == NULL)
		return -1;

	if (hostname != NULL && hostname[0] != '\0' &&
	    strcmp(hostaddr, "(null)") != 0 &&
	    !(hostname[0] == '[' && strncmp(hostname + 1, hostaddr, strlen(hostaddr)) == 0))
	{
		int r = regdom_punycode(buffer, size, (char *)hostname);
		if (r == -1)
			log_error("proxy_origin: regdom failed");
		return r;
	}

	len = strlen(hostaddr);
	if (len >= (size_t)size)
		return -1;

	memcpy(buffer, hostaddr, len + 1);
	return (int)len;
}

static uint16_t
sockaddr_port(const struct sockaddr_storage *ss)
{
	if (ss == NULL)
		return 0;
	if (ss->ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)ss)->sin_port);
	if (ss->ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
	return 0;
}

static void
proxy_rdns(const struct sockaddr_storage *ss, const char *hostaddr_str,
    char *hostname, size_t hlen, char *resolve, size_t rlen)
{
	socklen_t salen;
	int e;
	struct addrinfo hints, *ai = NULL, *cur;
	int matched = 0;

	snprintf(hostname, hlen, "[%s]", hostaddr_str ? hostaddr_str : "unknown");
	snprintf(resolve, rlen, "NONE");

	if (!cf_rdns_lookup || ss == NULL)
		return;

	if (ss->ss_family == AF_INET)
		salen = sizeof(struct sockaddr_in);
	else if (ss->ss_family == AF_INET6)
		salen = sizeof(struct sockaddr_in6);
	else
		return;

	e = getnameinfo((const struct sockaddr *)ss, salen,
	    hostname, (socklen_t)hlen, NULL, 0, NI_NAMEREQD);
	if (e != 0) {
		snprintf(hostname, hlen, "[%s]", hostaddr_str ? hostaddr_str : "unknown");
		if (e == EAI_AGAIN)
			snprintf(resolve, rlen, "TEMP");
		else
			snprintf(resolve, rlen, "FAIL");
		return;
	}

	/* Forward-confirm rDNS (FCrDNS) */
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = ss->ss_family;
	hints.ai_socktype = SOCK_STREAM;

	e = getaddrinfo(hostname, NULL, &hints, &ai);
	if (e != 0) {
		snprintf(resolve, rlen, (e == EAI_AGAIN) ? "TEMP" : "FORGED");
		return;
	}

	for (cur = ai; cur != NULL; cur = cur->ai_next) {
		if (cur->ai_family == AF_INET && ss->ss_family == AF_INET) {
			const struct sockaddr_in *a = (const struct sockaddr_in *)cur->ai_addr;
			const struct sockaddr_in *b = (const struct sockaddr_in *)ss;
			if (a->sin_addr.s_addr == b->sin_addr.s_addr) {
				matched = 1;
				break;
			}
		} else if (cur->ai_family == AF_INET6 && ss->ss_family == AF_INET6) {
			const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)cur->ai_addr;
			const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)ss;
			if (memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(a->sin6_addr)) == 0) {
				matched = 1;
				break;
			}
		}
	}
	freeaddrinfo(ai);

	snprintf(resolve, rlen, "%s", matched ? "OK" : "FORGED");
}

static void
extract_uri_host(const char *uri, char *out, size_t out_size)
{
	const char *at;

	out[0] = '\0';
	if (uri == NULL)
		return;

	if (strncmp(uri, "inet:", 5) != 0)
		return;

	at = strchr(uri + 5, '@');
	if (at == NULL || at[1] == '\0')
		return;

	snprintf(out, out_size, "%s", at + 1);
}

static int
proxy_update_tls_symbols(proxy_session_t *ps)
{
	tls_info_t info;
	VAR_INT_T active, bits;
	const char *proto;

	tls_conn_get_info(&ps->ps_client, &info);

	active = info.ti_active;
	bits = info.ti_cipher_bits;

	if (info.ti_active)
		proto = "ESMTPS";
	else if (ps->ps_esmtp)
		proto = "ESMTP";
	else
		proto = "SMTP";

	return vtable_setv(ps->ps_table,
	    VT_STRING, "protocol", (void *)proto, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "tls_active", &active, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "tls_version", info.ti_version[0] ? info.ti_version : NULL,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "tls_cipher", info.ti_cipher[0] ? info.ti_cipher : NULL,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "tls_cipher_bits", &bits, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "tls_cert_subject",
	        info.ti_cert_subject[0] ? info.ti_cert_subject : NULL,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "tls_cert_issuer",
	        info.ti_cert_issuer[0] ? info.ti_cert_issuer : NULL,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "tls_verify", info.ti_verify, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL);
}

static int
proxy_body_symbol_cb(proxy_stage_t stage, char *name, var_t *mailspec)
{
	const char *body = NULL;
	size_t len = 0;

	(void)stage;
	(void)name;

	if (proxy_get_body(mailspec, &body, &len) != 0)
		return -1;

	return vtable_set_new(mailspec, VT_STRING, "body", (void *)body, VF_KEEP);
}

/* =========================================================================
 * Public Helpers for ACL Actions & Modules
 * ========================================================================= */

int
proxy_set_reply(var_t *mailspec, char *code, char *xcode, char *message)
{
	proxy_session_t *ps;

	ps = vtable_get(mailspec, "proxy_ctx");
	if (ps == NULL) {
		log_error("proxy_set_reply: proxy_ctx not set");
		return -1;
	}

	snprintf(ps->ps_reply_code, sizeof(ps->ps_reply_code), "%s",
	    code ? code : "");
	snprintf(ps->ps_reply_xcode, sizeof(ps->ps_reply_xcode), "%s",
	    xcode ? xcode : "");
	snprintf(ps->ps_reply_msg, sizeof(ps->ps_reply_msg), "%s",
	    message ? message : "");
	ps->ps_reply_set = 1;

	log_message(LOG_DEBUG, mailspec, "set_reply: rcode=%s xcode=%s message=%s",
	    ps->ps_reply_code,
	    ps->ps_reply_xcode[0] ? ps->ps_reply_xcode : "(none)",
	    ps->ps_reply_msg);

	return 0;
}

int
proxy_client_alive(var_t *mailspec)
{
	proxy_session_t *ps;

	ps = vtable_get(mailspec, "proxy_ctx");
	if (ps == NULL)
		return 0;

	return tls_conn_peer_alive(&ps->ps_client);
}

msgbuf_t *
proxy_get_msgbuf(var_t *mailspec)
{
	proxy_session_t *ps;

	if (mailspec == NULL)
		return NULL;
	ps = vtable_get(mailspec, "proxy_ctx");
	if (ps == NULL)
		return NULL;
	return ps->ps_msg;
}

int
proxy_get_headers(var_t *mailspec, const char **out, size_t *out_len)
{
	msgbuf_t *mb = proxy_get_msgbuf(mailspec);

	if (mb == NULL) {
		char *h = vtable_get(mailspec, "headers");
		VAR_INT_T *hs = vtable_get(mailspec, "headers_size");
		if (out)
			*out = h ? h : "";
		if (out_len)
			*out_len = (hs && *hs > 0) ? (size_t)*hs : 0;
		return 0;
	}
	return msgbuf_headers_serialize(mb, out, out_len);
}

int
proxy_get_body(var_t *mailspec, const char **out, size_t *out_len)
{
	msgbuf_t *mb = proxy_get_msgbuf(mailspec);

	if (mb == NULL) {
		char *b = vtable_get(mailspec, "body");
		VAR_INT_T *bs = vtable_get(mailspec, "body_size");
		if (out)
			*out = b ? b : "";
		if (out_len)
			*out_len = (bs && *bs > 0) ? (size_t)*bs : 0;
		return 0;
	}
	return msgbuf_body_view(mb, out, out_len);
}

/* =========================================================================
 * Session Lifecycle & Stage Dispatch
 * ========================================================================= */

static void
proxy_clear_reply(proxy_session_t *ps)
{
	ps->ps_reply_set = 0;
	ps->ps_reply_code[0] = '\0';
	ps->ps_reply_xcode[0] = '\0';
	ps->ps_reply_msg[0] = '\0';
}

static int
proxy_send_reply_raw(proxy_session_t *ps, const char *code, const char *xcode,
    const char *msg)
{
	if (xcode != NULL && *xcode != '\0')
		return tls_conn_printf(&ps->ps_client, "%s %s %s\r\n",
		    code, xcode, msg ? msg : "");
	return tls_conn_printf(&ps->ps_client, "%s %s\r\n",
	    code, msg ? msg : "");
}

static int
proxy_send_smtp_reply(proxy_session_t *ps, const smtp_reply_t *reply)
{
	char codebuf[8];

	snprintf(codebuf, sizeof(codebuf), "%03d", reply->sr_code);
	return proxy_send_reply_raw(ps, codebuf,
	    reply->sr_xcode[0] ? reply->sr_xcode : NULL,
	    reply->sr_text[0] ? reply->sr_text : "Ok");
}

static int
proxy_send_verdict(proxy_session_t *ps, acl_action_type_t action,
    proxy_stage_t stage)
{
	if (ps->ps_reply_set && ps->ps_reply_code[0] != '\0') {
		return proxy_send_reply_raw(ps, ps->ps_reply_code,
		    ps->ps_reply_xcode[0] ? ps->ps_reply_xcode : NULL,
		    ps->ps_reply_msg);
	}

	switch (action) {
	case ACL_REJECT:
		if (stage == MS_CONNECT)
			return proxy_send_reply_raw(ps, "554", "5.7.1",
			    "Connection rejected");
		return proxy_send_reply_raw(ps, "550", "5.7.1",
		    "Message rejected");

	case ACL_GREYLIST:
		return proxy_send_reply_raw(ps, "451", "4.7.1",
		    "Greylisted, please try again later");

	case ACL_TEMPFAIL:
	case ACL_ERROR:
	default:
		if (stage == MS_CONNECT)
			return proxy_send_reply_raw(ps, "421", "4.7.1",
			    "Temporary failure, please try again later");
		return proxy_send_reply_raw(ps, "451", "4.7.1",
		    "Temporary failure, please try again later");

	case ACL_DISCARD:
		return proxy_send_reply_raw(ps, "250", "2.0.0", "Ok");
	}
}

static int
proxy_enter_stage(proxy_session_t *ps, proxy_stage_t stage, char *stagename)
{
	VAR_INT_T st = (VAR_INT_T)stage;

	if (stage != MS_INIT) {
		if (vtable_rename(ps->ps_table, "stage", "laststage")) {
			log_error("proxy_enter_stage: vtable_rename failed");
			return -1;
		}
	}

	if (vtable_setv(ps->ps_table,
	    VT_POINTER, "proxy_ctx", ps, VF_KEEP,
	    VT_INT,     "stage", &st, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING,  "stagename", stagename, VF_KEEP,
	    VT_NULL))
	{
		log_error("proxy_enter_stage: vtable_setv failed");
		return -1;
	}

	if (cf_watchdog_stage_timeout && stage != MS_INIT)
		watchdog(ps->ps_table, stagename);

	return 0;
}

static acl_action_type_t
proxy_eval_acl(proxy_session_t *ps, proxy_stage_t stage, char *stagename)
{
	acl_action_type_t action;
	VAR_INT_T action_int;

	proxy_clear_reply(ps);

	if (proxy_enter_stage(ps, stage, stagename) != 0)
		return ACL_TEMPFAIL;

	/* Short-circuit if earlier stage issued ACL_ACCEPT */
	if ((ps->ps_accept_conn || ps->ps_accept_helo || ps->ps_accept_msg) &&
	    stage != MS_CLOSE && stage != MS_ABORT && stage != MS_INIT)
	{
		action = ACL_ACCEPT;
	} else {
		action = acl(stage, stagename, ps->ps_table, 0);
	}

	action_int = action;
	if (vtable_setv(ps->ps_table, VT_INT, "action", &action_int,
	    VF_KEEPNAME | VF_COPYDATA, VT_NULL))
	{
		log_error("proxy_eval_acl: vtable_setv failed");
		return ACL_TEMPFAIL;
	}

	/*
	 * Run acl_update hooks:
	 *  - At MS_EOM (when accepted/continued), base/dkim/arc stamp headers
	 *    into msgbuf before DATA is streamed to the backend.
	 *  - At MS_CLOSE, dblog writes the session log.
	 *  - Post-delivery MS_DELIVERED is fired separately after backend 250.
	 */
	acl_update(stage, action, ps->ps_table);

	switch (action) {
	case ACL_NONE:
	case ACL_CONTINUE:
		return action;

	case ACL_ACCEPT:
		if (stage == MS_CONNECT)
			ps->ps_accept_conn = 1;
		else if (stage == MS_HELO)
			ps->ps_accept_helo = 1;
		else if (stage != MS_CLOSE && stage != MS_ABORT && stage != MS_INIT)
			ps->ps_accept_msg = 1;
		log_message(LOG_INFO, ps->ps_table, "message accepted");
		return ACL_ACCEPT;

	case ACL_REJECT:
		log_message(LOG_INFO, ps->ps_table, "message rejected");
		return ACL_REJECT;

	case ACL_DISCARD:
		log_message(LOG_INFO, ps->ps_table, "message discarded");
		return ACL_DISCARD;

	case ACL_TEMPFAIL:
		log_message(LOG_INFO, ps->ps_table, "message temporary failed");
		return ACL_TEMPFAIL;

	case ACL_GREYLIST:
		log_message(LOG_INFO, ps->ps_table, "message greylisted");
		return ACL_GREYLIST;

	case ACL_ERROR:
	default:
		log_message(LOG_ERR, ps->ps_table, "acl error: tempfail");
		return ACL_TEMPFAIL;
	}
}

static void
proxy_session_clear_msg(proxy_session_t *ps)
{
	proxy_symbol_t *sym;
	proxy_stage_t keep_stages;
	VAR_INT_T zero = 0;

	if (ps == NULL)
		return;

	keep_stages = MS_INIT | MS_CONNECT | MS_UNKNOWN | MS_HELO;

	for (sym = proxy_symbols; sym->ps_name; ++sym) {
		if (sym->ps_stage & keep_stages)
			continue;
		vtable_remove(ps->ps_table, sym->ps_name);
	}
	vtable_remove(ps->ps_table, "body");
	vtable_remove(ps->ps_table, "greylist_connection_counted");
	vtable_remove(ps->ps_table, "greylist_passed_counted");
	vtable_remove(ps->ps_table, "greylist_delayed");
	vtable_remove(ps->ps_table, "spamd_spam");
	vtable_remove(ps->ps_table, "spamd_score");
	vtable_remove(ps->ps_table, "spamd_symbols");
	vtable_remove(ps->ps_table, "rspamd_spam");
	vtable_remove(ps->ps_table, "rspamd_score");
	vtable_remove(ps->ps_table, "rspamd_required_score");
	vtable_remove(ps->ps_table, "rspamd_action");
	vtable_remove(ps->ps_table, "rspamd_symbols");
	vtable_remove(ps->ps_table, "rspamd_subject");
	vtable_remove(ps->ps_table, "clamav_clean");
	vtable_remove(ps->ps_table, "clamav_virus");
	vtable_remove(ps->ps_table, "spf");
	vtable_remove(ps->ps_table, "spf_helo");
	vtable_remove(ps->ps_table, "spf_domain");
	vtable_remove(ps->ps_table, "spf_reason");
	vtable_remove(ps->ps_table, "spf_explanation");
	vtable_remove(ps->ps_table, "spf_header");
	vtable_remove(ps->ps_table, "dkim");
	vtable_remove(ps->ps_table, "dkim_domain");
	vtable_remove(ps->ps_table, "dkim_selector");
	vtable_remove(ps->ps_table, "dkim_identity");
	vtable_remove(ps->ps_table, "dkim_algorithm");
	vtable_remove(ps->ps_table, "dkim_reason");
	vtable_remove(ps->ps_table, "dkim_domains");
	vtable_remove(ps->ps_table, "dkim_count");
	vtable_remove(ps->ps_table, "dkim_valid");
	vtable_remove(ps->ps_table, "dmarc");
	vtable_remove(ps->ps_table, "dmarc_policy");
	vtable_remove(ps->ps_table, "dmarc_disposition");
	vtable_remove(ps->ps_table, "dmarc_domain");
	vtable_remove(ps->ps_table, "dmarc_org_domain");
	vtable_remove(ps->ps_table, "dmarc_policy_domain");
	vtable_remove(ps->ps_table, "dmarc_spf_aligned");
	vtable_remove(ps->ps_table, "dmarc_dkim_aligned");
	vtable_remove(ps->ps_table, "dmarc_pct");
	vtable_remove(ps->ps_table, "dmarc_rua");
	vtable_remove(ps->ps_table, "dmarc_ruf");
	vtable_remove(ps->ps_table, "dmarc_reason");
	vtable_remove(ps->ps_table, "arc");
	vtable_remove(ps->ps_table, "arc_chain_len");
	vtable_remove(ps->ps_table, "arc_oldest_pass");
	vtable_remove(ps->ps_table, "arc_seal_domains");
	vtable_remove(ps->ps_table, "arc_reason");
	vtable_remove(ps->ps_table, "auth_results");

	msgbuf_reset(ps->ps_msg);

	ps->ps_in_tx = 0;
	ps->ps_backend_mail_sent = 0;
	ps->ps_backend_mail_failed = 0;
	ps->ps_route = NULL;
	ps->ps_accept_msg = 0;
	ps->ps_data_verdict = ACL_NONE;
	ps->ps_recipients = 0;
	ps->ps_eom_complete = 0;

	vtable_set_new(ps->ps_table, VT_INT, "eom_complete", &zero,
	    VF_KEEPNAME | VF_COPYDATA);
}

static void
proxy_session_delete(proxy_session_t *ps)
{
	if (ps == NULL)
		return;

	smtp_client_close(&ps->ps_backend, 1);
	tls_conn_close(&ps->ps_client);
	msgbuf_delete(ps->ps_msg);
	if (ps->ps_table != NULL)
		var_delete(ps->ps_table);
	free(ps);
}

static proxy_session_t *
proxy_session_create(int client_fd, int smtps,
    const struct sockaddr_storage *src, const struct sockaddr_storage *dst)
{
	proxy_session_t *ps;

	ps = (proxy_session_t *)calloc(1, sizeof(*ps));
	if (ps == NULL) {
		log_sys_error("proxy_session_create: calloc");
		return NULL;
	}

	ps->ps_table = vtable_create("mp_table", VF_KEEPNAME);
	if (ps->ps_table == NULL) {
		free(ps);
		return NULL;
	}

	ps->ps_msg = msgbuf_create(
	    (size_t)(cf_message_memory_limit > 0 ? cf_message_memory_limit : 0),
	    (size_t)(cf_message_max_size > 0 ? cf_message_max_size : 0),
	    (size_t)(cf_header_max_size > 0 ? cf_header_max_size : 0),
	    cf_spool_dir);
	if (ps->ps_msg == NULL) {
		var_delete(ps->ps_table);
		free(ps);
		return NULL;
	}

	tls_conn_init(&ps->ps_client, client_fd, 1);
	if (cf_smtp_timeout > 0)
		tls_conn_set_timeout(&ps->ps_client, (int)cf_smtp_timeout);

	smtp_client_init(&ps->ps_backend, NULL, NULL);
	ps->ps_src_addr = *src;
	ps->ps_dst_addr = *dst;
	ps->ps_smtps = smtps;
	ps->ps_data_verdict = ACL_NONE;
	ps->ps_start_time = time(NULL);

	return ps;
}

/* =========================================================================
 * DATA Callbacks & Delivery
 * ========================================================================= */

static int
proxy_on_header(const char *name, const char *value, const char *raw_line,
    size_t raw_len, void *ctx)
{
	proxy_session_t *ps = (proxy_session_t *)ctx;
	acl_action_type_t action;

	if (ps->ps_data_verdict != ACL_NONE)
		return 0;

	if (msgbuf_append_raw_header(ps->ps_msg, name, value, raw_line,
	    raw_len) != 0)
	{
		ps->ps_data_verdict = ACL_REJECT;
		proxy_set_reply(ps->ps_table, "552", "5.3.4",
		    "Message headers exceed maximum size");
		return 0;
	}

	if (vtable_setv(ps->ps_table,
	    VT_STRING, "header_name", (void *)name, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "header_value", (void *)value, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		ps->ps_data_verdict = ACL_TEMPFAIL;
		return 0;
	}

	if (strcasecmp(name, "Message-ID") == 0) {
		char *mid = util_strdupenc(value, "<>");
		if (mid != NULL) {
			if (vtable_set_new(ps->ps_table, VT_STRING, "message_id",
			    mid, VF_KEEPNAME))
			{
				free(mid);
			} else {
				log_message(LOG_INFO, ps->ps_table, "message_id=%s", mid);
			}
		}
	}

	if (strcasecmp(name, "Subject") == 0) {
		vtable_set_new(ps->ps_table, VT_STRING, "subject",
		    (void *)value, VF_KEEPNAME | VF_COPYDATA);
	}

	action = proxy_eval_acl(ps, MS_HEADER, MSN_HEADER);
	if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
	    action == ACL_GREYLIST || action == ACL_DISCARD)
	{
		ps->ps_data_verdict = action;
	}

	return 0;
}

static int
proxy_on_body(const char *data, size_t len, void *ctx)
{
	proxy_session_t *ps = (proxy_session_t *)ctx;
	acl_action_type_t action;

	if (ps->ps_data_verdict != ACL_NONE)
		return 0;

	if (msgbuf_body_append(ps->ps_msg, data, len) != 0) {
		ps->ps_data_verdict = ACL_REJECT;
		proxy_set_reply(ps->ps_table, "552", "5.3.4",
		    "Message size exceeds fixed maximum message size");
		return 0;
	}

	action = proxy_eval_acl(ps, MS_BODY, MSN_BODY);
	if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
	    action == ACL_GREYLIST || action == ACL_DISCARD)
	{
		ps->ps_data_verdict = action;
	}

	return 0;
}

static size_t
proxy_effective_max_line(void)
{
	if (cf_smtp_max_line_length > 0 &&
	    (size_t)cf_smtp_max_line_length < SMTP_MAX_LINE)
	{
		return (cf_smtp_max_line_length < 64) ? 64 :
		    (size_t)cf_smtp_max_line_length;
	}
	return SMTP_MAX_LINE;
}

static int
proxy_session_expired(const proxy_session_t *ps)
{
	if (cf_smtp_session_timeout <= 0)
		return 0;
	return (time(NULL) - ps->ps_start_time) >= cf_smtp_session_timeout;
}

static proxy_route_t *
proxy_lookup_route(const char *domain)
{
	proxy_route_t *r;
	proxy_route_t *best_wild = NULL;
	size_t best_wild_len = 0;
	size_t dlen;

	if (domain != NULL && *domain != '\0' && proxy_domain_routes != NULL) {
		dlen = strlen(domain);
		for (r = proxy_domain_routes; r != NULL; r = r->pr_next) {
			if (r->pr_domain[0] == '.') {
				/* Wildcard suffix ".example.org" matches "sub.example.org" and "example.org" */
				size_t slen = strlen(r->pr_domain);
				if ((dlen >= slen &&
				     strcasecmp(domain + (dlen - slen), r->pr_domain) == 0) ||
				    strcasecmp(domain, r->pr_domain + 1) == 0)
				{
					if (slen > best_wild_len) {
						best_wild = r;
						best_wild_len = slen;
					}
				}
			} else if (strcasecmp(domain, r->pr_domain) == 0) {
				return r;
			}
		}
		if (best_wild != NULL)
			return best_wild;
	}

	return &proxy_default_route;
}

static SSL_CTX *
proxy_acquire_server_tls_ctx(void)
{
	SSL_CTX *ctx;

	pthread_mutex_lock(&proxy_tls_mutex);
	ctx = proxy_server_tls_ctx;
	if (ctx != NULL)
		SSL_CTX_up_ref(ctx);
	pthread_mutex_unlock(&proxy_tls_mutex);
	return ctx;
}

static int
proxy_has_server_tls_ctx(void)
{
	int has;

	pthread_mutex_lock(&proxy_tls_mutex);
	has = (proxy_server_tls_ctx != NULL);
	pthread_mutex_unlock(&proxy_tls_mutex);
	return has;
}

static SSL_CTX *
proxy_acquire_route_tls_ctx(proxy_route_t *route)
{
	SSL_CTX *ctx;

	if (route == NULL)
		route = &proxy_default_route;

	pthread_mutex_lock(&proxy_tls_mutex);
	ctx = route->pr_tls_ctx;
	if (ctx != NULL)
		SSL_CTX_up_ref(ctx);
	pthread_mutex_unlock(&proxy_tls_mutex);
	return ctx;
}

static void
proxy_setup_backend_client(proxy_session_t *ps, proxy_route_t *route,
    SSL_CTX *tls_ctx)
{
	smtp_client_cfg_t cfg;
	smtp_peer_meta_t peer;
	char *hostname = vtable_get(ps->ps_table, "hostname");
	char *hostaddr = vtable_get(ps->ps_table, "hostaddr_str");
	VAR_INT_T *ipv6 = vtable_get(ps->ps_table, "ipv6");
	char *protocol = vtable_get(ps->ps_table, "protocol");
	char *helo = vtable_get(ps->ps_table, "helo");

	if (route == NULL)
		route = &proxy_default_route;

	memset(&cfg, 0, sizeof(cfg));
	cfg.scc_rr = route->pr_rr_init ? &route->pr_rr : NULL;
	cfg.scc_helo_name = route->pr_helo_name[0] ? route->pr_helo_name :
	    ((cf_backend_helo_name && *cf_backend_helo_name) ?
	     cf_backend_helo_name : cf_hostname);
	cfg.scc_sni_host = route->pr_sni;
	cfg.scc_tls_ctx = tls_ctx;
	cfg.scc_tls_mode = route->pr_tls_mode;
	cfg.scc_tls_verify = route->pr_tls_verify;
	cfg.scc_xforward = route->pr_xforward;
	cfg.scc_proxy_proto = route->pr_proxy_proto;
	cfg.scc_timeout = route->pr_timeout;
	cfg.scc_handshake_timeout = (int)cf_tls_handshake_timeout;
	cfg.scc_max_reply_lines = (int)cf_backend_max_reply_lines;

	memset(&peer, 0, sizeof(peer));
	peer.spm_src_addr = &ps->ps_src_addr;
	peer.spm_dst_addr = &ps->ps_dst_addr;
	peer.spm_hostname = hostname;
	peer.spm_hostaddr = hostaddr;
	peer.spm_is_ipv6 = (ipv6 != NULL && *ipv6 != 0);
	peer.spm_protocol = protocol;
	peer.spm_helo = helo;
	peer.spm_id = ps->ps_id;

	smtp_client_init(&ps->ps_backend, &cfg, &peer);
}

static int
proxy_handle_data(proxy_session_t *ps)
{
	smtp_data_parser_t dp;
	char line[SMTP_MAX_LINE];
	size_t len;
	int eoh_done = 0;
	acl_action_type_t action;
	const char *hdrs = NULL;
	size_t hdrs_len = 0;
	VAR_INT_T hdrs_size, body_size, msg_size;
	smtp_reply_t be_reply;
	char recv_hdr[2048];
	int recv_len = 0;
	int deliver_code;

	if (!ps->ps_in_tx || ps->ps_recipients == 0) {
		return proxy_send_reply_raw(ps, "503", "5.5.1",
		    "Need RCPT before DATA");
	}

	/* Set queue_id to mopher's internal id (ensures spamd/dblog have non-NULL queue_id) */
	if (vtable_setv(ps->ps_table,
	    VT_INT,    "recipients", &ps->ps_recipients, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "queue_id", ps->ps_id, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
	{
		return proxy_send_reply_raw(ps, "451", "4.3.0", "Internal error");
	}

	action = proxy_eval_acl(ps, MS_DATA, MSN_DATA);
	if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
	    action == ACL_GREYLIST || action == ACL_DISCARD)
	{
		smtp_client_close(&ps->ps_backend, 1);
		proxy_session_clear_msg(ps);
		return proxy_send_verdict(ps, action, MS_DATA);
	}

	if (proxy_send_reply_raw(ps, "354", NULL,
	    "End data with <CR><LF>.<CR><LF>") != 0)
		return -1;

	smtp_data_parser_init(&dp,
	    (size_t)(cf_header_max_size > 0 ? cf_header_max_size : 0),
	    (int)cf_strict_crlf, proxy_on_header, proxy_on_body, ps);
	if (cf_smtp_max_headers > 0)
		smtp_data_parser_set_max_headers(&dp, (size_t)cf_smtp_max_headers);

	if (cf_smtp_data_timeout > 0)
		tls_conn_set_timeout(&ps->ps_client, (int)cf_smtp_data_timeout);

	ps->ps_data_verdict = ACL_NONE;

	for (;;) {
		int r;
		smtp_data_status_t st;

		if (proxy_session_expired(ps)) {
			log_message(LOG_WARNING, ps->ps_table,
			    "session timeout exceeded during DATA");
			smtp_data_parser_clear(&dp);
			smtp_client_close(&ps->ps_backend, 0);
			proxy_send_reply_raw(ps, "421", "4.4.2",
			    "Session time limit exceeded");
			proxy_eval_acl(ps, MS_ABORT, MSN_ABORT);
			proxy_session_clear_msg(ps);
			return -1;
		}

		r = tls_conn_readline(&ps->ps_client, line,
		    proxy_effective_max_line(), &len, (int)cf_strict_crlf);

		if (r == TLS_LINE_BADCRLF) {
			log_message(LOG_WARNING, ps->ps_table,
			    "bare CR/LF in DATA rejected (SMTP smuggling guard)");
			smtp_data_parser_clear(&dp);
			smtp_client_close(&ps->ps_backend, 1);
			proxy_send_reply_raw(ps, "550", "5.6.2",
			    "Bare CR or LF not allowed in DATA");
			return -1;
		}
		if (r == TLS_LINE_TOOLONG) {
			log_message(LOG_WARNING, ps->ps_table,
			    "line too long in DATA");
			smtp_data_parser_clear(&dp);
			smtp_client_close(&ps->ps_backend, 1);
			proxy_send_reply_raw(ps, "500", "5.2.3",
			    "Line too long in DATA");
			proxy_eval_acl(ps, MS_ABORT, MSN_ABORT);
			proxy_session_clear_msg(ps);
			return -1;
		}
		if (r != TLS_LINE_OK) {
			/* Connection dropped mid-DATA -> ABORT */
			smtp_data_parser_clear(&dp);
			smtp_client_close(&ps->ps_backend, 0);
			proxy_eval_acl(ps, MS_ABORT, MSN_ABORT);
			proxy_session_clear_msg(ps);
			return -1;
		}

		st = smtp_data_parser_line(&dp, line, len);
		if (st == SMTP_DATA_ERR) {
			smtp_data_parser_clear(&dp);
			if (cf_smtp_timeout > 0)
				tls_conn_set_timeout(&ps->ps_client,
				    (int)cf_smtp_timeout);
			smtp_client_close(&ps->ps_backend, 1);
			proxy_send_reply_raw(ps, "552", "5.3.4",
			    "Message rejected during DATA");
			proxy_session_clear_msg(ps);
			return 0;
		}

		if (st == SMTP_DATA_EOH && !eoh_done) {
			eoh_done = 1;
			if (ps->ps_data_verdict == ACL_NONE) {
				if (msgbuf_headers_serialize(ps->ps_msg, &hdrs, &hdrs_len) != 0) {
					ps->ps_data_verdict = ACL_TEMPFAIL;
				} else {
					hdrs_size = (VAR_INT_T)hdrs_len;
					vtable_setv(ps->ps_table,
					    VT_STRING, "headers", (void *)hdrs, VF_KEEP,
					    VT_INT,    "headers_size", &hdrs_size,
					        VF_KEEPNAME | VF_COPYDATA,
					    VT_NULL);

					action = proxy_eval_acl(ps, MS_EOH, MSN_EOH);
					if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
					    action == ACL_GREYLIST || action == ACL_DISCARD)
					{
						ps->ps_data_verdict = action;
					}
				}
			}
		}

		if (st == SMTP_DATA_EOM) {
			if (!eoh_done && ps->ps_data_verdict == ACL_NONE) {
				eoh_done = 1;
				if (msgbuf_headers_serialize(ps->ps_msg, &hdrs, &hdrs_len) == 0) {
					hdrs_size = (VAR_INT_T)hdrs_len;
					vtable_setv(ps->ps_table,
					    VT_STRING, "headers", (void *)hdrs, VF_KEEP,
					    VT_INT,    "headers_size", &hdrs_size,
					        VF_KEEPNAME | VF_COPYDATA,
					    VT_NULL);
					action = proxy_eval_acl(ps, MS_EOH, MSN_EOH);
					if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
					    action == ACL_GREYLIST || action == ACL_DISCARD)
					{
						ps->ps_data_verdict = action;
					}
				}
			}
			break;
		}
	}

	smtp_data_parser_clear(&dp);

	if (cf_smtp_timeout > 0)
		tls_conn_set_timeout(&ps->ps_client, (int)cf_smtp_timeout);

	/* If an earlier DATA stage (header/eoh/body) decided to reject/discard */
	if (ps->ps_data_verdict != ACL_NONE) {
		acl_action_type_t verdict = ps->ps_data_verdict;
		smtp_client_close(&ps->ps_backend, 1);
		if (proxy_send_verdict(ps, verdict, MS_EOM) != 0) {
			proxy_session_clear_msg(ps);
			return -1;
		}
		proxy_session_clear_msg(ps);
		return 0;
	}

	/* Populate EOM symbols (keep headers fresh; body resolved lazily via callback or RAM) */
	if (msgbuf_headers_serialize(ps->ps_msg, &hdrs, &hdrs_len) != 0) {
		smtp_client_close(&ps->ps_backend, 1);
		proxy_session_clear_msg(ps);
		return proxy_send_reply_raw(ps, "451", "4.3.0", "Internal error");
	}

	ps->ps_eom_complete = 1;
	hdrs_size = (VAR_INT_T)hdrs_len;
	body_size = (VAR_INT_T)ps->ps_msg->mb_body_len;
	msg_size = (VAR_INT_T)msgbuf_message_size(ps->ps_msg);

	vtable_setv(ps->ps_table,
	    VT_STRING, "headers", (void *)hdrs, VF_KEEP,
	    VT_INT,    "headers_size", &hdrs_size, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "body_size", &body_size, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "message_size", &msg_size, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "eom_complete", &ps->ps_eom_complete,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL);

	log_message(LOG_INFO, ps->ps_table,
	    "message=%ld headers=%ld body=%ld spool=%s",
	    msg_size, hdrs_size, body_size,
	    msgbuf_on_disk(ps->ps_msg) ? "disk" : "ram");

	/* Evaluate MS_EOM (this also triggers header-stamping acl_update hooks) */
	action = proxy_eval_acl(ps, MS_EOM, MSN_EOM);

	if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
	    action == ACL_GREYLIST || action == ACL_DISCARD)
	{
		smtp_client_close(&ps->ps_backend, 1);
		if (proxy_send_verdict(ps, action, MS_EOM) != 0) {
			proxy_session_clear_msg(ps);
			return -1;
		}
		proxy_session_clear_msg(ps);
		return 0;
	}

	/* Build optional Received: header to prepend on wire to backend */
	if (cf_add_received_header) {
		char *helo = vtable_get(ps->ps_table, "helo");
		char *hostname = vtable_get(ps->ps_table, "hostname");
		char *hostaddr = vtable_get(ps->ps_table, "hostaddr_str");
		char *proto = vtable_get(ps->ps_table, "protocol");
		char *tls_ver = vtable_get(ps->ps_table, "tls_version");
		char *tls_ciph = vtable_get(ps->ps_table, "tls_cipher");
		VAR_INT_T *tls_bits = vtable_get(ps->ps_table, "tls_cipher_bits");
		const char *single_rcpt = (ps->ps_msg->mb_rcpt_count == 1) ?
		    ps->ps_msg->mb_rcpts[0].mr_addr : NULL;

		recv_len = smtp_format_received(recv_hdr, sizeof(recv_hdr),
		    helo, hostname, hostaddr, cf_hostname, proto, ps->ps_id,
		    single_rcpt, tls_ver, tls_ciph,
		    tls_bits ? (int)*tls_bits : 0);
		if (recv_len < 0)
			recv_len = 0;
	}

	/* Deliver buffered (possibly mutated) message to receiving MTA */
	memset(&be_reply, 0, sizeof(be_reply));
	deliver_code = smtp_client_deliver(&ps->ps_backend, ps->ps_msg,
	    recv_len > 0 ? recv_hdr : NULL, (size_t)recv_len, &be_reply);

	if (deliver_code == 250) {
		if (ps->ps_backend.sc_queue_id[0] != '\0') {
			vtable_setv(ps->ps_table,
			    VT_STRING, "backend_queue_id", ps->ps_backend.sc_queue_id,
			        VF_KEEPNAME | VF_COPYDATA,
			    VT_STRING, "queue_id", ps->ps_backend.sc_queue_id,
			        VF_KEEPNAME | VF_COPYDATA,
			    VT_NULL);
			log_message(LOG_INFO, ps->ps_table, "delivered backend_queue_id=%s",
			    ps->ps_backend.sc_queue_id);
		} else {
			log_message(LOG_INFO, ps->ps_table, "message delivered");
		}

		/* Notify post-delivery hooks (e.g. counter_update) */
		acl_update(MS_DELIVERED, action, ps->ps_table);
	} else {
		log_message(LOG_ERR, ps->ps_table,
		    "backend delivery failed: code=%d msg=%s",
		    be_reply.sr_code, be_reply.sr_text);
	}

	/* Close backend after transaction; relay backend's exact verdict to sender */
	smtp_client_close(&ps->ps_backend, 1);

	if (be_reply.sr_code <= 0) {
		be_reply.sr_code = 451;
		snprintf(be_reply.sr_xcode, sizeof(be_reply.sr_xcode), "4.4.2");
		snprintf(be_reply.sr_text, sizeof(be_reply.sr_text),
		    "Temporary backend delivery error");
	}

	if (proxy_send_smtp_reply(ps, &be_reply) != 0) {
		proxy_session_clear_msg(ps);
		return -1;
	}

	proxy_session_clear_msg(ps);
	return 0;
}

/* =========================================================================
 * Main Per-Connection SMTP Session Loop
 * ========================================================================= */

static void
proxy_send_ehlo_response(proxy_session_t *ps)
{
	const char *srv = (cf_hostname && *cf_hostname) ? cf_hostname : "localhost";
	char caps[8][128];
	int n = 0;
	int i;

	snprintf(caps[n++], sizeof(caps[0]), "%s", srv);
	if (cf_smtp_pipelining)
		snprintf(caps[n++], sizeof(caps[0]), "PIPELINING");
	if (cf_message_max_size > 0)
		snprintf(caps[n++], sizeof(caps[0]), "SIZE %ld",
		    (long)cf_message_max_size);
	if (proxy_has_server_tls_ctx() && ps->ps_client.tc_ssl == NULL)
		snprintf(caps[n++], sizeof(caps[0]), "STARTTLS");
	snprintf(caps[n++], sizeof(caps[0]), "ENHANCEDSTATUSCODES");
	if (cf_smtp_smtputf8)
		snprintf(caps[n++], sizeof(caps[0]), "SMTPUTF8");
	if (cf_smtp_8bitmime)
		snprintf(caps[n++], sizeof(caps[0]), "8BITMIME");

	for (i = 0; i < n; i++) {
		tls_conn_printf(&ps->ps_client, "250%c%s\r\n",
		    (i + 1 < n) ? '-' : ' ', caps[i]);
	}
}

static int
proxy_bump_error(proxy_session_t *ps)
{
	ps->ps_error_count++;
	if (cf_smtp_max_errors > 0 && ps->ps_error_count >= cf_smtp_max_errors) {
		proxy_send_reply_raw(ps, "421", "4.7.0",
		    "Too many errors, closing connection");
		return -1;
	}
	return 0;
}

static void
proxy_run_session(proxy_session_t *ps)
{
	VAR_INT_T now, ipv6, eom_complete = 0, hostport, local_port;
	struct sockaddr_storage *ha_clean = NULL;
	char *hostaddr_str = NULL;
	char *local_addr_str = NULL;
	char hostname[256];
	char resolve[16];
	char origin[256];
	char line[SMTP_MAX_LINE];
	size_t len;
	acl_action_type_t action;

	/* --- MS_INIT --- */
	if (proxy_get_id(ps->ps_id, sizeof(ps->ps_id)) != 0)
		return;
	if ((now = (VAR_INT_T)time(NULL)) == -1)
		return;

	if (vtable_setv(ps->ps_table,
	    VT_STRING, "id", ps->ps_id, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "received", &now, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "server_name", cf_hostname ? cf_hostname : "localhost",
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "server_version", PACKAGE_VERSION,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "daemon_name",
	        (cf_daemon_name && *cf_daemon_name) ? cf_daemon_name : BINNAME,
	        VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
		return;

	acl_match(ps->ps_table, 0, MS_NULL, NULL, NULL, NULL, NULL, NULL);
	proxy_eval_acl(ps, MS_INIT, MSN_INIT);

	/* Implicit TLS (SMTPS / port 465) handshake before MS_CONNECT/banner */
	if (ps->ps_smtps) {
		SSL_CTX *tls_ctx = proxy_acquire_server_tls_ctx();
		int ok;

		if (cf_tls_handshake_timeout > 0)
			tls_conn_set_timeout(&ps->ps_client,
			    (int)cf_tls_handshake_timeout);
		ok = (tls_ctx != NULL &&
		    tls_conn_accept(&ps->ps_client, tls_ctx) == 0);
		tls_ctx_free(tls_ctx);
		if (!ok) {
			log_warning("%s: implicit TLS handshake failed", ps->ps_id);
			return;
		}
		if (cf_smtp_timeout > 0)
			tls_conn_set_timeout(&ps->ps_client, (int)cf_smtp_timeout);
	}

	/* --- MS_CONNECT --- */
	ha_clean = util_hostaddr(&ps->ps_src_addr);
	if (ha_clean == NULL)
		return;
	ipv6 = util_addr_ipv6(&ps->ps_src_addr);
	hostaddr_str = util_addrtostr(ha_clean);
	if (hostaddr_str == NULL) {
		free(ha_clean);
		return;
	}
	local_addr_str = util_addrtostr(&ps->ps_dst_addr);
	if (local_addr_str == NULL)
		local_addr_str = strdup("0.0.0.0");

	hostport = (VAR_INT_T)sockaddr_port(&ps->ps_src_addr);
	local_port = (VAR_INT_T)sockaddr_port(&ps->ps_dst_addr);

	proxy_rdns(&ps->ps_src_addr, hostaddr_str, hostname, sizeof(hostname),
	    resolve, sizeof(resolve));

	if (proxy_origin(origin, sizeof(origin), hostname, hostaddr_str) == -1) {
		free(ha_clean);
		free(hostaddr_str);
		free(local_addr_str);
		return;
	}

	if (vtable_setv(ps->ps_table,
	    VT_STRING, "hostname", hostname, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "client_resolve", resolve, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "ipv6", &ipv6, VF_KEEPNAME | VF_COPYDATA,
	    VT_ADDR,   "hostaddr", ha_clean, VF_KEEPNAME,
	    VT_STRING, "hostaddr_str", hostaddr_str, VF_KEEPNAME,
	    VT_INT,    "hostport", &hostport, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "local_addr", local_addr_str, VF_KEEPNAME,
	    VT_INT,    "local_port", &local_port, VF_KEEPNAME | VF_COPYDATA,
	    VT_STRING, "origin", origin, VF_KEEPNAME | VF_COPYDATA,
	    VT_INT,    "eom_complete", &eom_complete, VF_KEEPNAME | VF_COPYDATA,
	    VT_NULL))
		return;

	if (proxy_update_tls_symbols(ps) != 0)
		return;

	log_message(LOG_INFO, ps->ps_table, "host=%s addr=%s resolve=%s",
	    hostname, hostaddr_str, resolve);

	action = proxy_eval_acl(ps, MS_CONNECT, MSN_CONNECT);
	if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
	    action == ACL_GREYLIST)
	{
		proxy_send_verdict(ps, action, MS_CONNECT);
		goto close_stage;
	}

	/* Send SMTP 220 greeting */
	if (cf_smtp_banner && *cf_smtp_banner) {
		if (tls_conn_printf(&ps->ps_client, "220 %s\r\n",
		    cf_smtp_banner) != 0)
			goto close_stage;
	} else {
		if (tls_conn_printf(&ps->ps_client, "220 %s ESMTP\r\n",
		    cf_hostname ? cf_hostname : "localhost") != 0)
			goto close_stage;
	}

	/* --- SMTP Command Loop --- */
	while (proxy_is_running()) {
		smtp_cmd_t cmd;
		int r;

		if (proxy_session_expired(ps)) {
			proxy_send_reply_raw(ps, "421", "4.4.2",
			    "Session time limit exceeded");
			break;
		}

		r = tls_conn_readline(&ps->ps_client, line,
		    proxy_effective_max_line(), &len, (int)cf_strict_crlf);

		if (r == TLS_LINE_EOF)
			break;
		if (r == TLS_LINE_BADCRLF) {
			proxy_send_reply_raw(ps, "500", "5.5.2",
			    "Bare CR or LF not allowed");
			break;
		}
		if (r == TLS_LINE_TOOLONG) {
			if (proxy_send_reply_raw(ps, "500", "5.5.2",
			    "Line too long") != 0 ||
			    proxy_bump_error(ps) != 0)
				break;
			continue;
		}
		if (r != TLS_LINE_OK)
			break;

		if (smtp_parse_command_ex(line, len, (int)cf_strict_crlf,
		    (int)cf_smtp_strict_envelope, &cmd) != 0)
		{
			if (proxy_send_reply_raw(ps, "501", "5.5.4",
			    "Syntax error in parameters or arguments") != 0 ||
			    proxy_bump_error(ps) != 0)
				break;
			continue;
		}

		switch (cmd.sc_type) {
		case SMTP_CMD_HELO:
		case SMTP_CMD_EHLO:
			ps->ps_esmtp = (cmd.sc_type == SMTP_CMD_EHLO);
			proxy_update_tls_symbols(ps);

			/* RFC 5321 §4.1.4: HELO/EHLO resets any active mail transaction */
			if (ps->ps_in_tx) {
				smtp_client_close(&ps->ps_backend, 1);
				proxy_session_clear_msg(ps);
			}

			if (vtable_set_new(ps->ps_table, VT_STRING, "helo",
			    cmd.sc_arg, VF_KEEPNAME | VF_COPYDATA))
				goto close_stage;

			log_message(LOG_INFO, ps->ps_table, "name=%s", cmd.sc_arg);

			action = proxy_eval_acl(ps, MS_HELO, MSN_HELO);
			if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
			    action == ACL_GREYLIST)
			{
				if (proxy_send_verdict(ps, action, MS_HELO) != 0)
					goto close_stage;
				break;
			}

			ps->ps_helo_seen = 1;
			if (ps->ps_esmtp) {
				proxy_send_ehlo_response(ps);
			} else {
				if (tls_conn_printf(&ps->ps_client, "250 %s\r\n",
				    cf_hostname ? cf_hostname : "localhost") != 0)
					goto close_stage;
			}
			break;

		case SMTP_CMD_STARTTLS: {
			SSL_CTX *tls_ctx;
			int tls_rc;

			if (!proxy_has_server_tls_ctx()) {
				if (proxy_send_reply_raw(ps, "454", "4.7.0",
				    "TLS not available") != 0)
					goto close_stage;
				break;
			}
			if (ps->ps_client.tc_ssl != NULL) {
				if (proxy_send_reply_raw(ps, "503", "5.5.1",
				    "TLS already active") != 0)
					goto close_stage;
				break;
			}
			if (tls_conn_has_buffered(&ps->ps_client)) {
				proxy_send_reply_raw(ps, "501", "5.5.4",
				    "Cannot pipeline commands with STARTTLS");
				goto close_stage;
			}
			tls_ctx = proxy_acquire_server_tls_ctx();
			if (tls_ctx == NULL) {
				if (proxy_send_reply_raw(ps, "454", "4.7.0",
				    "TLS not available") != 0)
					goto close_stage;
				break;
			}
			if (proxy_send_reply_raw(ps, "220", "2.0.0",
			    "Ready to start TLS") != 0)
			{
				tls_ctx_free(tls_ctx);
				goto close_stage;
			}

			if (cf_tls_handshake_timeout > 0)
				tls_conn_set_timeout(&ps->ps_client,
				    (int)cf_tls_handshake_timeout);
			tls_rc = tls_conn_accept(&ps->ps_client, tls_ctx);
			tls_ctx_free(tls_ctx);
			if (tls_rc != 0)
				goto close_stage;
			if (cf_smtp_timeout > 0)
				tls_conn_set_timeout(&ps->ps_client,
				    (int)cf_smtp_timeout);

			/* RFC 3207 §4.2: discard pre-TLS state completely */
			if (ps->ps_in_tx) {
				smtp_client_close(&ps->ps_backend, 1);
				proxy_session_clear_msg(ps);
			}
			vtable_remove(ps->ps_table, "helo");
			ps->ps_helo_seen = 0;
			ps->ps_esmtp = 0;
			ps->ps_accept_helo = 0;
			proxy_update_tls_symbols(ps);
			log_message(LOG_INFO, ps->ps_table,
			    "STARTTLS established: version=%s cipher=%s",
			    (char *)vtable_get(ps->ps_table, "tls_version") ?
			    (char *)vtable_get(ps->ps_table, "tls_version") : "unknown",
			    (char *)vtable_get(ps->ps_table, "tls_cipher") ?
			    (char *)vtable_get(ps->ps_table, "tls_cipher") : "unknown");
			break;
		}

		case SMTP_CMD_MAIL:
			if (cf_smtp_require_helo && !ps->ps_helo_seen) {
				if (proxy_send_reply_raw(ps, "503", "5.5.1",
				    "Send HELO/EHLO first") != 0 ||
				    proxy_bump_error(ps) != 0)
					goto close_stage;
				break;
			}
			if (cf_tls_required && ps->ps_client.tc_ssl == NULL) {
				if (proxy_send_reply_raw(ps, "530", "5.7.0",
				    "Must issue a STARTTLS command first") != 0 ||
				    proxy_bump_error(ps) != 0)
					goto close_stage;
				break;
			}
			if (cf_smtp_max_messages > 0 &&
			    ps->ps_msg_count >= cf_smtp_max_messages)
			{
				proxy_send_reply_raw(ps, "421", "4.7.0",
				    "Too many messages in this session");
				goto close_stage;
			}
			if (ps->ps_in_tx) {
				if (proxy_send_reply_raw(ps, "503", "5.5.1",
				    "Nested MAIL command") != 0 ||
				    proxy_bump_error(ps) != 0)
					goto close_stage;
				break;
			}
			if (cmd.sc_has_size && cf_message_max_size > 0 &&
			    cmd.sc_size > (int64_t)cf_message_max_size)
			{
				if (proxy_send_reply_raw(ps, "552", "5.3.4",
				    "Message size exceeds fixed maximum message size") != 0)
					goto close_stage;
				break;
			}

			proxy_session_clear_msg(ps);

			if (vtable_setv(ps->ps_table,
			    VT_STRING, "envfrom", cmd.sc_arg, VF_KEEPNAME | VF_COPYDATA,
			    VT_STRING, "envfrom_addr", cmd.sc_addr, VF_KEEPNAME | VF_COPYDATA,
			    VT_STRING, "envfrom_domain", cmd.sc_domain, VF_KEEPNAME | VF_COPYDATA,
			    VT_NULL))
				goto close_stage;

			log_message(LOG_INFO, ps->ps_table, "from=%s", cmd.sc_addr);

			action = proxy_eval_acl(ps, MS_ENVFROM, MSN_ENVFROM);
			if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
			    action == ACL_GREYLIST)
			{
				if (proxy_send_verdict(ps, action, MS_ENVFROM) != 0)
					goto close_stage;
				break;
			}

			if (msgbuf_set_from(ps->ps_msg, cmd.sc_addr, cmd.sc_esmtp, 0) != 0) {
				if (proxy_send_reply_raw(ps, "451", "4.3.0",
				    "Internal error") != 0)
					goto close_stage;
				break;
			}

			ps->ps_in_tx = 1;
			ps->ps_msg_count++;
			if (proxy_send_reply_raw(ps, "250", "2.1.0", "Ok") != 0)
				goto close_stage;
			break;

		case SMTP_CMD_RCPT: {
			smtp_reply_t be_reply;
			int be_code;
			proxy_route_t *route;

			if (!ps->ps_in_tx) {
				if (proxy_send_reply_raw(ps, "503", "5.5.1",
				    "Need MAIL before RCPT") != 0 ||
				    proxy_bump_error(ps) != 0)
					goto close_stage;
				break;
			}

			if (cf_smtp_max_recipients > 0 &&
			    ps->ps_recipients >= cf_smtp_max_recipients)
			{
				if (proxy_send_reply_raw(ps, "452", "4.5.3",
				    "Too many recipients") != 0)
					goto close_stage;
				break;
			}

			if (ps->ps_backend_mail_failed) {
				if (proxy_send_smtp_reply(ps, &ps->ps_backend_mail_err) != 0)
					goto close_stage;
				break;
			}

			ps->ps_recipients++;

			if (vtable_setv(ps->ps_table,
			    VT_STRING, "envrcpt", cmd.sc_arg, VF_KEEPNAME | VF_COPYDATA,
			    VT_STRING, "envrcpt_addr", cmd.sc_addr, VF_KEEPNAME | VF_COPYDATA,
			    VT_STRING, "envrcpt_domain", cmd.sc_domain, VF_KEEPNAME | VF_COPYDATA,
			    VT_INT,    "recipients", &ps->ps_recipients, VF_KEEPNAME | VF_COPYDATA,
			    VT_NULL))
				goto close_stage;

			log_message(LOG_INFO, ps->ps_table, "rcpt=%s", cmd.sc_addr);

			action = proxy_eval_acl(ps, MS_ENVRCPT, MSN_ENVRCPT);
			if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
			    action == ACL_GREYLIST)
			{
				ps->ps_recipients--;
				if (proxy_send_verdict(ps, action, MS_ENVRCPT) != 0)
					goto close_stage;
				break;
			}

			/* Select backend route for recipient domain */
			route = proxy_lookup_route(cmd.sc_domain);
			if (ps->ps_route != NULL && ps->ps_route != route) {
				/*
				 * Multi-recipient transaction spans two different backend routes:
				 * defer this recipient with 451 so the sending MTA retries it
				 * in its own transaction against its dedicated backend.
				 */
				ps->ps_recipients--;
				if (proxy_send_reply_raw(ps, "451", "4.3.0",
				    "Recipient domain requires separate transaction") != 0)
					goto close_stage;
				break;
			}

			/* Lazy-connect to receiving MTA at first allowed RCPT TO */
			memset(&be_reply, 0, sizeof(be_reply));
			if (!ps->ps_backend.sc_connected) {
				SSL_CTX *be_tls_ctx = proxy_acquire_route_tls_ctx(route);
				int conn_rc;

				ps->ps_route = route;
				proxy_setup_backend_client(ps, route, be_tls_ctx);
				conn_rc = smtp_client_connect(&ps->ps_backend, &be_reply);
				ps->ps_backend.sc_cfg.scc_tls_ctx = NULL;
				tls_ctx_free(be_tls_ctx);
				if (conn_rc != 0) {
					ps->ps_recipients--;
					ps->ps_route = NULL;
					if (proxy_send_smtp_reply(ps, &be_reply) != 0)
						goto close_stage;
					break;
				}
			}

			if (!ps->ps_backend_mail_sent) {
				be_code = smtp_client_mail(&ps->ps_backend,
				    ps->ps_msg->mb_from, ps->ps_msg->mb_from_esmtp,
				    &be_reply);
				if (be_code != 250) {
					ps->ps_recipients--;
					if (be_code < 0) {
						be_reply.sr_code = 451;
						snprintf(be_reply.sr_xcode,
						    sizeof(be_reply.sr_xcode), "4.4.2");
						snprintf(be_reply.sr_text,
						    sizeof(be_reply.sr_text),
						    "Backend MAIL FROM error");
						smtp_client_close(&ps->ps_backend, 0);
					} else {
						ps->ps_backend_mail_failed = 1;
						ps->ps_backend_mail_err = be_reply;
					}
					if (proxy_send_smtp_reply(ps, &be_reply) != 0)
						goto close_stage;
					break;
				}
				ps->ps_backend_mail_sent = 1;
			}

			/* Forward RCPT TO to receiving MTA for live validation */
			be_code = smtp_client_rcpt(&ps->ps_backend, cmd.sc_addr,
			    cmd.sc_esmtp, &be_reply);
			if (be_code != 250 && be_code != 251) {
				ps->ps_recipients--;
				if (be_code < 0) {
					be_reply.sr_code = 451;
					snprintf(be_reply.sr_xcode,
					    sizeof(be_reply.sr_xcode), "4.4.2");
					snprintf(be_reply.sr_text,
					    sizeof(be_reply.sr_text),
					    "Backend RCPT TO error");
					smtp_client_close(&ps->ps_backend, 0);
					ps->ps_backend_mail_sent = 0;
				}
				if (proxy_send_smtp_reply(ps, &be_reply) != 0)
					goto close_stage;
				break;
			}

			/* Recipient accepted by both mopher and receiving MTA */
			if (msgbuf_add_rcpt(ps->ps_msg, cmd.sc_addr, cmd.sc_esmtp, 0) != 0 ||
			    vtable_list_append_new(ps->ps_table, VT_STRING,
			        "recipient_list", cmd.sc_addr, VF_KEEPNAME | VF_COPYDATA))
			{
				ps->ps_recipients--;
				if (proxy_send_reply_raw(ps, "451", "4.3.0",
				    "Internal error") != 0)
					goto close_stage;
				break;
			}

			if (proxy_send_smtp_reply(ps, &be_reply) != 0)
				goto close_stage;
			break;
		}

		case SMTP_CMD_DATA:
			if (proxy_handle_data(ps) != 0)
				goto close_stage;
			break;

		case SMTP_CMD_RSET:
			if (ps->ps_in_tx) {
				smtp_client_close(&ps->ps_backend, 1);
				proxy_eval_acl(ps, MS_ABORT, MSN_ABORT);
				proxy_session_clear_msg(ps);
			}
			if (proxy_send_reply_raw(ps, "250", "2.0.0", "Ok") != 0)
				goto close_stage;
			break;

		case SMTP_CMD_NOOP:
			if (proxy_send_reply_raw(ps, "250", "2.0.0", "Ok") != 0)
				goto close_stage;
			break;

		case SMTP_CMD_QUIT:
			if (ps->ps_in_tx) {
				smtp_client_close(&ps->ps_backend, 1);
				proxy_eval_acl(ps, MS_ABORT, MSN_ABORT);
				proxy_session_clear_msg(ps);
			}
			proxy_send_reply_raw(ps, "221", "2.0.0", "Bye");
			goto close_stage;

		case SMTP_CMD_UNKNOWN:
		default:
			vtable_set_new(ps->ps_table, VT_STRING, "unknown_command",
			    cmd.sc_verb, VF_KEEPNAME | VF_COPYDATA);
			log_message(LOG_INFO, ps->ps_table, "command=%s", cmd.sc_verb);
			action = proxy_eval_acl(ps, MS_UNKNOWN, MSN_UNKNOWN);
			if (action == ACL_REJECT || action == ACL_TEMPFAIL ||
			    action == ACL_GREYLIST)
			{
				if (proxy_send_verdict(ps, action, MS_UNKNOWN) != 0)
					goto close_stage;
				break;
			}
			if (proxy_send_reply_raw(ps, "502", "5.5.1",
			    "Command not implemented") != 0 ||
			    proxy_bump_error(ps) != 0)
				goto close_stage;
			break;
		}
	}

	if (ps->ps_in_tx) {
		smtp_client_close(&ps->ps_backend, 0);
		proxy_eval_acl(ps, MS_ABORT, MSN_ABORT);
		proxy_session_clear_msg(ps);
	}

close_stage:
	proxy_eval_acl(ps, MS_CLOSE, MSN_CLOSE);
	log_message(LOG_INFO, ps->ps_table, "%s", "");
	if (cf_watchdog_stage_timeout)
		watchdog_close(ps->ps_table);
}

/* =========================================================================
 * Worker Thread & Connection Limiter
 * ========================================================================= */

static int
proxy_conn_acquire(const char *ip)
{
	int *cnt;

	pthread_mutex_lock(&proxy_conn_mutex);

	if (cf_max_connections > 0 && proxy_active_conns >= (int)cf_max_connections) {
		pthread_mutex_unlock(&proxy_conn_mutex);
		return -1;
	}

	if (cf_max_connections_per_ip > 0 && ip != NULL && *ip != '\0') {
		cnt = (int *)sht_lookup(&proxy_ip_conns, (char *)ip);
		if (cnt != NULL && *cnt >= (int)cf_max_connections_per_ip) {
			pthread_mutex_unlock(&proxy_conn_mutex);
			return -2;
		}
		if (cnt == NULL) {
			cnt = (int *)malloc(sizeof(int));
			if (cnt == NULL) {
				pthread_mutex_unlock(&proxy_conn_mutex);
				return -1;
			}
			*cnt = 1;
			if (sht_insert(&proxy_ip_conns, (char *)ip, cnt)) {
				free(cnt);
				pthread_mutex_unlock(&proxy_conn_mutex);
				return -1;
			}
		} else {
			(*cnt)++;
		}
	}

	proxy_active_conns++;
	pthread_mutex_unlock(&proxy_conn_mutex);
	return 0;
}

static void
proxy_conn_release(const char *ip, proxy_worker_node_t *node)
{
	int *cnt;

	pthread_mutex_lock(&proxy_conn_mutex);

	if (cf_max_connections_per_ip > 0 && ip != NULL && *ip != '\0') {
		cnt = (int *)sht_lookup(&proxy_ip_conns, (char *)ip);
		if (cnt != NULL) {
			(*cnt)--;
			if (*cnt <= 0)
				sht_remove(&proxy_ip_conns, (char *)ip);
		}
	}

	if (proxy_active_conns > 0)
		proxy_active_conns--;
	if (node != NULL)
		node->pwn_done = 1;

	pthread_cond_broadcast(&proxy_conn_cond);
	pthread_mutex_unlock(&proxy_conn_mutex);
}

static void
proxy_reap_workers(int wait_all)
{
	for (;;) {
		proxy_worker_node_t *to_join = NULL;
		proxy_worker_node_t **pp;

		pthread_mutex_lock(&proxy_conn_mutex);
		for (pp = &proxy_workers; *pp != NULL; ) {
			if ((*pp)->pwn_done || wait_all) {
				proxy_worker_node_t *cur = *pp;
				if (!cur->pwn_done && wait_all) {
					pthread_cond_wait(&proxy_conn_cond, &proxy_conn_mutex);
					break;
				}
				*pp = cur->pwn_next;
				cur->pwn_next = to_join;
				to_join = cur;
			} else {
				pp = &(*pp)->pwn_next;
			}
		}

		if (to_join == NULL && (!wait_all || proxy_workers == NULL)) {
			pthread_mutex_unlock(&proxy_conn_mutex);
			break;
		}
		pthread_mutex_unlock(&proxy_conn_mutex);

		while (to_join != NULL) {
			proxy_worker_node_t *next = to_join->pwn_next;
			pthread_join(to_join->pwn_tid, NULL);
			free(to_join);
			to_join = next;
		}
	}
}

static void *
proxy_worker_main(void *arg)
{
	proxy_worker_arg_t *wa = (proxy_worker_arg_t *)arg;
	proxy_session_t *ps;

	ps = proxy_session_create(wa->pwa_fd, wa->pwa_smtps,
	    &wa->pwa_src, &wa->pwa_dst);
	if (ps != NULL) {
		proxy_run_session(ps);
		proxy_session_delete(ps);
	} else {
		close(wa->pwa_fd);
	}

	proxy_conn_release(wa->pwa_ip, wa->pwa_node);
	free(wa);
	return NULL;
}

static void
proxy_sig_handler(int sig)
{
	char b = 'S';
	(void)sig;
	if (proxy_wake_pipe[1] >= 0) {
		ssize_t unused = write(proxy_wake_pipe[1], &b, 1);
		(void)unused;
	}
}

static void
proxy_hup_handler(int sig)
{
	char b = 'R';
	(void)sig;
	if (proxy_wake_pipe[1] >= 0) {
		ssize_t unused = write(proxy_wake_pipe[1], &b, 1);
		(void)unused;
	}
}

int
proxy_reload_callback(proxy_reload_cb_t cb)
{
	proxy_reload_node_t *node;

	if (cb == NULL)
		return -1;

	node = (proxy_reload_node_t *)calloc(1, sizeof(*node));
	if (node == NULL)
		return -1;
	node->prn_cb = cb;

	pthread_mutex_lock(&proxy_reload_mutex);
	node->prn_next = proxy_reload_cbs;
	proxy_reload_cbs = node;
	pthread_mutex_unlock(&proxy_reload_mutex);
	return 0;
}

int
proxy_reload(void)
{
	SSL_CTX *new_server_ctx = NULL;
	SSL_CTX *old_server_ctx = NULL;
	SSL_CTX *new_default_be_ctx = NULL;
	SSL_CTX *old_default_be_ctx = NULL;
	SSL_CTX **new_route_ctxs = NULL;
	SSL_CTX **old_route_ctxs = NULL;
	proxy_route_t *r;
	size_t nroutes = 0, i;
	proxy_reload_node_t *cb;
	int rc = 0;

	pthread_mutex_lock(&proxy_reload_mutex);

	/* 1. Rebuild server TLS context (validate completely before swapping) */
	if (cf_tls_cert && *cf_tls_cert && cf_tls_key && *cf_tls_key) {
		new_server_ctx = tls_server_ctx_create(cf_tls_cert,
		    cf_tls_key, cf_tls_ca, cf_tls_ciphers, cf_tls_min_version,
		    (int)cf_tls_verify_client);
		if (new_server_ctx == NULL) {
			log_error("proxy_reload: failed to reload server TLS "
			    "cert=%s key=%s; keeping existing context",
			    cf_tls_cert, cf_tls_key);
			pthread_mutex_unlock(&proxy_reload_mutex);
			return -1;
		}
	}

	/* 2. Rebuild default & per-domain backend TLS contexts */
	if (proxy_default_route.pr_tls_mode != BACKEND_TLS_NONE) {
		new_default_be_ctx = tls_client_ctx_create(
		    proxy_default_route.pr_tls_ca[0] ? proxy_default_route.pr_tls_ca : NULL,
		    proxy_default_route.pr_tls_ciphers[0] ? proxy_default_route.pr_tls_ciphers : NULL,
		    proxy_default_route.pr_tls_min_ver[0] ? proxy_default_route.pr_tls_min_ver : NULL,
		    proxy_default_route.pr_tls_verify);
		if (new_default_be_ctx == NULL) {
			log_error("proxy_reload: failed to reload default backend TLS; "
			    "keeping existing contexts");
			tls_ctx_free(new_server_ctx);
			pthread_mutex_unlock(&proxy_reload_mutex);
			return -1;
		}
	}

	for (r = proxy_domain_routes; r != NULL; r = r->pr_next)
		nroutes++;

	if (nroutes > 0) {
		new_route_ctxs = (SSL_CTX **)calloc(nroutes, sizeof(SSL_CTX *));
		old_route_ctxs = (SSL_CTX **)calloc(nroutes, sizeof(SSL_CTX *));
		if (new_route_ctxs == NULL || old_route_ctxs == NULL) {
			free(new_route_ctxs);
			free(old_route_ctxs);
			tls_ctx_free(new_default_be_ctx);
			tls_ctx_free(new_server_ctx);
			pthread_mutex_unlock(&proxy_reload_mutex);
			return -1;
		}

		for (r = proxy_domain_routes, i = 0; r != NULL; r = r->pr_next, i++) {
			if (r->pr_tls_mode == BACKEND_TLS_NONE)
				continue;
			if (!r->pr_custom_tls && new_default_be_ctx != NULL) {
				SSL_CTX_up_ref(new_default_be_ctx);
				new_route_ctxs[i] = new_default_be_ctx;
			} else {
				new_route_ctxs[i] = tls_client_ctx_create(
				    r->pr_tls_ca[0] ? r->pr_tls_ca : NULL,
				    r->pr_tls_ciphers[0] ? r->pr_tls_ciphers : NULL,
				    r->pr_tls_min_ver[0] ? r->pr_tls_min_ver : NULL,
				    r->pr_tls_verify);
				if (new_route_ctxs[i] == NULL) {
					size_t j;
					log_error("proxy_reload: failed to reload TLS for "
					    "backend_route[\"%s\"]; keeping existing contexts",
					    r->pr_domain);
					for (j = 0; j < i; j++)
						tls_ctx_free(new_route_ctxs[j]);
					free(new_route_ctxs);
					free(old_route_ctxs);
					tls_ctx_free(new_default_be_ctx);
					tls_ctx_free(new_server_ctx);
					pthread_mutex_unlock(&proxy_reload_mutex);
					return -1;
				}
			}
		}
	}

	/* 3. Atomically swap all SSL_CTX pointers under proxy_tls_mutex */
	pthread_mutex_lock(&proxy_tls_mutex);
	if (new_server_ctx != NULL) {
		old_server_ctx = proxy_server_tls_ctx;
		proxy_server_tls_ctx = new_server_ctx;
	}
	if (new_default_be_ctx != NULL) {
		old_default_be_ctx = proxy_default_route.pr_tls_ctx;
		proxy_default_route.pr_tls_ctx = new_default_be_ctx;
		proxy_default_route.pr_owns_tls_ctx = 1;
	}
	for (r = proxy_domain_routes, i = 0; r != NULL && new_route_ctxs != NULL;
	    r = r->pr_next, i++)
	{
		if (new_route_ctxs[i] != NULL) {
			old_route_ctxs[i] = r->pr_owns_tls_ctx ? r->pr_tls_ctx : NULL;
			r->pr_tls_ctx = new_route_ctxs[i];
			r->pr_owns_tls_ctx = 1;
		}
	}
	pthread_mutex_unlock(&proxy_tls_mutex);

	/* 4. Release old SSL_CTX references (active SSL sessions hold their own ref) */
	tls_ctx_free(old_server_ctx);
	tls_ctx_free(old_default_be_ctx);
	if (old_route_ctxs != NULL) {
		for (i = 0; i < nroutes; i++)
			tls_ctx_free(old_route_ctxs[i]);
		free(old_route_ctxs);
	}
	free(new_route_ctxs);

	/* 5. Notify modules (e.g. DKIM key reload) */
	for (cb = proxy_reload_cbs; cb != NULL; cb = cb->prn_next) {
		if (cb->prn_cb() != 0)
			rc = -1;
	}

	pthread_mutex_unlock(&proxy_reload_mutex);

	if (rc == 0)
		log_info("proxy: reloaded TLS certificates and signing keys");
	else
		log_error("proxy: reload completed with module errors");
	return rc;
}

static void
proxy_accept_one(int listen_fd, int smtps)
{
	struct sockaddr_storage src, dst;
	socklen_t srclen = sizeof(src), dstlen = sizeof(dst);
	int cfd;
	char *ipstr;
	char ipbuf[INET6_ADDRSTRLEN];
	int acq;
	proxy_worker_arg_t *wa;
	proxy_worker_node_t *node;
	pthread_attr_t attr;
	int r;

	cfd = accept(listen_fd, (struct sockaddr *)&src, &srclen);
	if (cfd < 0) {
		if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
			log_sys_error("proxy_accept_one: accept");
		return;
	}

	memset(&dst, 0, sizeof(dst));
	getsockname(cfd, (struct sockaddr *)&dst, &dstlen);

	ipstr = util_addrtostr(&src);
	snprintf(ipbuf, sizeof(ipbuf), "%s", ipstr ? ipstr : "");
	free(ipstr);

	acq = proxy_conn_acquire(ipbuf);
	if (acq != 0) {
		const char *msg = (acq == -2) ?
		    "421 4.7.0 Too many concurrent connections from your IP\r\n" :
		    "421 4.7.0 Server busy, try again later\r\n";
		log_warning("proxy: rejecting connection from %s (%s)", ipbuf,
		    (acq == -2) ? "per-IP limit" : "global limit");
		if (!smtps) {
			ssize_t unused = send(cfd, msg, strlen(msg),
#ifdef MSG_NOSIGNAL
			    MSG_NOSIGNAL
#else
			    0
#endif
			);
			(void)unused;
		}
		close(cfd);
		return;
	}

	wa = (proxy_worker_arg_t *)calloc(1, sizeof(*wa));
	node = (proxy_worker_node_t *)calloc(1, sizeof(*node));
	if (wa == NULL || node == NULL) {
		free(wa);
		free(node);
		close(cfd);
		proxy_conn_release(ipbuf, NULL);
		return;
	}

	wa->pwa_fd = cfd;
	wa->pwa_smtps = smtps;
	wa->pwa_src = src;
	wa->pwa_dst = dst;
	snprintf(wa->pwa_ip, sizeof(wa->pwa_ip), "%s", ipbuf);
	wa->pwa_node = node;

	pthread_attr_init(&attr);
	if (cf_thread_stack_size >= 65536)
		pthread_attr_setstacksize(&attr, (size_t)cf_thread_stack_size);

	{
		sigset_t block_set, old_set;
		sigemptyset(&block_set);
		sigaddset(&block_set, SIGHUP);
		sigaddset(&block_set, SIGTERM);
		sigaddset(&block_set, SIGINT);

		pthread_sigmask(SIG_BLOCK, &block_set, &old_set);
		pthread_mutex_lock(&proxy_conn_mutex);
		r = pthread_create(&node->pwn_tid, &attr, proxy_worker_main, wa);
		if (r == 0) {
			node->pwn_next = proxy_workers;
			proxy_workers = node;
		}
		pthread_mutex_unlock(&proxy_conn_mutex);
		pthread_sigmask(SIG_SETMASK, &old_set, NULL);
	}

	pthread_attr_destroy(&attr);

	if (r != 0) {
		log_error("proxy_accept_one: pthread_create failed (%d)", r);
		free(wa);
		free(node);
		close(cfd);
		proxy_conn_release(ipbuf, NULL);
	}
}

/* =========================================================================
 * Daemon Init, Run Loop, and Cleanup
 * ========================================================================= */

static void
proxy_load_symbols(void)
{
	proxy_symbol_t *sym;

	for (sym = proxy_symbols; sym->ps_name; ++sym)
		acl_symbol_register(sym->ps_name, sym->ps_stage, NULL, AS_CACHE);

	/* body is resolved lazily via msgbuf_body_view (supports disk-spilled bodies) */
	acl_symbol_register("body", MS_OFF_EOM, proxy_body_symbol_cb, AS_CACHE);
}

static void
proxy_route_clear(proxy_route_t *r)
{
	if (r == NULL)
		return;
	if (r->pr_rr_init) {
		sock_rr_clear(&r->pr_rr);
		r->pr_rr_init = 0;
	}
	if (r->pr_owns_tls_ctx && r->pr_tls_ctx != NULL) {
		tls_ctx_free(r->pr_tls_ctx);
		r->pr_tls_ctx = NULL;
		r->pr_owns_tls_ctx = 0;
	}
}

static void
proxy_route_set_default_sni(proxy_route_t *r)
{
	ll_entry_t *pos;
	char *first_uri;

	if (r->pr_sni[0] != '\0' || !r->pr_rr_init)
		return;

	pos = LL_START(&r->pr_rr.sr_list);
	first_uri = ll_next(&r->pr_rr.sr_list, &pos);
	if (first_uri != NULL)
		extract_uri_host(first_uri, r->pr_sni, sizeof(r->pr_sni));
}

static void
proxy_init_routes(void)
{
	const char *be_min_ver;
	const char *be_ciphers;
	var_t *routes_tbl;

	memset(&proxy_default_route, 0, sizeof(proxy_default_route));

	be_min_ver = (cf_backend_tls_min_version && *cf_backend_tls_min_version) ?
	    cf_backend_tls_min_version : cf_tls_min_version;
	be_ciphers = (cf_backend_tls_ciphers && *cf_backend_tls_ciphers) ?
	    cf_backend_tls_ciphers : cf_tls_ciphers;

	proxy_default_route.pr_tls_mode = smtp_parse_backend_tls_mode(cf_backend_tls);
	proxy_default_route.pr_tls_verify = (int)cf_backend_tls_verify;
	proxy_default_route.pr_xforward = (int)cf_backend_xforward;
	proxy_default_route.pr_proxy_proto = (int)cf_backend_proxy_protocol;
	proxy_default_route.pr_timeout = (int)cf_backend_timeout;
	if (cf_backend_tls_sni && *cf_backend_tls_sni)
		snprintf(proxy_default_route.pr_sni, sizeof(proxy_default_route.pr_sni),
		    "%s", cf_backend_tls_sni);
	if (cf_backend_helo_name && *cf_backend_helo_name)
		snprintf(proxy_default_route.pr_helo_name,
		    sizeof(proxy_default_route.pr_helo_name), "%s",
		    cf_backend_helo_name);
	if (cf_backend_tls_ca && *cf_backend_tls_ca)
		snprintf(proxy_default_route.pr_tls_ca,
		    sizeof(proxy_default_route.pr_tls_ca), "%s", cf_backend_tls_ca);
	if (be_ciphers && *be_ciphers)
		snprintf(proxy_default_route.pr_tls_ciphers,
		    sizeof(proxy_default_route.pr_tls_ciphers), "%s", be_ciphers);
	if (be_min_ver && *be_min_ver)
		snprintf(proxy_default_route.pr_tls_min_ver,
		    sizeof(proxy_default_route.pr_tls_min_ver), "%s", be_min_ver);

	if (proxy_default_route.pr_tls_mode != BACKEND_TLS_NONE) {
		proxy_default_route.pr_tls_ctx = tls_client_ctx_create(
		    cf_backend_tls_ca, be_ciphers, be_min_ver,
		    proxy_default_route.pr_tls_verify);
		if (proxy_default_route.pr_tls_ctx == NULL)
			log_die(EX_CONFIG,
			    "proxy_init: failed to initialize default backend TLS");
		proxy_default_route.pr_owns_tls_ctx = 1;
	}

	if (cf_get(VT_STRING, "backend_socket", NULL) ||
	    cf_get(VT_LIST, "backend_socket", NULL))
	{
		if (sock_rr_init(&proxy_default_route.pr_rr, "backend_socket"))
			log_die(EX_CONFIG, "proxy_init: backend_socket config error");
		proxy_default_route.pr_rr_init = 1;
		proxy_route_set_default_sni(&proxy_default_route);
	}

	/* Optional per-domain routing table: backend_route["example.org"] = ... */
	routes_tbl = cf_get(VT_TABLE, "backend_route", NULL);
	if (routes_tbl != NULL && routes_tbl->v_data != NULL) {
		ht_t *ht = (ht_t *)routes_tbl->v_data;
		ht_pos_t pos;
		var_t *entry;

		ht_start(ht, &pos);
		while ((entry = ht_next(ht, &pos)) != NULL) {
			proxy_route_t *r;
			const char *tls_str = cf_backend_tls;
			const char *tls_ca = cf_backend_tls_ca;
			const char *tls_min = be_min_ver;
			const char *tls_ciph = be_ciphers;
			int custom_tls = 0;

			if (entry->v_name == NULL || *entry->v_name == '\0')
				continue;

			r = (proxy_route_t *)calloc(1, sizeof(*r));
			if (r == NULL)
				log_sys_die(EX_OSERR, "proxy_init_routes: calloc");

			snprintf(r->pr_domain, sizeof(r->pr_domain), "%s",
			    entry->v_name);
			util_tolower(r->pr_domain);

			/* Inherit global defaults unless overridden in route table */
			r->pr_tls_mode = proxy_default_route.pr_tls_mode;
			r->pr_tls_verify = proxy_default_route.pr_tls_verify;
			r->pr_xforward = proxy_default_route.pr_xforward;
			r->pr_proxy_proto = proxy_default_route.pr_proxy_proto;
			r->pr_timeout = proxy_default_route.pr_timeout;
			snprintf(r->pr_helo_name, sizeof(r->pr_helo_name), "%s",
			    proxy_default_route.pr_helo_name);

			if (entry->v_type == VT_STRING || entry->v_type == VT_LIST) {
				if (sock_rr_init_var(&r->pr_rr, entry) != 0)
					log_die(EX_CONFIG,
					    "proxy_init: bad backend_route[\"%s\"] socket",
					    entry->v_name);
				r->pr_rr_init = 1;
			} else if (entry->v_type == VT_TABLE) {
				var_t *sock_v = vtable_lookup(entry, "socket");
				char *s;
				VAR_INT_T *iv;

				if (sock_v == NULL ||
				    sock_rr_init_var(&r->pr_rr, sock_v) != 0)
					log_die(EX_CONFIG,
					    "proxy_init: backend_route[\"%s\"] requires valid socket",
					    entry->v_name);
				r->pr_rr_init = 1;

				if ((s = vtable_get(entry, "tls")) != NULL) {
					tls_str = s;
					r->pr_tls_mode = smtp_parse_backend_tls_mode(tls_str);
					custom_tls = 1;
				}
				if ((s = vtable_get(entry, "tls_ca")) != NULL) {
					tls_ca = s;
					custom_tls = 1;
				}
				if ((s = vtable_get(entry, "tls_min_version")) != NULL) {
					tls_min = s;
					custom_tls = 1;
				}
				if ((s = vtable_get(entry, "tls_ciphers")) != NULL) {
					tls_ciph = s;
					custom_tls = 1;
				}
				if ((iv = vtable_get(entry, "tls_verify")) != NULL) {
					r->pr_tls_verify = (int)*iv;
					custom_tls = 1;
				}
				if ((s = vtable_get(entry, "tls_sni")) != NULL && *s) {
					snprintf(r->pr_sni, sizeof(r->pr_sni), "%s", s);
				}
				if ((iv = vtable_get(entry, "xforward")) != NULL)
					r->pr_xforward = (int)*iv;
				if ((iv = vtable_get(entry, "proxy_protocol")) != NULL)
					r->pr_proxy_proto = (int)*iv;
				if ((iv = vtable_get(entry, "timeout")) != NULL)
					r->pr_timeout = (int)*iv;
				if ((s = vtable_get(entry, "helo_name")) != NULL && *s)
					snprintf(r->pr_helo_name,
					    sizeof(r->pr_helo_name), "%s", s);
			} else {
				log_die(EX_CONFIG,
				    "proxy_init: invalid value for backend_route[\"%s\"]",
				    entry->v_name);
			}

			proxy_route_set_default_sni(r);

			r->pr_custom_tls = custom_tls;
			if (tls_ca && *tls_ca)
				snprintf(r->pr_tls_ca, sizeof(r->pr_tls_ca), "%s", tls_ca);
			if (tls_ciph && *tls_ciph)
				snprintf(r->pr_tls_ciphers, sizeof(r->pr_tls_ciphers), "%s", tls_ciph);
			if (tls_min && *tls_min)
				snprintf(r->pr_tls_min_ver, sizeof(r->pr_tls_min_ver), "%s", tls_min);

			if (r->pr_tls_mode != BACKEND_TLS_NONE) {
				if (!custom_tls && proxy_default_route.pr_tls_ctx != NULL) {
					SSL_CTX_up_ref(proxy_default_route.pr_tls_ctx);
					r->pr_tls_ctx = proxy_default_route.pr_tls_ctx;
					r->pr_owns_tls_ctx = 1;
				} else {
					r->pr_tls_ctx = tls_client_ctx_create(
					    tls_ca, tls_ciph, tls_min, r->pr_tls_verify);
					if (r->pr_tls_ctx == NULL)
						log_die(EX_CONFIG,
						    "proxy_init: TLS init failed for backend_route[\"%s\"]",
						    entry->v_name);
					r->pr_owns_tls_ctx = 1;
				}
			}

			r->pr_next = proxy_domain_routes;
			proxy_domain_routes = r;
			log_info("proxy: registered backend_route[\"%s\"] (tls=%s)",
			    r->pr_domain, tls_str ? tls_str : "none");
		}
	}
}

static void
proxy_add_listeners_from_key(char *confkey, int smtps, int backlog)
{
	ll_t uris;
	ll_entry_t *pos;
	char *uri;

	if (!cf_get(VT_STRING, confkey, NULL) && !cf_get(VT_LIST, confkey, NULL))
		return;

	ll_init(&uris);
	if (cf_load_list(&uris, confkey, VT_STRING) != 0)
		log_die(EX_CONFIG, "proxy_run: bad %s configuration", confkey);

	pos = LL_START(&uris);
	while ((uri = ll_next(&uris, &pos)) != NULL) {
		proxy_listener_t *tmp;
		int fd;

		if (*uri == '\0')
			continue;

		if (smtps && proxy_server_tls_ctx == NULL)
			log_die(EX_CONFIG,
			    "proxy_run: smtps_socket configured without tls_cert/tls_key");

		log_info("proxy: listening on %s (%s)", uri,
		    smtps ? "SMTPS" : "SMTP/STARTTLS");
		fd = sock_listen(uri, backlog);
		if (fd < 0)
			log_die(EX_OSERR, "proxy_run: sock_listen(%s) failed", uri);

		tmp = (proxy_listener_t *)realloc(proxy_listeners,
		    (proxy_listener_count + 1) * sizeof(*tmp));
		if (tmp == NULL) {
			close(fd);
			log_sys_die(EX_OSERR, "proxy_run: realloc");
		}
		proxy_listeners = tmp;
		proxy_listeners[proxy_listener_count].pl_fd = fd;
		proxy_listeners[proxy_listener_count].pl_smtps = smtps;
		proxy_listeners[proxy_listener_count].pl_uri = strdup(uri);
		proxy_listener_count++;
	}

	ll_clear(&uris, NULL);
}

static void
proxy_close_listeners(void)
{
	size_t i;

	for (i = 0; i < proxy_listener_count; i++) {
		if (proxy_listeners[i].pl_fd >= 0) {
			close(proxy_listeners[i].pl_fd);
			proxy_listeners[i].pl_fd = -1;
		}
		if (proxy_listeners[i].pl_uri != NULL) {
			if (strncmp(proxy_listeners[i].pl_uri, "unix:", 5) == 0)
				sock_unix_unlink(proxy_listeners[i].pl_uri);
			free(proxy_listeners[i].pl_uri);
			proxy_listeners[i].pl_uri = NULL;
		}
	}
	free(proxy_listeners);
	proxy_listeners = NULL;
	proxy_listener_count = 0;
}

void
proxy_init(int loglevel_override)
{
	int runs_as_nobody, runs_as_nogroup;
	struct timeval tv;

	cf_init();

	if (cf_log_level < LOG_EMERG || cf_log_level > LOG_DEBUG)
		log_die(EX_CONFIG,
		    "proxy_init: invalid log_level %ld (expected %d-%d)",
		    (long)cf_log_level, LOG_EMERG, LOG_DEBUG);
	if (cf_acl_log_level < LOG_EMERG || cf_acl_log_level > LOG_DEBUG)
		log_die(EX_CONFIG,
		    "proxy_init: invalid acl_log_level %ld (expected %d-%d)",
		    (long)cf_acl_log_level, LOG_EMERG, LOG_DEBUG);
	if (!loglevel_override)
		log_set_level((int)cf_log_level);

	if (gettimeofday(&tv, NULL))
		log_die(EX_OSERR, "proxy_init: gettimeofday failed");
	proxy_random_seed = (unsigned int)tv.tv_usec;

	util_signal(SIGPIPE, SIG_IGN);

	/* Load TLS certificates & backend routes before dropping privileges */
	if (cf_tls_cert && *cf_tls_cert && cf_tls_key && *cf_tls_key) {
		proxy_server_tls_ctx = tls_server_ctx_create(cf_tls_cert,
		    cf_tls_key, cf_tls_ca, cf_tls_ciphers, cf_tls_min_version,
		    (int)cf_tls_verify_client);
		if (proxy_server_tls_ctx == NULL)
			log_die(EX_CONFIG, "proxy_init: failed to initialize server TLS");
	}

	proxy_init_routes();

	/* Drop privileges */
	if (geteuid() == 0) {
		runs_as_nobody = cf_mopherd_user && strcmp(cf_mopherd_user, "nobody") == 0;
		runs_as_nogroup = cf_mopherd_group && strcmp(cf_mopherd_group, "nogroup") == 0;

		if (runs_as_nobody || runs_as_nogroup) {
			log_warning("warning: running with%s%s",
			    runs_as_nobody ? " user=nobody" : "",
			    runs_as_nogroup ? " group=nogroup" : "");
		}
		util_drop_privileges(cf_mopherd_user, cf_mopherd_group);
	} else {
		log_info("proxy_init: already running as unprivileged user");
	}

	if (chdir(cf_workdir_path))
		log_sys_die(EX_OSERR, "proxy_init: chdir to \"%s\"", cf_workdir_path);

	if (sht_init(&proxy_ip_conns, 256, free))
		log_die(EX_SOFTWARE, "proxy_init: sht_init failed");
	proxy_ip_conns_init = 1;

	dbt_init(1);
	acl_init();
	greylist_init();
	tarpit_init();
	module_init(1, NULL);
	regdom_init();
	proxy_load_symbols();

	acl_read();
	dbt_open_databases();
	proxy_initialized = 1;
}

void
proxy_clear(void)
{
	proxy_route_t *r, *next;

	if (!proxy_initialized)
		return;
	proxy_initialized = 0;

	proxy_close_listeners();

	if (proxy_wake_pipe[0] >= 0) {
		close(proxy_wake_pipe[0]);
		proxy_wake_pipe[0] = -1;
	}
	if (proxy_wake_pipe[1] >= 0) {
		close(proxy_wake_pipe[1]);
		proxy_wake_pipe[1] = -1;
	}

	for (r = proxy_domain_routes; r != NULL; r = next) {
		next = r->pr_next;
		proxy_route_clear(r);
		free(r);
	}
	proxy_domain_routes = NULL;
	proxy_route_clear(&proxy_default_route);

	tls_ctx_free(proxy_server_tls_ctx);
	proxy_server_tls_ctx = NULL;

	pthread_mutex_lock(&proxy_reload_mutex);
	while (proxy_reload_cbs != NULL) {
		proxy_reload_node_t *cb_next = proxy_reload_cbs->prn_next;
		free(proxy_reload_cbs);
		proxy_reload_cbs = cb_next;
	}
	pthread_mutex_unlock(&proxy_reload_mutex);

	if (proxy_ip_conns_init) {
		sht_clear(&proxy_ip_conns);
		proxy_ip_conns_init = 0;
	}

	watchdog_clear();
	regdom_clear();
	acl_clear();
	dbt_clear();
	module_clear();
	cf_clear();
}

int
proxy_run(void)
{
	struct pollfd *pfds = NULL;
	size_t nfds;
	int backlog = (cf_listen_backlog > 0) ? (int)cf_listen_backlog : PROXY_BACKLOG;

	if (pipe(proxy_wake_pipe) != 0)
		log_sys_die(EX_OSERR, "proxy_run: pipe");
	fcntl(proxy_wake_pipe[0], F_SETFL, O_NONBLOCK);
	fcntl(proxy_wake_pipe[1], F_SETFL, O_NONBLOCK);

	proxy_add_listeners_from_key("listen_socket", 0, backlog);
	proxy_add_listeners_from_key("smtps_socket", 1, backlog);

	if (proxy_listener_count == 0) {
		log_die(EX_CONFIG,
		    "proxy_run: at least one of listen_socket or smtps_socket must be configured");
	}

	nfds = proxy_listener_count + 1;
	pfds = (struct pollfd *)calloc(nfds, sizeof(*pfds));
	if (pfds == NULL)
		log_sys_die(EX_OSERR, "proxy_run: calloc");

	proxy_set_running(1);
	util_signal(SIGINT, proxy_sig_handler);
	util_signal(SIGTERM, proxy_sig_handler);
	util_signal(SIGHUP, proxy_hup_handler);

	{
		int stop = 0;

		while (!stop) {
			int ready;
			int do_reload = 0;
			size_t i;

			proxy_reap_workers(0);

			pfds[0].fd = proxy_wake_pipe[0];
			pfds[0].events = POLLIN;
			pfds[0].revents = 0;

			for (i = 0; i < proxy_listener_count; i++) {
				pfds[i + 1].fd = proxy_listeners[i].pl_fd;
				pfds[i + 1].events = POLLIN;
				pfds[i + 1].revents = 0;
			}

			ready = poll(pfds, (nfds_t)nfds, 1000);
			if (ready < 0) {
				if (errno == EINTR)
					continue;
				log_sys_error("proxy_run: poll");
				continue;
			}
			if (ready == 0)
				continue;

			if (pfds[0].revents & POLLIN) {
				char drain[64];
				ssize_t dn;
				while ((dn = read(proxy_wake_pipe[0], drain, sizeof(drain))) > 0) {
					ssize_t j;
					for (j = 0; j < dn; j++) {
						if (drain[j] == 'S')
							stop = 1;
						else if (drain[j] == 'R')
							do_reload = 1;
					}
				}
			}

			if (stop)
				break;

			if (do_reload) {
				if (proxy_reload() != 0)
					log_error("proxy: SIGHUP reload failed; "
					    "continuing with previous certificates/keys");
			}

			for (i = 0; i < proxy_listener_count; i++) {
				if ((pfds[i + 1].revents & POLLIN) == 0)
					continue;
				proxy_accept_one(proxy_listeners[i].pl_fd,
				    proxy_listeners[i].pl_smtps);
			}
		}
	}

	proxy_set_running(0);
	free(pfds);

	log_info("proxy: shutting down, waiting for active connections");
	proxy_close_listeners();
	proxy_reap_workers(1);
	return 0;
}

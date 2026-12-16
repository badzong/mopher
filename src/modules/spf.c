#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <sys/types.h>
#include <inttypes.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <config.h>

#include <spf2/spf.h>

#include <mopher.h>

static SPF_server_t *spf_server;
static pthread_mutex_t spf_mutex = PTHREAD_MUTEX_INITIALIZER;

static char *spf_static_keys[] = { "SPF_NONE", "SPF_NEUTRAL", "SPF_PASS",
	"SPF_FAIL", "SPF_SOFTFAIL", "SPF_TEMPERROR", "SPF_PERMERROR", NULL };
static char *spf_static_values[] = { "none", "neutral", "pass", "fail",
	"softfail", "temperror", "permerror", NULL };

static int
spf(milter_stage_t stage, char *name, var_t *attrs)
{
	SPF_request_t *req = NULL;
	SPF_response_t *res = NULL;
	SPF_response_t *res_2mx = NULL;
	SPF_response_t *final_res = NULL;
	char *helo = NULL;
	char *envfrom = NULL;
	char from[321];
	char *envrcpt = NULL;
	char rcpt[321];
	char *spfstr;
	char *spfreason;
	struct sockaddr_storage *ss = NULL;
	struct sockaddr_in *sin;
	struct sockaddr_in6 *sin6;
	int r;
	int locked = 0;

	if (acl_symbol_dereference(attrs, "hostaddr", &ss,
		"envfrom", &envfrom, "helo", &helo, NULL) ||
	    ss == NULL || envfrom == NULL || helo == NULL)
	{
		log_error("spf: acl_symbol_dereference failed");
		goto error;
	}

	envrcpt = vtable_get(attrs, "envrcpt");
	sin = (struct sockaddr_in *) ss;
	sin6 = (struct sockaddr_in6 *) ss;

	if (util_strmail(from, sizeof from, envfrom) == -1)
	{
		log_error("spf: util_strmail failed");
		goto error;
	}

	if (pthread_mutex_lock(&spf_mutex))
	{
		log_sys_error("spf: pthread_mutex_lock");
		goto error;
	}
	locked = 1;

	req = SPF_request_new(spf_server);
	if (req == NULL) {
		log_error("spf: SPF_request_new failed");
		goto error;
	}

	/*
	 * Set client address
	 */
	if (ss->ss_family == AF_INET6) {
		r = SPF_request_set_ipv6(req, sin6->sin6_addr);
	}
	else if (ss->ss_family == AF_INET) {
		r = SPF_request_set_ipv4(req, sin->sin_addr);
	}
	else {
		log_error("spf: unsupported address family");
		goto error;
	}

	if (r) {
		log_error("spf: SPF_request_set_ip failed");
		goto error;
	}

	/*
	 * Set helo
	 */
	r = SPF_request_set_helo_dom(req, helo);
	if (r) {
		log_error("spf: SPF_request_set_helo_dom failed");
		goto error;
	}

	/*
	 * Set envelope from
	 */
	r = SPF_request_set_env_from(req, from);
	if (r) {
		log_error("spf_query: SPF_request_set_env_from failed");
		goto error;
	}

	/*
	 * Perform SPF query
	 */
	SPF_request_query_mailfrom(req, &res);
	if (res == NULL) {
		log_error("spf: SPF_request_query_mailfrom returned NULL");
		goto error;
	}

	final_res = res;
	if (SPF_response_result(res) == SPF_RESULT_PASS) {
		goto result;
	}

	/*
	 * If SPF fails check if we received the email from a secondary mx.
	 */
	if (envrcpt != NULL && util_strmail(rcpt, sizeof rcpt, envrcpt) != -1) {
		SPF_request_query_rcptto(req, &res_2mx, rcpt);
		if (res_2mx != NULL &&
		    SPF_response_result(res_2mx) == SPF_RESULT_PASS) {
			log_notice("spf: \"%s\" is a secondary mx for \"%s\"",
				helo, rcpt);
			final_res = res_2mx;
		}
	}

result:
	spfstr = (char *) SPF_strresult(SPF_response_result(final_res));
	if (spfstr == NULL) {
		log_error("spf: SPF_strresult failed");
		goto error;
	}

	spfreason = (char *) SPF_strreason(SPF_response_reason(final_res));
	if (spfreason == NULL)
	{
		log_error("spf: SPF_strreason failed");
		goto error;
	}

	SPF_request_free(req);
	req = NULL;
	SPF_response_free(res);
	res = NULL;
	if (res_2mx != NULL) {
		SPF_response_free(res_2mx);
		res_2mx = NULL;
	}
	pthread_mutex_unlock(&spf_mutex);
	locked = 0;

	log_message(LOG_ERR, attrs, "spf: helo=%s from=%s spf=%s", helo, from,
		spfstr);

	if (vtable_setv(attrs, VT_STRING, "spf", spfstr, VF_KEEP, VT_STRING,
	    "spf_reason", spfreason, VF_KEEP, VT_NULL))
	{
		log_error("spf: vtable_setv failed");
		goto error;
	}

	return 0;

error:
	if (req) {
		SPF_request_free(req);
	}

	if (res) {
		SPF_response_free(res);
	}

	if (res_2mx) {
		SPF_response_free(res_2mx);
	}

	if (locked) {
		pthread_mutex_unlock(&spf_mutex);
	}

	return -1;
}

int
spf_init(void)
{
	char **k, **v;

	if((spf_server = SPF_server_new(SPF_DNS_CACHE, 0)) == NULL) {
		log_error("spf: init: SPF_server_new failed");
		return -1;
	}

	acl_symbol_register("spf", MS_OFF_ENVFROM, spf, AS_CACHE);
	acl_symbol_register("spf_reason", MS_OFF_ENVFROM, spf, AS_CACHE);

	for (k = spf_static_keys, v = spf_static_values; *k && *v; ++k, ++v)
	{
		acl_constant_register(VT_STRING, *k, *v, VF_KEEP);
	}


	return 0;
}


void
spf_fini(void)
{
	if (spf_server != NULL)
	{
		SPF_server_free(spf_server);
		spf_server = NULL;
	}

	return;
}

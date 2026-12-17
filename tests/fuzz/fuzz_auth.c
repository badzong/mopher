#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <config.h>
#include <auth.h>

typedef struct fuzz_dns_ctx {
	const char *txt_record;
} fuzz_dns_ctx_t;

static int
fuzz_dns_query(const char *name, auth_dns_type_t type,
    auth_dns_result_t *res, void *ctx)
{
	fuzz_dns_ctx_t *fctx = (fuzz_dns_ctx_t *)ctx;
	(void)name;

	memset(res, 0, sizeof(*res));
	if (type == AUTH_DNS_TXT && fctx->txt_record != NULL &&
	    fctx->txt_record[0] != '\0')
	{
		res->records = (char **)calloc(1, sizeof(char *));
		if (res->records != NULL) {
			res->records[0] = strdup(fctx->txt_record);
			if (res->records[0] != NULL) {
				res->count = 1;
				res->status = AUTH_DNS_OK;
				return 0;
			}
			free(res->records);
			res->records = NULL;
		}
	}
	res->status = AUTH_DNS_NXDOMAIN;
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	auth_headers_t hdrs;
	auth_taglist_t tl;
	char **from_domains = NULL;
	int from_count = 0;
	auth_dkim_opts_t dkim_opts;
	auth_dkim_out_t dkim_out;
	auth_dmarc_out_t dmarc_out;
	auth_arc_out_t arc_out;
	auth_spf_out_t spf_out;
	fuzz_dns_ctx_t dctx;
	auth_dns_t dns;
	struct sockaddr_storage ip;
	struct sockaddr_in *sin;
	char *zstr;
	const char *sep;
	size_t hdr_len, body_len;
	const char *body;

	if (size == 0)
		return 0;
	if (size > 32768)
		size = 32768;

	zstr = (char *)malloc(size + 1);
	if (zstr == NULL)
		return 0;
	memcpy(zstr, data, size);
	zstr[size] = '\0';

	/* 1. Tag-list parser */
	if (auth_taglist_parse(zstr, &tl, 1) == 0)
		auth_taglist_free(&tl);

	/* 2. Split into headers & body */
	sep = strstr(zstr, "\r\n\r\n");
	if (sep != NULL) {
		hdr_len = (size_t)(sep - zstr) + 2;
		body = sep + 4;
		body_len = size - (size_t)(body - zstr);
	} else {
		hdr_len = size;
		body = "";
		body_len = 0;
	}

	/* 3. RFC 5322 header parser & From: domain extraction */
	memset(&hdrs, 0, sizeof(hdrs));
	if (auth_headers_parse(zstr, hdr_len, &hdrs) == 0) {
		if (auth_extract_from_domains(&hdrs, &from_domains, &from_count) == 0)
			auth_string_array_free(from_domains, from_count);
		auth_headers_free(&hdrs);
	}

	/* 4. Mock DNS backed by the fuzz input itself */
	dctx.txt_record = zstr;
	dns.query = fuzz_dns_query;
	dns.ctx = &dctx;

	/* 5. SPF parser/evaluator */
	memset(&ip, 0, sizeof(ip));
	sin = (struct sockaddr_in *)&ip;
	sin->sin_family = AF_INET;
	inet_pton(AF_INET, "198.51.100.10", &sin->sin_addr);
	(void)auth_spf_check(&dns, &ip, "mail.example.test",
	    "user@example.test", "mx.local.test", &spf_out);

	/* 6. DKIM verifier */
	auth_dkim_opts_default(&dkim_opts);
	if (auth_dkim_verify(&dns, zstr, hdr_len, body, body_len,
	    &dkim_opts, &dkim_out) == 0)
		auth_dkim_out_free(&dkim_out);

	/* 7. DMARC evaluator */
	(void)auth_dmarc_eval(&dns, zstr, hdr_len, AUTH_SPF_PASS,
	    "example.test", NULL, 0, 50, &dmarc_out);

	/* 8. ARC verifier */
	(void)auth_arc_verify(&dns, zstr, hdr_len, body, body_len,
	    &dkim_opts, &arc_out);

	free(zstr);
	return 0;
}

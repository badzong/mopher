#if defined(DEBUG) || defined(AUTH_STANDALONE)

#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <netinet/in.h>

#ifndef AUTH_STANDALONE
#include <config.h>
#include <mopher.h>
#else
#define WITH_OPENSSL 1
#include <auth.h>
#include <assert.h>
static int standalone_asserts = 0;
#define TEST_ASSERT(c) do { \
	standalone_asserts++; \
	if (!(c)) { \
		fprintf(stderr, "TEST FAILED at %s:%d: %s\n", \
		    __FILE__, __LINE__, #c); \
		abort(); \
	} \
} while (0)
#endif

#ifdef WITH_OPENSSL
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#endif

/* =========================================================================
 * Mock DNS Infrastructure
 * ========================================================================= */

typedef struct mock_rr {
	const char       *name;
	auth_dns_type_t   type;
	auth_dns_status_t status;
	const char       *recs[16];
	int               count;
} mock_rr_t;

typedef struct mock_zone {
	const mock_rr_t *entries;
	int              nentries;
} mock_zone_t;

static int
mock_dns_query(const char *name, auth_dns_type_t type,
    auth_dns_result_t *res, void *ctx)
{
	const mock_zone_t *z = (const mock_zone_t *)ctx;
	int i, j;

	memset(res, 0, sizeof(*res));
	res->status = AUTH_DNS_NXDOMAIN;

	if (z == NULL || name == NULL)
		return 0;

	for (i = 0; i < z->nentries; i++) {
		const mock_rr_t *e = &z->entries[i];
		if (e->type == type && strcasecmp(e->name, name) == 0) {
			res->status = e->status;
			if (e->status == AUTH_DNS_OK && e->count > 0) {
				res->records = (char **)calloc(
				    (size_t)e->count, sizeof(char *));
				for (j = 0; j < e->count; j++) {
					res->records[j] = strdup(e->recs[j]);
				}
				res->count = e->count;
			}
			return 0;
		}
	}

	return 0;
}

static struct sockaddr_storage
make_ipv4(const char *ip)
{
	struct sockaddr_storage ss;
	struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
	memset(&ss, 0, sizeof(ss));
	sin->sin_family = AF_INET;
	TEST_ASSERT(inet_pton(AF_INET, ip, &sin->sin_addr) == 1);
	return ss;
}

static struct sockaddr_storage
make_ipv6(const char *ip)
{
	struct sockaddr_storage ss;
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
	memset(&ss, 0, sizeof(ss));
	sin6->sin6_family = AF_INET6;
	TEST_ASSERT(inet_pton(AF_INET6, ip, &sin6->sin6_addr) == 1);
	return ss;
}

/* =========================================================================
 * Ephemeral Test Keypairs (Generated Once via pthread_once)
 * ========================================================================= */

#ifdef WITH_OPENSSL
static pthread_once_t keygen_once = PTHREAD_ONCE_INIT;
static char *test_rsa2048_pem;
static char *test_rsa2048_dns_txt;
static char *test_rsa512_pem;
static char *test_rsa512_dns_txt;
static char *test_ed25519_pem;
static char *test_ed25519_dns_txt;

static void
gen_rsa_pair(int bits, char **pem_out, char **dns_txt_out)
{
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
	EVP_PKEY *pkey = NULL;
	BIO *bio = BIO_new(BIO_s_mem());
	BUF_MEM *bptr = NULL;
	unsigned char *der = NULL;
	int der_len;
	char *b64 = NULL;

	TEST_ASSERT(pctx != NULL && bio != NULL);
	TEST_ASSERT(EVP_PKEY_keygen_init(pctx) == 1);
	TEST_ASSERT(EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, bits) == 1);
	TEST_ASSERT(EVP_PKEY_keygen(pctx, &pkey) == 1);
	EVP_PKEY_CTX_free(pctx);

	TEST_ASSERT(PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0,
	    NULL, NULL) == 1);
	BIO_get_mem_ptr(bio, &bptr);
	*pem_out = (char *)malloc(bptr->length + 1);
	memcpy(*pem_out, bptr->data, bptr->length);
	(*pem_out)[bptr->length] = '\0';
	BIO_free(bio);

	der_len = i2d_PUBKEY(pkey, &der);
	TEST_ASSERT(der_len > 0 && der != NULL);
	TEST_ASSERT(auth_b64_encode_str(der, (size_t)der_len, &b64) == 0);
	OPENSSL_free(der);

	*dns_txt_out = (char *)malloc(strlen(b64) + 32);
	sprintf(*dns_txt_out, "v=DKIM1; k=rsa; p=%s", b64);
	free(b64);
	EVP_PKEY_free(pkey);
}

static void
gen_ed25519_pair(char **pem_out, char **dns_txt_out)
{
	EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
	EVP_PKEY *pkey = NULL;
	BIO *bio = BIO_new(BIO_s_mem());
	BUF_MEM *bptr = NULL;
	unsigned char raw_pub[64];
	size_t raw_len = sizeof(raw_pub);
	char *b64 = NULL;

	TEST_ASSERT(pctx != NULL && bio != NULL);
	TEST_ASSERT(EVP_PKEY_keygen_init(pctx) == 1);
	TEST_ASSERT(EVP_PKEY_keygen(pctx, &pkey) == 1);
	EVP_PKEY_CTX_free(pctx);

	TEST_ASSERT(PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0,
	    NULL, NULL) == 1);
	BIO_get_mem_ptr(bio, &bptr);
	*pem_out = (char *)malloc(bptr->length + 1);
	memcpy(*pem_out, bptr->data, bptr->length);
	(*pem_out)[bptr->length] = '\0';
	BIO_free(bio);

	TEST_ASSERT(EVP_PKEY_get_raw_public_key(pkey, raw_pub, &raw_len) == 1);
	TEST_ASSERT(raw_len == 32);
	TEST_ASSERT(auth_b64_encode_str(raw_pub, raw_len, &b64) == 0);

	*dns_txt_out = (char *)malloc(strlen(b64) + 40);
	sprintf(*dns_txt_out, "v=DKIM1; k=ed25519; p=%s", b64);
	free(b64);
	EVP_PKEY_free(pkey);
}

static void
init_test_keys(void)
{
	gen_rsa_pair(2048, &test_rsa2048_pem, &test_rsa2048_dns_txt);
	gen_rsa_pair(512, &test_rsa512_pem, &test_rsa512_dns_txt);
	gen_ed25519_pair(&test_ed25519_pem, &test_ed25519_dns_txt);
}
#endif

/* =========================================================================
 * 1. Header, Taglist & From-Domain Parser Tests
 * ========================================================================= */

static void
test_parsers(void)
{
	const char *raw =
	    "From: \"Fake @ Quote\" (comment @skip) <Alice@Sub.Example.COM>\r\n"
	    "Subject: Hello\r\n"
	    "\tWorld\r\n"
	    "X-Test: a=1; b=2;\r\n";
	auth_headers_t hdrs;
	char **doms = NULL;
	int dcount = 0;
	auth_taglist_t tl;

	TEST_ASSERT(auth_headers_parse(raw, strlen(raw), &hdrs) == 0);
	TEST_ASSERT(hdrs.count == 3);
	TEST_ASSERT(strcmp(hdrs.items[0].name, "From") == 0);
	TEST_ASSERT(strcmp(hdrs.items[1].name, "Subject") == 0);

	TEST_ASSERT(auth_extract_from_domains(&hdrs, &doms, &dcount) == 0);
	TEST_ASSERT(dcount == 1);
	TEST_ASSERT(strcmp(doms[0], "sub.example.com") == 0);
	auth_string_array_free(doms, dcount);
	auth_headers_free(&hdrs);

	/* Multiple distinct From domains */
	const char *multi_from = "From: a@one.example, b@two.example\r\n";
	TEST_ASSERT(auth_headers_parse(multi_from, strlen(multi_from), &hdrs) == 0);
	TEST_ASSERT(auth_extract_from_domains(&hdrs, &doms, &dcount) == 0);
	TEST_ASSERT(dcount == 2);
	TEST_ASSERT(strcmp(doms[0], "one.example") == 0);
	TEST_ASSERT(strcmp(doms[1], "two.example") == 0);
	auth_string_array_free(doms, dcount);
	auth_headers_free(&hdrs);

	/* Taglist valid and duplicate rejection */
	TEST_ASSERT(auth_taglist_parse("v=DMARC1; p=reject; pct=50;", &tl, 1) == 0);
	TEST_ASSERT(strcmp(auth_taglist_get(&tl, "v"), "DMARC1") == 0);
	TEST_ASSERT(strcmp(auth_taglist_get(&tl, "p"), "reject") == 0);
	TEST_ASSERT(strcmp(auth_taglist_get(&tl, "pct"), "50") == 0);
	auth_taglist_free(&tl);

	TEST_ASSERT(auth_taglist_parse("a=1; a=2", &tl, 1) == -1);
}

/* =========================================================================
 * 2. SPF Tests (RFC 7208)
 * ========================================================================= */

static void
test_spf(void)
{
	static const mock_rr_t zone_rrs[] = {
		{ "example.com", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all" }, 1 },
		{ "soft.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 ip4:198.51.100.1 ~all" }, 1 },
		{ "neut.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 ip4:198.51.100.1 ?all" }, 1 },
		{ "inc.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 include:example.com -all" }, 1 },
		{ "redir.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 redirect=example.com" }, 1 },
		{ "mxdom.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 mx -all" }, 1 },
		{ "mxdom.example", AUTH_DNS_MX, AUTH_DNS_OK,
		  { "mail.mxdom.example" }, 1 },
		{ "mail.mxdom.example", AUTH_DNS_A, AUTH_DNS_OK,
		  { "203.0.113.10" }, 1 },
		{ "adom.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 a/24 -all" }, 1 },
		{ "adom.example", AUTH_DNS_A, AUTH_DNS_OK,
		  { "203.0.113.55" }, 1 },
		{ "ptrdom.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 ptr -all" }, 1 },
		{ "42.113.0.203.in-addr.arpa", AUTH_DNS_PTR, AUTH_DNS_OK,
		  { "host.ptrdom.example" }, 1 },
		{ "host.ptrdom.example", AUTH_DNS_A, AUTH_DNS_OK,
		  { "203.0.113.42" }, 1 },
		{ "macro.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d} -all" }, 1 },
		{ "5.2.0.192.alice._spf.macro.example", AUTH_DNS_A, AUTH_DNS_OK,
		  { "127.0.0.2" }, 1 },
		{ "expdom.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 -all exp=explain.expdom.example" }, 1 },
		{ "explain.expdom.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "Blocked IP %{i} for %{s}" }, 1 },
		{ "dup.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 -all", "v=spf1 +all" }, 2 },
		{ "temp.example", AUTH_DNS_TXT, AUTH_DNS_TEMPFAIL, { NULL }, 0 },
		{ "loop1.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 include:loop2.example -all" }, 1 },
		{ "loop2.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 include:loop1.example -all" }, 1 },
		{ "void.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 a:no1.void a:no2.void a:no3.void -all" }, 1 },
		{ "helo.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=spf1 ip4:192.0.2.99 -all" }, 1 },
	};
	mock_zone_t z = { zone_rrs, (int)(sizeof(zone_rrs) / sizeof(zone_rrs[0])) };
	auth_dns_t dns = { mock_dns_query, &z };
	auth_spf_out_t out;
	struct sockaddr_storage ip_ok = make_ipv4("192.0.2.5");
	struct sockaddr_storage ip_bad = make_ipv4("198.51.100.99");
	struct sockaddr_storage ip6_ok = make_ipv6("2001:db8::1234");
	struct sockaddr_storage ip6_bad = make_ipv6("2001:db9::1");

	/* IPv4 pass & fail */
	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "helo.example",
	    "<user@example.com>", "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);
	TEST_ASSERT(strcmp(out.domain, "example.com") == 0);
	TEST_ASSERT(strstr(out.header, "pass ") != NULL);

	TEST_ASSERT(auth_spf_check(&dns, &ip_bad, "helo.example",
	    "<user@example.com>", "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_FAIL);

	/* IPv6 pass & fail */
	TEST_ASSERT(auth_spf_check(&dns, &ip6_ok, "helo.example",
	    "<user@example.com>", "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	TEST_ASSERT(auth_spf_check(&dns, &ip6_bad, "helo.example",
	    "<user@example.com>", "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_FAIL);

	/* Softfail & neutral */
	TEST_ASSERT(auth_spf_check(&dns, &ip_bad, "helo.example",
	    "<u@soft.example>", "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_SOFTFAIL);

	TEST_ASSERT(auth_spf_check(&dns, &ip_bad, "helo.example",
	    "<u@neut.example>", "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_NEUTRAL);

	/* include & redirect */
	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@inc.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@redir.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	/* mx, a/24, ptr */
	struct sockaddr_storage ip_mx = make_ipv4("203.0.113.10");
	TEST_ASSERT(auth_spf_check(&dns, &ip_mx, "h", "<u@mxdom.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	TEST_ASSERT(auth_spf_check(&dns, &ip_mx, "h", "<u@adom.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	struct sockaddr_storage ip_ptr = make_ipv4("203.0.113.42");
	TEST_ASSERT(auth_spf_check(&dns, &ip_ptr, "h", "<u@ptrdom.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	/* exists + macro expansion */
	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<alice+tag@macro.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);

	/* exp= explanation on fail */
	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<bob@expdom.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_FAIL);
	TEST_ASSERT(strcmp(out.explanation,
	    "Blocked IP 192.0.2.5 for bob@expdom.example") == 0);

	/* Empty MAIL FROM falls back to HELO */
	struct sockaddr_storage ip_helo = make_ipv4("192.0.2.99");
	TEST_ASSERT(auth_spf_check(&dns, &ip_helo, "helo.example", "<>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PASS);
	TEST_ASSERT(out.helo_result == AUTH_SPF_PASS);
	TEST_ASSERT(strcmp(out.domain, "helo.example") == 0);

	/* none, permerror (dup, loop >10 lookups, >2 void lookups), temperror */
	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@nosuch.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_NONE);

	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@dup.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PERMERROR);

	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@temp.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_TEMPERROR);

	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@loop1.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PERMERROR);

	TEST_ASSERT(auth_spf_check(&dns, &ip_ok, "h", "<u@void.example>",
	    "mx.test", &out) == 0);
	TEST_ASSERT(out.result == AUTH_SPF_PERMERROR);
}

/* =========================================================================
 * 3. DKIM Tests (RFC 6376 / RFC 8301 / RFC 8463)
 * ========================================================================= */

#ifdef WITH_OPENSSL
static void
test_dkim(void)
{
	pthread_once(&keygen_once, init_test_keys);

	mock_rr_t zone_rrs[] = {
		{ "sel1._domainkey.example.com", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { test_rsa2048_dns_txt }, 1 },
		{ "ed1._domainkey.example.com", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { test_ed25519_dns_txt }, 1 },
		{ "weak._domainkey.example.com", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { test_rsa512_dns_txt }, 1 },
		{ "revoked._domainkey.example.com", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=DKIM1; k=rsa; p=" }, 1 },
		{ "tmp._domainkey.example.com", AUTH_DNS_TXT, AUTH_DNS_TEMPFAIL,
		  { NULL }, 0 },
	};
	mock_zone_t z = { zone_rrs, (int)(sizeof(zone_rrs) / sizeof(zone_rrs[0])) };
	auth_dns_t dns = { mock_dns_query, &z };

	const char *base_hdrs =
	    "From: Alice <alice@example.com>\r\n"
	    "To: Bob <bob@example.org>\r\n"
	    "Subject: Test   DKIM  Message\r\n"
	    "Date: Wed, 16 Dec 2026 12:00:00 +0000\r\n"
	    "Message-ID: <12345@example.com>\r\n";
	const char *body = "Hello   world!\r\nSecond line.\r\n\r\n\r\n";
	const char *canons[] = {
		"relaxed/relaxed", "simple/simple",
		"relaxed/simple", "simple/relaxed"
	};
	int ci;

	/* Test all 4 canonicalization combinations with RSA-SHA256 */
	for (ci = 0; ci < 4; ci++) {
		auth_dkim_sign_cfg_t scfg;
		char *sig_val = NULL;
		char full_hdrs[4096];
		auth_dkim_out_t out;

		memset(&scfg, 0, sizeof(scfg));
		scfg.domain = "example.com";
		scfg.selector = "sel1";
		scfg.private_key_pem = test_rsa2048_pem;
		scfg.algorithm = "rsa-sha256";
		scfg.canon = canons[ci];
		scfg.timestamp = 1700000000;

		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_val) == 0);
		TEST_ASSERT(sig_val != NULL);

		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_val, base_hdrs);

		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), NULL, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_PASS);
		TEST_ASSERT(out.sig_count == 1 && out.valid_count == 1);
		TEST_ASSERT(strcmp(out.sigs[0].domain, "example.com") == 0);
		TEST_ASSERT(strcmp(out.sigs[0].selector, "sel1") == 0);
		auth_dkim_out_free(&out);

		/* Tampered body MUST fail */
		const char *bad_body = "Hello   world!\r\nTampered.\r\n";
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    bad_body, strlen(bad_body), NULL, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_FAIL);
		auth_dkim_out_free(&out);

		free(sig_val);
	}

	/* Test Ed25519-SHA256 (RFC 8463) sign + verify */
	{
		auth_dkim_sign_cfg_t scfg;
		char *sig_val = NULL;
		char full_hdrs[4096];
		auth_dkim_out_t out;

		memset(&scfg, 0, sizeof(scfg));
		scfg.domain = "example.com";
		scfg.selector = "ed1";
		scfg.private_key_pem = test_ed25519_pem;
		scfg.algorithm = "ed25519-sha256";
		scfg.canon = "relaxed/relaxed";
		scfg.timestamp = 1700000000;

		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_val) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_val, base_hdrs);

		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), NULL, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_PASS);
		TEST_ASSERT(strcmp(out.sigs[0].algorithm, "ed25519-sha256") == 0);
		auth_dkim_out_free(&out);

		/* Empty body with Ed25519 */
		free(sig_val);
		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    NULL, 0, &sig_val) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_val, base_hdrs);
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    NULL, 0, NULL, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_PASS);
		auth_dkim_out_free(&out);
		free(sig_val);
	}

	/* Test RSA-SHA1 policy toggle */
	{
		auth_dkim_sign_cfg_t scfg;
		auth_dkim_opts_t opts;
		char *sig_val = NULL;
		char full_hdrs[4096];
		auth_dkim_out_t out;

		memset(&scfg, 0, sizeof(scfg));
		scfg.domain = "example.com";
		scfg.selector = "sel1";
		scfg.private_key_pem = test_rsa2048_pem;
		scfg.algorithm = "rsa-sha1";
		scfg.canon = "relaxed/relaxed";
		scfg.timestamp = 1700000000;

		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_val) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_val, base_hdrs);

		auth_dkim_opts_default(&opts);
		opts.allow_sha1 = 1;
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_PASS);
		auth_dkim_out_free(&out);

		opts.allow_sha1 = 0;
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_POLICY);
		auth_dkim_out_free(&out);
		free(sig_val);
	}

	/* Test expired signature, weak RSA-512 key, revoked key, temperror, multi-sig */
	{
		auth_dkim_sign_cfg_t scfg;
		auth_dkim_opts_t opts;
		char *sig_ok = NULL, *sig_exp = NULL, *sig_weak = NULL;
		char full_hdrs[8192];
		auth_dkim_out_t out;

		auth_dkim_opts_default(&opts);
		opts.now = 1700005000;

		/* Expired */
		memset(&scfg, 0, sizeof(scfg));
		scfg.domain = "example.com";
		scfg.selector = "sel1";
		scfg.private_key_pem = test_rsa2048_pem;
		scfg.algorithm = "rsa-sha256";
		scfg.timestamp = 1700000000;
		scfg.expire = 1700001000;
		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_exp) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_exp, base_hdrs);
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_FAIL);
		auth_dkim_out_free(&out);

		/* Weak RSA-512 key -> policy */
		scfg.selector = "weak";
		scfg.private_key_pem = test_rsa512_pem;
		scfg.expire = 0;
		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_weak) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_weak, base_hdrs);
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_POLICY);
		auth_dkim_out_free(&out);

		/* Multiple signatures: one expired + one valid -> overall PASS */
		scfg.selector = "ed1";
		scfg.private_key_pem = test_ed25519_pem;
		scfg.algorithm = "ed25519-sha256";
		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_ok) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\nDKIM-Signature: %s\r\n%s",
		    sig_exp, sig_ok, base_hdrs);
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_PASS);
		TEST_ASSERT(out.sig_count == 2 && out.valid_count == 1);
		TEST_ASSERT(out.best_idx == 1);
		auth_dkim_out_free(&out);

		/* Revoked key */
		scfg.selector = "revoked";
		scfg.private_key_pem = test_rsa2048_pem;
		scfg.algorithm = "rsa-sha256";
		char *sig_rev = NULL;
		TEST_ASSERT(auth_dkim_sign(&scfg, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &sig_rev) == 0);
		snprintf(full_hdrs, sizeof(full_hdrs),
		    "DKIM-Signature: %s\r\n%s", sig_rev, base_hdrs);
		TEST_ASSERT(auth_dkim_verify(&dns, full_hdrs, strlen(full_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_FAIL);
		auth_dkim_out_free(&out);

		/* No DKIM-Signature -> none */
		TEST_ASSERT(auth_dkim_verify(&dns, base_hdrs, strlen(base_hdrs),
		    body, strlen(body), &opts, &out) == 0);
		TEST_ASSERT(out.result == AUTH_DKIM_NONE);
		auth_dkim_out_free(&out);

		/* Body length limit l= test (appending footer after l= passes, l= > len fails) */
		{
			const char *l_body = "Hello world!\r\n";
			unsigned char bh_raw[64];
			unsigned int bh_len = 0;
			char *bh_b64 = NULL;
			char *signed_data = NULL;
			size_t signed_len = 0;
			char *b_b64 = NULL;
			char sig_stub[1024], sig_line[1100], l_hdrs[4096];
			auth_headers_t ph;

			TEST_ASSERT(auth_hash_body(l_body, strlen(l_body),
			    AUTH_CANON_RELAXED, AUTH_ALG_RSA_SHA256, 5,
			    bh_raw, &bh_len) == 0);
			TEST_ASSERT(auth_b64_encode_str(bh_raw, bh_len, &bh_b64) == 0);
			snprintf(sig_stub, sizeof(sig_stub),
			    "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; "
			    "s=sel1; h=from:subject; l=5; bh=%s; b=", bh_b64);
			snprintf(sig_line, sizeof(sig_line),
			    "DKIM-Signature: %s\r\n", sig_stub);
			TEST_ASSERT(auth_headers_parse(base_hdrs, strlen(base_hdrs), &ph) == 0);
			TEST_ASSERT(auth_build_signed_headers(&ph, "from:subject",
			    AUTH_CANON_RELAXED, sig_line, &signed_data, &signed_len) == 0);
			TEST_ASSERT(auth_sign_pem_bytes(test_rsa2048_pem,
			    AUTH_ALG_RSA_SHA256, (const unsigned char *)signed_data,
			    signed_len, &b_b64) == 0);
			snprintf(l_hdrs, sizeof(l_hdrs),
			    "DKIM-Signature: %s%s\r\n%s", sig_stub, b_b64, base_hdrs);

			/* Appended mailing-list footer after byte 5 still verifies */
			const char *extended = "Hello world!\r\n-- \r\nMailing List Footer\r\n";
			TEST_ASSERT(auth_dkim_verify(&dns, l_hdrs, strlen(l_hdrs),
			    extended, strlen(extended), &opts, &out) == 0);
			TEST_ASSERT(out.result == AUTH_DKIM_PASS);
			auth_dkim_out_free(&out);

			/* Short body (< l=5) MUST fail */
			TEST_ASSERT(auth_dkim_verify(&dns, l_hdrs, strlen(l_hdrs),
			    "Hi", 2, &opts, &out) == 0);
			TEST_ASSERT(out.result == AUTH_DKIM_FAIL);
			auth_dkim_out_free(&out);

			free(bh_b64);
			free(signed_data);
			free(b_b64);
			auth_headers_free(&ph);
		}

		/* Missing From in h= -> permerror */
		{
			const char *nofrom_hdrs =
			    "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel1; "
			    "h=subject:date; bh=AAAA; b=BBBB\r\n"
			    "From: alice@example.com\r\nSubject: Hi\r\n";
			TEST_ASSERT(auth_dkim_verify(&dns, nofrom_hdrs,
			    strlen(nofrom_hdrs), body, strlen(body), &opts, &out) == 0);
			TEST_ASSERT(out.result == AUTH_DKIM_PERMERROR);
			auth_dkim_out_free(&out);
		}

		free(sig_ok);
		free(sig_exp);
		free(sig_weak);
		free(sig_rev);
	}
}
#endif

/* =========================================================================
 * 4. DMARC Tests (RFC 7489)
 * ========================================================================= */

static void
test_dmarc(void)
{
	static const mock_rr_t zone_rrs[] = {
		{ "_dmarc.example.com", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=DMARC1; p=reject; sp=quarantine; adkim=r; aspf=r; pct=100; "
		    "rua=mailto:dmarc@example.com; ruf=mailto:forensic@example.com" }, 1 },
		{ "_dmarc.strict.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=DMARC1; p=reject; adkim=s; aspf=s; pct=50" }, 1 },
		{ "_dmarc.dup.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { "v=DMARC1; p=none", "v=DMARC1; p=reject" }, 2 },
		{ "_dmarc.temp.example", AUTH_DNS_TXT, AUTH_DNS_TEMPFAIL,
		  { NULL }, 0 },
	};
	mock_zone_t z = { zone_rrs, (int)(sizeof(zone_rrs) / sizeof(zone_rrs[0])) };
	auth_dns_t dns = { mock_dns_query, &z };
	auth_dmarc_out_t out;

	const char *hdr_ex = "From: Alice <alice@example.com>\r\n";
	const char *hdr_sub = "From: Alice <alice@sub.example.com>\r\n";
	const char *hdr_strict = "From: Alice <alice@strict.example>\r\n";
	const char *hdr_none = "From: Alice <alice@nodmarc.example>\r\n";

	/* Relaxed SPF alignment PASS */
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_ex, strlen(hdr_ex),
	    AUTH_SPF_PASS, "mail.example.com", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_PASS);
	TEST_ASSERT(out.spf_aligned == 1 && out.dkim_aligned == 0);
	TEST_ASSERT(out.policy == AUTH_DMARC_POL_REJECT);
	TEST_ASSERT(out.disposition == AUTH_DMARC_POL_NONE);
	TEST_ASSERT(strcmp(out.rua, "mailto:dmarc@example.com") == 0);

	/* Multi-DKIM where 2nd signature aligns (relaxed) */
	const char *dkim_doms[] = { "other.org", "news.example.com" };
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_ex, strlen(hdr_ex),
	    AUTH_SPF_FAIL, "example.com", dkim_doms, 2, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_PASS);
	TEST_ASSERT(out.spf_aligned == 0 && out.dkim_aligned == 1);

	/* Subdomain fallback to org domain + sp=quarantine */
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_sub, strlen(hdr_sub),
	    AUTH_SPF_FAIL, "evil.org", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_FAIL);
	TEST_ASSERT(out.policy == AUTH_DMARC_POL_QUARANTINE);
	TEST_ASSERT(out.disposition == AUTH_DMARC_POL_QUARANTINE);
	TEST_ASSERT(strcmp(out.policy_domain, "example.com") == 0);

	/* Strict alignment fails for subdomain, passes for exact match */
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_strict, strlen(hdr_strict),
	    AUTH_SPF_PASS, "mail.strict.example", NULL, 0, 10, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_FAIL);
	TEST_ASSERT(out.disposition == AUTH_DMARC_POL_REJECT); /* roll 10 < pct 50 */

	/* pct=50 outside sample downgrades reject -> quarantine */
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_strict, strlen(hdr_strict),
	    AUTH_SPF_PASS, "mail.strict.example", NULL, 0, 75, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_FAIL);
	TEST_ASSERT(out.policy == AUTH_DMARC_POL_REJECT);
	TEST_ASSERT(out.disposition == AUTH_DMARC_POL_QUARANTINE);

	/* Exact match passes strict */
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_strict, strlen(hdr_strict),
	    AUTH_SPF_PASS, "strict.example", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_PASS);

	/* Missing DMARC -> none */
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_none, strlen(hdr_none),
	    AUTH_SPF_FAIL, "x", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_NONE);

	/* Duplicate DMARC -> permerror */
	const char *hdr_dup = "From: a@dup.example\r\n";
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_dup, strlen(hdr_dup),
	    AUTH_SPF_PASS, "dup.example", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_PERMERROR);

	/* Tempfail -> temperror */
	const char *hdr_tmp = "From: a@temp.example\r\n";
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_tmp, strlen(hdr_tmp),
	    AUTH_SPF_PASS, "temp.example", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_TEMPERROR);

	/* Multiple distinct From domains -> permerror */
	const char *hdr_multi = "From: a@example.com, b@strict.example\r\n";
	TEST_ASSERT(auth_dmarc_eval(&dns, hdr_multi, strlen(hdr_multi),
	    AUTH_SPF_PASS, "example.com", NULL, 0, 0, &out) == 0);
	TEST_ASSERT(out.result == AUTH_DMARC_PERMERROR);

#ifndef AUTH_STANDALONE
	/* PSL organizational domain via regdom (e.g. sub.example.co.uk -> example.co.uk) */
	{
		char org[256];
		TEST_ASSERT(auth_org_domain("mail.sub.example.co.uk", org, sizeof(org)) == 0);
		TEST_ASSERT(strcmp(org, "example.co.uk") == 0);
	}
#endif
}

/* =========================================================================
 * 5. ARC (RFC 8617) & Authentication-Results (RFC 8601) Tests
 * ========================================================================= */

#ifdef WITH_OPENSSL
static void
test_arc(void)
{
	pthread_once(&keygen_once, init_test_keys);

	mock_rr_t zone_rrs[] = {
		{ "arc1._domainkey.relay1.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { test_rsa2048_dns_txt }, 1 },
		{ "arc2._domainkey.relay2.example", AUTH_DNS_TXT, AUTH_DNS_OK,
		  { test_ed25519_dns_txt }, 1 },
	};
	mock_zone_t z = { zone_rrs, (int)(sizeof(zone_rrs) / sizeof(zone_rrs[0])) };
	auth_dns_t dns = { mock_dns_query, &z };

	const char *orig_hdrs =
	    "From: Alice <alice@sender.example>\r\n"
	    "To: List <list@relay1.example>\r\n"
	    "Subject: ARC Chain Test\r\n"
	    "Date: Wed, 16 Dec 2026 12:00:00 +0000\r\n";
	const char *body = "Original message body.\r\n";

	auth_arc_out_t arc_out;
	auth_arc_seal_cfg_t cfg;
	auth_arc_seal_headers_t hop1, hop2;
	char msg1_hdrs[8192];
	char msg2_hdrs[16384];

	/* No ARC headers -> none */
	TEST_ASSERT(auth_arc_verify(&dns, orig_hdrs, strlen(orig_hdrs),
	    body, strlen(body), NULL, &arc_out) == 0);
	TEST_ASSERT(arc_out.result == AUTH_ARC_NONE);
	TEST_ASSERT(arc_out.chain_len == 0);

	/* Hop 1: seal with RSA-SHA256 (i=1, cv=none) */
	memset(&cfg, 0, sizeof(cfg));
	cfg.domain = "relay1.example";
	cfg.selector = "arc1";
	cfg.authserv_id = "mx.relay1.example";
	cfg.private_key_pem = test_rsa2048_pem;
	cfg.algorithm = "rsa-sha256";
	cfg.timestamp = 1700000100;

	TEST_ASSERT(auth_arc_seal(&cfg, &arc_out,
	    "mx.relay1.example; spf=pass smtp.mailfrom=sender.example; dkim=pass",
	    orig_hdrs, strlen(orig_hdrs), body, strlen(body), &hop1) == 0);
	TEST_ASSERT(hop1.instance == 1);

	snprintf(msg1_hdrs, sizeof(msg1_hdrs),
	    "ARC-Seal: %s\r\n"
	    "ARC-Message-Signature: %s\r\n"
	    "ARC-Authentication-Results: %s\r\n"
	    "%s",
	    hop1.as_value, hop1.ams_value, hop1.aar_value, orig_hdrs);

	/* Verify Hop 1 chain -> PASS */
	TEST_ASSERT(auth_arc_verify(&dns, msg1_hdrs, strlen(msg1_hdrs),
	    body, strlen(body), NULL, &arc_out) == 0);
	TEST_ASSERT(arc_out.result == AUTH_ARC_PASS);
	TEST_ASSERT(arc_out.chain_len == 1);
	TEST_ASSERT(arc_out.oldest_pass == 1);
	TEST_ASSERT(strcmp(arc_out.seal_domains[0], "relay1.example") == 0);

	/* Hop 2: seal with Ed25519-SHA256 (i=2, cv=pass) */
	cfg.domain = "relay2.example";
	cfg.selector = "arc2";
	cfg.authserv_id = "mx.relay2.example";
	cfg.private_key_pem = test_ed25519_pem;
	cfg.algorithm = "ed25519-sha256";
	cfg.timestamp = 1700000200;

	TEST_ASSERT(auth_arc_seal(&cfg, &arc_out,
	    "mx.relay2.example; arc=pass; dmarc=fail",
	    msg1_hdrs, strlen(msg1_hdrs), body, strlen(body), &hop2) == 0);
	TEST_ASSERT(hop2.instance == 2);

	snprintf(msg2_hdrs, sizeof(msg2_hdrs),
	    "ARC-Seal: %s\r\n"
	    "ARC-Message-Signature: %s\r\n"
	    "ARC-Authentication-Results: %s\r\n"
	    "%s",
	    hop2.as_value, hop2.ams_value, hop2.aar_value, msg1_hdrs);

	/* Verify 2-hop chain -> PASS */
	TEST_ASSERT(auth_arc_verify(&dns, msg2_hdrs, strlen(msg2_hdrs),
	    body, strlen(body), NULL, &arc_out) == 0);
	TEST_ASSERT(arc_out.result == AUTH_ARC_PASS);
	TEST_ASSERT(arc_out.chain_len == 2);
	TEST_ASSERT(arc_out.oldest_pass == 1);
	TEST_ASSERT(strcmp(arc_out.seal_domains[0], "relay1.example") == 0);
	TEST_ASSERT(strcmp(arc_out.seal_domains[1], "relay2.example") == 0);

	/* Tampered body MUST fail ARC verification */
	const char *bad_body = "Tampered body.\r\n";
	TEST_ASSERT(auth_arc_verify(&dns, msg2_hdrs, strlen(msg2_hdrs),
	    bad_body, strlen(bad_body), NULL, &arc_out) == 0);
	TEST_ASSERT(arc_out.result == AUTH_ARC_FAIL);

	/* Tampered AAR at i=1 MUST fail ARC-Seal verification */
	char *tampered = strdup(msg2_hdrs);
	char *hit = strstr(tampered, "spf=pass");
	TEST_ASSERT(hit != NULL);
	memcpy(hit, "spf=fail", 8);
	TEST_ASSERT(auth_arc_verify(&dns, tampered, strlen(tampered),
	    body, strlen(body), NULL, &arc_out) == 0);
	TEST_ASSERT(arc_out.result == AUTH_ARC_FAIL);
	free(tampered);

	/* Gap in chain (missing i=1) MUST fail */
	char gap_hdrs[8192];
	snprintf(gap_hdrs, sizeof(gap_hdrs),
	    "ARC-Seal: %s\r\n"
	    "ARC-Message-Signature: %s\r\n"
	    "ARC-Authentication-Results: %s\r\n"
	    "%s",
	    hop2.as_value, hop2.ams_value, hop2.aar_value, orig_hdrs);
	TEST_ASSERT(auth_arc_verify(&dns, gap_hdrs, strlen(gap_hdrs),
	    body, strlen(body), NULL, &arc_out) == 0);
	TEST_ASSERT(arc_out.result == AUTH_ARC_FAIL);

	/* Bad cv=pass at i=1 MUST fail */
	{
		const char *bad_cv =
		    "ARC-Seal: i=1; a=rsa-sha256; cv=pass; d=relay1.example; s=arc1; b=AAAA\r\n"
		    "ARC-Message-Signature: i=1; a=rsa-sha256; d=relay1.example; s=arc1; h=from; bh=AAAA; b=AAAA\r\n"
		    "ARC-Authentication-Results: i=1; mx.relay1.example; spf=pass\r\n"
		    "From: alice@sender.example\r\n";
		TEST_ASSERT(auth_arc_verify(&dns, bad_cv, strlen(bad_cv),
		    body, strlen(body), NULL, &arc_out) == 0);
		TEST_ASSERT(arc_out.result == AUTH_ARC_FAIL);
	}

	/* Forbidden h= in ARC-Seal MUST fail */
	{
		const char *bad_as =
		    "ARC-Seal: i=1; a=rsa-sha256; cv=none; h=from; d=relay1.example; s=arc1; b=AAAA\r\n"
		    "ARC-Message-Signature: i=1; a=rsa-sha256; d=relay1.example; s=arc1; h=from; bh=AAAA; b=AAAA\r\n"
		    "ARC-Authentication-Results: i=1; mx.relay1.example; spf=pass\r\n"
		    "From: alice@sender.example\r\n";
		TEST_ASSERT(auth_arc_verify(&dns, bad_as, strlen(bad_as),
		    body, strlen(body), NULL, &arc_out) == 0);
		TEST_ASSERT(arc_out.result == AUTH_ARC_FAIL);
	}

	/* Forbidden l= in ARC-Message-Signature MUST fail */
	{
		const char *bad_ams =
		    "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=relay1.example; s=arc1; b=AAAA\r\n"
		    "ARC-Message-Signature: i=1; a=rsa-sha256; l=5; d=relay1.example; s=arc1; h=from; bh=AAAA; b=AAAA\r\n"
		    "ARC-Authentication-Results: i=1; mx.relay1.example; spf=pass\r\n"
		    "From: alice@sender.example\r\n";
		TEST_ASSERT(auth_arc_verify(&dns, bad_ams, strlen(bad_ams),
		    body, strlen(body), NULL, &arc_out) == 0);
		TEST_ASSERT(arc_out.result == AUTH_ARC_FAIL);
	}

	/* Authentication-Results RFC 8601 formatter */
	{
		auth_spf_out_t spf_r;
		auth_dmarc_out_t dmarc_r;
		char ar[1024];

		memset(&spf_r, 0, sizeof(spf_r));
		spf_r.result = AUTH_SPF_PASS;
		strcpy(spf_r.domain, "sender.example");

		memset(&dmarc_r, 0, sizeof(dmarc_r));
		dmarc_r.result = AUTH_DMARC_PASS;
		dmarc_r.policy = AUTH_DMARC_POL_REJECT;
		strcpy(dmarc_r.from_domain, "sender.example");

		arc_out.result = AUTH_ARC_PASS;

		TEST_ASSERT(auth_format_results(ar, sizeof(ar),
		    "mx.receiver.example", &spf_r, NULL, &dmarc_r,
		    &arc_out) > 0);
		TEST_ASSERT(strstr(ar, "mx.receiver.example;") != NULL);
		TEST_ASSERT(strstr(ar, "spf=pass smtp.mailfrom=sender.example") != NULL);
		TEST_ASSERT(strstr(ar, "dmarc=pass (p=reject) header.from=sender.example") != NULL);
		TEST_ASSERT(strstr(ar, "arc=pass") != NULL);
	}

	auth_arc_seal_headers_free(&hop1);
	auth_arc_seal_headers_free(&hop2);
}
#endif

static void
test_sender_acl(void)
{
	auth_cidr_t c;
	char norm[260];
	char matched_ptr[256];
	auth_sender_acl_t acl, copy;
	struct sockaddr_storage ip4, ip6, ip4mapped;

	/* 1. CIDR parsing (valid & invalid) */
	TEST_ASSERT(auth_cidr_parse("127.0.0.1", &c) == 0 &&
	    c.family == AF_INET && c.prefix == 32);
	TEST_ASSERT(auth_cidr_parse("10.0.0.0/8", &c) == 0 &&
	    c.family == AF_INET && c.prefix == 8);
	TEST_ASSERT(auth_cidr_parse("0.0.0.0/0", &c) == 0 &&
	    c.family == AF_INET && c.prefix == 0);
	TEST_ASSERT(auth_cidr_parse("192.168.1.42/24", &c) == 0 &&
	    c.family == AF_INET && c.prefix == 24);
	TEST_ASSERT(auth_cidr_parse("::1", &c) == 0 &&
	    c.family == AF_INET6 && c.prefix == 128);
	TEST_ASSERT(auth_cidr_parse("2001:db8::/32", &c) == 0 &&
	    c.family == AF_INET6 && c.prefix == 32);
	TEST_ASSERT(auth_cidr_parse("::/0", &c) == 0 &&
	    c.family == AF_INET6 && c.prefix == 0);

	TEST_ASSERT(auth_cidr_parse("", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("10.0.0.0/33", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("10.0.0.0/08", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("10.0.0.0/-1", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("10.0.0.0/", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("2001:db8::/129", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("not-an-ip", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("10.0.0.999", &c) != 0);
	TEST_ASSERT(auth_cidr_parse("10.0.0.1/24/1", &c) != 0);

	/* 2. CIDR matching (IPv4, IPv6, non-byte prefix, IPv4-mapped IPv6) */
	TEST_ASSERT(auth_cidr_parse("192.168.1.0/24", &c) == 0);
	ip4 = make_ipv4("192.168.1.255");
	TEST_ASSERT(auth_cidr_match(&c, &ip4) == 1);
	ip4 = make_ipv4("192.168.2.0");
	TEST_ASSERT(auth_cidr_match(&c, &ip4) == 0);
	ip4mapped = make_ipv6("::ffff:192.168.1.77");
	TEST_ASSERT(auth_cidr_match(&c, &ip4mapped) == 1);
	ip4mapped = make_ipv6("::ffff:192.168.2.77");
	TEST_ASSERT(auth_cidr_match(&c, &ip4mapped) == 0);

	TEST_ASSERT(auth_cidr_parse("2001:db8:8000::/33", &c) == 0);
	ip6 = make_ipv6("2001:db8:ffff::1");
	TEST_ASSERT(auth_cidr_match(&c, &ip6) == 1);
	ip6 = make_ipv6("2001:db8:7fff::1");
	TEST_ASSERT(auth_cidr_match(&c, &ip6) == 0);

	/* 3. PTR pattern normalization & matching */
	TEST_ASSERT(auth_ptr_pattern_normalize("Mail.Example.ORG.", norm,
	    sizeof(norm)) == 0 && strcmp(norm, "mail.example.org") == 0);
	TEST_ASSERT(auth_ptr_pattern_normalize(".Out.Example.ORG.", norm,
	    sizeof(norm)) == 0 && strcmp(norm, ".out.example.org") == 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("", norm, sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize(".", norm, sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("..", norm, sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("*.example.org", norm,
	    sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("bad..example.org", norm,
	    sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("-bad.example.org", norm,
	    sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("bad-.example.org", norm,
	    sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("10.0.0.0/8", norm,
	    sizeof(norm)) != 0);
	TEST_ASSERT(auth_ptr_pattern_normalize("bad host", norm,
	    sizeof(norm)) != 0);

	TEST_ASSERT(auth_ptr_pattern_match("MAIL.example.org.",
	    "mail.example.org") == 1);
	TEST_ASSERT(auth_ptr_pattern_match("sub.mail.example.org",
	    "mail.example.org") == 0);
	TEST_ASSERT(auth_ptr_pattern_match("xmail.example.org",
	    "mail.example.org") == 0);
	TEST_ASSERT(auth_ptr_pattern_match("mta1.out.example.org",
	    ".out.example.org") == 1);
	TEST_ASSERT(auth_ptr_pattern_match("a.b.out.example.org",
	    ".out.example.org") == 1);
	TEST_ASSERT(auth_ptr_pattern_match("out.example.org",
	    ".out.example.org") == 1);
	TEST_ASSERT(auth_ptr_pattern_match("evil-out.example.org",
	    ".out.example.org") == 0);

	/* 4. FCrDNS PTR authorization with mock DNS */
	{
		static const mock_rr_t zone_rrs[] = {
			/* Valid IPv4 FCrDNS */
			{ "10.100.51.198.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_OK, { "mta1.outbound.example.org" }, 1 },
			{ "mta1.outbound.example.org", AUTH_DNS_A,
			  AUTH_DNS_OK, { "198.51.100.10" }, 1 },

			/* Forged IPv4 PTR: claims mta1.outbound.example.org but A != IP */
			{ "66.113.0.203.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_OK, { "mta1.outbound.example.org" }, 1 },

			/* Forged IPv4 PTR: PTR matches wildcard, A is NXDOMAIN */
			{ "67.113.0.203.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_OK, { "ghost.outbound.example.org" }, 1 },

			/* Forged IPv4 PTR: PTR matches wildcard, A is TEMPFAIL */
			{ "68.113.0.203.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_OK, { "temp.outbound.example.org" }, 1 },
			{ "temp.outbound.example.org", AUTH_DNS_A,
			  AUTH_DNS_TEMPFAIL, { NULL }, 0 },

			/* PTR TEMPFAIL */
			{ "70.113.0.203.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_TEMPFAIL, { NULL }, 0 },

			/* Valid FCrDNS but hostname not in allowlist */
			{ "20.100.51.198.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_OK, { "other.attacker.example" }, 1 },
			{ "other.attacker.example", AUTH_DNS_A,
			  AUTH_DNS_OK, { "198.51.100.20" }, 1 },

			/* Multiple PTRs + multiple A records (2nd PTR & 2nd A match) */
			{ "30.100.51.198.in-addr.arpa", AUTH_DNS_PTR,
			  AUTH_DNS_OK,
			  { "unrelated.other.example", "relay2.outbound.example.org" }, 2 },
			{ "relay2.outbound.example.org", AUTH_DNS_A,
			  AUTH_DNS_OK, { "198.51.100.31", "198.51.100.30" }, 2 },

			/* Valid IPv6 FCrDNS: 2001:db8::10 */
			{ "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
			  AUTH_DNS_PTR, AUTH_DNS_OK,
			  { "v6.outbound.example.org" }, 1 },
			{ "v6.outbound.example.org", AUTH_DNS_AAAA,
			  AUTH_DNS_OK, { "2001:db8::10" }, 1 },

			/* Forged IPv6 PTR: 2001:db8::66 claims v6.outbound.example.org */
			{ "6.6.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
			  AUTH_DNS_PTR, AUTH_DNS_OK,
			  { "v6.outbound.example.org" }, 1 },
		};
		mock_zone_t z = { zone_rrs,
		    (int)(sizeof(zone_rrs) / sizeof(zone_rrs[0])) };
		auth_dns_t dns = { mock_dns_query, &z };

		auth_sender_acl_init(&acl);
		TEST_ASSERT(auth_sender_acl_is_empty(&acl) == 1);

		/* Empty ACL always denies */
		ip4 = make_ipv4("198.51.100.10");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		TEST_ASSERT(auth_sender_acl_add_ptr(&acl,
		    ".outbound.example.org") == 0);
		TEST_ASSERT(auth_sender_acl_is_empty(&acl) == 0);

		/* Valid IPv4 FCrDNS passes */
		ip4 = make_ipv4("198.51.100.10");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		TEST_ASSERT(strcmp(matched_ptr,
		    "mta1.outbound.example.org") == 0);

		/* IPv4-mapped IPv6 FCrDNS passes */
		ip4mapped = make_ipv6("::ffff:198.51.100.10");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4mapped,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		TEST_ASSERT(strcmp(matched_ptr,
		    "mta1.outbound.example.org") == 0);

		/* Forged PTR (wrong forward A) MUST fail */
		ip4 = make_ipv4("203.0.113.66");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* Forged PTR (NXDOMAIN forward A) MUST fail */
		ip4 = make_ipv4("203.0.113.67");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* Forged PTR (TEMPFAIL forward A) MUST fail */
		ip4 = make_ipv4("203.0.113.68");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* Missing PTR (NXDOMAIN) MUST fail */
		ip4 = make_ipv4("203.0.113.69");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* PTR TEMPFAIL MUST fail */
		ip4 = make_ipv4("203.0.113.70");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* Valid FCrDNS outside allowlist MUST fail */
		ip4 = make_ipv4("198.51.100.20");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* Multiple PTRs + multiple A records passes */
		ip4 = make_ipv4("198.51.100.30");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		TEST_ASSERT(strcmp(matched_ptr,
		    "relay2.outbound.example.org") == 0);

		/* Valid IPv6 FCrDNS passes */
		ip6 = make_ipv6("2001:db8::10");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip6,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		TEST_ASSERT(strcmp(matched_ptr,
		    "v6.outbound.example.org") == 0);

		/* Forged IPv6 PTR MUST fail */
		ip6 = make_ipv6("2001:db8::66");
		TEST_ASSERT(auth_sender_acl_check(&dns, &acl, &ip6,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		/* Combined IP + PTR ACL and copy */
		TEST_ASSERT(auth_sender_acl_add_cidr_str(&acl,
		    "10.50.0.0/16") == 0);
		ip4 = make_ipv4("172.16.0.5");
		TEST_ASSERT(auth_sender_acl_add_addr(&acl, &ip4) == 0);

		TEST_ASSERT(auth_sender_acl_copy(&copy, &acl) == 0);
		ip4 = make_ipv4("10.50.9.9");
		TEST_ASSERT(auth_sender_acl_check(&dns, &copy, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		TEST_ASSERT(matched_ptr[0] == '\0');
		ip4 = make_ipv4("172.16.0.5");
		TEST_ASSERT(auth_sender_acl_check(&dns, &copy, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		ip4 = make_ipv4("198.51.100.10");
		TEST_ASSERT(auth_sender_acl_check(&dns, &copy, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 1);
		ip4 = make_ipv4("203.0.113.66");
		TEST_ASSERT(auth_sender_acl_check(&dns, &copy, &ip4,
		    matched_ptr, sizeof(matched_ptr)) == 0);

		auth_sender_acl_free(&copy);
		auth_sender_acl_free(&acl);
	}
}

void
auth_test(int n)
{
	(void)n;
	test_parsers();
	test_sender_acl();
	test_spf();
#ifdef WITH_OPENSSL
	test_dkim();
#endif
	test_dmarc();
#ifdef WITH_OPENSSL
	test_arc();
#endif
}

#ifdef AUTH_STANDALONE
int
main(void)
{
	auth_test(0);
	printf("auth standalone test: %d assertions OK\n", standalone_asserts);
	return 0;
}
#endif

#endif /* DEBUG || AUTH_STANDALONE */

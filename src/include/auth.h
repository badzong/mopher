#ifndef _AUTH_H_
#define _AUTH_H_

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* =========================================================================
 * DNS Resolver Abstraction
 * ========================================================================= */

typedef enum auth_dns_type {
	AUTH_DNS_TXT = 16,
	AUTH_DNS_A = 1,
	AUTH_DNS_AAAA = 28,
	AUTH_DNS_MX = 15,
	AUTH_DNS_PTR = 12
} auth_dns_type_t;

typedef enum auth_dns_status {
	AUTH_DNS_OK = 0,
	AUTH_DNS_NXDOMAIN = 1,
	AUTH_DNS_NODATA = 2,
	AUTH_DNS_TEMPFAIL = 3
} auth_dns_status_t;

typedef struct auth_dns_result {
	auth_dns_status_t  status;
	char             **records;
	int                count;
} auth_dns_result_t;

typedef int (*auth_dns_query_fn_t)(const char *name, auth_dns_type_t type,
    auth_dns_result_t *res, void *ctx);

typedef struct auth_dns {
	auth_dns_query_fn_t  query;
	void                *ctx;
} auth_dns_t;

const auth_dns_t *auth_dns_default(void);
int auth_dns_query(const auth_dns_t *dns, const char *name,
    auth_dns_type_t type, auth_dns_result_t *res);
void auth_dns_result_free(auth_dns_result_t *res);

/* =========================================================================
 * RFC 5322 Header, Tag-List, and Domain Helpers
 * ========================================================================= */

typedef struct auth_header {
	char *name;
	char *raw_value;
	char *raw_line;
} auth_header_t;

typedef struct auth_headers {
	auth_header_t *items;
	int            count;
} auth_headers_t;

typedef struct auth_tag {
	char *key;
	char *val;
} auth_tag_t;

typedef struct auth_taglist {
	auth_tag_t *items;
	int         count;
} auth_taglist_t;

int auth_headers_parse(const char *headers, size_t headers_len,
    auth_headers_t *out);
void auth_headers_free(auth_headers_t *hdrs);

int auth_taglist_parse(const char *str, auth_taglist_t *out, int reject_dups);
const char *auth_taglist_get(const auth_taglist_t *tl, const char *key);
void auth_taglist_free(auth_taglist_t *tl);

int auth_domain_normalize(const char *in, char *out, size_t out_size);
int auth_org_domain(const char *domain, char *out, size_t out_size);
int auth_strip_whitespace(const char *in, char *out, size_t out_size);
int auth_extract_from_domains(const auth_headers_t *hdrs, char ***domains_out,
    int *count_out);
void auth_string_array_free(char **arr, int count);

/* =========================================================================
 * Sender MTA Authorization (IP/CIDR & FCrDNS PTR Matching)
 * ========================================================================= */

typedef struct auth_cidr {
	int family; /* AF_INET or AF_INET6 */
	int prefix; /* 0..32 for AF_INET, 0..128 for AF_INET6 */
	union {
		struct in_addr  v4;
		struct in6_addr v6;
	} addr;
} auth_cidr_t;

typedef struct auth_sender_acl {
	auth_cidr_t  *cidrs;
	int           cidr_count;
	char        **ptrs;      /* lowercased exact host or ".suffix" */
	int           ptr_count;
} auth_sender_acl_t;

int auth_cidr_parse(const char *str, auth_cidr_t *out);
int auth_cidr_from_sockaddr(const struct sockaddr_storage *ss, auth_cidr_t *out);
int auth_cidr_match(const auth_cidr_t *cidr, const struct sockaddr_storage *ip);

int auth_ptr_pattern_normalize(const char *in, char *out, size_t out_size);
int auth_ptr_pattern_match(const char *ptr_host, const char *pattern);

void auth_sender_acl_init(auth_sender_acl_t *acl);
void auth_sender_acl_free(auth_sender_acl_t *acl);
int auth_sender_acl_add_cidr_str(auth_sender_acl_t *acl, const char *str);
int auth_sender_acl_add_addr(auth_sender_acl_t *acl,
    const struct sockaddr_storage *ss);
int auth_sender_acl_add_ptr(auth_sender_acl_t *acl, const char *pattern);
int auth_sender_acl_copy(auth_sender_acl_t *dst, const auth_sender_acl_t *src);
int auth_sender_acl_is_empty(const auth_sender_acl_t *acl);
int auth_sender_acl_check(const auth_dns_t *dns, const auth_sender_acl_t *acl,
    const struct sockaddr_storage *ip, char *matched_ptr,
    size_t matched_ptr_size);

/* =========================================================================
 * SPF (RFC 7208)
 * ========================================================================= */

typedef enum auth_spf_result {
	AUTH_SPF_NONE = 0,
	AUTH_SPF_NEUTRAL,
	AUTH_SPF_PASS,
	AUTH_SPF_FAIL,
	AUTH_SPF_SOFTFAIL,
	AUTH_SPF_TEMPERROR,
	AUTH_SPF_PERMERROR
} auth_spf_result_t;

typedef struct auth_spf_out {
	auth_spf_result_t result;
	auth_spf_result_t helo_result;
	char              domain[256];
	char              reason[512];
	char              explanation[512];
	char              header[1024];
} auth_spf_out_t;

const char *auth_spf_result_str(auth_spf_result_t r);
int auth_spf_check(const auth_dns_t *dns, const struct sockaddr_storage *ip,
    const char *helo, const char *mailfrom, const char *receiver,
    auth_spf_out_t *out);
int auth_spf_check_domain(const auth_dns_t *dns,
    const struct sockaddr_storage *ip, const char *domain, const char *sender,
    const char *helo, const char *receiver, auth_spf_out_t *out);

/* =========================================================================
 * DKIM (RFC 6376 / RFC 8301 / RFC 8463)
 * ========================================================================= */

typedef enum auth_dkim_result {
	AUTH_DKIM_NONE = 0,
	AUTH_DKIM_PASS,
	AUTH_DKIM_FAIL,
	AUTH_DKIM_POLICY,
	AUTH_DKIM_NEUTRAL,
	AUTH_DKIM_TEMPERROR,
	AUTH_DKIM_PERMERROR
} auth_dkim_result_t;

typedef enum auth_canon_mode {
	AUTH_CANON_SIMPLE = 0,
	AUTH_CANON_RELAXED = 1
} auth_canon_mode_t;

typedef enum auth_sig_alg {
	AUTH_ALG_UNKNOWN = 0,
	AUTH_ALG_RSA_SHA256,
	AUTH_ALG_RSA_SHA1,
	AUTH_ALG_ED25519_SHA256
} auth_sig_alg_t;

typedef struct auth_dkim_opts {
	int    min_rsa_bits;
	int    allow_sha1;
	int    max_signatures;
	time_t now;
} auth_dkim_opts_t;

typedef struct auth_dkim_sig_result {
	auth_dkim_result_t result;
	char               domain[256];
	char               selector[256];
	char               identity[320];
	char               algorithm[32];
	char               reason[256];
} auth_dkim_sig_result_t;

typedef struct auth_dkim_out {
	auth_dkim_result_t      result;
	int                     sig_count;
	int                     valid_count;
	int                     best_idx;
	auth_dkim_sig_result_t *sigs;
} auth_dkim_out_t;

typedef struct auth_dkim_sign_cfg {
	const char *domain;
	const char *selector;
	const char *private_key_pem;
	const char *algorithm;
	const char *canon;
	const char *sign_headers;
	time_t      timestamp;
	time_t      expire;
} auth_dkim_sign_cfg_t;

const char *auth_dkim_result_str(auth_dkim_result_t r);
void auth_dkim_opts_default(auth_dkim_opts_t *opts);
int auth_dkim_verify(const auth_dns_t *dns, const char *headers,
    size_t headers_len, const char *body, size_t body_len,
    const auth_dkim_opts_t *opts, auth_dkim_out_t *out);
void auth_dkim_out_free(auth_dkim_out_t *out);
int auth_dkim_sign(const auth_dkim_sign_cfg_t *cfg, const char *headers,
    size_t headers_len, const char *body, size_t body_len,
    char **sig_value_out);
int auth_dkim_validate_key(const char *private_key_pem, const char *algorithm);

/* Internal shared DKIM/ARC cryptographic & canonicalization helpers */
auth_sig_alg_t auth_alg_parse(const char *alg);
const char *auth_alg_name(auth_sig_alg_t alg);
int auth_canon_parse(const char *c, auth_canon_mode_t *hdr_out,
    auth_canon_mode_t *body_out);
int auth_canon_header_line(const char *raw_line, auth_canon_mode_t mode,
    int strip_trailing_crlf, char **out, size_t *out_len);
int auth_strip_b_tag(const char *raw_line, char **out);
int auth_hash_body(const char *body, size_t body_len, auth_canon_mode_t mode,
    auth_sig_alg_t alg, int64_t body_limit, unsigned char *digest,
    unsigned int *digest_len);
int auth_build_signed_headers(const auth_headers_t *hdrs, const char *h_tag,
    auth_canon_mode_t mode, const char *sig_raw_line, char **out,
    size_t *out_len);
auth_dkim_result_t auth_verify_dns_signature(const auth_dns_t *dns,
    const char *selector, const char *domain, auth_sig_alg_t alg,
    const unsigned char *data, size_t data_len, const char *b_tag_b64,
    const auth_dkim_opts_t *opts, char *reason, size_t reason_size);
int auth_sign_pem_bytes(const char *private_key_pem, auth_sig_alg_t alg,
    const unsigned char *data, size_t data_len, char **b64_sig_out);
int auth_b64_encode_str(const unsigned char *src, size_t slen, char **out);
int auth_b64_decode_buf(const char *b64, unsigned char **out, size_t *out_len);

/* =========================================================================
 * DMARC (RFC 7489)
 * ========================================================================= */

typedef enum auth_dmarc_result {
	AUTH_DMARC_NONE = 0,
	AUTH_DMARC_PASS,
	AUTH_DMARC_FAIL,
	AUTH_DMARC_TEMPERROR,
	AUTH_DMARC_PERMERROR
} auth_dmarc_result_t;

typedef enum auth_dmarc_policy {
	AUTH_DMARC_POL_NONE = 0,
	AUTH_DMARC_POL_QUARANTINE,
	AUTH_DMARC_POL_REJECT
} auth_dmarc_policy_t;

typedef enum auth_dmarc_align {
	AUTH_DMARC_ALIGN_RELAXED = 0,
	AUTH_DMARC_ALIGN_STRICT = 1
} auth_dmarc_align_t;

typedef struct auth_dmarc_out {
	auth_dmarc_result_t result;
	auth_dmarc_policy_t policy;
	auth_dmarc_policy_t disposition;
	char                from_domain[256];
	char                org_domain[256];
	char                policy_domain[256];
	int                 spf_aligned;
	int                 dkim_aligned;
	int                 pct;
	auth_dmarc_align_t  adkim;
	auth_dmarc_align_t  aspf;
	char                rua[512];
	char                ruf[512];
	char                reason[256];
} auth_dmarc_out_t;

const char *auth_dmarc_result_str(auth_dmarc_result_t r);
const char *auth_dmarc_policy_str(auth_dmarc_policy_t p);
int auth_dmarc_eval(const auth_dns_t *dns, const char *headers,
    size_t headers_len, auth_spf_result_t spf_res, const char *spf_domain,
    const char *const *dkim_pass_domains, int dkim_pass_count,
    int sample_roll, auth_dmarc_out_t *out);

/* =========================================================================
 * ARC (RFC 8617) & Authentication-Results (RFC 8601)
 * ========================================================================= */

#define AUTH_ARC_MAX_CHAIN 50

typedef enum auth_arc_result {
	AUTH_ARC_NONE = 0,
	AUTH_ARC_PASS,
	AUTH_ARC_FAIL
} auth_arc_result_t;

typedef struct auth_arc_out {
	auth_arc_result_t result;
	int               chain_len;
	int               oldest_pass;
	char              seal_domains[AUTH_ARC_MAX_CHAIN][256];
	char              reason[256];
} auth_arc_out_t;

typedef struct auth_arc_seal_cfg {
	const char *domain;
	const char *selector;
	const char *authserv_id;
	const char *private_key_pem;
	const char *algorithm;
	const char *sign_headers;
	time_t      timestamp;
} auth_arc_seal_cfg_t;

typedef struct auth_arc_seal_headers {
	int   instance;
	char *aar_value;
	char *ams_value;
	char *as_value;
} auth_arc_seal_headers_t;

const char *auth_arc_result_str(auth_arc_result_t r);
int auth_arc_verify(const auth_dns_t *dns, const char *headers,
    size_t headers_len, const char *body, size_t body_len,
    const auth_dkim_opts_t *opts, auth_arc_out_t *out);
int auth_arc_seal(const auth_arc_seal_cfg_t *cfg,
    const auth_arc_out_t *prev_arc, const char *auth_results_body,
    const char *headers, size_t headers_len, const char *body,
    size_t body_len, auth_arc_seal_headers_t *out);
void auth_arc_seal_headers_free(auth_arc_seal_headers_t *h);

int auth_format_results(char *buf, size_t size, const char *authserv_id,
    const auth_spf_out_t *spf, const auth_dkim_out_t *dkim,
    const auth_dmarc_out_t *dmarc, const auth_arc_out_t *arc);

/* =========================================================================
 * Unit Test Entry Point (mopherd -T)
 * ========================================================================= */

void auth_test(int n);

#endif /* _AUTH_H_ */

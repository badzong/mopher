#ifndef _SMTP_PROTO_H_
#define _SMTP_PROTO_H_

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define SMTP_MAX_LINE       8192
#define SMTP_MAX_ADDR       512
#define SMTP_MAX_PARAMS     1024

typedef enum smtp_cmd_type {
	SMTP_CMD_INVALID = -1,
	SMTP_CMD_UNKNOWN = 0,
	SMTP_CMD_HELO,
	SMTP_CMD_EHLO,
	SMTP_CMD_STARTTLS,
	SMTP_CMD_MAIL,
	SMTP_CMD_RCPT,
	SMTP_CMD_DATA,
	SMTP_CMD_RSET,
	SMTP_CMD_NOOP,
	SMTP_CMD_QUIT
} smtp_cmd_type_t;

typedef struct smtp_cmd {
	smtp_cmd_type_t  sc_type;
	char             sc_verb[64];
	char             sc_arg[SMTP_MAX_ADDR];        /* HELO arg or raw <addr> */
	char             sc_addr[SMTP_MAX_ADDR];       /* bare addr without <> */
	char             sc_domain[SMTP_MAX_ADDR];     /* lowercased domain */
	char             sc_esmtp[SMTP_MAX_PARAMS];    /* ESMTP params after addr */
	int64_t          sc_size;                      /* SIZE= param, or -1 */
	int              sc_has_size;
} smtp_cmd_t;

typedef enum smtp_data_status {
	SMTP_DATA_ERR  = -1,
	SMTP_DATA_MORE = 0,
	SMTP_DATA_EOH  = 1,
	SMTP_DATA_EOM  = 2
} smtp_data_status_t;

typedef int (*smtp_header_cb)(const char *name, const char *value,
    const char *raw_line, size_t raw_len, void *ctx);
typedef int (*smtp_body_cb)(const char *data, size_t len, void *ctx);

typedef struct smtp_data_parser {
	int             dp_in_body;
	int             dp_strict_crlf;
	size_t          dp_max_header_size;
	size_t          dp_header_bytes;
	size_t          dp_max_headers;
	size_t          dp_header_count;

	/* Currently accumulating (possibly folded) header */
	char           *dp_hdr_buf;
	size_t          dp_hdr_len;
	size_t          dp_hdr_cap;

	/* Body chunk accumulator */
	char           *dp_body_buf;
	size_t          dp_body_len;
	size_t          dp_body_cap;

	smtp_header_cb  dp_on_header;
	smtp_body_cb    dp_on_body;
	void           *dp_ctx;
} smtp_data_parser_t;

/* Command parsing */
int smtp_check_bare_crlf(const char *buf, size_t len);
int smtp_parse_command(const char *line, size_t len, int strict_crlf,
    smtp_cmd_t *out);
int smtp_parse_command_ex(const char *line, size_t len, int strict_crlf,
    int strict_envelope, smtp_cmd_t *out);

/* DATA streaming parser */
int smtp_data_parser_init(smtp_data_parser_t *dp, size_t max_header_size,
    int strict_crlf, smtp_header_cb on_header, smtp_body_cb on_body, void *ctx);
void smtp_data_parser_set_max_headers(smtp_data_parser_t *dp,
    size_t max_headers);
void smtp_data_parser_clear(smtp_data_parser_t *dp);
smtp_data_status_t smtp_data_parser_line(smtp_data_parser_t *dp,
    const char *line, size_t len);

/* Protocol formatting helpers */
int smtp_format_received(char *buf, size_t size, const char *helo,
    const char *hostname, const char *hostaddr, const char *server_name,
    const char *protocol, const char *id, const char *single_rcpt,
    const char *tls_version, const char *tls_cipher, int tls_bits);

int smtp_format_xforward(char *buf, size_t size, const char *hostname,
    const char *hostaddr, int is_ipv6, const char *protocol,
    const char *helo, const char *id);

int smtp_format_proxy_v1(char *buf, size_t size,
    const struct sockaddr_storage *src, const struct sockaddr_storage *dst);

int smtp_extract_queue_id(const char *reply_text, char *out, size_t out_size);

#endif /* _SMTP_PROTO_H_ */

#ifndef _SMTP_CLIENT_H_
#define _SMTP_CLIENT_H_

#include <stddef.h>
#include <sys/socket.h>
#include <openssl/ssl.h>

#include <msgbuf.h>
#include <sock.h>
#include <tls.h>

typedef enum backend_tls_mode {
	BACKEND_TLS_NONE          = 0,
	BACKEND_TLS_OPPORTUNISTIC = 1,
	BACKEND_TLS_STARTTLS      = 2,
	BACKEND_TLS_IMPLICIT      = 3
} backend_tls_mode_t;

typedef struct smtp_reply {
	int   sr_code;
	char  sr_xcode[16];
	char  sr_text[512];
} smtp_reply_t;

typedef struct smtp_client_cfg {
	sock_rr_t           *scc_rr;          /* round-robin backend list (optional) */
	const char          *scc_uri;         /* direct URI override (for tests) */
	const char          *scc_helo_name;   /* EHLO hostname sent to backend */
	const char          *scc_sni_host;    /* SNI / cert verify hostname */
	SSL_CTX             *scc_tls_ctx;
	backend_tls_mode_t   scc_tls_mode;
	int                  scc_tls_verify;
	int                  scc_xforward;
	int                  scc_proxy_proto;
	int                  scc_timeout;
	int                  scc_handshake_timeout;
	int                  scc_max_reply_lines;
} smtp_client_cfg_t;

typedef struct smtp_peer_meta {
	const struct sockaddr_storage *spm_src_addr;
	const struct sockaddr_storage *spm_dst_addr;
	const char                    *spm_hostname;
	const char                    *spm_hostaddr;
	int                            spm_is_ipv6;
	const char                    *spm_protocol;
	const char                    *spm_helo;
	const char                    *spm_id;
} smtp_peer_meta_t;

typedef struct smtp_client {
	tls_conn_t          sc_conn;
	int                 sc_connected;
	int                 sc_cap_starttls;
	int                 sc_cap_xforward;
	int                 sc_cap_8bitmime;
	int                 sc_cap_smtputf8;
	smtp_client_cfg_t   sc_cfg;
	smtp_peer_meta_t    sc_peer;
	char                sc_queue_id[128];
} smtp_client_t;

backend_tls_mode_t smtp_parse_backend_tls_mode(const char *str);

void smtp_client_init(smtp_client_t *sc, const smtp_client_cfg_t *cfg,
    const smtp_peer_meta_t *peer);
int smtp_client_connect(smtp_client_t *sc, smtp_reply_t *err_reply);
int smtp_client_mail(smtp_client_t *sc, const char *from, const char *esmtp,
    smtp_reply_t *reply);
int smtp_client_rcpt(smtp_client_t *sc, const char *rcpt, const char *esmtp,
    smtp_reply_t *reply);
int smtp_client_rset(smtp_client_t *sc, smtp_reply_t *reply);
int smtp_client_deliver(smtp_client_t *sc, msgbuf_t *mb,
    const char *received_hdr, size_t received_len, smtp_reply_t *reply);
void smtp_client_close(smtp_client_t *sc, int send_quit);

#endif /* _SMTP_CLIENT_H_ */

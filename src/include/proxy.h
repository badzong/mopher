#ifndef _PROXY_H_
#define _PROXY_H_

#include <signal.h>
#include <stddef.h>
#include <sys/socket.h>

#include <msgbuf.h>
#include <smtp_client.h>
#include <tls.h>
#include <var.h>

typedef enum proxy_stage {
	MS_NULL       = 0,
	MS_INIT       = 1 << 0,
	MS_CONNECT    = 1 << 1,
	MS_UNKNOWN    = 1 << 2,
	MS_HELO       = 1 << 3,
	MS_ENVFROM    = 1 << 4,
	MS_ENVRCPT    = 1 << 5,
	MS_DATA       = 1 << 6,
	MS_HEADER     = 1 << 7,
	MS_EOH        = 1 << 8,
	MS_BODY       = 1 << 9,
	MS_EOM        = 1 << 10,
	MS_ABORT      = 1 << 11,
	MS_CLOSE      = 1 << 12,
	MS_DELIVERED  = 1 << 13,

	/* There are no connection symbols available in MS_INIT */
	MS_ANY         = MS_CONNECT | MS_UNKNOWN | MS_HELO | MS_ENVFROM |
	                 MS_ENVRCPT | MS_DATA | MS_HEADER | MS_EOH | MS_BODY |
	                 MS_EOM | MS_ABORT | MS_CLOSE | MS_DELIVERED,
	MS_OFF_CONNECT = MS_ANY,
	MS_OFF_HELO    = MS_HELO | MS_ENVFROM | MS_ENVRCPT | MS_DATA |
	                 MS_HEADER | MS_EOH | MS_BODY | MS_EOM | MS_ABORT |
	                 MS_CLOSE | MS_DELIVERED,
	MS_OFF_ENVFROM = MS_ENVFROM | MS_ENVRCPT | MS_DATA | MS_HEADER |
	                 MS_EOH | MS_BODY | MS_EOM | MS_ABORT | MS_CLOSE |
	                 MS_DELIVERED,
	MS_OFF_ENVRCPT = MS_ENVRCPT | MS_DATA | MS_HEADER | MS_EOH | MS_BODY |
	                 MS_EOM | MS_ABORT | MS_CLOSE | MS_DELIVERED,
	MS_OFF_DATA    = MS_DATA | MS_HEADER | MS_EOH | MS_BODY | MS_EOM |
	                 MS_ABORT | MS_CLOSE | MS_DELIVERED,
	MS_OFF_HEADER  = MS_HEADER | MS_EOH | MS_BODY | MS_EOM | MS_ABORT |
	                 MS_CLOSE | MS_DELIVERED,
	MS_OFF_EOH     = MS_EOH | MS_BODY | MS_EOM | MS_ABORT | MS_CLOSE |
	                 MS_DELIVERED,
	MS_OFF_BODY    = MS_BODY | MS_EOM | MS_ABORT | MS_CLOSE | MS_DELIVERED,
	MS_OFF_EOM     = MS_EOM | MS_ABORT | MS_CLOSE | MS_DELIVERED
} proxy_stage_t;

typedef struct proxy_symbol {
	char          *ps_name;
	proxy_stage_t  ps_stage;
} proxy_symbol_t;

typedef struct proxy_session {
	var_t                  *ps_table;
	msgbuf_t               *ps_msg;
	tls_conn_t              ps_client;
	smtp_client_t           ps_backend;
	struct sockaddr_storage ps_src_addr;
	struct sockaddr_storage ps_dst_addr;
	char                    ps_id[17];

	/* Custom ACL reply for current stage */
	int                     ps_reply_set;
	char                    ps_reply_code[8];
	char                    ps_reply_xcode[16];
	char                    ps_reply_msg[512];

	/* State flags */
	int                     ps_smtps;
	int                     ps_helo_seen;
	int                     ps_esmtp;
	int                     ps_in_tx;
	int                     ps_backend_mail_sent;
	int                     ps_backend_mail_failed;
	smtp_reply_t            ps_backend_mail_err;
	void                   *ps_route;
	int                     ps_accept_conn;
	int                     ps_accept_helo;
	int                     ps_accept_msg;
	int                     ps_data_verdict;
	time_t                  ps_start_time;
	VAR_INT_T               ps_msg_count;
	VAR_INT_T               ps_error_count;
	VAR_INT_T               ps_recipients;
	VAR_INT_T               ps_eom_complete;
} proxy_session_t;

int proxy_is_running(void);

typedef int (*proxy_reload_cb_t)(void);

void proxy_init(int loglevel_override);
void proxy_clear(void);
int proxy_run(void);
int proxy_reload_callback(proxy_reload_cb_t cb);
int proxy_reload(void);

int proxy_set_reply(var_t *mailspec, char *code, char *xcode, char *message);
int proxy_client_alive(var_t *mailspec);
msgbuf_t *proxy_get_msgbuf(var_t *mailspec);
int proxy_get_headers(var_t *mailspec, const char **out, size_t *out_len);
int proxy_get_body(var_t *mailspec, const char **out, size_t *out_len);

#endif /* _PROXY_H_ */

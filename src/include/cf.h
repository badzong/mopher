#ifndef _CF_H_
#define _CF_H_

#include <ll.h>
#include <var.h>
#include <parser.h>

extern parser_t cf_parser;
#define cf_parser_error(...) parser_error(&cf_parser, __VA_ARGS__)

typedef struct cf_constant {
	var_type_t	 cc_type;
	char		*cc_name;
	void		*cc_ptr;
} cf_constant_t;

typedef struct cf_symbol {
	char		*cs_name;
	var_type_t	 cs_type;
	void		*cs_ptr;
} cf_symbol_t;

typedef void (*cf_callback_t)(void **data);

typedef struct cf_function {
	var_type_t	 cf_type;
	char		*cf_name;
	cf_callback_t	 cf_callback;
} cf_function_t;


/*
 * Global configuration variables
 */

extern VAR_INT_T	 cf_hashtable_buckets;
extern VAR_INT_T	 cf_syslog_facility;
extern VAR_INT_T	 cf_log_level;
extern char		*cf_workdir_path;
extern char		*cf_mopherd_group;
extern char		*cf_mopherd_user;
extern char		*cf_module_path;
extern VAR_INT_T	 cf_greylist_deadline;
extern VAR_INT_T	 cf_greylist_visa;
extern char		*cf_acl_path;
extern VAR_INT_T	 cf_acl_log_level;
extern VAR_INT_T	 cf_listen_backlog;
extern char		*cf_daemon_name;
extern char		*cf_smtp_banner;
extern char		*cf_tls_cert;
extern char		*cf_tls_key;
extern char		*cf_tls_ca;
extern char		*cf_tls_ciphers;
extern char		*cf_tls_min_version;
extern VAR_INT_T	 cf_tls_verify_client;
extern VAR_INT_T	 cf_tls_required;
extern VAR_INT_T	 cf_tls_handshake_timeout;
extern char		*cf_backend_tls;
extern char		*cf_backend_tls_ca;
extern char		*cf_backend_tls_sni;
extern VAR_INT_T	 cf_backend_tls_verify;
extern char		*cf_backend_tls_min_version;
extern char		*cf_backend_tls_ciphers;
extern VAR_INT_T	 cf_backend_xforward;
extern VAR_INT_T	 cf_backend_proxy_protocol;
extern char		*cf_backend_helo_name;
extern VAR_INT_T	 cf_backend_timeout;
extern VAR_INT_T	 cf_backend_max_reply_lines;
extern VAR_INT_T	 cf_smtp_timeout;
extern VAR_INT_T	 cf_smtp_data_timeout;
extern VAR_INT_T	 cf_smtp_session_timeout;
extern VAR_INT_T	 cf_smtp_max_recipients;
extern VAR_INT_T	 cf_smtp_max_messages;
extern VAR_INT_T	 cf_smtp_max_errors;
extern VAR_INT_T	 cf_smtp_max_headers;
extern VAR_INT_T	 cf_smtp_max_line_length;
extern VAR_INT_T	 cf_smtp_require_helo;
extern VAR_INT_T	 cf_smtp_strict_envelope;
extern VAR_INT_T	 cf_smtp_pipelining;
extern VAR_INT_T	 cf_smtp_smtputf8;
extern VAR_INT_T	 cf_smtp_8bitmime;
extern VAR_INT_T	 cf_max_connections;
extern VAR_INT_T	 cf_max_connections_per_ip;
extern VAR_INT_T	 cf_thread_stack_size;
extern VAR_INT_T	 cf_message_memory_limit;
extern VAR_INT_T	 cf_message_max_size;
extern VAR_INT_T	 cf_header_max_size;
extern char		*cf_spool_dir;
extern VAR_INT_T	 cf_add_received_header;
extern VAR_INT_T	 cf_rdns_lookup;
extern VAR_INT_T	 cf_strict_crlf;
extern VAR_INT_T	 cf_dbt_cleanup_interval;
extern VAR_INT_T	 cf_dbt_fatal_errors;
extern char		*cf_hostname;
extern char		*cf_spamd_socket;
extern char		*cf_clamav_socket;
extern VAR_INT_T	 cf_client_retry_interval;
extern char		*cf_control_socket;
extern VAR_INT_T	 cf_control_socket_permissions;
extern VAR_INT_T	 cf_tarpit_progress_interval;
extern VAR_INT_T	 cf_counter_expire_low;
extern VAR_INT_T	 cf_counter_expire_high;
extern VAR_INT_T	 cf_counter_threshold;
extern VAR_INT_T	 cf_dblog_expire;
extern VAR_INT_T	 cf_mopher_header;
extern char		*cf_mopher_header_name;
extern VAR_INT_T	 cf_connect_timeout;
extern VAR_INT_T	 cf_connect_retries;
extern VAR_INT_T	 cf_watchdog_stage_timeout;

/*
 * Prototypes
 */

void cf_clear(void);
void cf_path(char *path);
void cf_init(void);
void cf_set_new(var_type_t type, char *name, void *data, int flags);
void cf_set_keylist(var_t *table, ll_t *keys, var_t *v);
var_t * cf_get(var_type_t type, ...);
void * cf_get_value(var_type_t type, ...);
int cf_load_list(ll_t *list, char *key, var_type_t type);
var_t * cf_constant(char *name);

#endif /* _CF_H_ */

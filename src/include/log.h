#ifndef MOPHER_LOG_H
#define MOPHER_LOG_H

#include <stdarg.h>
#include <syslog.h>
#include <sysexits.h>

#include <mopher.h>

#if defined(__GNUC__) || defined(__clang__)
#define MOPHER_PRINTF(fmt_idx, arg_idx) __attribute__((format(printf, fmt_idx, arg_idx)))
#define MOPHER_NORETURN __attribute__((noreturn))
#else
#define MOPHER_PRINTF(fmt_idx, arg_idx)
#define MOPHER_NORETURN
#endif

/*
 * Prototypes
 */

void log_init(const char *name, int level, int use_syslog, int foreground);
void log_set_level(int level);
void log_close(void);
void log_logv(int type, int syserr, const char *f, va_list ap) MOPHER_PRINTF(3, 0);
void log_log(int type, int syserr, const char *f, ...) MOPHER_PRINTF(3, 4);
void log_exit(int r, int syserr, const char *f, ...) MOPHER_PRINTF(3, 4) MOPHER_NORETURN;
void log_message(int type, var_t *mailspec, const char *f, ...) MOPHER_PRINTF(3, 4);

#define log_debug(...) log_log(LOG_DEBUG, 0, __VA_ARGS__)
#define log_info(...) log_log(LOG_INFO, 0, __VA_ARGS__)
#define log_notice(...) log_log(LOG_NOTICE, 0, __VA_ARGS__)
#define log_error(...) log_log(LOG_ERR, 0, __VA_ARGS__)
#define log_warning(...) log_log(LOG_WARNING, 0, __VA_ARGS__)
#define log_crit(...) log_log(LOG_CRIT, 0, __VA_ARGS__)
#define log_die(RETURN, ...) log_exit(RETURN, 0, __VA_ARGS__)

#define log_sys_debug(...) log_log(LOG_DEBUG, 1, __VA_ARGS__)
#define log_sys_info(...) log_log(LOG_INFO, 1, __VA_ARGS__)
#define log_sys_notice(...) log_log(LOG_NOTICE, 1, __VA_ARGS__)
#define log_sys_error(...) log_log(LOG_ERR, 1, __VA_ARGS__)
#define log_sys_warning(...) log_log(LOG_WARNING, 1, __VA_ARGS__)
#define log_sys_die(RETURN, ...) log_exit(RETURN, 1, __VA_ARGS__)

#endif /* MOPHER_LOG_H */

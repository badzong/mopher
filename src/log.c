#include <config.h>

#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <stdarg.h>
#include <stdlib.h>
#include <syslog.h>
#include <string.h>
#include <time.h>

#include <mopher.h>

#define BUFLEN 1024

static int log_level;
static int log_syslog;

void
log_init(const char *name, int level, int use_syslog, int foreground)
{
	int option;

	log_syslog = use_syslog;
	log_level = level;

	if (!use_syslog)
	{
		return;
	}

	/*
	 * Initialize timezone state once on the main thread before worker
	 * threads invoke syslog().
	 */
	tzset();

	option = foreground ? LOG_PID | LOG_PERROR : LOG_PID;
	openlog(name, option, LOG_MAIL);
	return;
}

void
log_set_level(int level)
{
	log_level = level;
	return;
}

void
log_close(void)
{
	if (log_syslog)
	{
		closelog();
		log_syslog = 0;
	}

	return;
}

static void
log_append_syserr(char *buffer, size_t buflen, int errnum)
{
	size_t used;
	char errbuf[256];
	const char *msg;

	used = strlen(buffer);
	if (used + 1 >= buflen)
	{
		return;
	}

#if defined(__GLIBC__) && defined(_GNU_SOURCE)
	msg = strerror_r(errnum, errbuf, sizeof errbuf);
#else
	if (strerror_r(errnum, errbuf, sizeof errbuf) == 0)
	{
		msg = errbuf;
	}
	else
	{
		msg = "Unknown error";
	}
#endif

	snprintf(buffer + used, buflen - used, ": %s", msg);

	return;
}

void
log_logv(int type, int syserr, const char *f, va_list ap)
{
	char buffer[BUFLEN];
	int saved_errno = errno;

	if (type > log_level)
	{
		return;
	}

	vsnprintf(buffer, sizeof buffer, f, ap);

	if (syserr)
	{
		log_append_syserr(buffer, sizeof buffer, saved_errno);
	}

	if (log_syslog)
	{
		//CAVEAT: buffer might contain %
		syslog(type | (int) cf_syslog_facility, "%s", buffer);
	}
	else
	{
		fprintf(stderr, "%s\n", buffer);
	}

	errno = saved_errno;
	return;
}


void
log_log(int type, int syserr, const char *f, ...)
{
	va_list ap;

	va_start(ap, f);
	log_logv(type, syserr, f, ap);
	va_end(ap);

	return;
}


void
log_exit(int r, int syserr, const char *f, ...)
{
	va_list ap;

	va_start(ap, f);
	log_logv(LOG_ERR, syserr, f, ap);
	va_end(ap);

	log_close();
	exit(r);
}


void
log_message(int type, var_t *mailspec, const char *f, ...)
{
	va_list ap;
	char *id;
	char *stage;
	char message[BUFLEN];
	int n;

	if (f == NULL)
	{
		log_log(LOG_ERR, 0, "log_message: NULL format string");
		return;
	}

	if (vtable_dereference(mailspec, "id", &id, "stagename",
	    &stage, NULL) != 2)
	{
		log_log(LOG_ERR, 0, "log_message: vtable_dereference failed");
		return;
	}

	if (f[0] == '\0')
	{
		log_log(type, 0, "%s: %s", id, stage);
		return;
	}

	va_start(ap, f);
	n = vsnprintf(message, sizeof message, f, ap);
	va_end(ap);

	if (n < 0 || (size_t) n >= sizeof message)
	{
		log_log(LOG_ERR, 0, "log_message: buffer exhausted");
		return;
	}

	log_log(type, 0, "%s: %s: %s", id, stage, message);

	return;
}

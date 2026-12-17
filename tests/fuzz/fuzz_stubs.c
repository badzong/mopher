#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* No-op logging stubs for fast, silent libFuzzer runs */
void log_logv(int type, int syserr, const char *f, va_list ap)
{
	(void)type; (void)syserr; (void)f; (void)ap;
}

void log_log(int type, int syserr, const char *f, ...)
{
	(void)type; (void)syserr; (void)f;
}

void log_exit(int r, int syserr, const char *f, ...)
{
	(void)r; (void)syserr; (void)f;
	abort();
}

/* Deterministic offline org-domain stub for fuzz_auth */
int
regdom_punycode(char *buffer, int size, char *domain)
{
	const char *dot1, *dot2, *p;
	size_t len;

	if (buffer == NULL || size <= 0 || domain == NULL)
		return -1;
	dot1 = strrchr(domain, '.');
	if (dot1 != NULL && dot1 > domain) {
		for (p = dot1 - 1; p > domain; p--) {
			if (*p == '.') {
				dot2 = p + 1;
				len = strlen(dot2);
				if (len >= (size_t)size)
					return -1;
				memcpy(buffer, dot2, len + 1);
				return (int)len;
			}
		}
	}
	len = strlen(domain);
	if (len >= (size_t)size)
		return -1;
	memcpy(buffer, domain, len + 1);
	return (int)len;
}

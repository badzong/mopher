#include <config.h>

#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <stdlib.h>

#include <mopher.h>

#define BUFLEN 1024
#define DNSBL_BUCKETS 32
#define DNSBL_NAME "dnsbl"

static sht_t *dnsbl_table;

static int
dnsbl_register(char *name, char *domain)
{
	if (sht_insert(dnsbl_table, name, domain))
	{
		log_error("dnsbl_register: sht_insert failed");
		return -1;
	}

	return 0;
}

static int
dnsbl_list(proxy_stage_t stage, char *name, var_t *attrs)
{
	var_t *list;

	(void) stage;
	(void) name;

	list = vtable_list_get(attrs, DNSBL_NAME);
	if (list == NULL)
	{
		log_error("dnsbl_list: vtable_list_get failed");
		return -1;
	}

	return 0;
}

static int
dnsbl_ipv6_query(char *buffer, int size, const struct in6_addr *in6, const char *domain)
{
	static const char hex[] = "0123456789abcdef";
	size_t dlen;
	int i, pos = 0;
	int has_dot;

	if (buffer == NULL || in6 == NULL || domain == NULL || size <= 0)
	{
		return -1;
	}

	dlen = strlen(domain);
	has_dot = (dlen > 0 && domain[dlen - 1] == '.');
	/* 32 nibbles * 2 ("x.") = 64 + domain + optional trailing '.' + NUL */
	if (64 + dlen + (has_dot ? 1 : 2) > (size_t) size)
	{
		log_error("dnsbl_ipv6_query: buffer exhausted");
		return -1;
	}

	for (i = 15; i >= 0; --i)
	{
		unsigned char b = in6->s6_addr[i];
		buffer[pos++] = hex[b & 0x0f];
		buffer[pos++] = '.';
		buffer[pos++] = hex[(b >> 4) & 0x0f];
		buffer[pos++] = '.';
	}

	memcpy(buffer + pos, domain, dlen);
	pos += (int) dlen;
	if (!has_dot)
	{
		buffer[pos++] = '.';
	}
	buffer[pos] = '\0';

	return 0;
}

static int
dnsbl_ipv4_query(char *buffer, int size, const struct in_addr *in4, const char *domain)
{
	const unsigned char *b;
	size_t dlen;
	int has_dot;
	int n;

	if (buffer == NULL || in4 == NULL || domain == NULL || size <= 0)
	{
		return -1;
	}

	b = (const unsigned char *) &in4->s_addr;
	dlen = strlen(domain);
	has_dot = (dlen > 0 && domain[dlen - 1] == '.');

	n = snprintf(buffer, (size_t) size, "%u.%u.%u.%u.%s%s",
		b[3], b[2], b[1], b[0], domain, has_dot ? "" : ".");
	if (n < 0 || n >= size)
	{
		log_error("dnsbl_ipv4_query: buffer exhausted");
		return -1;
	}

	return 0;
}

static int
dnsbl_query(proxy_stage_t stage, char *name, var_t *attrs)
{
	char *domain;
	struct sockaddr_storage *addr;
	char *hostaddr_str = NULL;
	char query[BUFLEN];
	struct addrinfo *ai = NULL;
	struct addrinfo hints;
	void *data = NULL;
	char *resultstr = NULL;
	int e;

	// Make sure dnsbl list exists
	if (dnsbl_list(stage, name, attrs))
	{
		return -1;
	}

	domain = sht_lookup(dnsbl_table, name);
	if (domain == NULL)
	{
		log_error("dnsbl_query: unknown dnsbl \"%s\"", name);
		goto error;
	}

	if (acl_symbol_dereference(attrs, "hostaddr", &addr, "hostaddr_str",
		&hostaddr_str, NULL))
	{
		log_error("dnsbl_query: acl_symbol_dereference failed");
		goto error;
	}

	/*
	 * Address not set.
	 */
	if (addr == NULL)
	{
		log_debug("dnsbl_query: address is NULL");

		if (vtable_set_new(attrs, VT_ADDR, name, NULL, VF_COPYNAME))
		{
			log_error("dnsbl_query: vtable_set_new failed");
			goto error;
		}

		return 0;
	}

	if (addr->ss_family == AF_INET6)
	{
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *) addr;
		if (dnsbl_ipv6_query(query, sizeof query, &sin6->sin6_addr, domain))
		{
			log_error("dnsbl_query: dnsbl_ipv6_query failed");
			goto error;
		}
	}
	else if (addr->ss_family == AF_INET)
	{
		struct sockaddr_in *sin = (struct sockaddr_in *) addr;
		if (dnsbl_ipv4_query(query, sizeof query, &sin->sin_addr, domain))
		{
			log_error("dnsbl_query: dnsbl_ipv4_query failed");
			goto error;
		}
	}
	else
	{
		log_debug("dnsbl_query: unsupported address family %d", addr->ss_family);
		if (vtable_set_new(attrs, VT_ADDR, name, NULL, VF_COPYNAME))
		{
			goto error;
		}
		return 0;
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;

	e = getaddrinfo(query, NULL, &hints, &ai);
	switch (e)
	{
	case 0:
#ifdef EAI_NONAME
	case EAI_NONAME:
#endif
#ifdef EAI_NODATA
	case EAI_NODATA:
#endif
		break;

	default:
		log_error("dnsbl_query: getaddrinfo: %s", gai_strerror(e));
		goto error;
	}

	/*
	 * EAI_NONAME || EAI_NODATA
	 */
	if (e)
	{
		log_debug("dnsbl_query: DNSBL record \"%s\" not found", query);

		if (vtable_set_new(attrs, VT_ADDR, name, NULL, VF_COPYNAME))
		{
			log_error("dnsbl_query: vtable_set_new failed");
			goto error;
		}
	}
	else
	{
		struct sockaddr_storage hit_ss;

		memset(&hit_ss, 0, sizeof hit_ss);
		if (ai->ai_addrlen > sizeof hit_ss)
		{
			log_error("dnsbl_query: invalid ai_addrlen");
			goto error;
		}
		memcpy(&hit_ss, ai->ai_addr, ai->ai_addrlen);

		/*
		 * Hit: Copy first address
		 */
		data = util_hostaddr(&hit_ss);
		if (data == NULL)
		{
			log_error("dnsbl_query: util_hostaddr failed");
			goto error;
		}

		resultstr = util_addrtostr(data);
		if (resultstr == NULL)
		{
			log_error("dnsbl_query: util_addrtostr failed");
			goto error;
		}

		log_message(LOG_INFO, attrs, "dnsbl_query: addr=%s dnsbl=%s "
		    "result=%s", hostaddr_str ? hostaddr_str : "(null)", domain, resultstr);

		free(resultstr);
		resultstr = NULL;

		// Set named symbol (transfers ownership of data on success)
		if (vtable_set_new(attrs, VT_ADDR, name, data, VF_COPYNAME))
		{
			log_error("dnsbl_query: vtable_set_new failed");
			goto error;
		}
		data = NULL;

		// Append name to dnsbl list
		if (vtable_list_append_new(attrs, VT_STRING, DNSBL_NAME,
			name, VF_COPY))
		{
			log_error("dnsbl_query: vtable_list_append_new failed");
			goto error;
		}
	}

	if (ai)
	{
		freeaddrinfo(ai);
	}

	return 0;


error:
	if (data)
	{
		free(data);
	}

	if (resultstr)
	{
		free(resultstr);
	}

	if (ai)
	{
		freeaddrinfo(ai);
	}

	return -1;
}


MOPHER_MODULE_EXPORT int
mopher_dnsbl_init(void)
{
	var_t *dnsbl;
	ht_t *config;
	ht_pos_t pos;
	var_t *v;

	dnsbl = cf_get(VT_TABLE, DNSBL_NAME, NULL);
	if (dnsbl == NULL)
	{
		log_notice("dnsbl: init: no DNSBLs configured");
		return 0;
	}

	dnsbl_table = sht_create(DNSBL_BUCKETS, NULL);
	if (dnsbl_table == NULL)
	{
		log_die(EX_SOFTWARE, "dnsbl: init: sht_create failed");
	}

	config = dnsbl->v_data;
	ht_start(config, &pos);
	while ((v = ht_next(config, &pos)))
	{
		if (v->v_type != VT_STRING || v->v_data == NULL)
		{
			log_error("dnsbl: init: invalid domain for \"%s\"", v->v_name);
			sht_delete(dnsbl_table);
			dnsbl_table = NULL;
			return -1;
		}

		if (dnsbl_register(v->v_name, v->v_data))
		{
			log_error("dnsbl: init: dnsbl_register failed");
			sht_delete(dnsbl_table);
			dnsbl_table = NULL;
			return -1;
		}

		acl_symbol_register(v->v_name, MS_OFF_CONNECT, dnsbl_query,
		    AS_CACHE);
	}

	acl_symbol_register(DNSBL_NAME, MS_OFF_CONNECT, dnsbl_list, AS_CACHE);

	return 0;
}


MOPHER_MODULE_EXPORT void
mopher_dnsbl_fini(void)
{
	if (dnsbl_table != NULL)
	{
		sht_delete(dnsbl_table);
		dnsbl_table = NULL;
	}

	return;
}

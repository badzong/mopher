#include <pthread.h>
#include <string.h>
#include <GeoIP.h>
#include <mopher.h>

#define GEOIP_DATABASE "geoip_database"
#define GEOIPV6_DATABASE "geoipv6_database"
#define GEOIP_CC "geoip_country_code"
#define GEOIP_CN "geoip_country_name"

static GeoIP *geoip_handle;
static GeoIP *geoipv6_handle;
static pthread_mutex_t geoip_mutex = PTHREAD_MUTEX_INITIALIZER;

static int
geoip_query(milter_stage_t stage, char *name, var_t *attrs)
{
	char *hostaddr;
	const char *country_name = NULL;
	const char *country_code = NULL;
	GeoIP *handle;
	int ipv6;

	(void) stage;
	(void) name;

	hostaddr = vtable_get(attrs, "hostaddr_str");
	if (hostaddr == NULL)
	{
		log_error("geoip_query: vtable_get failed");
		return -1;
	}

	ipv6 = strchr(hostaddr, ':') ? 1 : 0;
	handle = ipv6 ? geoipv6_handle : geoip_handle;

	if (handle == NULL)
	{
		log_message(LOG_ERR, attrs, "geoip_query: no database for %s",
			ipv6 ? "IPv6" : "IPv4");
	}
	else
	{
		if (pthread_mutex_lock(&geoip_mutex))
		{
			log_error("geoip_query: pthread_mutex_lock failed");
			return -1;
		}

		if (ipv6)
		{
			country_code = GeoIP_country_code_by_addr_v6(handle, hostaddr);
			country_name = GeoIP_country_name_by_addr_v6(handle, hostaddr);
		}
		else
		{
			country_code = GeoIP_country_code_by_addr(handle, hostaddr);
			country_name = GeoIP_country_name_by_addr(handle, hostaddr);
		}

		pthread_mutex_unlock(&geoip_mutex);
	}

	if (vtable_setv(attrs,
		VT_STRING, GEOIP_CC, (void *) country_code, VF_KEEPNAME | VF_COPYDATA,
		VT_STRING, GEOIP_CN, (void *) country_name, VF_KEEPNAME | VF_COPYDATA,
		VT_NULL))
	{
		log_error("geoip_query: vtable_setv failed");
		return -1;
	}

	if (country_code == NULL)
	{
		log_message(LOG_DEBUG, attrs, "geoip: no record");
	}
	else
	{
		log_message(LOG_ERR, attrs, "geoip: country=%s code=%s",
			country_name ? country_name : "(unknown)", country_code);
	}

	return 0;
}

int
geoip_init(void)
{
	char *path;

	path = cf_get_value(VT_STRING, GEOIP_DATABASE, NULL);
	if (path == NULL)
	{
		log_error("geoip_init: unknown config key %s", GEOIP_DATABASE);
		return -1;
	}

	geoip_handle = GeoIP_open(path, GEOIP_MEMORY_CACHE);
	if (geoip_handle == NULL) {
		log_error("geoip_init: %s: GeoIP_open failed", GEOIP_DATABASE);
	}

	path = cf_get_value(VT_STRING, GEOIPV6_DATABASE, NULL);
	if (path == NULL)
	{
		if (geoip_handle != NULL)
		{
			GeoIP_delete(geoip_handle);
			geoip_handle = NULL;
		}
		log_error("geoip_init: unknown config key %s", GEOIPV6_DATABASE);
		return -1;
	}

	geoipv6_handle = GeoIP_open(path, GEOIP_MEMORY_CACHE);
	if (geoipv6_handle == NULL) {
		log_error("geoip_init: %s: GeoIP_open failed", GEOIPV6_DATABASE);
	}

	acl_symbol_register(GEOIP_CC, MS_OFF_CONNECT, geoip_query, AS_CACHE);
	acl_symbol_register(GEOIP_CN, MS_OFF_CONNECT, geoip_query, AS_CACHE);

	log_info("This product includes GeoLite data created by MaxMind, available "
		"from http://www.maxmind.com.");

	return 0;
}

void
geoip_fini(void)
{
	pthread_mutex_lock(&geoip_mutex);
	if (geoip_handle != NULL)
	{
		GeoIP_delete(geoip_handle);
		geoip_handle = NULL;
	}
	if (geoipv6_handle != NULL)
	{
		GeoIP_delete(geoipv6_handle);
		geoipv6_handle = NULL;
	}
	pthread_mutex_unlock(&geoip_mutex);

	return;
}

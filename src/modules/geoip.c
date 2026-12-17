#include <pthread.h>
#include <string.h>
#include <maxminddb.h>
#include <mopher.h>

#define GEOIP_DATABASE "geoip_database"
#define GEOIP_CC "geoip_country_code"
#define GEOIP_CN "geoip_country_name"

static MMDB_s geoip_mmdb;
static int geoip_loaded;
static pthread_mutex_t geoip_mutex = PTHREAD_MUTEX_INITIALIZER;

static const char *
geoip_copy_string(MMDB_entry_data_s *data, char *buf, size_t buflen)
{
	size_t n;

	if (!data->has_data || data->type != MMDB_DATA_TYPE_UTF8_STRING ||
	    data->utf8_string == NULL || data->data_size == 0 || buflen < 2)
	{
		return NULL;
	}

	n = data->data_size;
	if (n >= buflen)
	{
		n = buflen - 1;
	}

	memcpy(buf, data->utf8_string, n);
	buf[n] = '\0';

	return buf;
}

static int
geoip_query(proxy_stage_t stage, char *name, var_t *attrs)
{
	struct sockaddr_storage *hostaddr;
	char cc_buf[16];
	char cn_buf[128];
	const char *country_code = NULL;
	const char *country_name = NULL;
	MMDB_lookup_result_s result;
	MMDB_entry_data_s entry_data;
	int mmdb_error = MMDB_SUCCESS;

	(void) stage;
	(void) name;

	hostaddr = vtable_get(attrs, "hostaddr");
	if (hostaddr == NULL)
	{
		log_error("geoip_query: vtable_get failed");
		return -1;
	}

	if (pthread_mutex_lock(&geoip_mutex))
	{
		log_error("geoip_query: pthread_mutex_lock failed");
		return -1;
	}

	if (!geoip_loaded)
	{
		log_message(LOG_ERR, attrs, "geoip_query: no database loaded");
	}
	else
	{
		result = MMDB_lookup_sockaddr(&geoip_mmdb,
			(struct sockaddr *) hostaddr, &mmdb_error);
		if (mmdb_error != MMDB_SUCCESS)
		{
			log_error("geoip_query: MMDB_lookup_sockaddr: %s",
				MMDB_strerror(mmdb_error));
		}
		else if (result.found_entry)
		{
			if (MMDB_get_value(&result.entry, &entry_data,
				"country", "iso_code", NULL) == MMDB_SUCCESS)
			{
				country_code = geoip_copy_string(&entry_data,
					cc_buf, sizeof cc_buf);
			}
			if (country_code == NULL &&
			    MMDB_get_value(&result.entry, &entry_data,
				"registered_country", "iso_code", NULL) == MMDB_SUCCESS)
			{
				country_code = geoip_copy_string(&entry_data,
					cc_buf, sizeof cc_buf);
			}

			if (MMDB_get_value(&result.entry, &entry_data,
				"country", "names", "en", NULL) == MMDB_SUCCESS)
			{
				country_name = geoip_copy_string(&entry_data,
					cn_buf, sizeof cn_buf);
			}
			if (country_name == NULL &&
			    MMDB_get_value(&result.entry, &entry_data,
				"registered_country", "names", "en", NULL) == MMDB_SUCCESS)
			{
				country_name = geoip_copy_string(&entry_data,
					cn_buf, sizeof cn_buf);
			}
		}
	}

	pthread_mutex_unlock(&geoip_mutex);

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
		log_message(LOG_INFO, attrs, "geoip: country=%s code=%s",
			country_name ? country_name : "(unknown)", country_code);
	}

	return 0;
}

MOPHER_MODULE_EXPORT int
mopher_geoip_init(void)
{
	char *path;
	int status;

	path = cf_get_value(VT_STRING, GEOIP_DATABASE, NULL);
	if (path == NULL)
	{
		log_error("geoip_init: unknown config key %s", GEOIP_DATABASE);
		return -1;
	}

	pthread_mutex_lock(&geoip_mutex);
	status = MMDB_open(path, MMDB_MODE_MMAP, &geoip_mmdb);
	if (status != MMDB_SUCCESS)
	{
		log_error("geoip_init: %s (%s): %s", GEOIP_DATABASE, path,
			MMDB_strerror(status));
		geoip_loaded = 0;
	}
	else
	{
		geoip_loaded = 1;
	}
	pthread_mutex_unlock(&geoip_mutex);

	acl_symbol_register(GEOIP_CC, MS_OFF_CONNECT, geoip_query, AS_CACHE);
	acl_symbol_register(GEOIP_CN, MS_OFF_CONNECT, geoip_query, AS_CACHE);

	log_info("This product includes GeoLite2 data created by MaxMind, "
		"available from https://www.maxmind.com.");

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_geoip_fini(void)
{
	pthread_mutex_lock(&geoip_mutex);
	if (geoip_loaded)
	{
		MMDB_close(&geoip_mmdb);
		geoip_loaded = 0;
	}
	pthread_mutex_unlock(&geoip_mutex);

	return;
}

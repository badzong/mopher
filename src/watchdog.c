#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <mopher.h>

typedef struct watchdog {
	char   *wd_id;
	char   *wd_stage;
	char   *wd_hostaddr;
	time_t  wd_received;
	time_t  wd_instage;
} watchdog_t;

static pthread_mutex_t watchdog_mutex = PTHREAD_MUTEX_INITIALIZER;
static sht_t watchdog_table;

static void
watchdog_destroy(void *ptr)
{
	watchdog_t *wd = (watchdog_t *) ptr;
	if (wd == NULL)
	{
		return;
	}
	free(wd->wd_id);
	free(wd->wd_hostaddr);
	free(wd);
}

static watchdog_t *
watchdog_create(char *id, char *stage, char *hostaddr)
{
	watchdog_t *wd;

	wd = calloc(1, sizeof (watchdog_t));
	if (wd == NULL)
	{
		log_sys_error("watchdog_create: calloc");
		return NULL;
	}

	wd->wd_id = strdup(id);
	wd->wd_hostaddr = strdup(hostaddr);
	if (wd->wd_id == NULL || wd->wd_hostaddr == NULL)
	{
		log_sys_error("watchdog_create: strdup");
		watchdog_destroy(wd);
		return NULL;
	}

	wd->wd_stage = stage;
	wd->wd_instage = wd->wd_received = time(NULL);

	return wd;
}

static int
watchdog_init(void)
{
	// Initialize watchdog_table if necessary
	if (watchdog_table.sht_ht == NULL)
	{
		if (sht_init(&watchdog_table, 256, watchdog_destroy))
		{
			log_error("watchdog: sht_init failed");
			return -1;
		}
	}

	return 0;
}

void
watchdog(var_t *table, char *stage)
{
	watchdog_t *wd;
	char *id, *hostaddr;

	if (pthread_mutex_lock(&watchdog_mutex))
	{
		log_sys_error("watchdog: pthread_mutex_lock");
		return;
	}

	if (watchdog_init())
	{
		goto exit;
	}

	// In init id and hostaddr are not set. No problem.
	id = vtable_get(table, "id");
	hostaddr = vtable_get(table, "hostaddr_str");
	if (id == NULL || hostaddr == NULL)
	{
		goto exit;
	}


	// Record does not exist
	wd = sht_lookup(&watchdog_table, id);
	if (wd == NULL)
	{
		wd = watchdog_create(id, stage, hostaddr);
		if (wd == NULL)
		{
			log_error("watchdog: watchdog_create failed");
			goto exit;
		}

		if (sht_insert(&watchdog_table, id, wd))
		{
			watchdog_destroy(wd);
			log_error("watchdog: sht_insert failed");
			goto exit;
		}
	}
	else
	{
		wd->wd_stage = stage;
		wd->wd_instage = time(NULL);
	}


exit:
	if (pthread_mutex_unlock(&watchdog_mutex))
	{
		log_sys_error("watchdog: pthread_mutex_unlock");
	}

	return;
}

void
watchdog_check(void)
{
	watchdog_t *wd;
	ht_pos_t pos;
	time_t diff;
	time_t now = time(NULL);

	if (pthread_mutex_lock(&watchdog_mutex))
	{
		log_sys_error("watchdog: pthread_mutex_lock");
		return;
	}

	if (watchdog_init())
	{
		pthread_mutex_unlock(&watchdog_mutex);
		return;
	}

	// Check all records
	sht_start(&watchdog_table, &pos);
	while ((wd = sht_next(&watchdog_table, &pos)))
	{
		diff = now - wd->wd_received;
		if (diff <= cf_watchdog_stage_timeout)
		{
			continue;
		}

		log_warning("%s: %s: %s: slow connection: age=%ld %s=%ld",
			wd->wd_id, wd->wd_stage, wd->wd_hostaddr, (long) diff,
			wd->wd_stage, (long) (now - wd->wd_instage));
	}

	if (pthread_mutex_unlock(&watchdog_mutex))
	{
		log_sys_error("watchdog: pthread_mutex_unlock");
	}

	return;
}

void
watchdog_close(var_t *table)
{
	char *id;

	if (table == NULL)
	{
		return;
	}

	if (pthread_mutex_lock(&watchdog_mutex))
	{
		log_sys_error("watchdog_close: pthread_mutex_lock");
		return;
	}

	if (watchdog_table.sht_ht == NULL)
	{
		goto exit;
	}

	id = vtable_get(table, "id");
	if (id == NULL)
	{
		log_error("watchdog_close: vtable_get returned no id");
		goto exit;
	}

	sht_remove(&watchdog_table, id);

exit:
	if (pthread_mutex_unlock(&watchdog_mutex))
	{
		log_sys_error("watchdog_close: pthread_mutex_unlock");
	}

	return;
}

void
watchdog_clear(void)
{
	if (pthread_mutex_lock(&watchdog_mutex))
	{
		log_sys_error("watchdog_clear: pthread_mutex_lock");
		return;
	}

	sht_clear(&watchdog_table);

	if (pthread_mutex_unlock(&watchdog_mutex))
	{
		log_sys_error("watchdog_clear: pthread_mutex_unlock");
	}
}

#ifdef DEBUG

void
watchdog_test(int n)
{
	var_t *tbl, *tbl_close;
	char id[64];
	char addr[64];

	snprintf(id, sizeof id, "wd-test-%d", n);
	snprintf(addr, sizeof addr, "192.0.2.%d", (n % 250) + 1);

	tbl = vtable_create("wd", VF_KEEPNAME);
	TEST_ASSERT(tbl != NULL);
	TEST_ASSERT(vtable_set_new(tbl, VT_STRING, "id", id, VF_COPY) == 0);
	TEST_ASSERT(vtable_set_new(tbl, VT_STRING, "hostaddr_str", addr, VF_COPY) == 0);

	watchdog(tbl, "connect");
	watchdog(tbl, "helo");
	watchdog(tbl, "eom");

	// Destroy original table before watchdog_check to prove no UAF!
	var_delete(tbl);

	watchdog_check();

	// Close using a fresh table with only id
	tbl_close = vtable_create("wd", VF_KEEPNAME);
	TEST_ASSERT(tbl_close != NULL);
	TEST_ASSERT(vtable_set_new(tbl_close, VT_STRING, "id", id, VF_COPY) == 0);
	watchdog_close(tbl_close);
	var_delete(tbl_close);

	// NULL safety
	watchdog_close(NULL);
}

#endif

#ifdef DEBUG

#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <config.h>
#include <mopher.h>

#define BUFLEN 1024
#define TEST_THREADS 50

static pthread_mutex_t test_mutex = PTHREAD_MUTEX_INITIALIZER;
int test_tests;

static void
test_count(void)
{
	if (pthread_mutex_lock(&test_mutex))
	{
		log_die(EX_SOFTWARE, "test_count: pthread_mutex_lock");
	}

	++test_tests;

	pthread_mutex_unlock(&test_mutex);
}

void
test_assert(char *file, int line, int cond, char *str)
{
	test_count();

	if (cond)
	{
		return;
	}

	// Make sure multpile test threads don't obfuscate output
	if (pthread_mutex_lock(&test_mutex))
	{
		log_error("test_count: pthread_mutex_lock");
	}

	log_die(EX_SOFTWARE, "\n *** TEST FAILED ***\n\n %s line %d:\n\n %s\n", file,
		line, str);

	pthread_mutex_unlock(&test_mutex);

	return;
}

int
test_in_argv(test_handler_t *handler, int optind, int argc, char *argv[])
{
	int i;

	// No tests specified in argv. Run all tests
	if (argc <= optind)
	{
		return 1;
	}
	
	// Tests were specified.
	for (i = optind; i < argc; ++i)
	{
		if (strcmp(argv[i], handler->th_name) == 0)
		{
			return 1;
		}
	}

	return 0;
}

static void
test_thread(test_data_t *data)
{
	data->td_handler->th_test(data->td_number);
	return;
}

static void
test_thread_delete(test_data_t *data)
{
	util_thread_join(*data->td_thread);
	free(data->td_thread);
	free(data);	

	return;
}

void
test_threads(int threads, test_handler_t *handler)
{
	int i;
	int stat, tests_run, tests_per_thread;
	pthread_t *thread;
	ll_t thread_list;
	test_data_t *data;

	stat = test_tests;
	ll_init(&thread_list);

	// Start threads
	for (i = 0; i < threads; ++i)
	{
		thread = (pthread_t *) malloc(sizeof (pthread_t));
		if (thread == NULL)
		{
			log_sys_die(EX_OSERR, "test_threads: malloc");
		}
		memset(thread, 0, sizeof (pthread_t));

		data = (test_data_t *) malloc(sizeof (test_data_t));
		if (data == NULL)
		{
			log_sys_die(EX_OSERR, "test_threads: malloc");
		}

		data->td_number = i;
		data->td_thread = thread;
		data->td_handler = handler;

		util_thread_create(thread, test_thread, data);

		LL_INSERT(&thread_list, data);
	}

	// Join and free threads
	ll_clear(&thread_list, (void *) test_thread_delete);

	tests_run = test_tests - stat;
	tests_per_thread = tests_run / threads;

	log_error("%-8s: %5d OK (%d/thread)", handler->th_name, tests_run,
		tests_per_thread);
}

void
test_run(int optind, int argc, char **argv)
{
	int test_start, seconds, nthreads;
	const char *env_threads;
	test_handler_t *handler;

	test_handler_t multi_threaded_tests[] = {
		{"hash.c", NULL, hash_unit_test, NULL},
		{"ht.c", NULL, ht_test, NULL},
		{"ll.c", NULL, ll_test, NULL},
		{"sht.c", NULL, sht_test, NULL},
		{"var.c", NULL, var_test, NULL},
		{"util.c", NULL, util_test, NULL},
		{"vp.c", NULL, vp_test, NULL},
		{"msgmod.c", NULL, msgmod_test, NULL},
		{"msgbuf.c", NULL, msgbuf_test, NULL},
		{"smtp_proto.c", NULL, smtp_proto_test, NULL},
		{"tls.c", tls_test_init, tls_test, tls_test_clear},
		{"proxy.c", NULL, proxy_test, NULL},
		{"regdom.c", regdom_test_init, regdom_test, regdom_clear},
		{"exp.c", exp_test_init, exp_test, exp_clear},
		{"sql.c", NULL, sql_test, NULL},
		{"base64.c", NULL, base64_test, NULL},
		{"blob.c", NULL, blob_test, NULL},
		{"sock.c", NULL, sock_test, NULL},
		{"watchdog.c", NULL, watchdog_test, watchdog_clear},
		{"auth.c", regdom_test_init, auth_test, regdom_clear},

		// Database drivers are tested through dbt.c
                {"memdb.c", dbt_test_memdb_init, dbt_test_stage1, dbt_test_clear },
                {"bdb.c", dbt_test_bdb_init, dbt_test_stage1, dbt_test_clear },
                {"bdb.c", dbt_test_bdb_init, dbt_test_stage2, dbt_test_clear },
                {"sqlite3.c", dbt_test_sqlite3_init, dbt_test_stage1, dbt_test_clear },
                {"sqlite3.c", dbt_test_sqlite3_init, dbt_test_stage2, dbt_test_clear },
                {"pgsql.c", dbt_test_pgsql_init, dbt_test_stage1, dbt_test_clear },
                {"pgsql.c", dbt_test_pgsql_init, dbt_test_stage2, dbt_test_clear },
                {"mysql.c", dbt_test_mysql_init, dbt_test_stage1, dbt_test_clear },
                {"mysql.c", dbt_test_mysql_init, dbt_test_stage2, dbt_test_clear },
                {"mongodb.c", dbt_test_mongodb_init, dbt_test_stage1, dbt_test_clear },
                {"mongodb.c", dbt_test_mongodb_init, dbt_test_stage2, dbt_test_clear },
		{ NULL, NULL, NULL, NULL }
	};

	log_init("mopher test", LOG_ERR, 0, 1);
	util_signal(SIGPIPE, SIG_IGN);
	test_start = time(NULL);

	nthreads = TEST_THREADS;
	env_threads = getenv("MOPHER_TEST_THREADS");
	if (env_threads != NULL && *env_threads != '\0')
	{
		int v = atoi(env_threads);
		if (v >= 1 && v <= 200)
		{
			nthreads = v;
		}
	}

	// Multi-threaded tests
	for(handler = multi_threaded_tests; handler->th_name; ++handler)
	{
		if (!test_in_argv(handler, optind, argc, argv))
		{
			continue;
		}

		// Initialize test
		if (handler->th_init != NULL)
		{
			if(handler->th_init())
			{
				continue;
			}
		}

		// Start test
		test_threads(nthreads, handler);

		// Finalize test
		if (handler->th_clear != NULL)
		{
			handler->th_clear();
		}
	}

	seconds = time(NULL) - test_start;
	log_error("\n%d tests in %d seconds.", test_tests, seconds);

	return;
}

#endif

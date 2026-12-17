#include <config.h>

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/random.h>

#include <mopher.h>

static pthread_mutex_t random_mutex = PTHREAD_MUTEX_INITIALIZER;
static unsigned int random_seed;

static var_t *
random_number(int argc, void **argv)
{
	uint32_t val = 0;
	VAR_INT_T r;

	(void) argc;
	(void) argv;

	if (getrandom(&val, sizeof val, 0) == (ssize_t) sizeof val)
	{
		r = (VAR_INT_T) (val & 0x7fffffffU);
	}
	else
	{
		pthread_mutex_lock(&random_mutex);
		r = (VAR_INT_T) rand_r(&random_seed);
		pthread_mutex_unlock(&random_mutex);
	}

	return var_create(VT_INT, NULL, &r, VF_COPY | VF_EXP_FREE);
}

MOPHER_MODULE_EXPORT int
mopher_random_init(void)
{
	struct timespec now;

	if (util_now(&now))
	{
		log_die(EX_SOFTWARE, "random_init: util_now failed");
	}

	random_seed = (unsigned int) (now.tv_nsec ^ now.tv_sec);

	acl_function_register("random", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = random_number }, VT_NULL);

	return 0;
}

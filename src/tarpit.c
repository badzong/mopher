#include <stdlib.h>
#include <unistd.h>

#include <mopher.h>

#define TARPIT_SYMBOL "tarpit_delayed"

acl_action_type_t
tarpit(milter_stage_t stage, char *stagename, var_t *mailspec, void *data,
	int depth)
{
	exp_t *exp = data;
	VAR_INT_T delay;
	VAR_INT_T remaining;
	VAR_INT_T *stored_delay;
	var_t *v;

	SMFICTX *ctx;

	v = exp_eval(exp, mailspec);
	if (v == NULL)
	{
		log_error("tarpit: exp_eval failed");
		return ACL_ERROR;
	}

	if (v->v_type != VT_INT)
	{
		exp_free(v);
		log_error("tarpit: bad delay type. Need integer.");
		return ACL_ERROR;
	}

	if (v->v_data == NULL)
	{
		exp_free(v);
		return ACL_NONE;
	}

	remaining = delay = * ((VAR_INT_T *) v->v_data);

	exp_free(v);

	if (delay <= 0)
	{
		log_debug("tarpit: delay=%ld", delay);
		return ACL_NONE;
	}

	ctx = vtable_get(mailspec, "milter_ctx");
	if (ctx == NULL)
	{
		log_error("tarpit: milter_ctx not set");
		return ACL_ERROR;
	}

	log_message(LOG_ERR, mailspec, "tarpit: delay=%ld", delay);

	for (;;)
	{
		VAR_INT_T interval = cf_tarpit_progress_interval > 0 ?
		    cf_tarpit_progress_interval : remaining;
		VAR_INT_T step = UTIL_MIN(remaining, interval);
		unsigned int nap_sec = (step > 3600) ? 3600U : (unsigned int) step;

		remaining -= (VAR_INT_T) nap_sec;

		/*
		 * Make sure we sleep at least nap_sec seconds
		 */
		while ((nap_sec = sleep(nap_sec)) && milter_running);

		if (remaining <= 0)
		{
			break;
		}

		/*
		 * Milter was stopped during tarpit
		 */
		if (!milter_running)
		{
			log_error("tarpit: mopher is shutting down");
			return ACL_ERROR;
		}

		log_message(LOG_DEBUG, mailspec, "tarpit: remaining=%ld",
			remaining);

		/*
		 * Happens if connection is dropped
		 */
		if (smfi_progress(ctx) != MI_SUCCESS)
		{
			log_message(LOG_ERR, mailspec,
				"tarpit: connection aborted");

			/*
			 * Do not continue ACL evaluation
			 */
			return ACL_TEMPFAIL;
		}
	}

	stored_delay = vtable_get(mailspec, TARPIT_SYMBOL);
	if (stored_delay == NULL)
	{
		if (vtable_set_new(mailspec, VT_INT, TARPIT_SYMBOL, &delay,
		    VF_KEEPNAME | VF_COPYDATA))
		{
			log_error("tarpit: vtable_set_new failed");
			return ACL_ERROR;
		}
	}
	else
	{
		*stored_delay += delay;
	}

	return ACL_NONE;
}


static int
tarpit_delay(milter_stage_t stage, char *name, var_t *mailspec)
{
	VAR_INT_T zero = 0;

	/*
	 * This function is only called, when tarpit_delay is not set (tarpit
	 * was never called)
	 */

	if (vtable_set_new(mailspec, VT_INT, TARPIT_SYMBOL, &zero,
	    VF_KEEPNAME | VF_COPYDATA))
	{
		log_error("tarpit_delay: vtable_set_new failed");
		return -1;
	}

	return 0;
}

void
tarpit_init(void)
{
	/*
	 * tarpit delay is changed each time tarpit is called -> AS_CACHE.
	 */
	acl_symbol_register(TARPIT_SYMBOL, MS_ANY, tarpit_delay, AS_CACHE);

	return;
}

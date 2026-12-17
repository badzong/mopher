#include <pthread.h>
#include <stdio.h>
#include <string.h>

#include <mopher.h>

static pthread_mutex_t mopher_header_mutex = PTHREAD_MUTEX_INITIALIZER;
static var_t *mopher_header_config;
static ll_t *mopher_header_ll;

static char *cast_keys[] = { "INT", "FLOAT", "STRING", NULL };
static var_type_t cast_values[] = { VT_INT, VT_FLOAT, VT_STRING, VT_NULL };

static var_t *
type(int argc, ll_t *args)
{
	var_t *var;
	ll_entry_t *pos;
	char *ts;

	pos = LL_START(args);
	var = ll_next(args, &pos);

	if (argc != 1)
	{
		goto error;
	}

	if (var == NULL)
	{
		ts = "NULL";
	}
	else
	{
		ts = var_type_string(var);
	}

	return var_create(VT_STRING, NULL, ts, VF_COPY | VF_EXP_FREE);

error:
	log_error("type: bad arguments: usage type(expression)");
	return NULL;
}

static var_t *
size(int argc, ll_t *args)
{
	var_t *var;
	ll_entry_t *pos;
	VAR_INT_T len;

	pos = LL_START(args);
	var = ll_next(args, &pos);

	if (argc != 1)
	{
		goto error;
	}

	if (var == NULL)
	{
		len = 0;
	}
	else
	{
		len = var_data_size(var);
	}

	return var_create(VT_INT, NULL, &len, VF_COPY | VF_EXP_FREE);

error:
	log_error("len: bad arguments: usage len(expression)");
	return NULL;
}

static var_t *
cast(int argc, ll_t *args)
{
	var_t *type, *var, *copy;
	VAR_INT_T *vt;
	ll_entry_t *pos;

	pos = LL_START(args);

	type = ll_next(args, &pos);
	var = ll_next(args, &pos);

	if (argc != 2)
	{
		log_error("cast: bad argument count: usage cast(TYPE, expression)");
		return NULL;
	}

	if (type == NULL || var == NULL)
	{
		log_error("cast: argument is NULL: usage cast(TYPE, expression)");
		return NULL;
	}

	if (type->v_type != VT_INT || type->v_data == NULL)
	{
		log_error("cast: bad TYPE: usage cast(TYPE, expression)");
		return NULL;
	}

	vt = type->v_data;
	if (*vt <= VT_NULL || *vt > VT_MAX)
	{
		log_error("cast: invalid target type %ld", *vt);
		return NULL;
	}

	copy = var_cast_copy((var_type_t) *vt, var);

	if (copy)
	{
		copy->v_flags |= VF_EXP_FREE;
	}

	return copy;
}

static var_t *
nil(int argc, ll_t *args)
{
	return EXP_EMPTY;
}

static var_t *
fail(int argc, ll_t *args)
{
	return NULL;
}

static int
mopher_header(proxy_stage_t stage, acl_action_type_t at, var_t *mailspec)
{
	msgbuf_t *mb;
	VAR_INT_T *action;
	char buffer[8192];
	int n;
	int len = 0;

	ll_t *ll;
	ll_entry_t *pos;
	var_t *item;
	var_t *symbol;
	char *p;

	(void) at;

	// Get header symbols from config (thread-safe lazy init)
	pthread_mutex_lock(&mopher_header_mutex);
	if (mopher_header_config == NULL)
	{
		mopher_header_config = cf_get(VT_LIST, "mopher_header_symbols", NULL);
		if (mopher_header_config != NULL)
		{
			mopher_header_ll = mopher_header_config->v_data;
		}
	}
	ll = mopher_header_ll;
	pthread_mutex_unlock(&mopher_header_mutex);

	if (ll == NULL)
	{
		log_error("mopher_header: config list is empty");
		return -1;
	}

	if (stage != MS_EOM)
	{
		return 0;
	}

	mb = proxy_get_msgbuf(mailspec);
	action = vtable_get(mailspec, "action");
	if (mb == NULL || action == NULL)
	{
		log_error("mopher_header: msgbuf or action not set");
		return -1;
	}

	/*
	 * Action needs to be ACCEPT, CONTINUE or NONE
	 */
	switch (*action)
	{
	case ACL_ACCEPT:
	case ACL_CONTINUE:
	case ACL_NONE:
		break;

	default:
		return 0;
	}

	buffer[0] = 0;
	pos = LL_START(ll);
	while ((item = ll_next(ll, &pos)))
	{
		if (item->v_type != VT_STRING)
		{
			log_error("Bad key");
			continue;
		}

		// Should not be possible
		if (item->v_data == NULL)
		{
			continue;
		}

		symbol = vtable_lookup(mailspec, item->v_data);
		if (symbol == NULL)
		{
			continue;
		}

		if (symbol->v_data == NULL)
		{
			continue;
		}

		if (len && (size_t) len + 2 < sizeof buffer)
		{
			buffer[len] = ' ';
			++len;
			buffer[len] = 0;
		}

		n = var_dump(symbol, buffer + len, (int) sizeof buffer - len);
		if (n == -1)
		{
			log_error("mopher_header: var_dump failed");
			return -1;
		}

		len += n;
	}

	if (len)
	{
		/* Sanitize CR/LF to prevent SMTP header injection */
		for (p = buffer; *p; ++p)
		{
			if (*p == '\r' || *p == '\n')
			{
				*p = ' ';
			}
		}

		if (msgbuf_change_header(mb, cf_mopher_header_name, 1, buffer) != 0)
		{
			log_error("mopher_header: msgbuf_change_header failed");
			return -1;
		}
	}

	return 0;
}


MOPHER_MODULE_EXPORT int
mopher_base_init(void)
{
	char **k;
	var_type_t *v;
	VAR_INT_T i;

	/*
	 * Functions
	 */
	acl_function_register("type", AF_COMPLEX,
	    (acl_function_callback_t){ .fc_complex = type });
	acl_function_register("size", AF_COMPLEX,
	    (acl_function_callback_t){ .fc_complex = size });
	acl_function_register("cast", AF_COMPLEX,
	    (acl_function_callback_t){ .fc_complex = cast });
	acl_function_register("nil", AF_COMPLEX,
	    (acl_function_callback_t){ .fc_complex = nil });
	acl_function_register("fail", AF_COMPLEX,
	    (acl_function_callback_t){ .fc_complex = fail });

	/*
	 * Constants
	 */
	for (k = cast_keys, v = cast_values; *k && *v; ++k, ++v)
	{
		i = *v;
		acl_constant_register(VT_INT, *k, &i,
		    VF_KEEPNAME | VF_COPYDATA);
	}

	/*
	 * ACL update callback
	 */
	if (cf_mopher_header)
	{
		acl_update_callback(mopher_header);
	}

	return 0;
}

MOPHER_MODULE_EXPORT void
mopher_base_fini(void)
{
	pthread_mutex_lock(&mopher_header_mutex);
	mopher_header_config = NULL;
	mopher_header_ll = NULL;
	pthread_mutex_unlock(&mopher_header_mutex);
}

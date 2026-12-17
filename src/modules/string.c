#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mopher.h>

#define BUFLEN 1024


static var_t *
string_strlen(int argc, void **argv)
{
	VAR_INT_T len;

	if (argc < 1 || argv[0] == NULL)
	{
		return EXP_EMPTY;
	}

	len = strlen(argv[0]);

	return var_create(VT_INT, NULL, &len, VF_COPYDATA | VF_EXP_FREE);
}


static var_t *
string_strcmp(int argc, void **argv)
{
	VAR_INT_T cmp;

	if (argc < 2 || argv[0] == NULL || argv[1] == NULL)
	{
		return EXP_EMPTY;
	}

	cmp = strcmp(argv[0], argv[1]);

	return var_create(VT_INT, NULL, &cmp, VF_COPYDATA | VF_EXP_FREE);
}


static var_t *
string_tolower(int argc, void **argv)
{
	char *copy;
	var_t *v;

	if (argc < 1 || argv[0] == NULL)
	{
		return EXP_EMPTY;
	}

	copy = strdup((const char *) argv[0]);
	if (copy == NULL)
	{
		log_sys_error("string_tolower: strdup");
		return NULL;
	}

	util_tolower(copy);

	v = var_create(VT_STRING, NULL, copy, VF_EXP_FREE);
	if (v == NULL)
	{
		free(copy);
		return NULL;
	}

	return v;
}


static var_t *
string_mailaddr(int argc, void **argv)
{
	char buffer[BUFLEN];

	if (argc < 1 || argv[0] == NULL)
	{
		return EXP_EMPTY;
	}

	if (util_strmail(buffer, sizeof buffer, argv[0]) == -1)
	{
		log_error("string_mail: util_strmail failed");
		return NULL;
	}

	return var_create(VT_STRING, NULL, buffer, VF_COPYDATA | VF_EXP_FREE);
}


MOPHER_MODULE_EXPORT int
mopher_string_init(void)
{
	acl_function_register("strlen", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = string_strlen },
	    VT_STRING, VT_NULL);
	acl_function_register("lower", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = string_tolower },
	    VT_STRING, VT_NULL);
	acl_function_register("strcmp", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = string_strcmp },
	    VT_STRING, VT_STRING, VT_NULL);
	acl_function_register("mailaddr", AF_SIMPLE,
	    (acl_function_callback_t){ .fc_simple = string_mailaddr },
	    VT_STRING, VT_NULL);

	return 0;
}

#include <limits.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <regex.h>
#include <ctype.h>

#include <mopher.h>
#include "acl_yacc.h"

#define EXP_BUCKETS 128
#define EXP_STRLEN 1024

#define EXP_GARBAGE "GARBAGE"


static sht_t *exp_defs;
static ll_t *exp_garbage;
static pthread_mutex_t exp_garbage_mutex = PTHREAD_MUTEX_INITIALIZER;

static VAR_INT_T exp_true_int  = 1;
static VAR_INT_T exp_false_int = 0;

var_t exp_empty = { VT_INT, NULL, NULL, VF_KEEP };
var_t exp_true = { VT_INT, NULL, &exp_true_int, VF_KEEP };
var_t exp_false = { VT_INT, NULL, &exp_false_int, VF_KEEP };


static void
exp_function_delete(exp_t *exp)
{
	exp_function_t *ef = exp->ex_data;

	free(ef->ef_name);
	free(ef);

	return;
}


void
exp_delete(exp_t *exp)
{
	switch (exp->ex_type)
	{
	case EX_PARENTHESES:
		break;

	case EX_CONSTANT:
		var_delete(exp->ex_data);
		break;

	case EX_FUNCTION:
		exp_function_delete(exp);
		break;

	case EX_LIST:
		ll_delete(exp->ex_data, NULL);
		break;

	case EX_SYMBOL:
	case EX_VARIABLE:
	case EX_OPERATION:
	case EX_TERNARY_COND:
		free(exp->ex_data);
		break;

	default:
		log_die(EX_SOFTWARE, "exp_delete: bad type");
	}
		
	free(exp);

	return;
}


exp_t *
exp_create(exp_type_t type, void *data)
{
	exp_t *exp;

	exp = (exp_t *) malloc(sizeof (exp_t));
	if (exp == NULL)
	{
		log_sys_die(EX_OSERR, "exp_create: malloc");
	}

	exp->ex_type = type;
	exp->ex_data = data;

	pthread_mutex_lock(&exp_garbage_mutex);
	if (LL_INSERT(exp_garbage, exp) == -1)
	{
		pthread_mutex_unlock(&exp_garbage_mutex);
		log_die(EX_OSERR, "exp_create: LL_INSERT failed");
	}
	pthread_mutex_unlock(&exp_garbage_mutex);

	return exp;
}


void
exp_define(char *name, exp_t *exp)
{
	if (sht_insert(exp_defs, name, exp))
	{
		log_debug("exp_define: sht_insert failed");
		log_die(EX_SOFTWARE, "Multiple definition of %s", name);
	}

	free(name);

	return;
}


exp_t *
exp_parentheses(exp_t *exp)
{
	exp_t *p;

	p = exp_create(EX_PARENTHESES, exp);
	if (p == NULL)
	{
		log_die(EX_SOFTWARE, "exp_parentheses: exp_create failed");
	}

	return p;
}


exp_t *
exp_symbol(char *symbol)
{
	exp_t *exp;

	/*
	 * Check definitions
	 */
	exp = sht_lookup(exp_defs, symbol);
	if (exp)
	{
		free(symbol);

		return exp;
	}

	/*
	 * Check symbols
	 */
	if (acl_symbol_lookup(symbol) == NULL)
	{
		acl_parser_error("unknown symbol \"%s\"", symbol);
	}
		
	return exp_create(EX_SYMBOL, symbol);
}


exp_t *
exp_list(exp_t *list, exp_t *exp)
{
	ll_t *ll;

	if (list->ex_type != EX_LIST)
	{
		ll = ll_create();
		if (ll == NULL)
		{
			log_die(EX_SOFTWARE, "exp_list: ll_create failed");
		}

		if (LL_INSERT(ll, list) == -1)
		{
			log_die(EX_SOFTWARE, "exp_list: LL_INSERT failed");
		}

		list = exp_create(EX_LIST, ll);
	}
	else
	{
		ll = list->ex_data;
	}

	if (LL_INSERT(ll, exp) == -1)
	{
		log_die(EX_SOFTWARE, "exp_list: LL_INSERT failed");
	}

	return list;
}


exp_t *
exp_constant(var_type_t type, void *data, int flags)
{
	var_t *v = NULL;

	v = var_create(type, NULL, data, flags);
	if (v == NULL)
	{
		log_die(EX_SOFTWARE, "exp_constant: var_create failed");
	}

	return exp_create(EX_CONSTANT, v);
}


exp_t *
exp_operation(int operator, exp_t *op1, exp_t *op2)
{
	exp_operation_t *eo;

	eo = (exp_operation_t *) malloc(sizeof (exp_operation_t));
	if (eo == NULL)
	{
		log_sys_die(EX_OSERR, "exp_operation: malloc");
	}

	eo->eo_operator = operator;
	eo->eo_operand[0] = op1;
	eo->eo_operand[1] = op2;

	if (operator == '=' && op1->ex_type != EX_VARIABLE)
	{
		acl_parser_error("bad use of '=' operator");
	}

	return exp_create(EX_OPERATION, eo);
}


exp_t *
exp_ternary_cond(exp_t *condition, exp_t *cond_true, exp_t *cond_false)
{
	exp_ternary_condition_t *etc;

	etc = (exp_ternary_condition_t *)
	    malloc(sizeof (exp_ternary_condition_t));
	if (etc == NULL)
	{
		log_sys_die(EX_OSERR, "exp_ternary_cond: malloc");
	}

	etc->etc_condition = condition;
	etc->etc_true = cond_true;
	etc->etc_false = cond_false;

	return exp_create(EX_TERNARY_COND, etc);
}


exp_t *
exp_function(char *id, exp_t *args)
{
	exp_function_t *ef;

	if (acl_function_lookup(id) == NULL)
	{
		acl_parser_error("unknown function \"%s\"", id);
	}
		
	ef = (exp_function_t *) malloc(sizeof (exp_function_t));
	if (ef == NULL)
	{
		log_sys_die(EX_OSERR, "exp_function: malloc");
	}

	ef->ef_name = id;
	ef->ef_args = args;

	return exp_create(EX_FUNCTION, ef);
}

void
exp_free(var_t *v)
{
	if (v == NULL)
	{
		return;
	}

	if ((v->v_flags & VF_EXP_FREE) == 0)
	{
		return;
	}

	if (v->v_type == VT_LIST && v->v_data != NULL)
	{
		ll_delete(v->v_data, (void *) exp_free);
		v->v_data = NULL;
	}

	var_delete(v);

	return;
}


static var_t *
exp_eval_list(exp_t *exp, var_t *mailspec)
{
	ll_t *exp_list = exp->ex_data;
	ll_entry_t *pos;
	exp_t *exp_item;
	var_t *var_item, *var_list = NULL;

	var_list = vlist_create(NULL, VF_EXP_FREE);
	if (var_list == NULL)
	{
		log_sys_error("exp_eval_list: malloc");
		goto error;
	}

	pos = LL_START(exp_list);
	while ((exp_item = ll_next(exp_list, &pos)))
	{
		var_item = exp_eval(exp_item, mailspec);
		if (var_item == NULL)
		{
			log_error("exp_eval_list: exp_eval failed");
			goto error;
		}

		if (vlist_append(var_list, var_item))
		{
			exp_free(var_item);
			log_sys_error("exp_eval_list: malloc");
			goto error;
		}
	}

	return var_list;


error:

	if (var_list)
	{
		ll_t *ll = var_list->v_data;
		if (ll != NULL)
		{
			ll_clear(ll, (ll_delete_t) exp_free);
		}
		var_delete(var_list);
	}

	return NULL;
}


static var_t *
exp_eval_function_complex(char *name, acl_function_t *af, ll_t *args)
{
	var_t *v = NULL;

	v = af->af_callback.fc_complex(args->ll_size, args);

	return v;
}


static var_t *
exp_eval_function_simple(char *name, acl_function_t *af, ll_t *args)
{
	ll_t garbage;
	ll_entry_t *pos;
	void **argv = NULL;
	var_t *v = NULL;
	int argc;
	int size;
	int i;
	var_t *arg;

	/*
	 * Initialize garbage
	 */
	ll_init(&garbage);

	/*
	 * Check argc
	 */
	argc = args->ll_size;
	if (argc != af->af_argc)
	{
		log_error("exp_eval_function_simple: function \"%s\" requires "
		    "%d arguments", name, af->af_argc);
		return NULL;
	}

	size = (argc + 1) * sizeof (void *);

	argv = (void **) malloc(size);
	if (argv == NULL)
	{
		log_sys_error("exp_eval_function_simple: malloc");
		return NULL;
	}

	memset(argv, 0, size);

	/*
	 * Prepare argv
	 */
	pos = LL_START(args);
	for (i = 0; (arg = ll_next(args, &pos)); ++i)
	{
		if (af->af_types[i] == arg->v_type)
		{
			argv[i] = arg->v_data;
			continue;
		}

		/*
		 * Type casting required. Don't care about the remains of arg
		 * (freed with args!).
		 */
		arg = var_cast_copy(af->af_types[i], arg);
		if (arg == NULL)
		{
			log_error("exp_eval_function_simple: var_cast_copy "
			    "failed");

			goto error;
		}

		/*
		 * Need to free copy later
		 */
		if (LL_INSERT(&garbage, arg) == -1)
		{
			log_error("exp_eval_function_simlpe: LL_INSERT "
			    "failed");

			var_delete(arg);
			goto error;
		}

		argv[i] = arg->v_data;
	}

	v = af->af_callback.fc_simple(argc, argv);


error:
	ll_clear(&garbage, (ll_delete_t) var_delete);

	if (argv)
	{
		free(argv);
	}

	return v;
}


static var_t *
exp_eval_function(exp_t *exp, var_t *mailspec)
{
	exp_function_t *ef = exp->ex_data;
	acl_function_t *af;
	var_t *args = NULL;
	ll_t *single = NULL;
	var_t *v = NULL;

	af = acl_function_lookup(ef->ef_name);
	if (af == NULL)
	{
		log_error("exp_eval_function: unknown function \"%s\"",
		    ef->ef_name);
		goto error;
	}

	/*
	 * Function has arguments
	 */
	if (ef->ef_args)
	{
		args = exp_eval(ef->ef_args, mailspec);
		if (args == NULL)
		{
			log_error("exp_eval_function: exp_eval failed");
			goto error;
		}

		/*
		 * Convert single argument into list.
		 */
		if (args->v_type != VT_LIST)
		{
			single = ll_create();
			if (single == NULL)
			{
				log_error("exp_eval_function: ll_create failed");
				goto error;
			}

			if (LL_INSERT(single, args) == -1)
			{
				log_error("exp_eval_function: LL_INSERT failed");
				goto error;
			}
		}
	}
	else
	{
		/*
		 * Function has no arguments -> empty list
		 */
		single = ll_create();
		if (single == NULL)
		{
			log_error("exp_eval_function: ll_create failed");
			goto error;
		}
	}

	if (af->af_type == AF_SIMPLE)
	{
		v = exp_eval_function_simple(ef->ef_name, af,
		    single ? single : args->v_data);
	}
	else
	{
		v = exp_eval_function_complex(ef->ef_name, af,
		    single ? single : args->v_data);
	}

	if (v == NULL)
	{
		log_error("exp_eval_function: function \"%s\" failed",
		    ef->ef_name);
		goto error;
	}

error:
	if (single)
	{
		ll_delete(single, NULL);
	}

	if (args)
	{
		exp_free(args);
	}

	return v;
}


static var_t *
exp_eval_variable(exp_t *exp, var_t *mailspec)
{
	var_t *value;
	char *name;

	if (exp->ex_type != EX_VARIABLE)
	{
		log_debug("exp_eval_variable: bad type");
		return NULL;
	}

	name = exp->ex_data;

	value = acl_variable_get(mailspec, name);
	if (value == NULL)
	{
		log_debug("exp_eval_variable: %s not set", name);
		return EXP_EMPTY;
	}

	return value;
}

static var_t *
exp_assign(exp_t *left, exp_t *right, var_t *mailspec)
{
	var_t *value;
	char *name;

	if (left->ex_type != EX_VARIABLE)
	{
		log_error("exp_assign: left expression is faulty");
		return NULL;
	}

	name = left->ex_data;

	/*
	 * Evaluate expression
	 */
	value = exp_eval(right, mailspec);
	if (value == NULL)
	{
		log_error("exp_eval_variables: exp_eval failed");
		return NULL;
	}

	if (acl_variable_assign(mailspec, name, value))
	{
		exp_free(value);
		log_error("exp_eval_variable: acl_variable_assign failed");
		return NULL;
	}

	return value;
}

static var_t *
exp_compare(int op, var_t *left, var_t *right)
{
	void *l, *r;
	int cmp;

	l = left == NULL? NULL: left->v_data;
	r = right == NULL? NULL: right->v_data;

	// One side is unknown
	if (l == NULL || r == NULL)
	{
		return EXP_EMPTY;
	}

	if (var_compare(&cmp, left, right))
	{
		log_error("exp_compare: var_compare failed");
		return NULL;
	}

	switch(cmp)
	{
	case -1:
		switch(op)
		{
		case '<':
		case LE:
		case NE:
			return EXP_TRUE;

		case '>':
		case GE:
		case EQ:
			return EXP_FALSE;
		}
		break;
	case 0:
		switch(op)
		{
		case LE:
		case GE:
		case EQ:
			return EXP_TRUE;

		case '<':
		case '>':
		case NE:
			return EXP_FALSE;
		}
		break;
	case 1:
		switch(op)
		{
		case '>':
		case GE:
		case NE:
			return EXP_TRUE;

		case '<':
		case LE:
		case EQ:
			return EXP_FALSE;
		}
		break;
	}

	log_warning("exp_compare: var_compare returned unexpected value");
	return NULL;
}


static var_t *
exp_bool(var_t *mailspec, int op, exp_t *left_exp, exp_t *right_exp)
{
	int known_value, left_known, right_known, result;
	int left_true = 0;
	int right_true = 0;
	var_t *left = NULL;
	var_t *right = NULL;

	if (op != OR && op != AND)
	{
		log_error("exp_bool: bad operation");
		return NULL;
	}

	if (left_exp == NULL || right_exp == NULL)
	{
		log_error("exp_bool: operand is NULL");
		return NULL;
	}

	// Evaluate left operand
	left = exp_eval(left_exp, mailspec);
	if (left == NULL)
	{
		log_error("exp_bool: exp_eval for lefthand operator failed");
		return NULL;
	}

	left_known = left->v_data != NULL;
	if (left_known)
	{
		left_true = var_true(left);
	}
	
	// Short-Circuit Operator (like Perl)
	if (op == OR && left_known && left_true)
	{
		return left;
	}

	exp_free(left);

	// AND operation with left value known and false.
	if (op == AND && left_known && !left_true)
	{
		return &exp_false;
	}

	// Evaluate right operand
	right = exp_eval(right_exp, mailspec);
	if (right == NULL)
	{
		log_error("exp_bool: exp_eval for righthand operator failed");
		return NULL;
	}

	right_known = right->v_data != NULL;
	if (right_known)
	{
		right_true = var_true(right);
	}

	// Short-Circuit Operator (like Perl)
	if (op == OR && !left_true)
	{
		return right;
	}

	exp_free(right);

	// Both sides are unknown
	if (!left_known && !right_known)
	{
		return &exp_empty;
	}

	// One side is unknown
	if (!left_known || !right_known)
	{
		known_value = left_known ? left_true: right_true;

		if (op == AND && !known_value)
		{
			return &exp_false;
		}

		// This case should be handled by the shortcut logic above!
		if (op == OR && known_value)
		{
			log_error("exp_bool: logic error");
			return NULL;
		}

		return &exp_empty;
	}

	// Both sides are known
	if (op == AND)
	{
		result = left_true && right_true;
	}
	else
	{
		result = left_true || right_true;
	}

	if (result)
	{
		return  &exp_true;
	}

	return &exp_false;
}

var_t *
exp_math_int(int op, var_t *left, var_t *right)
{
	VAR_INT_T *l, *r, x;
	var_t *v;

	l = left->v_data;
	r = right->v_data;

	if (l == NULL || r == NULL)
	{
		log_debug("exp_math_int: empty value");
		return EXP_EMPTY;
	}

	switch (op)
	{
	case '+':
		if (__builtin_add_overflow(*l, *r, &x))
		{
			log_error("exp_math_int: integer overflow in addition");
			return NULL;
		}
		break;
	case '-':
		if (__builtin_sub_overflow(*l, *r, &x))
		{
			log_error("exp_math_int: integer overflow in subtraction");
			return NULL;
		}
		break;
	case '*':
		if (__builtin_mul_overflow(*l, *r, &x))
		{
			log_error("exp_math_int: integer overflow in multiplication");
			return NULL;
		}
		break;
	case '/':
		if (*r == 0)
		{
			log_error("exp_math_int: division by zero");
			return NULL;
		}
		if (*l == LONG_MIN && *r == -1)
		{
			log_error("exp_math_int: integer overflow in division");
			return NULL;
		}
		x = *l / *r;
		break;
	case '%':
		if (*r == 0)
		{
			log_error("exp_math_int: modulo by zero");
			return NULL;
		}
		if (*l == LONG_MIN && *r == -1)
		{
			x = 0;
		}
		else
		{
			x = *l % *r;
		}
		break;

	default:
		log_error("exp_math_int: bad operation");
		return NULL;
	}

	v = var_create(VT_INT, NULL, &x, VF_COPYDATA | VF_EXP_FREE);
	if (v == NULL)
	{
		log_error("exp_math_int: var_create failed");
	}

	return v;
}


var_t *
exp_math_float(int op, var_t *left, var_t *right)
{
	VAR_FLOAT_T *l, *r, x;
	var_t *v;

	l = left->v_data;
	r = right->v_data;

	if (l == NULL || r == NULL)
	{
		log_debug("exp_math_float: empty value");
		return EXP_EMPTY;
	}

	switch (op)
	{
	case '+':	x = *l + *r;	break;
	case '-':	x = *l - *r;	break;
	case '*':	x = *l * *r;	break;
	case '/':
		if (*r == 0.0)
		{
			log_error("exp_math_float: division by zero");
			return NULL;
		}
		x = *l / *r;
		break;

	default:
		log_error("exp_math_float: bad operation");
		return NULL;
	}

	v = var_create(VT_FLOAT, NULL, &x, VF_COPYDATA | VF_EXP_FREE);
	if (v == NULL)
	{
		log_error("exp_math_float: var_create failed");
	}

	return v;
}


var_t *
exp_math_string(int op, var_t *left, var_t *right)
{
	char *l, *r, x[EXP_STRLEN];
	var_t *v;

	l = left->v_data;
	r = right->v_data;

	if (l == NULL)
	{
		l = "(null)";
	}
	if (r == NULL)
	{
		r = "(null)";
	}

	switch (op)
	{
	case '+':					break;

	default:
		log_error("exp_math_string: bad operation");
		return NULL;
	}

	if (util_concat(x, sizeof x, l, r, NULL) == -1)
	{
		log_error("exp_math_string: util_concat: buffer exhausted");
		return NULL;
	}

	v = var_create(VT_STRING, NULL, x, VF_COPYDATA | VF_EXP_FREE);
	if (v == NULL)
	{
		log_error("exp_math_string: var_create failed");
	}

	return v;
}


var_t *
exp_is_null(var_t *v)
{
	var_t *result = &exp_false;

	if (v == NULL)
	{
		result = &exp_true;
	}
	else if (v->v_data == NULL)
	{
		result = &exp_true;
	}

	exp_free(v);

	return result;
}


static var_t *
exp_not(var_t *v)
{
	var_t *r;
	
	// NULL returns NULL
	if (v == NULL)
	{
		return EXP_EMPTY;
	}
	if (v->v_data == NULL)
	{
		exp_free(v);
		return EXP_EMPTY;
	}

	if (var_true(v))
	{
		r = EXP_FALSE;
	}
	else
	{
		r = EXP_TRUE;
	}

	exp_free(v);

	return r;
}


static var_t *
exp_isset(var_t *mailspec, exp_t *exp)
{
	if (exp->ex_type != EX_SYMBOL)
	{
		log_error("exp_isset: bad type");
		return NULL;
	}

	if (vtable_lookup(mailspec, exp->ex_data))
	{
		return EXP_TRUE;
	}

	return EXP_FALSE;
}

static var_t *
exp_eval_regex(int op, var_t *left, var_t *right)
{
	char *p;
	int e;
	char error[1024];
	int flags = REG_EXTENDED | REG_NOSUB;
	int match;
	regex_t r;

	var_t *pattern_copy = NULL;
	var_t *str_copy = NULL;

	char *pattern;
	char *str;

	if (left == NULL || right == NULL)
	{
		return EXP_EMPTY;
	}

	if (left->v_data == NULL || right->v_data == NULL)
	{
		log_debug("exp_eval_regex: empty value");
		return EXP_EMPTY;
	}

	// Make sure left is a string
	if (left->v_type != VT_STRING)
	{
		str_copy = var_cast_copy(VT_STRING, left);
		if (str_copy == NULL)
		{
			log_error("exp_eval_regex: var_cast_copy failed");
			goto error;
		}
		str = str_copy->v_data;
	}
	else
	{
		str = left->v_data;
	}

	// Make sure right is a string
	if (right->v_type != VT_STRING)
	{
		pattern_copy = var_cast_copy(VT_STRING, right);
		if (pattern_copy == NULL)
		{
			log_error("exp_eval_regex: var_cast_copy failed");
			goto error;
		}
		pattern = pattern_copy->v_data;
	}
	else
	{
		pattern = right->v_data;
	}

	// Test if pattern contains upper case chars
	flags = REG_EXTENDED | REG_NOSUB;
	for (p = pattern; *p; ++p)
	{
		if (isupper((unsigned char) *p))
		{
			break;
		}
	}
	// If pattern is all lower perform case insensitive matching
	if(*p == 0)
	{
		flags |= REG_ICASE;
	}

	e = regcomp(&r, pattern, flags);
	if (e)
	{
		regerror(e, &r, error, sizeof error);
		log_error("exp_eval_regex: regcomp: %s", error);
		goto error;
	}

	// Regexec returns 0 if pattern matched.
	match = regexec(&r, str, 0, NULL, 0);

	// free memory
	regfree(&r);
	if (str_copy)
	{
		var_delete(str_copy);
	}
	if (pattern_copy)
	{
		var_delete(pattern_copy);
	}

	if (match != 0 && match != REG_NOMATCH)
	{
		log_error("exp_eval_regex: regexec error %d", match);
		return NULL;
	}

	if (op == NR)
	{
		match = !match;
	}

	if (match)
	{
		return EXP_FALSE;
	}

	return EXP_TRUE;

error:
	if (str_copy)
	{
		var_delete(str_copy);
	}
	if (pattern_copy)
	{
		var_delete(pattern_copy);
	}

	return NULL;
}

var_t *
exp_eval_in(var_t *needle, var_t *haystack)
{
	var_t *v;
	ll_t *list;
	ll_entry_t *pos;
	int cmp;

	if (needle == NULL || haystack == NULL)
	{
		return EXP_EMPTY;
	}

	if (needle->v_data == NULL || haystack->v_data == NULL)
	{
		log_debug("exp_eval_in: empty value");
		return EXP_EMPTY;
	}

	if (haystack->v_type != VT_LIST)
	{
		log_error("exp_eval_in: in operator only works on lists");
		return NULL;
	}

	list = haystack->v_data;
	pos = LL_START(list);
	while ((v = ll_next(list, &pos)))
	{
		cmp = 1;
		if (var_compare(&cmp, needle, v))
		{
			log_error("exp_eval_in: var_compare failed");
			continue;
		}

		if (cmp == 0)
		{
			return EXP_TRUE;
		}
	}

	return EXP_FALSE;
}

var_t *
exp_addr_prefix(var_t *addr, var_t *prefix)
{
	var_t *copy;

	if (addr == NULL || prefix == NULL)
	{
		log_error("exp_addr_prefix: operator is null");
		return NULL;
	}

	if (addr->v_type != VT_ADDR)
	{
		log_error("exp_addr_prefix: left operator must be address");
		return NULL;
	}

	if (prefix->v_type != VT_INT)
	{
		log_error("exp_addr_prefix: prefix length must be int");
		return NULL;
	}

	if (addr->v_data == NULL || prefix->v_data == NULL)
	{
		return EXP_EMPTY;
	}

	copy = var_create(VT_ADDR, NULL, addr->v_data, VF_COPYDATA | VF_EXP_FREE);
	if (copy == NULL)
	{
		log_error("exp_addr_prefix: var_create failed");
		return NULL;
	}

	util_addr_prefix(copy->v_data, (int) *(VAR_INT_T *) prefix->v_data);

	return copy;
}

var_t *
exp_eval_operation(exp_t *exp, var_t *mailspec)
{
	var_t *left = NULL, *right = NULL, *copy;
	exp_operation_t *eo = exp->ex_data;
	var_t *result = NULL;
	var_type_t type;

	/*
	 * Variable assigment
	 */
	if (eo->eo_operator == '=')
	{
		return exp_assign(eo->eo_operand[0], eo->eo_operand[1],
		    mailspec);
	}

	/*
	 * isset operator
	 */
	if (eo->eo_operator == IS_SET)
	{
		return exp_isset(mailspec, eo->eo_operand[0]);
	}

	/*
	 * Do not load unneccessary symbols in boolean operations
	 */
	if (eo->eo_operator == AND || eo->eo_operator == OR)
	{
		result = exp_bool(mailspec, eo->eo_operator, eo->eo_operand[0],
			eo->eo_operand[1]);
		goto exit;
	}

	/*
 	 * Load left operand
 	 */
	left = exp_eval(eo->eo_operand[0], mailspec);

	/*
	 * ! operator
	 */
	if (eo->eo_operator == '!')
	{
		return exp_not(left);
	}

	/*
	 * IS_NULL operator (exp_is_null frees left)
	 */
	if (eo->eo_operator == IS_NULL)
	{
		return exp_is_null(left);
	}

	/*
 	 * Evaluate right operand
 	 */
	if (eo->eo_operand[1])
	{
		right = exp_eval(eo->eo_operand[1], mailspec);
	}

	switch(eo->eo_operator)
	{
	// Comparator
	case '<':
	case '>':
	case LE:
	case GE:
	case EQ:
	case NE:
		result = exp_compare(eo->eo_operator, left, right);
		goto exit;

	// Regex
	case '~':
	case NR:
		result = exp_eval_regex(eo->eo_operator, left, right);
		goto exit;

	// In
	case IN:
		result = exp_eval_in(left, right);
		goto exit;



	// Address prefix operator
	case '/':
		if (left == NULL || right == NULL)
		{
			break;
		}
		if (!(left->v_type == VT_ADDR && right->v_type == VT_INT))
		{
			break;
		}

		result = exp_addr_prefix(left, right);
		goto exit;

	default:
		break;
	}

	// Math operators need left and right to be set
	if (left == NULL || right ==  NULL)
	{
		result = EXP_EMPTY;
		goto exit;
	}

	// Make sure we work with the same types
	if (left->v_type != right->v_type)
	{
		/*
		 * The biggest type has precedence (see exp.h)
		 * STRING > FLOAT > INT
		 */
		type = VAR_MAX_TYPE(left, right);

		if (type == left->v_type)
		{
			copy = var_cast_copy(type, right);
		}
		else
		{
			copy = var_cast_copy(type, left);
		}

		if (copy == NULL)
		{
			log_error("exp_eval_operation: var_cast_copy "
			    "failed");
			goto exit;
		}

		if (type == left->v_type)
		{
			exp_free(right);
			right = copy;
			right->v_flags |= VF_EXP_FREE;
		}
		else
		{
			exp_free(left);
			left = copy;
			left->v_flags |= VF_EXP_FREE;
		}
	}

	switch (left->v_type)
	{
	case VT_INT:
		result = exp_math_int(eo->eo_operator, left, right);
		break;

	case VT_FLOAT:
		result = exp_math_float(eo->eo_operator, left, right);
		break;

	case VT_STRING:
		result = exp_math_string(eo->eo_operator, left, right);
		break;

	default:
		log_error("exp_eval_operation: bad type");
		goto exit;
	}

exit:
	if (left)
	{
		exp_free(left);
	}

	if (right)
	{
		exp_free(right);
	}

	return result;
}

static var_t *
exp_eval_ternary_condition(exp_t *exp, var_t *mailspec)
{
	exp_ternary_condition_t *etc = exp->ex_data;
	var_t *v = NULL;
	int result;

	v = exp_eval(etc->etc_condition, mailspec);
	if (v == NULL)
	{
		log_error("exp_eval_ternary_condition: evaluation failed");
		return NULL;
	}

	result = var_true(v);
	exp_free(v);

	if (result)
	{
		return exp_eval(etc->etc_true, mailspec);
	}

	return exp_eval(etc->etc_false, mailspec);
}

var_t *
exp_eval(exp_t *exp, var_t *mailspec)
{
	if (exp == NULL)
	{
		log_debug("exp_eval: expression is null");
		return NULL;
	}

	switch (exp->ex_type)
	{
	case EX_PARENTHESES:	return exp_eval(exp->ex_data, mailspec);
	case EX_CONSTANT:	return exp->ex_data;
	case EX_LIST:		return exp_eval_list(exp, mailspec);
	case EX_SYMBOL:		return acl_symbol_get(mailspec, exp->ex_data);
	case EX_FUNCTION:	return exp_eval_function(exp, mailspec);
	case EX_OPERATION:	return exp_eval_operation(exp, mailspec);
	case EX_VARIABLE:	return exp_eval_variable(exp, mailspec);
	case EX_TERNARY_COND:	return exp_eval_ternary_condition(exp, mailspec);

	default:
		log_error("exp_eval: bad type");
	}

	return NULL;
}


int
exp_is_true(exp_t *exp, var_t *mailspec)
{
	var_t *v;
	int r;

	if (exp == NULL)
	{
		return 1;
	}

	v = exp_eval(exp, mailspec);
	if (v == NULL)
	{
		log_notice("exp_is_true: evaluation failed");
		return -1;
	}

	r = var_true(v);

	exp_free(v);

	return r;
}


void
exp_init(void)
{
	exp_defs = sht_create(EXP_BUCKETS, NULL);
	if (exp_defs == NULL)
	{
		log_die(EX_SOFTWARE, "exp_init: sht_create failed");
	}

	exp_garbage = ll_create();
	if (exp_garbage == NULL)
	{
		log_die(EX_SOFTWARE, "exp_init: ll_create failed");
	}

	return;
}


void
exp_clear(void)
{
	if (exp_defs)
	{
		sht_delete(exp_defs);
		exp_defs = NULL;
	}

	if (exp_garbage)
	{
		ll_delete(exp_garbage, (ll_delete_t) exp_delete);
		exp_garbage = NULL;
	}

	return;
}

#ifdef DEBUG

static VAR_INT_T exp_test_const_int_0 = 0;
static VAR_INT_T exp_test_const_int_1 = 1;
static VAR_INT_T exp_test_const_int_2 = 2;
static VAR_INT_T exp_test_const_int_3 = 3;
static exp_t *exp_test_int_0;
static exp_t *exp_test_int_1;
static exp_t *exp_test_int_2;
static exp_t *exp_test_int_3;

static VAR_FLOAT_T exp_test_const_float_0 = 0.0;
static VAR_FLOAT_T exp_test_const_float_1 = 0.5;
static VAR_FLOAT_T exp_test_const_float_2 = 1.0;
static VAR_FLOAT_T exp_test_const_float_3 = 1.5;
static exp_t *exp_test_float_0;
static exp_t *exp_test_float_1;
static exp_t *exp_test_float_2;
static exp_t *exp_test_float_3;

static char *exp_test_const_str_0 = "";
static char *exp_test_const_str_1 = "1";
static char *exp_test_const_str_2 = "1.50";
static char *exp_test_const_str_3 = "11.50";
static exp_t *exp_test_str_0;
static exp_t *exp_test_str_1;
static exp_t *exp_test_str_2;
static exp_t *exp_test_str_3;

static char *exp_test_const_addr_0 = "0.0.0.0";
static char *exp_test_const_addr_1 = "::";
static char *exp_test_const_addr_2 = "127.0.0.1";
static char *exp_test_const_addr_3 = "127.0.0.2";
static char *exp_test_const_addr_4 = "::1";
static exp_t *exp_test_addr_0;
static exp_t *exp_test_addr_1;
static exp_t *exp_test_addr_2;
static exp_t *exp_test_addr_3;
static exp_t *exp_test_addr_4;

static exp_t *exp_test_null;

static void
exp_test_const_init(void)
{
	exp_test_int_0 = exp_constant(VT_INT, &exp_test_const_int_0, VF_KEEP);
	exp_test_int_1 = exp_constant(VT_INT, &exp_test_const_int_1, VF_KEEP);
	exp_test_int_2 = exp_constant(VT_INT, &exp_test_const_int_2, VF_KEEP);
	exp_test_int_3 = exp_constant(VT_INT, &exp_test_const_int_3, VF_KEEP);

	exp_test_float_0 = exp_constant(VT_FLOAT, &exp_test_const_float_0, VF_KEEP);
	exp_test_float_1 = exp_constant(VT_FLOAT, &exp_test_const_float_1, VF_KEEP);
	exp_test_float_2 = exp_constant(VT_FLOAT, &exp_test_const_float_2, VF_KEEP);
	exp_test_float_3 = exp_constant(VT_FLOAT, &exp_test_const_float_3, VF_KEEP);

	exp_test_str_0 = exp_constant(VT_STRING, exp_test_const_str_0, VF_KEEP);
	exp_test_str_1 = exp_constant(VT_STRING, exp_test_const_str_1, VF_KEEP);
	exp_test_str_2 = exp_constant(VT_STRING, exp_test_const_str_2, VF_KEEP);
	exp_test_str_3 = exp_constant(VT_STRING, exp_test_const_str_3, VF_KEEP);

	exp_test_addr_0 = exp_constant(VT_ADDR, util_strtoaddr(exp_test_const_addr_0), VF_REF);
	exp_test_addr_1 = exp_constant(VT_ADDR, util_strtoaddr(exp_test_const_addr_1), VF_REF);
	exp_test_addr_2 = exp_constant(VT_ADDR, util_strtoaddr(exp_test_const_addr_2), VF_REF);
	exp_test_addr_3 = exp_constant(VT_ADDR, util_strtoaddr(exp_test_const_addr_3), VF_REF);
	exp_test_addr_4 = exp_constant(VT_ADDR, util_strtoaddr(exp_test_const_addr_4), VF_REF);

	exp_test_null = exp_constant(VT_INT, NULL, VF_REF);

	return;
}

int
exp_test_init(void)
{
	exp_init();
	exp_test_const_init();
	return 0;
}

void
exp_test(int n)
{
	// exp_is_true
	TEST_ASSERT(!exp_is_true(exp_test_int_0, NULL));
	TEST_ASSERT(exp_is_true(exp_test_int_1, NULL));
	TEST_ASSERT(exp_is_true(exp_test_int_2, NULL));
	TEST_ASSERT(exp_is_true(exp_test_int_3, NULL));
	TEST_ASSERT(!exp_is_true(exp_test_float_0, NULL));
	TEST_ASSERT(exp_is_true(exp_test_float_1, NULL));
	TEST_ASSERT(exp_is_true(exp_test_float_2, NULL));
	TEST_ASSERT(exp_is_true(exp_test_float_3, NULL));
	TEST_ASSERT(!exp_is_true(exp_test_str_0, NULL));
	TEST_ASSERT(exp_is_true(exp_test_str_1, NULL));
	TEST_ASSERT(exp_is_true(exp_test_str_2, NULL));
	TEST_ASSERT(exp_is_true(exp_test_str_3, NULL));
	TEST_ASSERT(!exp_is_true(exp_test_null, NULL));

	TEST_ASSERT(!exp_is_true(exp_test_addr_0, NULL));
	TEST_ASSERT(!exp_is_true(exp_test_addr_1, NULL));
	TEST_ASSERT(exp_is_true(exp_test_addr_2, NULL));
	TEST_ASSERT(exp_is_true(exp_test_addr_3, NULL));
	TEST_ASSERT(exp_is_true(exp_test_addr_4, NULL));

	// Not
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_int_0, NULL), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_int_1, NULL), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_float_0, NULL), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_float_1, NULL), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_str_0, NULL), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_str_1, NULL), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_addr_2, NULL), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_addr_3, NULL), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_addr_0, NULL), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_addr_1, NULL), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('!', exp_test_null, NULL), NULL) == EXP_EMPTY);

	// AND
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_int_0, exp_test_float_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_str_1, exp_test_float_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_str_0, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_int_1, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_null, exp_test_str_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_int_1, exp_test_null), NULL) == EXP_EMPTY);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_int_1, exp_test_addr_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_addr_0, exp_test_addr_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_addr_2, exp_test_addr_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_addr_3, exp_test_addr_4), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(AND, exp_test_null, exp_test_null), NULL) == EXP_EMPTY);

	// OR (Perl-style short-circuit returns first truthy operand, else right)
	TEST_ASSERT(!exp_is_true(exp_operation(OR, exp_test_int_0, exp_test_float_0), NULL));
	TEST_ASSERT(exp_is_true(exp_operation(OR, exp_test_str_1, exp_test_float_0), NULL));
	TEST_ASSERT(exp_is_true(exp_operation(OR, exp_test_str_0, exp_test_int_1), NULL));
	TEST_ASSERT(exp_is_true(exp_operation(OR, exp_test_int_1, exp_test_float_1), NULL));
	TEST_ASSERT(!exp_is_true(exp_operation(OR, exp_test_null, exp_test_str_0), NULL));
	TEST_ASSERT(exp_is_true(exp_operation(OR, exp_test_int_1, exp_test_null), NULL));
	TEST_ASSERT(!exp_is_true(exp_operation(OR, exp_test_addr_0, exp_test_addr_1), NULL));
	TEST_ASSERT(!exp_is_true(exp_operation(OR, exp_test_addr_1, exp_test_str_0), NULL));
	TEST_ASSERT(exp_is_true(exp_operation(OR, exp_test_addr_0, exp_test_addr_4), NULL));
	TEST_ASSERT(!exp_is_true(exp_operation(OR, exp_test_null, exp_test_null), NULL));

	// < 
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_int_0, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_int_1, exp_test_int_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_float_0, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_float_1, exp_test_float_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_int_1, exp_test_float_3), NULL) == EXP_TRUE);

	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_int_1, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_int_2, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_float_1, exp_test_float_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_float_2, exp_test_float_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_float_3, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_int_1, exp_test_float_2), NULL) == EXP_FALSE);

	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_addr_0, exp_test_addr_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_addr_1, exp_test_addr_4), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_addr_2, exp_test_addr_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_addr_0, exp_test_addr_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('<', exp_test_addr_1, exp_test_addr_1), NULL) == EXP_FALSE);

	// > 
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_int_1, exp_test_int_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_int_2, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_float_1, exp_test_float_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_float_2, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_float_3, exp_test_int_1), NULL) == EXP_TRUE);

	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_int_1, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_int_1, exp_test_int_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_float_1, exp_test_float_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_float_1, exp_test_float_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_int_1, exp_test_float_3), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_int_1, exp_test_float_2), NULL) == EXP_FALSE);

	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_addr_2, exp_test_addr_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_addr_4, exp_test_addr_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_addr_3, exp_test_addr_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_addr_0, exp_test_addr_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation('>', exp_test_addr_1, exp_test_addr_1), NULL) == EXP_FALSE);

	// LE
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_int_0, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_int_1, exp_test_int_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_float_0, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_float_1, exp_test_float_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_int_1, exp_test_float_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_int_1, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_float_1, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_int_1, exp_test_float_2), NULL) == EXP_TRUE);

	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_int_2, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_float_2, exp_test_float_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_float_3, exp_test_int_1), NULL) == EXP_FALSE);

	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_addr_0, exp_test_addr_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_addr_1, exp_test_addr_4), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_addr_2, exp_test_addr_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_addr_0, exp_test_addr_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(LE, exp_test_addr_1, exp_test_addr_1), NULL) == EXP_TRUE);

	// GE
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_int_1, exp_test_int_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_int_2, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_float_1, exp_test_float_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_float_2, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_float_3, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_int_1, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_float_1, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_float_2, exp_test_int_1), NULL) == EXP_TRUE);

	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_int_1, exp_test_int_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_float_1, exp_test_float_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_int_1, exp_test_float_3), NULL) == EXP_FALSE);

	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_addr_2, exp_test_addr_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_addr_4, exp_test_addr_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_addr_3, exp_test_addr_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_addr_0, exp_test_addr_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(GE, exp_test_addr_1, exp_test_addr_1), NULL) == EXP_TRUE);

	// EQ
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_int_0, exp_test_int_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_int_1, exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_float_0, exp_test_float_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_float_1, exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_str_0, exp_test_str_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_str_3, exp_test_str_3), NULL) == EXP_TRUE);
	
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_int_1, exp_test_str_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_float_3, exp_test_str_2), NULL) == EXP_TRUE);

	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_int_1, exp_test_int_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_float_1, exp_test_float_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_str_1, exp_test_str_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_int_1, exp_test_float_3), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_float_1, exp_test_str_3), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_int_3, exp_test_str_0), NULL) == EXP_FALSE);

	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_addr_2, exp_test_addr_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_addr_4, exp_test_addr_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_addr_3, exp_test_addr_2), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_addr_0, exp_test_addr_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_test_addr_1, exp_test_addr_1), NULL) == EXP_TRUE);

	// NE
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_int_0, exp_test_int_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_int_1, exp_test_int_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_float_0, exp_test_float_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_float_1, exp_test_float_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_str_0, exp_test_str_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_str_3, exp_test_str_3), NULL) == EXP_FALSE);
	
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_int_1, exp_test_str_1), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_float_3, exp_test_str_2), NULL) == EXP_FALSE);

	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_int_1, exp_test_int_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_float_1, exp_test_float_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_str_1, exp_test_str_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_int_1, exp_test_float_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_float_1, exp_test_str_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_int_3, exp_test_str_0), NULL) == EXP_TRUE);

	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_addr_2, exp_test_addr_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_addr_4, exp_test_addr_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_addr_3, exp_test_addr_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_addr_0, exp_test_addr_0), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(NE, exp_test_addr_1, exp_test_addr_1), NULL) == EXP_FALSE);

	// +
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_int_0, exp_test_int_1), exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_int_1, exp_test_int_2), exp_test_int_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_float_0, exp_test_float_1), exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_float_1, exp_test_float_2), exp_test_float_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_str_0, exp_test_str_1), exp_test_str_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_str_1, exp_test_str_2), exp_test_str_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_int_1, exp_test_float_1), exp_test_float_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_int_1, exp_test_str_2), exp_test_str_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_int_1, exp_test_str_0), exp_test_str_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('+', exp_test_float_3, exp_test_str_0), exp_test_str_2), NULL) == EXP_TRUE);

	// -
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('-', exp_test_int_1, exp_test_int_0), exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('-', exp_test_int_3, exp_test_int_1), exp_test_int_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('-', exp_test_float_1, exp_test_float_0), exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('-', exp_test_float_3, exp_test_float_1), exp_test_float_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('-', exp_test_float_3, exp_test_int_1), exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('-', exp_test_int_1, exp_test_float_1), exp_test_float_1), NULL) == EXP_TRUE);

	// *
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('*', exp_test_int_1, exp_test_int_0), exp_test_int_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('*', exp_test_int_2, exp_test_int_1), exp_test_int_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('*', exp_test_float_1, exp_test_float_0), exp_test_float_0), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('*', exp_test_float_2, exp_test_float_3), exp_test_float_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('*', exp_test_float_1, exp_test_int_2), exp_test_float_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('*', exp_test_int_1, exp_test_float_3), exp_test_float_3), NULL) == EXP_TRUE);

	// /
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('/', exp_test_int_2, exp_test_int_1), exp_test_int_2), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('/', exp_test_int_3, exp_test_int_2), exp_test_int_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('/', exp_test_float_3, exp_test_float_2), exp_test_float_3), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('/', exp_test_float_2, exp_test_int_2), exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('/', exp_test_float_3, exp_test_int_3), exp_test_float_1), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('/', exp_test_int_3, exp_test_float_3), exp_test_int_2), NULL) == EXP_TRUE);

	// % modulo, div/mod by zero, and signed integer overflow safety (no SIGFPE/UB)
	{
		VAR_INT_T lmin = LONG_MIN;
		VAR_INT_T lmax = LONG_MAX;
		VAR_INT_T neg1 = -1;
		exp_t *e_lmin = exp_constant(VT_INT, &lmin, VF_COPYDATA);
		exp_t *e_lmax = exp_constant(VT_INT, &lmax, VF_COPYDATA);
		exp_t *e_neg1 = exp_constant(VT_INT, &neg1, VF_COPYDATA);

		TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('%', exp_test_int_3, exp_test_int_2), exp_test_int_1), NULL) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation('/', exp_test_int_1, exp_test_int_0), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation('%', exp_test_int_1, exp_test_int_0), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation('/', exp_test_float_1, exp_test_float_0), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation('/', e_lmin, e_neg1), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation(EQ, exp_operation('%', e_lmin, e_neg1), exp_test_int_0), NULL) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation('+', e_lmax, exp_test_int_1), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation('-', e_lmin, exp_test_int_1), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation('*', e_lmax, exp_test_int_2), NULL) == NULL);
		TEST_ASSERT(exp_eval(exp_operation('*', e_lmin, e_neg1), NULL) == NULL);
	}

	// IS_NULL (including VF_EXP_FREE computed expression: regression test for double-free!)
	TEST_ASSERT(exp_eval(exp_operation(IS_NULL, exp_test_null, NULL), NULL) == EXP_TRUE);
	TEST_ASSERT(exp_eval(exp_operation(IS_NULL, exp_test_int_1, NULL), NULL) == EXP_FALSE);
	TEST_ASSERT(exp_eval(exp_operation(IS_NULL, exp_operation('+', exp_test_int_1, exp_test_int_2), NULL), NULL) == EXP_FALSE);

	// Regex ~ and NR (case-insensitive for lowercase, case-sensitive when uppercase)
	{
		exp_t *hay = exp_constant(VT_STRING, "HelloWorld123", VF_COPYDATA);
		exp_t *pat_ci = exp_constant(VT_STRING, "^hello.*123$", VF_COPYDATA);
		exp_t *pat_cs_ok = exp_constant(VT_STRING, "HelloWorld", VF_COPYDATA);
		exp_t *pat_cs_no = exp_constant(VT_STRING, "HELLOWORLD", VF_COPYDATA);
		exp_t *pat_bad = exp_constant(VT_STRING, "[unterminated", VF_COPYDATA);

		TEST_ASSERT(exp_eval(exp_operation('~', hay, pat_ci), NULL) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation(NR, hay, pat_ci), NULL) == EXP_FALSE);
		TEST_ASSERT(exp_eval(exp_operation('~', hay, pat_cs_ok), NULL) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation('~', hay, pat_cs_no), NULL) == EXP_FALSE);
		TEST_ASSERT(exp_eval(exp_operation(NR, hay, pat_cs_no), NULL) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation('~', hay, pat_bad), NULL) == NULL);
	}

	// Address prefix operator / (must NOT mutate original constant!)
	{
		VAR_INT_T p24 = 24;
		exp_t *e_p24 = exp_constant(VT_INT, &p24, VF_COPYDATA);
		exp_t *e_net = exp_constant(VT_ADDR, util_strtoaddr("127.0.0.0"), VF_REF);
		var_t *prefixed = exp_eval(exp_operation('/', exp_test_addr_2, e_p24), NULL);
		var_t *orig_cmp;

		TEST_ASSERT(prefixed != NULL);
		TEST_ASSERT(prefixed->v_type == VT_ADDR);
		TEST_ASSERT(util_addrcmp(prefixed->v_data, ((var_t *) e_net->ex_data)->v_data) == 0);
		exp_free(prefixed);

		// Verify exp_test_addr_2 is still 127.0.0.1 (not mutated to 127.0.0.0!)
		orig_cmp = exp_eval(exp_operation(EQ, exp_test_addr_2, e_net), NULL);
		TEST_ASSERT(orig_cmp == EXP_FALSE);
	}

	// IN operator on list
	{
		ll_t *lst = ll_create();
		exp_t *elist;
		TEST_ASSERT(lst != NULL);
		LL_INSERT(lst, exp_test_int_1);
		LL_INSERT(lst, exp_test_int_3);
		elist = exp_create(EX_LIST, lst);
		TEST_ASSERT(exp_eval(exp_operation(IN, exp_test_int_1, elist), NULL) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation(IN, exp_test_int_2, elist), NULL) == EXP_FALSE);
		TEST_ASSERT(exp_eval(exp_operation(IN, exp_test_int_3, elist), NULL) == EXP_TRUE);
	}

	// Ternary conditional, IS_SET, and variable assignment in per-thread mailspec
	{
		var_t *ms = vtable_create("mailspec", VF_KEEPNAME);
		VAR_INT_T sym_val = 42;
		exp_t *e_sym_ok = exp_create(EX_SYMBOL, strdup("my_sym"));
		exp_t *e_sym_no = exp_create(EX_SYMBOL, strdup("no_sym"));
		exp_t *e_var = exp_create(EX_VARIABLE, strdup("$x"));
		var_t *res;

		TEST_ASSERT(ms != NULL);
		TEST_ASSERT(vtable_set_new(ms, VT_INT, "my_sym", &sym_val, VF_COPY) == 0);
		TEST_ASSERT(exp_eval(exp_operation(IS_SET, e_sym_ok, NULL), ms) == EXP_TRUE);
		TEST_ASSERT(exp_eval(exp_operation(IS_SET, e_sym_no, NULL), ms) == EXP_FALSE);

		// Ternary
		TEST_ASSERT(exp_eval(exp_ternary_cond(exp_test_int_1, exp_test_int_2, exp_test_int_3), ms) == exp_test_int_2->ex_data);
		TEST_ASSERT(exp_eval(exp_ternary_cond(exp_test_int_0, exp_test_int_2, exp_test_int_3), ms) == exp_test_int_3->ex_data);

		// Variable assignment & read back
		res = exp_eval(exp_operation('=', e_var, exp_operation('+', exp_test_int_1, exp_test_int_2)), ms);
		TEST_ASSERT(res != NULL);
		exp_free(res);
		TEST_ASSERT(exp_eval(exp_operation(EQ, e_var, exp_test_int_3), ms) == EXP_TRUE);

		var_delete(ms);
	}

	// Integer suffix parsing (s, m, h, d, B, K, M, G) & overflow rejection
	{
		long v = 0;
		TEST_ASSERT(parser_parse_int("0", &v) == 0 && v == 0);
		TEST_ASSERT(parser_parse_int("42", &v) == 0 && v == 42);
		TEST_ASSERT(parser_parse_int("-10", &v) == 0 && v == -10);
		TEST_ASSERT(parser_parse_int("10s", &v) == 0 && v == 10L);
		TEST_ASSERT(parser_parse_int("5m", &v) == 0 && v == 300L);
		TEST_ASSERT(parser_parse_int("12h", &v) == 0 && v == 43200L);
		TEST_ASSERT(parser_parse_int("30d", &v) == 0 && v == 2592000L);
		TEST_ASSERT(parser_parse_int("512B", &v) == 0 && v == 512L);
		TEST_ASSERT(parser_parse_int("200K", &v) == 0 && v == 204800L);
		TEST_ASSERT(parser_parse_int("50M", &v) == 0 && v == 52428800L);
		TEST_ASSERT(parser_parse_int("2G", &v) == 0 && v == 2147483648L);
		TEST_ASSERT(parser_parse_int("-4K", &v) == 0 && v == -4096L);
		TEST_ASSERT(parser_parse_int("", &v) != 0);
		TEST_ASSERT(parser_parse_int("50X", &v) != 0);
		TEST_ASSERT(parser_parse_int("50MB", &v) != 0);
		TEST_ASSERT(parser_parse_int("50k", &v) != 0);
		TEST_ASSERT(parser_parse_int("9999999999999G", &v) != 0);
	}

	return;
}

#endif

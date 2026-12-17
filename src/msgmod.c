#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <mopher.h>

static char *msgmod_targets[] = {
	"from",
	"rcpt",
	"header",
	"body",
	NULL
};

msgmod_target_t
msgmod_get_target(char *id)
{
	char **p;
	int i = 0;

	if (id == NULL)
	{
		acl_parser_error("bad keyword: (null)");
		return -1;
	}

	for (p = msgmod_targets; *p != NULL; ++p, ++i)
	{
		if (strcasecmp(*p, id) == 0)
		{
			free(id);
			return i;
		}
	}

	acl_parser_error("bad keyword: %s", id);

	return -1;
}

msgmod_callback_t
msgmod_get_callback(msgmod_mod_t mod, msgmod_target_t target)
{
	switch (mod)
	{
	case MO_ADD:
		switch (target)
		{
			case MT_RCPT: return msgmod_add_rcpt;
			case MT_HEADER: return msgmod_add_header;
			default: break;
		}
		break;
	case MO_INS:
		switch (target)
		{
			case MT_HEADER: return msgmod_insert_header;
			default: break;
		}
		break;
	case MO_CHG:
		switch (target)
		{
			case MT_FROM: return msgmod_change_from;
			case MT_HEADER: return msgmod_change_header;
			case MT_BODY: return msgmod_change_body;
			default: break;
		}
		break;
	case MO_DEL:
		switch (target)
		{
			case MT_RCPT: return msgmod_delete_rcpt;
			case MT_HEADER: return msgmod_delete_header;
			default: break;
		}
		break;
	default:
		break;
	}

	return NULL;
}

msgmod_t *
msgmod_create(msgmod_mod_t mod, msgmod_target_t target, ...)
{
	msgmod_t *mm;
	va_list ap;
	exp_t *exp;

	mm = (msgmod_t *) malloc(sizeof (msgmod_t));
	if (mm == NULL)
	{
		log_sys_die(EX_OSERR, "msgmod_create: malloc");
	}

	mm->mm_callback = msgmod_get_callback(mod, target);
	if (mm->mm_callback == NULL)
	{
		acl_parser_error("syntax error (msgmod callback)");

		// Not reached.
		return NULL;
	}

	mm->mm_args = ll_create();
	if (mm->mm_args == NULL)
	{
		log_die(EX_SOFTWARE, "msgmod_create: ll_create failed");
	}

	va_start(ap, target);
	while ((exp = va_arg(ap, exp_t *)))
	{
		if (LL_INSERT(mm->mm_args, exp) == -1)
		{
			va_end(ap);
			log_die(EX_SOFTWARE, "msgmod_create: LL_INSERT failed");
		}
	}
	va_end(ap);

	return mm;
}

int
msgmod_add_header(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *headerf;
	char *headerv;

	if (mb == NULL || argc != 2 || args[0]->v_data == NULL || args[1]->v_data == NULL)
	{
		log_error("msgmod_add_header: bad arguments");
		return -1;
	}

	headerf = args[0]->v_data;
	headerv = args[1]->v_data;

	if (msgbuf_add_header(mb, headerf, headerv) != 0)
	{
		log_error("msgmod_add_header: msgbuf_add_header failed");
		return -1;
	}

	log_debug("msgmod_add_header: %s: %s", headerf, headerv);
	return 0;
}

int
msgmod_change_header(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *headerf;
	char *headerv;
	long index = 1;

	if (mb == NULL || argc < 2 || argc > 3 || args[0]->v_data == NULL ||
	    args[1]->v_data == NULL)
	{
		log_error("msgmod_change_header: bad arguments");
		return -1;
	}

	headerf = args[0]->v_data;
	headerv = args[1]->v_data;

	if (argc == 3)
	{
		if (args[2]->v_data == NULL)
		{
			log_error("msgmod_change_header: NULL index");
			return -1;
		}
		index = atol(args[2]->v_data);
	}

	if (msgbuf_change_header(mb, headerf, index, headerv) != 0)
	{
		log_error("msgmod_change_header: msgbuf_change_header failed");
		return -1;
	}

	log_debug("msgmod_change_header: %s: %s (%ld)", headerf, headerv, index);
	return 0;
}

int
msgmod_delete_header(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *headerf;
	long index = 1;

	if (mb == NULL || argc < 1 || argc > 2 || args[0]->v_data == NULL)
	{
		log_error("msgmod_delete_header: bad arguments");
		return -1;
	}

	headerf = args[0]->v_data;
	if (argc == 2 && args[1]->v_data != NULL)
	{
		index = atol(args[1]->v_data);
	}

	if (msgbuf_delete_header(mb, headerf, index) != 0)
	{
		log_error("msgmod_delete_header: msgbuf_delete_header failed");
		return -1;
	}

	log_debug("msgmod_delete_header: %s (%ld)", headerf, index);
	return 0;
}

int
msgmod_insert_header(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *headerf;
	char *headerv;
	long index = 0;

	if (mb == NULL || argc < 2 || argc > 3 || args[0]->v_data == NULL ||
	    args[1]->v_data == NULL)
	{
		log_error("msgmod_insert_header: bad arguments");
		return -1;
	}

	headerf = args[0]->v_data;
	headerv = args[1]->v_data;

	if (argc == 3)
	{
		if (args[2]->v_data == NULL)
		{
			log_error("msgmod_insert_header: NULL index");
			return -1;
		}
		index = atol(args[2]->v_data);
	}

	if (msgbuf_insert_header(mb, index, headerf, headerv) != 0)
	{
		log_error("msgmod_insert_header: msgbuf_insert_header failed");
		return -1;
	}

	log_debug("msgmod_insert_header: %s: %s (%ld)", headerf, headerv, index);
	return 0;
}

int
msgmod_change_from(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *from;
	char *esmtp_args = NULL;

	if (mb == NULL || argc < 1 || argc > 2 || args[0]->v_data == NULL)
	{
		log_error("msgmod_change_from: bad arguments");
		return -1;
	}

	from = args[0]->v_data;
	if (argc == 2)
		esmtp_args = args[1]->v_data;

	if (msgbuf_set_from(mb, from, esmtp_args, 1) != 0)
	{
		log_error("msgmod_change_from: msgbuf_set_from failed");
		return -1;
	}

	log_debug("msgmod_change_from: %s %s", from, esmtp_args ? esmtp_args : "");
	return 0;
}

int
msgmod_add_rcpt(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *rcpt;
	char *esmtp_args = NULL;

	if (mb == NULL || argc < 1 || argc > 2 || args[0]->v_data == NULL)
	{
		log_error("msgmod_add_rcpt: bad arguments");
		return -1;
	}

	rcpt = args[0]->v_data;
	if (argc == 2)
		esmtp_args = args[1]->v_data;

	if (msgbuf_add_rcpt(mb, rcpt, esmtp_args, 1) != 0)
	{
		log_error("msgmod_add_rcpt: msgbuf_add_rcpt failed");
		return -1;
	}

	log_debug("msgmod_add_rcpt: %s %s", rcpt, esmtp_args ? esmtp_args : "");
	return 0;
}

int
msgmod_delete_rcpt(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *rcpt;

	if (mb == NULL || argc != 1 || args[0]->v_data == NULL)
	{
		log_error("msgmod_delete_rcpt: bad arguments");
		return -1;
	}

	rcpt = args[0]->v_data;

	if (msgbuf_del_rcpt(mb, rcpt) != 0)
	{
		log_error("msgmod_delete_rcpt: msgbuf_del_rcpt failed");
		return -1;
	}

	log_debug("msgmod_delete_rcpt: %s", rcpt);
	return 0;
}

int
msgmod_change_body(void *ctx, int argc, var_t *args[])
{
	msgbuf_t *mb = (msgbuf_t *)ctx;
	char *body;
	size_t size;

	if (mb == NULL || argc != 1 || args[0]->v_data == NULL)
	{
		log_error("msgmod_change_body: bad arguments");
		return -1;
	}

	body = args[0]->v_data;
	size = strlen(body);

	if (msgbuf_replace_body(mb, body, size) != 0)
	{
		log_error("msgmod_change_body: msgbuf_replace_body failed");
		return -1;
	}

	return 0;
}

void
msgmod_delete(void *data)
{
	msgmod_t *mm = data;

	ll_delete(mm->mm_args, NULL);
	free(mm);
}

acl_action_type_t
msgmod(proxy_stage_t stage, char *stagename, var_t *mailspec, void *data,
	int depth)
{
	msgmod_t *mm = data;
	msgbuf_t *mb;
	acl_action_type_t action = ACL_ERROR;
	var_t **args = NULL;
	int argc;
	int size;
	var_t *v, *copy;
	int i;
	exp_t *exp;
	ll_t *ll;
	ll_entry_t *pos;

	(void)stage;
	(void)stagename;
	(void)depth;

	mb = proxy_get_msgbuf(mailspec);
	if (mb == NULL)
	{
		log_error("msgmod: msgbuf not set");
		goto error;
	}

	argc = mm->mm_args->ll_size;
	size = (argc + 1) * sizeof (var_t *);

	args = (var_t **) malloc(size);
	if (args == NULL)
	{
		log_sys_error("msgmod: malloc");
		goto error;
	}

	memset(args, 0, size);

	ll = mm->mm_args;
	pos = LL_START(ll);

	for (i = 0; i < argc; ++i)
	{
		exp = ll_next(ll, &pos);
		if (exp == NULL)
		{
			log_die(EX_SOFTWARE, "msgmod: empty argument");
		}

		v = exp_eval(exp, mailspec);
		if (v == NULL)
		{
			log_error("msgmod: exp_eval failed");
			goto error;
		}

		if (v->v_type != VT_STRING)
		{
			copy = var_cast_copy(VT_STRING, v);
			if (copy == NULL)
			{
				exp_free(v);
				log_error("msgmod: var_cast_copy failed");
				goto error;
			}

			exp_free(v);
			copy->v_flags |= VF_EXP_FREE;
			v = copy;
		}

		args[i] = v;
	}

	if (mm->mm_callback(mb, argc, args))
	{
		log_error("msgmod: mm_callback failed");
		goto error;
	}

	/* Keep mailspec cached header/body sizes in sync after modification */
	{
		const char *hdrs = NULL;
		size_t hdrs_len = 0;
		if (msgbuf_headers_serialize(mb, &hdrs, &hdrs_len) == 0) {
			VAR_INT_T hs = (VAR_INT_T)hdrs_len;
			VAR_INT_T bs = (VAR_INT_T)mb->mb_body_len;
			VAR_INT_T ms = (VAR_INT_T)msgbuf_message_size(mb);
			vtable_setv(mailspec,
			    VT_STRING, "headers", (void *)hdrs, VF_KEEP,
			    VT_INT,    "headers_size", &hs, VF_KEEPNAME | VF_COPYDATA,
			    VT_INT,    "body_size", &bs, VF_KEEPNAME | VF_COPYDATA,
			    VT_INT,    "message_size", &ms, VF_KEEPNAME | VF_COPYDATA,
			    VT_NULL);
			vtable_remove(mailspec, "body");
		}
	}

	action = ACL_NONE;

error:
	if (args)
	{
		for (i = 0; args[i]; ++i)
			exp_free(args[i]);
		free(args);
	}

	return action;
}

#ifdef DEBUG

void
msgmod_test(int n)
{
	msgbuf_t *mb;
	var_t *a0, *a1;
	var_t *argv[2];
	const char *hdrs = NULL, *body = NULL;
	size_t hlen = 0, blen = 0;

	(void)n;

	TEST_ASSERT(msgmod_get_target(strdup("from")) == MT_FROM);
	TEST_ASSERT(msgmod_get_target(strdup("rcpt")) == MT_RCPT);
	TEST_ASSERT(msgmod_get_target(strdup("header")) == MT_HEADER);
	TEST_ASSERT(msgmod_get_target(strdup("body")) == MT_BODY);
	TEST_ASSERT(msgmod_get_target(strdup("FROM")) == MT_FROM);
	TEST_ASSERT(msgmod_get_target(strdup("Header")) == MT_HEADER);

	TEST_ASSERT(msgmod_get_callback(MO_ADD, MT_HEADER) == msgmod_add_header);
	TEST_ASSERT(msgmod_get_callback(MO_CHG, MT_HEADER) == msgmod_change_header);
	TEST_ASSERT(msgmod_get_callback(MO_DEL, MT_HEADER) == msgmod_delete_header);
	TEST_ASSERT(msgmod_get_callback(MO_INS, MT_HEADER) == msgmod_insert_header);
	TEST_ASSERT(msgmod_get_callback(MO_CHG, MT_FROM) == msgmod_change_from);
	TEST_ASSERT(msgmod_get_callback(MO_ADD, MT_RCPT) == msgmod_add_rcpt);
	TEST_ASSERT(msgmod_get_callback(MO_DEL, MT_RCPT) == msgmod_delete_rcpt);
	TEST_ASSERT(msgmod_get_callback(MO_CHG, MT_BODY) == msgmod_change_body);

	TEST_ASSERT(msgmod_get_callback(MO_ADD, MT_BODY) == NULL);
	TEST_ASSERT(msgmod_get_callback(MO_ADD, MT_FROM) == NULL);
	TEST_ASSERT(msgmod_get_callback(MO_CHG, MT_RCPT) == NULL);
	TEST_ASSERT(msgmod_get_callback(MO_INS, MT_FROM) == NULL);

	/* Live mutation tests against msgbuf */
	mb = msgbuf_create(4096, 65536, 4096, "/tmp");
	TEST_ASSERT(mb != NULL);
	TEST_ASSERT(msgbuf_set_from(mb, "orig@example.com", NULL, 0) == 0);
	TEST_ASSERT(msgbuf_add_rcpt(mb, "a@example.com", NULL, 0) == 0);

	a0 = var_create(VT_STRING, NULL, "X-Test", VF_KEEP);
	a1 = var_create(VT_STRING, NULL, "one", VF_KEEP);
	argv[0] = a0; argv[1] = a1;
	TEST_ASSERT(msgmod_add_header(mb, 2, argv) == 0);
	var_delete(a1);

	a1 = var_create(VT_STRING, NULL, "two", VF_KEEP);
	argv[1] = a1;
	TEST_ASSERT(msgmod_change_header(mb, 2, argv) == 0);
	TEST_ASSERT(msgbuf_headers_serialize(mb, &hdrs, &hlen) == 0);
	TEST_ASSERT(strstr(hdrs, "X-Test: two\r\n") != NULL);
	var_delete(a1);

	/* CR/LF injection rejected */
	a1 = var_create(VT_STRING, NULL, "bad\r\nInjected: yes", VF_KEEP);
	argv[1] = a1;
	TEST_ASSERT(msgmod_add_header(mb, 2, argv) == -1);
	var_delete(a1);

	TEST_ASSERT(msgmod_delete_header(mb, 1, argv) == 0);
	TEST_ASSERT(msgbuf_headers_serialize(mb, &hdrs, &hlen) == 0);
	TEST_ASSERT(hlen == 0);
	var_delete(a0);

	/* Envelope + body mutations */
	a0 = var_create(VT_STRING, NULL, "new@example.com", VF_KEEP);
	argv[0] = a0;
	TEST_ASSERT(msgmod_change_from(mb, 1, argv) == 0);
	TEST_ASSERT(strcmp(mb->mb_from, "new@example.com") == 0);
	TEST_ASSERT(mb->mb_env_state == MSGBUF_ENV_NEEDS_RSET);
	var_delete(a0);

	a0 = var_create(VT_STRING, NULL, "b@example.com", VF_KEEP);
	argv[0] = a0;
	TEST_ASSERT(msgmod_add_rcpt(mb, 1, argv) == 0);
	TEST_ASSERT(mb->mb_rcpt_count == 2);
	var_delete(a0);

	a0 = var_create(VT_STRING, NULL, "<a@example.com>", VF_KEEP);
	argv[0] = a0;
	TEST_ASSERT(msgmod_delete_rcpt(mb, 1, argv) == 0);
	TEST_ASSERT(mb->mb_rcpt_count == 1);
	TEST_ASSERT(strcmp(mb->mb_rcpts[0].mr_addr, "b@example.com") == 0);
	var_delete(a0);

	a0 = var_create(VT_STRING, NULL, "replaced body\r\n", VF_KEEP);
	argv[0] = a0;
	TEST_ASSERT(msgmod_change_body(mb, 1, argv) == 0);
	TEST_ASSERT(msgbuf_body_view(mb, &body, &blen) == 0);
	TEST_ASSERT(blen == 15 && strcmp(body, "replaced body\r\n") == 0);
	var_delete(a0);

	msgbuf_delete(mb);
}

#endif
